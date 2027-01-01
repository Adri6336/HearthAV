#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Voluntary Python input restriction for the managed desktop. Not a general sandbox."""
import ctypes
from contextlib import ExitStack
import errno
import fcntl
import os
from pathlib import Path
import pwd
import stat
import struct
import sys
from types import ModuleType

LIB = Path("/usr/lib/hearthav")
STDLIB = Path(f"/usr/lib/python{sys.version_info.major}.{sys.version_info.minor}")
WORK = Path(".local/share/hearthav/python")
PIN = os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC
MAX_SCRIPT = 1024 * 1024
READ_FILE, READ_DIR = 1 << 2, 1 << 3
CLOSE_RANGE, CREATE, ADD, RESTRICT = 436, 444, 445, 446
LIBC = ctypes.CDLL(None, use_errno=True)
LIBC.syscall.restype = ctypes.c_long
LIBC.prctl.argtypes = (ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong)
LIBC.prctl.restype = ctypes.c_int
_REAL_SYSCALL = LIBC.syscall
_SYSCALL_ADDR = ctypes.cast(_REAL_SYSCALL, ctypes.c_void_p).value
_SYSCALL_CLOSE_RANGE = ctypes.CFUNCTYPE(
    ctypes.c_long, ctypes.c_long, ctypes.c_uint, ctypes.c_uint, ctypes.c_uint, use_errno=True
)(_SYSCALL_ADDR)
_SYSCALL_CREATE = ctypes.CFUNCTYPE(
    ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, use_errno=True
)(_SYSCALL_ADDR)
_SYSCALL_ADD = ctypes.CFUNCTYPE(
    ctypes.c_long, ctypes.c_long, ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32, use_errno=True
)(_SYSCALL_ADDR)
_SYSCALL_RESTRICT = ctypes.CFUNCTYPE(
    ctypes.c_long, ctypes.c_long, ctypes.c_int, ctypes.c_uint32, use_errno=True
)(_SYSCALL_ADDR)


def _call_syscall(typed_fn, *args):
    if LIBC.syscall is not _REAL_SYSCALL:
        return LIBC.syscall(*args)
    return typed_fn(*args)


def require(ok):
    if not ok:
        raise ValueError("Unsupported Python intake profile")


def checked(result):
    if result < 0:
        number = ctypes.get_errno()
        raise OSError(number, os.strerror(number))
    return result


def trusted(path):
    for parent in (*reversed(path.parents), path):
        info = parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022)


def streams():
    # Do not leak an open file, controlling socket or alternate readable stdin.
    for fd in (1, 2):
        st = os.fstat(fd)
        require(fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_WRONLY and
                (stat.S_ISFIFO(st.st_mode) or os.isatty(fd) or
                 (stat.S_ISCHR(st.st_mode) and st.st_rdev == os.makedev(1, 3))))
    null = os.open("/dev/null", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    info = os.fstat(null)
    require(stat.S_ISCHR(info.st_mode) and info.st_rdev == os.makedev(1, 3))
    os.dup2(null, 0)
    checked(_call_syscall(_SYSCALL_CLOSE_RANGE, CLOSE_RANGE, 3, 0xffffffff, 0))


def restrict(script):
    """Only system Python modules and an optional single pinned file may be read."""
    abi = checked(_call_syscall(_SYSCALL_CREATE, CREATE, None, 0, 1))
    require(abi >= 3)
    # Linux UAPI through TRUNCATE, IOCTL_DEV and SCOPED as ratified (ABI <= 6).
    fs = (1 << (15 + (abi >= 5))) - 1
    net = 3 if abi >= 4 else 0
    rules = struct.pack("=QQQ", fs, net, 3 if abi >= 6 else 0)
    checked(LIBC.prctl(38, 1, 0, 0, 0))  # PR_SET_NO_NEW_PRIVS
    group = checked(_call_syscall(_SYSCALL_CREATE, CREATE, rules, len(rules), 0))
    try:
        runtime = os.open(STDLIB, PIN | os.O_DIRECTORY)
        try:
            beneath = struct.pack("=Qi", READ_FILE | READ_DIR, runtime)
            checked(_call_syscall(_SYSCALL_ADD, ADD, group, 1, beneath, 0))
            if script is not None:
                checked(_call_syscall(_SYSCALL_ADD, ADD, group, 1, struct.pack("=Qi", READ_FILE, script), 0))
            checked(_call_syscall(_SYSCALL_RESTRICT, RESTRICT, group, 0))
        finally:
            os.close(runtime)
    finally:
        os.close(group)
    try:
        probe = os.open("/etc/passwd", os.O_RDONLY)
    except OSError as exc:
        require(exc.errno == errno.EACCES)
    else:
        os.close(probe)
        raise ValueError("Landlock self-check failed")


def selected(home, name):
    import preservation as files
    path = Path(name)
    require(str(path) == name and path.parent == home / WORK and path.suffix == ".py")
    with ExitStack() as stack:
        root = folder = stack.enter_context(files.opened(home, PIN | os.O_DIRECTORY))
        for component in WORK.parts:
            folder = stack.enter_context(files.opened(component, PIN | os.O_DIRECTORY, folder))
            info = os.fstat(folder)
            require(info.st_uid == os.getuid() and not info.st_mode & 0o022 and
                    files.mount(folder) == files.mount(root))
        files.private(info, 0o700)
        with files.opened(path.name, PIN, folder) as pin:
            info = os.fstat(pin)
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
                    info.st_size <= MAX_SCRIPT and files.mount(pin) == files.mount(root))
            files.private(info, 0o600)
            restrict(pin)
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
            with os.fdopen(os.open(path.name, flags, dir_fd=folder), "rb") as stream:
                require(files.stamp(os.fstat(stream.fileno())) == files.stamp(info))
                data = stream.read(MAX_SCRIPT + 1)
                require(len(data) == info.st_size and
                        files.stamp(os.fstat(stream.fileno())) == files.stamp(info) == files.stamp(path.lstat()))
    return data


def prepare(args):
    import scanner
    home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    require(home.parent == Path("/home") and os.environ.get("HOME") == str(home)
            and os.environ.get("XDG_CONFIG_HOME", str(home / ".config")) == str(home / ".config"))
    info = home.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o022)
    trusted(home.parent)
    trusted(STDLIB)
    target = scanner.response_root(home=home)
    require(target is not None and not (home / WORK).is_relative_to(target))
    node = scanner.pinned(target)
    try:
        info = os.fstat(node)
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid())
    finally:
        os.close(node)
    runtime = os.fsencode(STDLIB)
    require(not any(row.target == runtime or row.target.startswith(runtime + b"/")
                    for row in scanner.mountpolicy.mount_table().values()))
    os.chdir("/")
    os.umask(0o077)
    os.environ.clear()
    sys.path[:] = [str(STDLIB), str(STDLIB / "lib-dynload")]
    if args[0] == "-c":
        require(len(args) >= 2)
        restrict(None)
        return args[1], "<string>", ["-c", *args[2:]]
    return selected(home, args[0]), args[0], args


def main():
    try:
        require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and
                sys.executable == "/usr/bin/python3" and Path(__file__) == LIB / "script_guest.py" and
                os.getuid() == os.geteuid() != 0 and os.getgid() == os.getegid() != 0 and
                os.uname().machine in ("x86_64", "aarch64", "riscv64", "ppc64le") and
                struct.calcsize("P") == 8 and len(sys.argv) >= 2)
        streams()
        trusted(LIB)
        sys.path.insert(0, str(LIB))
        source, filename, args = prepare(sys.argv[1:])
        checked(_call_syscall(_SYSCALL_CLOSE_RANGE, CLOSE_RANGE, 3, 0xffffffff, 0))
    except (ValueError, OSError, KeyError, RuntimeError, ImportError):
        print("Python intake refused. Check the installed launcher, account, input and Landlock support.",
              file=sys.stderr)
        return 2
    program = ModuleType("__main__")
    if filename != "<string>":
        program.__file__ = filename
    sys.modules["__main__"] = program
    for mod in ("scanner", "preservation", "mountpolicy", "guard", "ctypes"):
        sys.modules.pop(mod, None)
    sys.argv = sys.orig_argv = args
    exec(compile(source, filename, "exec", dont_inherit=True), vars(program))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
