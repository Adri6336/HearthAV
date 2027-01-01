// SPDX-License-Identifier: GPL-2.0-only
// Voluntary execution checks for a normal CPython session. No policy on
// general-purpose open(), and no claim of confinement for arbitrary code.
#define _GNU_SOURCE
#include <Python.h>
#include <errno.h>
#include <limits.h>
#include <linux/capability.h>
#include <pwd.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#define DENIAL "HearthAV: blocked Python execution from Downloads"
#define REFUSAL "HearthAV: cannot verify Python execution policy"
static char downloads[PATH_MAX];
static size_t root_len;

static int ordinary(void) {
    uid_t uid, effective, saved;
    gid_t gid, egid, sgid;
    struct __user_cap_header_struct header = {.version=_LINUX_CAPABILITY_VERSION_3};
    struct __user_cap_data_struct caps[2] = {{0}};
    if (getresuid(&uid, &effective, &saved) || getresgid(&gid, &egid, &sgid) ||
        !uid || effective != uid || saved != uid || !gid || egid != gid || sgid != gid ||
        syscall(SYS_capget, &header, caps)) return 0;
    for (int i=0; i<2; ++i)
        if (caps[i].permitted || caps[i].effective || caps[i].inheritable) return 0;
    return 1;
}

static int valid_root(void) {
    struct stat st;
    if (lstat(downloads, &st)) return errno == ENOENT;
    return S_ISDIR(st.st_mode); // Do not follow a redirected policy root.
}

static int set_root(const char *home) {
    char path[PATH_MAX];
    if (!home || *home != '/' || !realpath(home, path) || !strcmp(path, "/")) return 0;
    int n = snprintf(downloads, sizeof(downloads), "%s/Downloads", path);
    if (n <= 0 || (size_t)n >= sizeof(downloads)) return 0;
    root_len = (size_t)n;
    return valid_root();
}

static int under_root(const char *path) {
    return !strncmp(path, downloads, root_len) &&
           (path[root_len] == '/' || !path[root_len]);
}

// File names in code objects can refer to a zip member, a deleted source,
// or a not-yet-created cache. Resolve the nearest existing ancestor too.
static int check_name(const char *name) {
    char path[PATH_MAX], resolved[PATH_MAX];
    if (strlen(name) >= sizeof(path)) return -1;
#ifdef HEARTHAV_SYSTEM_SITE
    // A later redirection must not disable unrelated imports throughout
    // the desktop. Keep checking explicit names and resolved paths.
    if (under_root(name)) return 1;
#else
    if (!valid_root()) return -1;
#endif
    strcpy(path, name);
    for (;;) {
        if (realpath(path, resolved)) return under_root(resolved);
        if (errno != ENOENT && errno != ENOTDIR) return -1;
        char *slash = strrchr(path, '/');
        if (!slash) return realpath(".", resolved) ? under_root(resolved) : -1;
        if (slash == path) return 0;
        *slash = 0;
    }
}

static int reject(int status) {
    if (!status) return 0;
    // zipimport may turn a denied open_code into a generic module miss.
    // Keep a single diagnostic even when a loader handles PermissionError.
    static atomic_flag announced = ATOMIC_FLAG_INIT;
    const char *message = status > 0 ? DENIAL : REFUSAL;
    if (!atomic_flag_test_and_set(&announced)) fprintf(stderr, "%s\n", message);
    PyErr_SetString(PyExc_PermissionError, message);
    return -1;
}

enum name_origin { FILE_PATH, CODE_OBJECT, LIBRARY };

static int check_python_name(PyObject *value, enum name_origin origin) {
    if (!value || value == Py_None) return 0;
    PyObject *bytes = PyUnicode_Check(value) ? PyUnicode_EncodeFSDefault(value) : Py_NewRef(value);
    if (!bytes) return -1;
    if (!PyBytes_Check(bytes)) {
        Py_DECREF(bytes);
        return reject(-1);
    }
    const char *name = PyBytes_AS_STRING(bytes);
    size_t n = (size_t)PyBytes_GET_SIZE(bytes);
    // CPython uses <string>, <stdin> and <frozen ...> for code without files.
    int pseudo = origin == CODE_OBJECT && n >= 2 && name[0] == '<' && name[n-1] == '>';
    // A bare shared-library name is resolved by the system loader, not by cwd.
    // Disable exemption when LD_LIBRARY_PATH is set and non-empty.
    const char *ldp = getenv("LD_LIBRARY_PATH");
    int soname = origin == LIBRARY && !memchr(name, '/', n) && (!ldp || !*ldp);
    int status = memchr(name, 0, n) ? -1 : (pseudo || soname ? 0 : check_name(name));
    Py_DECREF(bytes);
    return reject(status);
}

// Recheck the kernel's descriptor path after importlib has opened a file.
// This also handles regular-file stdin without restricting pipes or terminals.
static int check_fd(int fd) {
    struct stat st;
    char proc[64], path[PATH_MAX];
    if (fstat(fd, &st)) return reject(-1);
    if (!S_ISREG(st.st_mode)) return 0;
    snprintf(proc, sizeof(proc), "/proc/self/fd/%d", fd);
    ssize_t n = readlink(proc, path, sizeof(path));
    if (n <= 0 || (size_t)n >= sizeof(path) || *path != '/') return reject(-1);
    path[n] = 0;
    return reject(under_root(path));
}

static PyObject *open_code(PyObject *path, void *context) {
    (void)context;
    if (check_python_name(path, FILE_PATH)) return NULL;
    // Match CPython's default io.open_code implementation for permitted paths.
    PyObject *io = PyImport_ImportModule("_io");
    if (!io) return NULL;
    PyObject *file = PyObject_CallMethod(io, "open", "Os", path, "rb");
    Py_DECREF(io);
    if (!file) return NULL;
    int fd = PyObject_AsFileDescriptor(file);
    if (fd < 0 || check_fd(fd)) {
        Py_DECREF(file);
        return NULL;
    }
    return file;
}

// Some CPython builds use FileIO instead of open_code in the frozen
// sourceless loader. A .pyc can carry an unrelated co_filename. Limit
// this additional check to the loader itself, leaving data reads alone.
static int from_file_loader(void) {
    PyFrameObject *frame = PyEval_GetFrame();
    if (!frame) return 0;
    PyCodeObject *code = PyFrame_GetCode(frame);
    if (!code) return -1;
    int loader = !PyUnicode_CompareWithASCIIString(code->co_name, "get_data") &&
                 !PyUnicode_CompareWithASCIIString(code->co_filename,
                                                   "<frozen importlib._bootstrap_external>");
    Py_DECREF(code);
    return loader;
}

static int audit(const char *event, PyObject *args, void *context) {
    (void)context;
    Py_ssize_t count = PyTuple_GET_SIZE(args);
    if (!strcmp(event, "cpython.run_stdin")) return check_fd(STDIN_FILENO);
    if (!strcmp(event, "cpython.run_file") || !strcmp(event, "cpython.run_startup"))
        return count ? check_python_name(PyTuple_GET_ITEM(args, 0), FILE_PATH) : reject(-1);
    if (!strcmp(event, "import") && count > 1)
        return check_python_name(PyTuple_GET_ITEM(args, 1), FILE_PATH);
    if (!strcmp(event, "ctypes.dlopen") && count)
        return check_python_name(PyTuple_GET_ITEM(args, 0), LIBRARY);
    if (!strcmp(event, "open") && count) {
        PyObject *path = PyTuple_GET_ITEM(args, 0);
        if (!PyUnicode_Check(path) && !PyBytes_Check(path)) return 0;
        int loader = from_file_loader();
        if (loader < 0) return -1;
        if (loader) return check_python_name(path, FILE_PATH);
    }
    if (!strcmp(event, "exec") && count) {
        PyObject *code = PyTuple_GET_ITEM(args, 0);
        if (!PyCode_Check(code)) return reject(-1);
        PyObject *name = PyObject_GetAttrString(code, "co_filename");
        if (!name) return -1;
        int result = check_python_name(name, CODE_OBJECT);
        Py_DECREF(name);
        return result;
    }
    return 0;
}

#ifdef HEARTHAV_SYSTEM_SITE
#if PY_MAJOR_VERSION != 3 || PY_MINOR_VERSION != 10
#error The optional distribution site integration targets CPython 3.10.
#endif
// Optional site build. The system interpreter has already initialized, so
// only subsequent events are covered. Never claim control of earlier imports.
static struct PyModuleDef module = {
    PyModuleDef_HEAD_INIT, .m_name="_hearthav_policy", .m_size=-1
};

PyMODINIT_FUNC PyInit__hearthav_policy(void) {
    static int installed;
    uid_t uid = getuid();
    char path[PATH_MAX];
    if (installed) return PyModule_Create(&module);
    if (uid < 1000 || uid >= 65534 || !ordinary() ||
        !realpath("/proc/self/exe", path) || strcmp(path, "/usr/bin/python3.10"))
        return PyModule_Create(&module);
    struct passwd *pw = getpwuid(uid);
    if (!pw || !pw->pw_dir || strncmp(pw->pw_dir, "/home/", 6) ||
        !pw->pw_dir[6] || strchr(pw->pw_dir+6, '/') ||
        !realpath(pw->pw_dir, path) || strcmp(path, pw->pw_dir))
        return PyModule_Create(&module);
    if (!set_root(path)) {
        PyErr_SetString(PyExc_ImportError, REFUSAL);
        return NULL;
    }
    // The audit hook checks run_file, imports, regular stdin and exec.
    // Retain an existing open_code hook if an embedder installed one.
    if (PySys_AddAuditHook(audit, NULL)) {
        if (!PyErr_Occurred()) PyErr_SetString(PyExc_ImportError, REFUSAL);
        return NULL;
    }
    installed = 1;
    if (PyFile_SetOpenCodeHook(open_code, NULL)) {
        PyErr_Clear();
        fputs("HearthAV: Python code-opening checks unavailable\n", stderr);
    }
    return PyModule_Create(&module);
}
#else
// Preserve a venv or PATH symlink as sys.executable, independently of argv[0].
// The program is linked directly to the system libpython. No PATH search.
static int executable(char *out, size_t size) {
    const char *execfn = (const char *)getauxval(AT_EXECFN);
    struct stat file, self;
    if (!execfn || !*execfn || stat(execfn, &file) || stat("/proc/self/exe", &self) ||
        file.st_dev != self.st_dev || file.st_ino != self.st_ino) return 0;
    char cwd[PATH_MAX];
    if (*execfn != '/' && !getcwd(cwd, sizeof(cwd))) return 0;
    int n = *execfn == '/' ? snprintf(out, size, "%s", execfn) :
                            snprintf(out, size, "%s/%s", cwd, execfn);
    return n > 0 && (size_t)n < size;
}

static int launch(int argc, char **argv, const char *home) {
    char binary[PATH_MAX];
    if (!ordinary() || !set_root(home) || !executable(binary, sizeof(binary)) ||
        PySys_AddAuditHook(audit, NULL) || PyFile_SetOpenCodeHook(open_code, NULL)) {
        fputs(REFUSAL "\n", stderr);
        return 2;
    }
    PyConfig config;
    PyConfig_InitPythonConfig(&config);
    PyStatus status;
#define CONFIG(call) do { status = (call); if (PyStatus_Exception(status)) goto done; } while (0)
    CONFIG(PyConfig_SetBytesArgv(&config, argc, argv));
    CONFIG(PyConfig_SetBytesString(&config, &config.program_name, binary));
    CONFIG(PyConfig_SetBytesString(&config, &config.executable, binary));
    CONFIG(PyConfig_Read(&config));
    // Directory and zip applications may reach __main__ without run_file.
    if (config.run_filename) {
        char *file = Py_EncodeLocale(config.run_filename, NULL);
        int denied = file ? check_name(file) : -1;
        PyMem_Free(file);
        if (denied) {
            fputs(denied > 0 ? DENIAL "\n" : REFUSAL "\n", stderr);
            PyConfig_Clear(&config);
            return 2;
        }
    }
    CONFIG(Py_InitializeFromConfig(&config));
#undef CONFIG
done:
    PyConfig_Clear(&config);
    if (PyStatus_Exception(status)) Py_ExitStatusException(status);
    return Py_RunMain();
}

int main(int argc, char **argv) {
    const struct passwd *account = ordinary() ? getpwuid(getuid()) : NULL;
    return launch(argc, argv, account ? account->pw_dir : NULL);
}
#endif
