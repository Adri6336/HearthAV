// SPDX-License-Identifier: GPL-2.0-only
// Fixed, unprivileged entry points for the managed installation. No Python
// command-line parser, arbitrary script selection or user import directories.
#define _GNU_SOURCE
#include <Python.h>
#include <errno.h>
#include <limits.h>
#include <linux/capability.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#define TEXT_(n) #n
#define TEXT(n) TEXT_(n)
#define WIDE_(s) L##s
#define WIDE(s) WIDE_(s)
#define RUNTIME "/usr/lib/python" TEXT(PY_MAJOR_VERSION) "." TEXT(PY_MINOR_VERSION)
#ifndef HEARTH_PY_EXEC
#define HEARTH_PY_EXEC "/usr/bin/python3"
#endif
#ifndef HEARTH_PY_STDLIB
#define HEARTH_PY_STDLIB RUNTIME
#endif
#ifndef HEARTH_PY_DYNLOAD
#define HEARTH_PY_DYNLOAD RUNTIME "/lib-dynload"
#endif
#ifndef HEARTH_PY_SITE
#define HEARTH_PY_SITE "/usr/lib/python3/dist-packages"
#endif
#ifdef HEARTH_UNIFIED
#define LAUNCHER_DIR "/usr/lib/hearthav-core"
#else
#define LAUNCHER_DIR "/usr/lib/hearthav-lsm"
#endif
#define DESK LAUNCHER_DIR "/hearth-desk"
#define MAIN "/usr/lib/hearthav/hearthav"
#define RESPONSE "/usr/lib/hearthav/response.py"
#define NOTIFY "/run/systemd/notify"

struct invocation {
    int argc, gui, boot;
    char **argv;
};

static int select_route(int argc, char **argv, struct invocation *job) {
    static const char *const commands[] = {
        "status", "gui", "monitor", "self-test", "intake", "vault", "settings", "preserve",
        "audit", "mcp", "scan", "alerts", "quarantine", "restore", "-h", "--help", "--version"
    };
    if(argc < 2) return 0;
    *job = (struct invocation){.argc=argc-1, .argv=argv+1};
    if(!strcmp(argv[1], "monitor") && argc == 2) {
        job->argv = argv;
        job->argc = argc;
        job->argv[0] = MAIN;
        job->boot = 1;
        return 1;
    }
    if(!strcmp(argv[1], "respond") &&
       (argc == 2 || (argc == 3 && (!strcmp(argv[2], "--warm") || !strcmp(argv[2], "--managed"))))) {
        job->argv[0] = RESPONSE;
        return 1;
    }
    if(strcmp(argv[1], "cli") || argc < 3) return 0;
    for(size_t i=0; i<sizeof(commands)/sizeof(*commands); i++) {
        if(strcmp(argv[2], commands[i])) continue;
        job->gui = !strcmp(argv[2], "gui");
        job->argv[0] = MAIN;
        return 1;
    }
    return 0;
}

static int ordinary(void) {
    uid_t uid, effective, saved;
    gid_t gid, egid, sgid;
    struct __user_cap_header_struct header = {.version=_LINUX_CAPABILITY_VERSION_3};
    struct __user_cap_data_struct caps[2] = {{0}};
    if(getresuid(&uid, &effective, &saved) || getresgid(&gid, &egid, &sgid) ||
       uid < 1000 || uid >= 65534 || effective != uid || saved != uid ||
       !gid || egid != gid || sgid != gid || syscall(SYS_capget, &header, caps)) return 0;
    for(int i=0; i<2; i++)
        if(caps[i].permitted || caps[i].effective || caps[i].inheritable) return 0;
    return 1;
}

static int trusted_dir_chain(const char *path) {
    struct stat st;
    char buf[PATH_MAX];
    size_t len = strlen(path);
    if(!len || path[0] != '/' || len >= sizeof(buf)) return 0;
    memcpy(buf, path, len + 1);
    if(lstat("/", &st) || !S_ISDIR(st.st_mode) || st.st_uid || (st.st_mode & 0022)) return 0;
    for(size_t i = 1; i <= len; i++) {
        if(buf[i] == '/' || buf[i] == '\0') {
            char saved = buf[i];
            buf[i] = '\0';
            if(lstat(buf, &st) || !S_ISDIR(st.st_mode) || st.st_uid || (st.st_mode & 0022)) return 0;
            buf[i] = saved;
        }
    }
    return 1;
}

static int trusted(const struct invocation *job) {
    static const char *const dirs[] = {"/usr/lib/hearthav", LAUNCHER_DIR,
        HEARTH_PY_STDLIB, HEARTH_PY_DYNLOAD};
    struct stat st, exe;
    for(size_t i=0; i<sizeof(dirs)/sizeof(*dirs); i++)
        if(!trusted_dir_chain(dirs[i])) return 0;
    if(job->gui) {
        if(!trusted_dir_chain(HEARTH_PY_SITE)) return 0;
#ifdef HEARTH_PY_SITE2
        if(!trusted_dir_chain(HEARTH_PY_SITE2)) return 0;
#endif
    }
    if(lstat(DESK, &st) || !S_ISREG(st.st_mode) || st.st_uid || st.st_nlink != 1 ||
       (st.st_mode & 06022) || stat("/proc/self/exe", &exe) ||
       exe.st_dev != st.st_dev || exe.st_ino != st.st_ino) return 0;
    return !lstat(job->argv[0], &st) && S_ISREG(st.st_mode) && !st.st_uid &&
           st.st_nlink == 1 && !(st.st_mode & 06022);
}

static int environment(const struct invocation *job) {
    // Keep only local display selection for GTK. In particular no loader,
    // typelib, plugin, debugger, Python, or application path overrides.
    char display[80]="", wayland[128]="", auth[PATH_MAX]="";
    int boot = job->boot && getenv("HEARTHAV_BOOT") && !strcmp(getenv("HEARTHAV_BOOT"), "1");
    if(boot && (!getenv("NOTIFY_SOCKET") || strcmp(getenv("NOTIFY_SOCKET"), NOTIFY))) return 0;
    if(job->gui) {
        const char *p = getenv("DISPLAY");
        if(p && *p==':' && strlen(p)<sizeof(display) && strspn(p+1,"0123456789.")==strlen(p+1))
            strcpy(display, p);
        p = getenv("WAYLAND_DISPLAY");
        if(p && !strncmp(p,"wayland-",8) && strlen(p)<sizeof(wayland) && strspn(p+8,"0123456789")==strlen(p+8))
            strcpy(wayland, p);
        p = getenv("XAUTHORITY");
        if(p && *p=='/' && strlen(p)<sizeof(auth)) strcpy(auth, p);
    }
    if(clearenv()) return 0;
    struct passwd *user = getpwuid(getuid());
    char home[96], runtime[64], bus[96];
    if(!user || !user->pw_name[0] || strlen(user->pw_name)>31 ||
       strspn(user->pw_name,"abcdefghijklmnopqrstuvwxyz0123456789_-")!=strlen(user->pw_name)) return 0;
    snprintf(home, sizeof(home), "/home/%s", user->pw_name);
    if(strcmp(home, user->pw_dir)) return 0;
    if(setenv("HOME", home, 1) || setenv("PATH", "/usr/bin:/bin", 1) ||
       setenv("LANG", "C.UTF-8", 1) || setenv("USER", user->pw_name, 1)) return 0;
    if(boot && (setenv("HEARTHAV_BOOT", "1", 1) || setenv("NOTIFY_SOCKET", NOTIFY, 1))) return 0;
    if(job->gui || (job->argc==2 && !strcmp(job->argv[1],"monitor") && !boot)) {
        snprintf(runtime, sizeof(runtime), "/run/user/%u", getuid());
        snprintf(bus, sizeof(bus), "unix:path=%s/bus", runtime);
        if(setenv("XDG_RUNTIME_DIR", runtime, 1) || setenv("DBUS_SESSION_BUS_ADDRESS", bus, 1) ||
           (*display && setenv("DISPLAY", display, 1)) ||
           (*wayland && setenv("WAYLAND_DISPLAY", wayland, 1)) ||
           (*auth && setenv("XAUTHORITY", auth, 1))) return 0;
    }
    return 1;
}

static int embedded(const struct invocation *job) {
    PyPreConfig pre;
    PyPreConfig_InitIsolatedConfig(&pre);
    pre.utf8_mode = 1;
    if(PyStatus_Exception(Py_PreInitialize(&pre))) return 2;
    PyConfig config;
    PyConfig_InitIsolatedConfig(&config);
    config.parse_argv = 0;
    config.site_import = 0;
    config.write_bytecode = 0;
    config.install_signal_handlers = 1;
    config.module_search_paths_set = 1;
#define CONFIG(call) do { if(PyStatus_Exception(call)) goto failed; } while(0)
    CONFIG(PyConfig_SetString(&config, &config.program_name, WIDE(HEARTH_PY_EXEC)));
    CONFIG(PyConfig_SetString(&config, &config.executable, WIDE(HEARTH_PY_EXEC)));
    CONFIG(PyConfig_SetString(&config, &config.home, L"/usr"));
    CONFIG(PyWideStringList_Append(&config.module_search_paths, WIDE(HEARTH_PY_STDLIB)));
    CONFIG(PyWideStringList_Append(&config.module_search_paths, WIDE(HEARTH_PY_DYNLOAD)));
    if(job->gui) {
        CONFIG(PyWideStringList_Append(&config.module_search_paths, WIDE(HEARTH_PY_SITE)));
#ifdef HEARTH_PY_SITE2
        CONFIG(PyWideStringList_Append(&config.module_search_paths, WIDE(HEARTH_PY_SITE2)));
#endif
    }
    CONFIG(PyConfig_SetBytesArgv(&config, job->argc, job->argv));
    CONFIG(PyConfig_SetBytesString(&config, &config.run_filename, job->argv[0]));
    CONFIG(Py_InitializeFromConfig(&config));
#undef CONFIG
    PyConfig_Clear(&config);
    return Py_RunMain();
failed:
    PyConfig_Clear(&config);
    fputs("HearthAV could not initialize the system Python runtime.\n", stderr);
    return 2;
}

int main(int argc, char **argv) {
    struct invocation job;
    umask(0077);
    if(!select_route(argc, argv, &job) || !ordinary() || !trusted(&job) ||
       prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || syscall(SYS_close_range, 3, ~0U, 0) ||
       !environment(&job)) {
        fputs("HearthAV launcher refused this invocation or installation.\n", stderr);
        return 2;
    }
    return embedded(&job);
}
