// SPDX-License-Identifier: GPL-2.0-only
#define _GNU_SOURCE
#include <elf.h>
#include <fcntl.h>
#include <limits.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>
#include "config.h"

#ifndef STATE_SECRET_COMPONENT
#define STATE_SECRET_COMPONENT 0x103
#endif

// Only for conservative dentry checks where the kernel has no full path.
const struct zone zones[] = {
    {{"Downloads"}, DOWNLOADS}, {{"Documents"}, DOCUMENTS}, {{".ssh"}, SSH},
    {{".gnupg"}, GNUPG}, {{".aws"}, CLOUD}, {{".kube"}, CLOUD},
    {{"firefox"}, BROWSER}, {{"chromium"}, BROWSER},
    {{"google-chrome"}, BROWSER}, {{"Brave-Browser"}, BROWSER},
    {{".git-credentials"}, DEVELOPER}, {{".netrc"}, DEVELOPER}, {{".npmrc"}, DEVELOPER},
    {{".pypirc"}, DEVELOPER}, {{".docker"}, DEVELOPER}, {{"gh"}, DEVELOPER},
    {{".azure"}, CLOUD}, {{"gcloud"}, CLOUD}, {{"systemd"}, STARTUP},
    {{"dbus-1"}, STARTUP}, {{".claude"}, STARTUP}, {{"autostart"}, STARTUP},
    {{".codex"}, STARTUP}, {{".gemini"}, STARTUP},
    {{".bashrc"}, STARTUP}, {{".profile"}, STARTUP}, {{".bash_profile"}, STARTUP},
    {{".bash_login"}, STARTUP}, {{".zshrc"}, STARTUP}, {{".zprofile"}, STARTUP},
    {{".zshenv"}, STARTUP}, {{"config.fish"}, STARTUP},
    {{"user-generators"}, STARTUP}, {{"native-messaging-hosts"}, STARTUP},
    {{"NativeMessagingHosts"}, STARTUP}, {{"gnome-shell"}, STARTUP},
    {{".gitconfig"}, STARTUP}, {{"mimeapps.list"}, STARTUP}, {{".yarnrc.yml"}, STARTUP},
    {{"dconf"}, STARTUP}, {{"pip.conf"}, STARTUP}, {{"uv.toml"}, STARTUP},
    {{"sitecustomize.py"}, STARTUP}, {{"usercustomize.py"}, STARTUP},
    {{"environment.d"}, STARTUP},
    {{"credentials.toml"}, DEVELOPER},
    {{".cargo"}, DEVELOPER}, {{"credentials"}, DEVELOPER},
    {{"config.toml"}, STARTUP}, {{"Code"}, STARTUP},
    {{"mcp.json"}, STARTUP}, {{"tasks.json"}, STARTUP}, {{"settings.json"}, STARTUP},
    {{".cursor"}, STARTUP}, {{".mcp.json"}, STARTUP}, {{"applications"}, STARTUP},
    {{"fish"}, STARTUP}, {{"conf.d"}, STARTUP}, {{"functions"}, STARTUP},
    {{"site-packages"}, STARTUP},
    {{"vivaldi"}, BROWSER}, {{"microsoft-edge"}, BROWSER}, {{".librewolf"}, BROWSER},
    {{"hearthav"}, STATE_SECRET_COMPONENT}, {{"hearthav-desktop"}, STATE_SECRET_COMPONENT},
    {{""}, OTHER}
};

#if defined(__x86_64__)
#define HEARTH_ELF_MACHINE EM_X86_64
#elif defined(__aarch64__)
#define HEARTH_ELF_MACHINE EM_AARCH64
#elif defined(__riscv)
#define HEARTH_ELF_MACHINE EM_RISCV
#elif defined(__powerpc64__)
#define HEARTH_ELF_MACHINE EM_PPC64
#else
#error "Unsupported architecture for HearthAV LSM ELF validation"
#endif
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define HEARTH_ELF_DATA ELFDATA2MSB
#else
#define HEARTH_ELF_DATA ELFDATA2LSB
#endif

static int readers(struct policy *p) {
    const char *const paths[] = {"/usr/bin/python3", "/usr/bin/bash", "/usr/bin/dash"};
    _Static_assert(sizeof(paths)/sizeof(*paths) == INTERPRETERS, "reader count");
    for (int i = 0; i < INTERPRETERS; i++) {
        struct stat st;
        char resolved[PATH_MAX];
        if (!realpath(paths[i], resolved) || strncmp(resolved, "/usr/bin/", 9) ||
            strlen(resolved) >= PREFIX_SIZE ||
            stat(resolved, &st) || !S_ISREG(st.st_mode) || st.st_uid ||
            (st.st_mode & 06022) || !(st.st_mode & 0111) || !st.st_ino || !st.st_nlink) return -1;
        strcpy(p->readers[i].name, resolved);
        p->readers[i].ino = st.st_ino;
        // Linux kernel dev_t uses 20 minor bits, unlike glibc's st_dev.
        p->readers[i].dev = (major(st.st_dev) << 20) | minor(st.st_dev);
    }
    return 0;
}

static int walk(const char *path, int image);
static int legacy(const char *user, struct policy *p) {
    if (!*user || strlen(user) > 31 || strspn(user,"abcdefghijklmnopqrstuvwxyz0123456789_-") != strlen(user)
        || !strchr("abcdefghijklmnopqrstuvwxyz_",user[0])) return -1;
    struct passwd *entry = getpwnam(user);
    char home[PREFIX_SIZE];
    snprintf(home, sizeof(home), "/home/%s", user);
    if (!entry || entry->pw_uid < 1000 || entry->pw_uid >= 65534 ||
        strcmp(entry->pw_name, user) || strcmp(entry->pw_dir, home)) return -1;
    p->uid = entry->pw_uid;
    p->loader = getpid();
    int n = snprintf(p->home, sizeof(p->home), "/home/%s/", user);
    if (n < 1 || n >= (int)sizeof(p->home)) return -1;
    p->home_len = n;
    struct stat hst;
    int hfd = walk(home, 0);
    if (hfd < 0) return -1;
    int ok = !fstat(hfd, &hst) && S_ISDIR(hst.st_mode) && hst.st_uid == entry->pw_uid;
    close(hfd);
    if (!ok) return -1;
    p->home_ino = hst.st_ino;
    p->home_dev = (major(hst.st_dev) << 20) | minor(hst.st_dev);
    return readers(p);
}

static int scope_of(const char *arg) {
    if (!strcmp(arg, "--ssh")) return SSH;
    if (!strcmp(arg, "--gnupg")) return GNUPG;
    if (!strcmp(arg, "--cloud")) return CLOUD;
    if (!strcmp(arg, "--browser")) return BROWSER;
    if (!strcmp(arg, "--documents")) return DOCUMENTS;
    if (!strcmp(arg, "--developer")) return DEVELOPER;
    if (!strcmp(arg, "--startup")) return STARTUP;
    return OTHER;
}

// Use descriptor-relative O_NOFOLLOW on every component. Some systemd
// DynamicUser sandboxes reject openat2. Require trusted parent directories
// for grants to avoid letting an untrusted user choose the final inode.
static int walk(const char *path, int image) {
    char copy[PATH_MAX];
    if (*path != '/' || strlen(path) >= sizeof(copy)) return -1;
    strcpy(copy, path);
    char *next = copy + 1;
    int fd = open("/", O_PATH|O_DIRECTORY|O_CLOEXEC);
    while (fd >= 0 && next) {
        struct stat st;
        if (image && (fstat(fd, &st) || st.st_uid || (st.st_mode & 0022))) goto fail;
        char *part = strsep(&next, "/");
        if (!*part || !strcmp(part, ".") || !strcmp(part, "..")) goto fail;
        int flags = (next || !image) ? O_DIRECTORY|O_PATH : O_RDONLY|O_NONBLOCK|O_NOCTTY;
        int child = openat(fd, part, flags|O_CLOEXEC|O_NOFOLLOW);
        close(fd);
        fd = child;
    }
    return fd;
fail:
    close(fd);
    return -1;
}

static int pin_image(const char *path, struct grant *grant) {
    int fd = walk(path, 1);
    if (fd < 0) return -1;
    struct stat st;
    Elf64_Ehdr elf;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_uid || !(st.st_mode & 0111) ||
        (st.st_mode & 06022) || !st.st_ino || st.st_nlink != 1 ||
        pread(fd, &elf, sizeof(elf), 0) != sizeof(elf) ||
        memcmp(elf.e_ident, ELFMAG, SELFMAG) || elf.e_ident[EI_CLASS] != ELFCLASS64 ||
        elf.e_ident[EI_DATA] != HEARTH_ELF_DATA ||
        elf.e_machine != HEARTH_ELF_MACHINE || (elf.e_type != ET_DYN && elf.e_type != ET_EXEC) ||
        !elf.e_entry) {
        close(fd);
        return -1;
    }
    grant->ino = st.st_ino;
    grant->dev = (major(st.st_dev) << 20) | minor(st.st_dev);
    return fd;
}

static int set_home(const char *uid, struct policy *p) {
    if (!*uid || *uid == '0' || strlen(uid) > 5 || strspn(uid, "0123456789") != strlen(uid))
        return -1;
    unsigned long id = strtoul(uid, NULL, 10);
    if (id < 1000 || id >= 65534) return -1;
    struct passwd *entry = getpwuid(id);
    if (!entry || entry->pw_uid != id) return -1;
    const char *home = entry->pw_dir;
    int n = snprintf(p->home, sizeof(p->home), "%s/", home);
    if (n < 3 || n >= HOME_SIZE) return -1;
    int fd = walk(home, 0);
    if (fd < 0) { perror("Cannot check home"); return -1; }
    struct stat st;
    int invalid = fstat(fd, &st) || !S_ISDIR(st.st_mode) || st.st_uid != id;
    close(fd);
    if (invalid) { fputs("Invalid home owner\n", stderr); return -1; }
    p->home_len = n;
    p->uid = id;
    p->home_ino = st.st_ino;
    p->home_dev = (major(st.st_dev) << 20) | minor(st.st_dev);
    return 0;
}

int configure(int argc, char *const argv[], struct policy *p, int pins[MAX_GRANTS]) {
    memset(p, 0, sizeof(*p));
    if (argc == 2) return legacy(argv[1], p);
    if (argc < 3 || argc > 3+2*MAX_GRANTS || (argc-3)%2 || strcmp(argv[1], "--core") ||
        set_home(argv[2], p)) return -1;
    p->loader = getpid();
    p->core = 1;
    for (int i = 0; i < (argc-3)/2; i++) {
        int scope = scope_of(argv[3+2*i]);
        struct grant image = {0};
        if (!scope || (pins[i] = pin_image(argv[4+2*i], &image)) < 0) {
            while (i) close(pins[--i]);
            return -1;
        }
        // One entry per inode. A second grant must never inherit the more
        // permissive browser-only mapping policy, in either argument order.
        int j = 0;
        while (j < i && p->grants[j].ino &&
               (p->grants[j].ino != image.ino || p->grants[j].dev != image.dev)) j++;
        image.rights = p->grants[j].rights | SCOPE_BIT(scope);
        p->grants[j] = image;
    }
    return 0;
}

int changed(int argc, char *const argv[], const struct policy *p) {
    struct policy now = {0};
    int fds[MAX_GRANTS];
    if (configure(argc, argv, &now, fds)) return 1;
    for (int i = 0; i < (argc-3)/2; i++) close(fds[i]);
    return memcmp(p, &now, sizeof(now)) != 0;
}
