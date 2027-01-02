// SPDX-License-Identifier: GPL-2.0-only
#define _GNU_SOURCE
#include <bpf/bpf.h>
#include <bpf/btf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <limits.h>
#include <pwd.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include "policy.h"
#include "wire.h"
#include "program.h"

// Resolve each component without following symlinks. Keep the final O_PATH
// descriptor open for the sensor lifetime so its inode cannot be recycled.
// This needs search permission on ancestors, never on the home contents.
static int pin(const char *path, uid_t uid, struct anchor *anchor) {
    char copy[PATH_MAX];
    if (!path || *path != '/' || strlen(path) >= sizeof(copy)) return -1;
    strcpy(copy, path);
    char *next = copy + 1;
    int fd = open("/", O_DIRECTORY|O_PATH|O_CLOEXEC);
    while (fd >= 0 && next) {
        char *part = strsep(&next, "/");
        if (!*part || !strcmp(part, ".") || !strcmp(part, "..")) {
            close(fd);
            return -1;
        }
        int child = openat(fd, part, O_PATH|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
        close(fd);
        fd = child;
    }
    struct stat st;
    if (fd < 0) return -1;
    if (fstat(fd, &st) || !st.st_ino || st.st_uid != uid) {
        close(fd);
        return -1;
    }
    anchor->ino = st.st_ino;
    anchor->dev = (major(st.st_dev) << 20) | minor(st.st_dev);
    return 0;
}

static int btf_field_offset(const struct btf *btf, const char *sname,
                            const char *fname, __u32 *out) {
    int id = btf__find_by_name_kind(btf, sname, BTF_KIND_STRUCT);
    if (id < 0) return -1;
    const struct btf_type *t = btf__type_by_id(btf, id);
    if (!t || !btf_is_struct(t)) return -1;
    const struct btf_member *m = btf_members(t);
    int n = btf_vlen(t);
    int kflag = btf_kflag(t);
    for (int i = 0; i < n; i++) {
        const char *name = btf__name_by_offset(btf, m[i].name_off);
        if (!name || strcmp(name, fname)) continue;
        __u32 bit_off = kflag ? BTF_MEMBER_BIT_OFFSET(m[i].offset) : m[i].offset;
        __u32 bit_sz = kflag ? BTF_MEMBER_BITFIELD_SIZE(m[i].offset) : 0;
        if (bit_sz || (bit_off & 7)) return -1;
        __u32 byte_off = bit_off >> 3;
        if (byte_off >= 65536) return -1;
        *out = byte_off;
        return 0;
    }
    return -1;
}

static void resolve_btrfs_layout(struct btrfs_layout *out) {
    memset(out, 0, sizeof(*out));
    struct btf *vmlinux = btf__load_vmlinux_btf();
    if (!vmlinux || libbpf_get_error(vmlinux)) return;
    struct btf *btrfs = btf__parse_split("/sys/kernel/btf/btrfs", vmlinux);
    const struct btf *src = (btrfs && !libbpf_get_error(btrfs)) ? btrfs : vmlinux;
    __u32 vfs_off = 0, root_off = 0, anon_off = 0;
    if (!btf_field_offset(src, "btrfs_inode", "vfs_inode", &vfs_off) &&
        !btf_field_offset(src, "btrfs_inode", "root", &root_off) &&
        !btf_field_offset(src, "btrfs_root", "anon_dev", &anon_off) &&
        vfs_off != root_off) {
        out->vfs_inode_off = vfs_off;
        out->root_off = root_off;
        out->anon_dev_off = anon_off;
        out->valid = 1;
    }
    if (btrfs && !libbpf_get_error(btrfs)) btf__free(btrfs);
    btf__free(vmlinux);
}

static int configure(struct bpf_object *obj, __u32 uid) {
    static const struct {
        struct component key;
        __u32 label;
    } labels[] = {
        {{".ssh"}, SSH_DIR}, {{"authorized_keys"}, AUTHORIZED}, {{"authorized_keys2"}, AUTHORIZED},
        {{".aws"}, SECRET}, {{".gnupg"}, SECRET}, {{".kube"}, SECRET}, {{".azure"}, SECRET},
        {{".git-credentials"}, CREDENTIAL_FILE}, {{".netrc"}, CREDENTIAL_FILE},
        {{".npmrc"}, CREDENTIAL_FILE}, {{".pypirc"}, CREDENTIAL_FILE},
        {{".docker"}, DOCKER_DIR}, {{"config.json"}, DOCKER_CONFIG},
        {{"gh"}, CLOUD_DIR}, {{"gcloud"}, CLOUD_DIR},
        {{".claude"}, CLAUDE_DIR}, {{"settings.json"}, CLAUDE_SETTINGS},
        {{".local"}, LOCAL_DIR}, {{"share"}, SHARE_DIR}, {{"user"}, USER_DIR},
        {{"dbus-1"}, DBUS_DIR}, {{"services"}, SERVICES_DIR},
        {{"Documents"}, DOCS}, {{"Downloads"}, INBOX}, {{".cache"}, CACHE},
        {{".mozilla"}, MOZILLA}, {{"firefox"}, FIREFOX}, {{".config"}, CONFIG},
        {{"chromium"}, CHROMIUM}, {{"google-chrome"}, CHROMIUM}, {{"BraveSoftware"}, CHROMIUM},
        {{"key4.db"}, DATABASE}, {{"logins.json"}, DATABASE}, {{"cookies.sqlite"}, DATABASE},
        {{"Cookies"}, DATABASE}, {{"Login Data"}, DATABASE}, {{"Login Data For Account"}, DATABASE},
        {{"Web Data"}, DATABASE}, {{".bashrc"}, STARTUP}, {{".bash_profile"}, STARTUP},
        {{".bash_login"}, STARTUP}, {{".profile"}, STARTUP}, {{".zshrc"}, STARTUP},
        {{".zprofile"}, STARTUP}, {{".zshenv"}, STARTUP}, {{"fish"}, FISH},
        {{"config.fish"}, FISH_INIT}, {{"ld.so.preload"}, PRELOAD}, {{"autostart"}, AUTOSTART},
        {{"systemd"}, SYSTEMD}, {{"cron"}, CRON}, {{"crontab"}, CRON}, {{"cron.d"}, CRON},
        {{"cron.daily"}, CRON}, {{"cron.hourly"}, CRON}, {{"cron.weekly"}, CRON},
        {{"cron.monthly"}, CRON}, {{"mcp.json"}, MCP}, {{".mcp.json"}, MCP},
        {{".cursor"}, EDITOR}, {{".vscode"}, EDITOR}, {{"Code"}, CONFIGURED_TOOL},
        {{"Cursor"}, CONFIGURED_TOOL}, {{"site-packages"}, PYTHON_SITE}, {{"dist-packages"}, PYTHON_SITE},
        {{"curl"}, SOURCE}, {{"wget"}, SOURCE}, {{"wget2"}, SOURCE}, {{"aria2c"}, SOURCE},
        {{"firefox-esr"}, SOURCE}, {{"chrome"}, SOURCE}, {{"brave"}, SOURCE},
        {{"thunderbird"}, SOURCE}, {{"telegram-deskto"}, SOURCE}, {{"discord"}, SOURCE},
        {{"slack"}, SOURCE}, {{"git"}, SOURCE}, {{"git-remote-http"}, SOURCE},
        {{"sh"}, INTERPRETER_NAME}, {{"bash"}, INTERPRETER_NAME}, {{"dash"}, INTERPRETER_NAME},
        {{"zsh"}, INTERPRETER_NAME}, {{"ksh"}, INTERPRETER_NAME}, {{"tcsh"}, INTERPRETER_NAME},
        {{"node"}, INTERPRETER_NAME}, {{"nodejs"}, INTERPRETER_NAME}, {{"deno"}, INTERPRETER_NAME},
        {{"bun"}, INTERPRETER_NAME}, {{"pypy"}, INTERPRETER_NAME}, {{"pypy3"}, INTERPRETER_NAME},
        {{".gitconfig"}, STARTUP}, {{".yarnrc.yml"}, STARTUP},
        {{"mimeapps.list"}, MIMEAPPS}, {{"applications"}, APPLICATIONS},
        {{"user-generators"}, USER_GENERATORS}, {{"conf.d"}, FISH_DIR}, {{"functions"}, FISH_DIR},
        {{"native-messaging-hosts"}, NMH_DIR}, {{"NativeMessagingHosts"}, NMH_DIR},
        {{".librewolf"}, LIBREWOLF}, {{"vivaldi"}, CHROMIUM}, {{"microsoft-edge"}, CHROMIUM},
        {{"containers"}, CONTAINERS_DIR}, {{"gnome-shell"}, GNOME_SHELL},
        {{"extensions"}, EXTENSIONS_DIR}, {{"dconf"}, DCONF_DIR},
        {{".cargo"}, CARGO_DIR}, {{"credentials.toml"}, CARGO_CRED}, {{"credentials"}, CARGO_CRED},
        {{"config.toml"}, TOOL_CONFIG}, {{"config"}, TOOL_CONFIG},
        {{".pip"}, PIP_DIR}, {{"pip"}, PIP_DIR}, {{"pip.conf"}, PIP_CONFIG},
        {{"uv"}, UV_DIR}, {{"uv.toml"}, UV_CONFIG}, {{"tasks.json"}, TASKS_JSON},
        {{"sitecustomize.py"}, PYTHON_HOOK}, {{"usercustomize.py"}, PYTHON_HOOK},
        {{"environment.d"}, ENV_DIR}, {{"bin"}, LOCAL_BIN},
        {{".codex"}, AGENT_DIR}, {{".gemini"}, AGENT_DIR},
        {{"Local State"}, DATABASE}, {{".credentials.json"}, CREDENTIAL_FILE},
        {{"keyrings"}, SECRET}, {{"sessionstore-backups"}, DATABASE}
    };
    struct settings cfg = {.uid=uid};
    struct passwd *account = getpwuid(uid);
    if (!account || account->pw_uid != uid || pin(account->pw_dir, uid, &cfg.home) ||
        pin("/etc", 0, &cfg.etc) || pin("/usr", 0, &cfg.usr)) {
        fputs("Cannot identify monitored home or system directories\n", stderr);
        return -1;
    }
    // A minimal guest may have no spool directory.
    (void)pin("/var/spool", 0, &cfg.spool);
    // These anchors are optional. The service cannot search a private 0700
    // home. Path-aware hooks can also follow a mount back to its mountpoint.
    char path[PATH_MAX];
    int n = snprintf(path, sizeof(path), "%s/Documents", account->pw_dir);
    if (n > 0 && n < (int)sizeof(path)) (void)pin(path, uid, &cfg.documents);
    n = snprintf(path, sizeof(path), "%s/Downloads", account->pw_dir);
    if (n > 0 && n < (int)sizeof(path)) (void)pin(path, uid, &cfg.downloads);
    snprintf(path, sizeof(path), "/srv/hearthav/%u/Downloads", uid);
    (void)pin(path, uid, &cfg.dedicated);
    _Static_assert(sizeof(labels)/sizeof(*labels) <= 128, "component map capacity");
    int target = bpf_object__find_map_fd_by_name(obj, "target");
    int categories = bpf_object__find_map_fd_by_name(obj, "categories");
    int btrfs_map = bpf_object__find_map_fd_by_name(obj, "btrfs_layout");
    const __u32 key = 0;
    struct btrfs_layout bl = {0};
    resolve_btrfs_layout(&bl);
    if (target < 0 || categories < 0 || btrfs_map < 0 ||
        bpf_map_update_elem(target, &key, &cfg, BPF_ANY) || bpf_map_freeze(target) ||
        bpf_map_update_elem(btrfs_map, &key, &bl, BPF_ANY) || bpf_map_freeze(btrfs_map))
        return -1;
    for (size_t i = 0; i < sizeof(labels)/sizeof(*labels); i++)
        if (bpf_map_update_elem(categories, &labels[i].key, &labels[i].label, BPF_NOEXIST))
            return -1;
    return bpf_map_freeze(categories);
}

static int arity(const struct btf *btf, const char *name) {
    int id = btf__find_by_name_kind(btf, name, BTF_KIND_FUNC);
    if (id < 0) return -1;
    const struct btf_type *f = btf__type_by_id(btf, id);
    const struct btf_type *proto = f ? btf__type_by_id(btf, f->type) : NULL;
    return proto && btf_is_func_proto(proto) ? (int)btf_vlen(proto) : -1;
}

// Resolve available LSM wrappers before loading. Older kernels use the
// path hook for ftruncate too. A kernel advertising a hook but rejecting
// attachment fails startup rather than claiming partial coverage.
static int select_hooks(struct bpf_object *obj) {
    struct btf *btf = btf__load_vmlinux_btf();
    if (!btf || libbpf_get_error(btf)) return -1;
    int rename_path = arity(btf, "security_path_rename") >= 4;
    int unlink_path = arity(btf, "security_path_unlink") == 2;
    int truncate_path = arity(btf, "security_path_truncate") == 1;
    int truncate_file = arity(btf, "security_file_truncate") == 1;
    int setattr = arity(btf, "security_inode_setattr");
    btf__free(btf);
    if (!truncate_path && setattr != 2 && setattr != 3) return -1;
    if (!rename_path || !unlink_path || !truncate_path)
        fputs("Using inode fallback for missing path hooks. Mount coverage is reduced.\n", stderr);
    if (!truncate_file && truncate_path)
        fputs("No separate descriptor truncate hook. Tracking path truncate calls.\n", stderr);
    const struct { const char *program; int enabled; } selections[] = {
        {"on_path_rename", rename_path}, {"on_inode_rename", !rename_path},
        {"on_path_unlink", unlink_path}, {"on_inode_unlink", !unlink_path},
        {"on_path_truncate", truncate_path}, {"on_file_truncate", truncate_file},
        {"on_setattr", !truncate_path && setattr == 3},
        {"on_old_setattr", !truncate_path && setattr == 2}
    };
    for (size_t i = 0; i < sizeof(selections)/sizeof(*selections); i++) {
        struct bpf_program *prog = bpf_object__find_program_by_name(obj, selections[i].program);
        if (!prog || bpf_program__set_autoload(prog, selections[i].enabled)) return -1;
    }
    return 0;
}

static int relinquish(void) {
    struct __user_cap_header_struct h = {.version = _LINUX_CAPABILITY_VERSION_3};
    struct __user_cap_data_struct c[2] = {{0}};
    if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) ||
        syscall(SYS_capset, &h, c) || syscall(SYS_capget, &h, c)) return -1;
    for (int i = 0; i < 2; i++)
        if (c[i].effective || c[i].permitted || c[i].inheritable) return -1;
    return prctl(PR_SET_DUMPABLE, 0);
}

static void child_exit(int sig) {
    (void)sig;
    _exit(EXIT_FAILURE);
}

// Run only the fixed installed consumer after losing all capabilities.
// Its stdin is a private anonymous pipe. It cannot inherit maps or links.
static int launch(const char *uid) {
    int fds[2];
    pid_t owner = getpid();
    struct sigaction action = {.sa_handler=child_exit, .sa_flags=SA_NOCLDSTOP};
    if (sigaction(SIGCHLD, &action, NULL) || pipe2(fds, O_CLOEXEC)) return -1;
    pid_t child = fork();
    if (child < 0) return -1;
    if (!child) {
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != owner ||
            dup2(fds[0], STDIN_FILENO) < 0 || syscall(SYS_close_range, 3u, ~0u, 0))
            _exit(126);
        const char *ns = getenv("NOTIFY_SOCKET");
        char nbuf[160];
        char *envp[4] = {"PATH=/usr/bin:/bin", "LANG=C.UTF-8", NULL, NULL};
        if (ns && snprintf(nbuf, sizeof(nbuf), "NOTIFY_SOCKET=%s", ns) < (int)sizeof(nbuf))
            envp[2] = nbuf;
        execle("/usr/bin/python3", "python3", "-IBS", "/usr/lib/hearthav-core/core.py", uid, NULL, envp);
        _exit(127);
    }
    close(fds[0]);
    return fds[1];
}

struct context {
    int fd;
    __u32 uid;
    __u64 reported, next_report;
};

static int send_event(int fd, const struct event *e) {
    char line[LINE_SIZE];
    const void *bytes = e;
    int len = sizeof(*e);
    if (fd == STDOUT_FILENO) {
        bytes = line;
        len = encode(line, e);
    }
    if (len < 1) return -1;
    ssize_t written;
    do written = write(fd, bytes, len); while (written < 0 && errno == EINTR);
    return written == len ? 0 : -1;
}

// Signal the first observed loss immediately, coalesce continued overload
// for half a second, and tolerate cross-CPU delivery of older snapshots.
static int report_loss(struct context *out, __u64 total, __u64 ts) {
    if (total <= out->reported || ts < out->next_report) return 0;
    struct event loss = {.kind=LOSS, .uid=out->uid, .ts=ts, .dropped=total-out->reported};
    out->reported = total;
    out->next_report = ts + 500000000;
    return send_event(out->fd, &loss);
}

static int receive(void *ctx, void *data, size_t size) {
    struct context *out = ctx;
    const struct event *e = data;
    struct event frame;
    if (size != sizeof(*e) || prepare(&frame, out->uid, e) ||
        report_loss(out, e->dropped, e->ts)) return -1;
    return send_event(out->fd, &frame);
}

static int run(struct context *out, const __u64 *drops, struct ring_buffer *ring) {
    for (;;) {
        int n = ring_buffer__poll(ring, 500);
        if (n == -EINTR) continue;
        if (n < 0) return -1;
        if (n) continue;
        // A final failed submission might never be followed by another
        // event. The read-only mapping remains usable after dropping caps.
        __u64 total = __atomic_load_n(drops, __ATOMIC_RELAXED);
        if (total > out->reported) {
            struct timespec now;
            if (clock_gettime(CLOCK_MONOTONIC, &now)) return -1;
            __u64 ts = now.tv_sec * 1000000000ULL + now.tv_nsec;
            if (report_loss(out, total, ts)) return -1;
        }
        // Diagnostics contain JSON events only. The private service stream
        // includes a fixed-width heartbeat after each idle timeout.
        const struct event heartbeat = {.kind=HEARTBEAT, .uid=out->uid};
        if (out->fd != STDOUT_FILENO && send_event(out->fd, &heartbeat)) return -1;
    }
}

int main(int argc, char **argv) {
    int service = argc == 3 && !strcmp(argv[1], "--service");
    if (argc != 2 && !service) {
        fputs("usage: hearth-sensor [--service] UID\n", stderr);
        return 2;
    }
    const char *user = argv[argc-1];
    if (!*user || user[0] == '0' || strlen(user) > 5 ||
        strspn(user, "0123456789") != strlen(user)) return 2;
    struct context out = {.uid=strtoul(user, NULL, 10), .fd=STDOUT_FILENO};
    if (out.uid < 1000 || out.uid >= 65534 || !getuid() || getuid() == out.uid ||
        getuid() != geteuid() || getgid() != getegid() || fcntl(0, F_GETFD) < 0 ||
        fcntl(1, F_GETFD) < 0 || fcntl(2, F_GETFD) < 0 ||
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || prctl(PR_SET_DUMPABLE, 0)) {
        fputs("Invalid service or desktop UID or service setup\n", stderr);
        return 2;
    }
    struct bpf_object *obj = bpf_object__open_mem(program, sizeof(program), NULL);
    if (!obj || libbpf_get_error(obj) || select_hooks(obj) || bpf_object__load(obj) || configure(obj, out.uid)) {
        fputs("Cannot load or configure HearthAV telemetry\n", stderr);
        return 1;
    }
    int events = bpf_object__find_map_fd_by_name(obj, "events");
    int drops = bpf_object__find_map_fd_by_name(obj, "drops");
    if (events < 0 || drops < 0 || bpf_map_freeze(drops)) { perror("Cannot secure maps"); return 1; }
    const __u64 *counter = mmap(NULL, sizeof(*counter), PROT_READ, MAP_SHARED, drops, 0);
    if (counter == MAP_FAILED) { perror("Cannot map drop counter"); return 1; }
    struct ring_buffer *ring = ring_buffer__new(events, receive, &out, NULL);
    if (!ring || libbpf_get_error(ring)) { perror("Cannot map ring"); return 1; }
    struct bpf_program *prog;
    // No pins. All links are owned by this process and die on every exit path.
    bpf_object__for_each_program(prog, obj) {
        if (!bpf_program__autoload(prog)) continue;
        struct bpf_link *link = bpf_program__attach(prog);
        if (!link || libbpf_get_error(link)) {
            fprintf(stderr, "Cannot attach HearthAV hook %s\n", bpf_program__name(prog));
            return 1;
        }
    }
    if (relinquish()) { perror("Cannot drop capabilities"); return 1; }
    if (service && (out.fd = launch(user)) < 0) return 1;
    if (run(&out, counter, ring)) {
        fputs("HearthAV telemetry stream failed\n", stderr);
        return 1;
    }
    return 0;
}
