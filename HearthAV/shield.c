// SPDX-License-Identifier: GPL-2.0-only
// Fixed-policy fanotify barrier and privileged persistence tripwires. Never reads
// event contents, interprets an executable, accepts IPC or waits for a scanner.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <linux/magic.h>
#include <sys/vfs.h>
#include <linux/openat2.h>
#include <poll.h>
#include <pwd.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fanotify.h>
#include <sys/inotify.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

enum { MAX_DIRS=256, MAX_ENTRIES=32768, MAX_DEPTH=12 };
static int barrier, tree, roots, runtime, notify_fd;
static uid_t owner;
static unsigned directories, entries, protected, gaps;
static unsigned long long denied, changes, overflow;

static int refuse(const char *reason) {
    fprintf(stderr,"Setup refused: %s\n",reason);
    return 2;
}
static void fail(const char *op) {
    perror(op);
    exit(1); // closing the listener releases all pending opens
}
static long monotime(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) fail("clock");
    return ts.tv_sec;
}
static int pinned(int fd, const char *name, int child) {
    struct open_how how = { .flags=O_RDONLY|O_CLOEXEC|O_DIRECTORY|O_NONBLOCK,
        .resolve=RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|(child ? RESOLVE_NO_XDEV:0) };
    return syscall(SYS_openat2, fd, name, &how, sizeof(how));
}
static void mark_tree(int fd, int depth) {
    struct stat st;
    if (fd<0) { gaps++; return; }
    DIR *d=fdopendir(fd);
    if (!d) { close(fd); gaps++; return; }
    char path[64];
    snprintf(path,sizeof(path),"/proc/self/fd/%d",fd);
    // Scope only private, local, ordinary directories belonging to the enrolled user.
    if (fstat(fd,&st) || st.st_uid!=owner || (st.st_mode&0022) ||
        depth>MAX_DEPTH || directories>=MAX_DIRS ||
        inotify_add_watch(tree,path,IN_CREATE|IN_MOVED_TO|IN_MOVE_SELF|IN_DELETE_SELF|IN_ONLYDIR)<0 ||
        fanotify_mark(barrier,FAN_MARK_ADD|FAN_MARK_ONLYDIR,
                   FAN_OPEN_EXEC_PERM|FAN_EVENT_ON_CHILD,fd,NULL)) {
        gaps++; closedir(d); return;
    }
    directories++;
    for (;;) {
        errno=0;
        struct dirent *e=readdir(d);
        if (!e) { if(errno) gaps++; break; }
        if (++entries>MAX_ENTRIES) { gaps++; break; }
        if (!strcmp(e->d_name,".") || !strcmp(e->d_name,"..")) continue;
        if (e->d_type==DT_DIR || e->d_type==DT_UNKNOWN) {
            int next=pinned(fd,e->d_name,1);
            if (next<0 && (errno==ENOTDIR || errno==ELOOP)) continue;
            mark_tree(next,depth+1);
        }
    }
    closedir(d);
}
// Only kernel-delivered event metadata is consumed. Never export a filename or secret.
static const char *const sensors[]={
    "/etc/sudoers","/etc/sudoers.d","/etc/pam.d","/etc/cron.d","/etc/crontab",
    "/etc/systemd/system","/etc/ssh/sshd_config","/etc/ssh/sshd_config.d",
    "/etc/ld.so.preload","/etc/modprobe.d","/etc/modules-load.d","/etc/profile.d",
    "/etc/ld.so.conf.d","/etc/udev/rules.d","/root/.ssh","/root/.bashrc",
    "/usr/lib/hearthav","/boot","/etc/crypttab","/etc/polkit-1/rules.d"
};
static int sensor_wds[sizeof(sensors)/sizeof(*sensors)],etc_wd,root_wd;
#define COUNT (sizeof(sensors)/sizeof(*sensors))
#define CHANGE (IN_CLOSE_WRITE|IN_ATTRIB|IN_CREATE|IN_MOVED_TO|IN_MOVED_FROM|IN_DELETE|IN_DELETE_SELF|IN_MOVE_SELF|IN_DONT_FOLLOW)
static void setup_roots(void) {
    etc_wd=inotify_add_watch(roots,"/etc",CHANGE|IN_ONLYDIR);
    root_wd=inotify_add_watch(roots,"/root",CHANGE|IN_ONLYDIR);
    if(etc_wd<0 || root_wd<0) gaps++;
    for (size_t i=0;i<COUNT;i++) {
        sensor_wds[i]=inotify_add_watch(roots,sensors[i],CHANGE);
        if(sensor_wds[i]>=0) protected++;
        else if(errno!=ENOENT) gaps++;
    }
}
static const char *category(struct inotify_event *e) {
    if (e->wd==etc_wd) {
        if (!e->len) return NULL;
        static const char *const critical[]={"passwd","shadow","group","gshadow","environment",
            "ld.so.preload","sudoers","sudoers.d","crontab","pam.d","crypttab","fstab","modules","rc.local"};
        for(size_t i=0;i<sizeof(critical)/sizeof(*critical);i++)
            if(!strcmp(e->name,critical[i])) return critical[i];
        return NULL;
    }
    if (e->wd==root_wd)
        return e->len && (!strcmp(e->name,".ssh") || !strcmp(e->name,".profile") ||
             !strcmp(e->name,".bashrc")) ? "root_home":NULL;
    for(size_t i=0;i<COUNT;i++)
        if(sensor_wds[i]==e->wd) return sensors[i];
    return NULL;
}
static void notices(int fd) {
    _Alignas(struct inotify_event) unsigned char data[8192];
    ssize_t n=read(fd,data,sizeof(data));
    if (n<0 && (errno==EAGAIN || errno==EINTR)) return;
    if (n<=0) fail("inotify");
    for (size_t i=0;i+sizeof(struct inotify_event)<=(size_t)n;) {
        struct inotify_event *e=(void *)(data+i);
        i+=sizeof(*e)+e->len;
        if (i>(size_t)n) exit(1);
        if (e->mask & IN_Q_OVERFLOW) { overflow++; continue; }
        if (e->mask & (IN_IGNORED|IN_DELETE_SELF|IN_MOVE_SELF|IN_UNMOUNT)) gaps=1;
        if(fd==tree) {
            if(e->mask&IN_ISDIR) gaps=1;
        } else {
            const char *area=category(e);
            if(area && !(e->mask&IN_IGNORED)) {
                changes++;
                if(changes<20 || !(changes%256))
                    fprintf(stderr,"event=system_change area=%s total=%llu\n",area,changes);
            }
        }
    }
}
static void answer(void) {
    _Alignas(struct fanotify_event_metadata) unsigned char data[16384];
    ssize_t n=read(barrier,data,sizeof(data));
    if(n<0 && (errno==EAGAIN || errno==EINTR)) return;
    if(n<=0) fail("fanotify");
    for(struct fanotify_event_metadata *e=(void *)data; FAN_EVENT_OK(e,n);e=FAN_EVENT_NEXT(e,n)) {
        if(e->vers!=FANOTIFY_METADATA_VERSION) exit(1);
        if(e->mask&FAN_Q_OVERFLOW) { overflow++; continue; }
        if(e->fd<0 || !(e->mask&FAN_OPEN_EXEC_PERM)) exit(1);
        struct fanotify_response reply={.fd=e->fd,.response=FAN_DENY};
        ssize_t rc;
        do rc=write(barrier,&reply,sizeof(reply)); while(rc<0 && errno==EINTR);
        int err=errno;
        close(e->fd);
        if(rc!=(ssize_t)sizeof(reply)) {
            if(rc<0 && err==ENOENT) continue; // request cancelled by kernel
            exit(1);
        }
        denied++;
        if(denied<20 || !(denied%256))
            fprintf(stderr,"event=execution_denied pid=%d total=%llu\n",e->pid,denied);
    }
    if(n) exit(1);
}
static void drop(void) {
    struct __user_cap_header_struct hdr={.version=_LINUX_CAPABILITY_VERSION_3};
    struct __user_cap_data_struct caps[2]={{0}};
    if(prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0) || prctl(PR_SET_DUMPABLE,0) ||
       prctl(PR_CAP_AMBIENT,PR_CAP_AMBIENT_CLEAR_ALL,0,0,0) ||
       syscall(SYS_capset,&hdr,caps) || syscall(SYS_capget,&hdr,caps)) fail("drop capabilities");
    for(int i=0;i<2;i++) if(caps[i].effective||caps[i].inheritable||caps[i].permitted) exit(1);
}
static void progress(long now) {
    int fd=openat(runtime,"pending",O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    if(fd<0) fail("status");
    int rc=dprintf(fd,"{\"monotonic\":%ld,\"directories\":%u,\"watches\":%u,\"gaps\":%u,"
        "\"overflows\":%llu,\"blocked\":%llu,\"system_changes\":%llu}\n",
        now,directories,protected,gaps,overflow,denied,changes);
    if(rc<=0 || fchmod(fd,0644) || close(fd) ||
       renameat(runtime,"pending",runtime,"status.json")) fail("publish");
    const char *msg="READY=1\nWATCHDOG=1";
    if(send(notify_fd,msg,strlen(msg),MSG_DONTWAIT|MSG_NOSIGNAL)<0) fail("watchdog");
}
int main(int argc, char **argv) {
    if(argc!=2 || geteuid()==0 || geteuid()!=getuid() || !argv[1][0] || strlen(argv[1])>31 ||
       strspn(argv[1],"abcdefghijklmnopqrstuvwxyz0123456789_-")!=strlen(argv[1])) return refuse("invalid desktop account name");
    struct passwd *account=getpwnam("hearthav-shield");
    if(!account || account->pw_uid!=getuid() || getuid()>=1000) return refuse("expected dedicated service account");
    struct passwd *user=getpwnam(argv[1]);
    char home[96],run[128];
    snprintf(home,sizeof(home),"/home/%s",argv[1]);
    snprintf(run,sizeof(run),"/run/hearthav-shield-%s",argv[1]);
    if(!user || user->pw_uid<1000 || user->pw_uid>=60000 || strcmp(home,user->pw_dir)) return refuse("expected local desktop account");
    owner=user->pw_uid;
    const char *socket_path=getenv("NOTIFY_SOCKET");
    if(!socket_path || strcmp(socket_path,"/run/systemd/notify")) return refuse("unexpected service notification path");
    struct sockaddr_un addr={.sun_family=AF_UNIX,.sun_path="/run/systemd/notify"};
    notify_fd=socket(AF_UNIX,SOCK_DGRAM|SOCK_CLOEXEC,0);
    if(notify_fd<0 || connect(notify_fd,(struct sockaddr *)&addr,sizeof(addr))) fail("notify");
    runtime=open(run,O_DIRECTORY|O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    struct stat st;
    if(runtime<0 || fstat(runtime,&st) || st.st_uid!=getuid() || (st.st_mode&0022)) return refuse("unsafe service state directory");
    tree=inotify_init1(IN_NONBLOCK|IN_CLOEXEC);
    roots=inotify_init1(IN_NONBLOCK|IN_CLOEXEC);
    barrier=fanotify_init(FAN_CLOEXEC|FAN_NONBLOCK|FAN_CLASS_CONTENT,O_RDONLY|O_LARGEFILE|O_NONBLOCK|O_CLOEXEC);
    if(tree<0 || roots<0 || barrier<0) fail("initialize");
    setup_roots();
    int base=open("/home",O_DIRECTORY|O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    if(base<0 || fstat(base,&st) || st.st_uid!=0 || (st.st_mode&0022)) return refuse("unsafe home prefix");
    int user_home=pinned(base,argv[1],0);
    struct statfs fs;
    if(user_home<0 || fstatfs(user_home,&fs) ||
       (fs.f_type!=EXT4_SUPER_MAGIC && fs.f_type!=BTRFS_SUPER_MAGIC && fs.f_type!=XFS_SUPER_MAGIC)) return refuse("home filesystem requires ext4, Btrfs or XFS and openat2");
    if(fstat(user_home,&st) || st.st_uid!=owner || (st.st_mode&0022)) return refuse("unsafe home owner or mode");
    mark_tree(pinned(user_home,"Downloads",1),0);
    close(user_home);
    close(base);
    drop();
    if(!directories) { fprintf(stderr,"No safe Downloads directory. Check ownership, modes and filesystem.\n"); return 1; }
    if(unlinkat(runtime,"pending",0) && errno!=ENOENT) fail("stale status");
    struct pollfd p[3]={{barrier,POLLIN,0},{tree,POLLIN,0},{roots,POLLIN,0}};
    long next=0;
    for(;;) {
        long now=monotime();
        if(now>=next) { progress(now); next=now+2; }
        int ret=poll(p,3,2000);
        if(ret<0 && errno==EINTR) continue;
        if(ret<0) fail("poll");
        for(int i=0;i<3;i++){
            if(p[i].revents&~POLLIN) exit(1);
            if(p[i].revents&POLLIN) { if(i) notices(p[i].fd); else answer(); }
        }
    }
}
