// SPDX-License-Identifier: GPL-2.0-only
// Fixed-policy fanotify barrier and privileged persistence tripwires. Never reads
// event contents, interprets an executable, accepts external IPC or waits for a scanner.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/capability.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/landlock.h>
#include <linux/seccomp.h>
#include <linux/magic.h>
#include <sys/vfs.h>
#include <linux/openat2.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fanotify.h>
#include <sys/inotify.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

enum { MAX_DIRS=256, MAX_ENTRIES=32768, MAX_DEPTH=12, MAX_MOVES=64, WORK_MS=60000 };
static int barrier, tree, roots, runtime, notify_fd;
static int download_fd=-1, config_wd=-1, home_wd=-1;
static struct ancestor {
    int wd;
    char name[NAME_MAX+1];
} parents[MAX_DEPTH+1];
static unsigned parent_count;
static uid_t owner;
static unsigned directories, entries, protected, gaps;
static long work_until;
static struct { uint32_t cookie; long expires; } moves[MAX_MOVES];
static unsigned long long denied, changes, overflow;
static struct branch {
    int wd, depth;
    char relative[PATH_MAX];
} branches[MAX_DIRS];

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
    return ts.tv_sec*1000L + ts.tv_nsec/1000000L;
}
// A new window permits future registrations. A previous missed registration
// still warrants review, so this never clears an existing gap.
static void maintain_tree(long now) {
    if(now>=work_until) { entries=0; work_until=now+WORK_MS; }
    for(unsigned i=0;i<MAX_MOVES;i++) {
        if(moves[i].cookie && now>=moves[i].expires) {
            moves[i].cookie=0;
            gaps=1; // fanotify marks may have followed a move outside the tree
        }
    }
}
// The two halves of a rename can arrive in different reads. Only retain
// bounded, short-lived kernel cookies, never a pathname to reopen later.
static void moved_from(uint32_t cookie) {
    if(cookie) for(unsigned i=0;i<MAX_MOVES;i++) {
        if(moves[i].cookie) continue;
        moves[i].cookie=cookie;
        moves[i].expires=monotime()+1000;
        return;
    }
    gaps=1;
}
static void moved_to(uint32_t cookie) {
    if(cookie) for(unsigned i=0;i<MAX_MOVES;i++) {
        if(moves[i].cookie!=cookie) continue;
        moves[i].cookie=0;
        return;
    }
}
static const struct open_how below={.flags=O_RDONLY|O_CLOEXEC|O_DIRECTORY|O_NONBLOCK,
    .resolve=RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_XDEV};
static int pinned(int fd, const char *name, int child) {
    static const struct open_how user_home={.flags=O_RDONLY|O_CLOEXEC|O_DIRECTORY|O_NONBLOCK,
        .resolve=RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS};
    return syscall(SYS_openat2,fd,name,child ? &below : &user_home,sizeof(below));
}
static int watch_directory(int fd, uint32_t mask) {
    char path[64];
    snprintf(path,sizeof(path),"/proc/self/fd/%d",fd);
    return inotify_add_watch(tree,path,mask|IN_MOVE_SELF|IN_DELETE_SELF|IN_ONLYDIR);
}
// Reject truncated and non-canonical Unicode, matching strict UTF-8 decoding
// in the scanner. This check also covers comments and unrelated settings.
static int utf8(const unsigned char *s, size_t len) {
    for(size_t i=0;i<len;) {
        unsigned c=s[i++];
        if(c<=0x7f) continue;
        if(c<0xc2 || c>0xf4) return 0;
        unsigned n=(c<0xe0 ? 1 : c<0xf0 ? 2 : 3);
        if(len-i<n || (c==0xe0 && s[i]<0xa0) || (c==0xed && s[i]>=0xa0) ||
           (c==0xf0 && s[i]<0x90) || (c==0xf4 && s[i]>=0x90)) return 0;
        while(n--) if((s[i++]&0xc0)!=0x80) return 0;
    }
    return 1;
}
// Match a deliberately small common subset of user-dirs.dirs. No shell,
// substitutions, hidden trees, home-wide policies or paths outside this home.
static const char *download_setting(char *data, const char *home) {
    const char key[]="XDG_DOWNLOAD_DIR";
    const char *result=NULL;
    char *line;
    while ((line=strsep(&data,"\n"))) {
        char *start=line+strspn(line," \t\r\v\f");
        if(strncmp(start,key,sizeof(key)-1)) continue;
        if(start!=line || result || strncmp(line+sizeof(key)-1,"=\"",2)) return NULL;
        char *path=line+sizeof(key)+1, *end=strchr(path,'"');
        if(!end || end[1+strspn(end+1," \t")]) return NULL;
        *end=0;
        if(!strncmp(path,"$HOME/",6)) path+=6;
        else if(!strncmp(path,home,strlen(home)) && path[strlen(home)]=='/') path+=strlen(home)+1;
        else return NULL;
        size_t len=strlen(path);
        if(!len || len+strlen(home)+1>=PATH_MAX || path[len-1]=='/') return NULL;
        for(size_t i=0;i<len;i++) {
            unsigned char c=path[i];
            if(c<32 || c==127 || c=='\\' || c=='$' || c==96 ||
               ((i==0 || path[i-1]=='/') && (c=='/' || c=='.'))) return NULL;
        }
        result=path;
    }
    return result ? result : "Downloads";
}
// Watch every parent for replacement, including when the final directory's
// own inode receives no notification. Never open a renamed tree by its old fd.
static int selected_root(int user_home, const char *path) {
    char copy[PATH_MAX], *tail=copy, *part;
    if(strlen(path)>=sizeof(copy)) return -1;
    strcpy(copy,path);
    int parent=dup(user_home), wd=home_wd;
    while(parent>=0 && (part=strsep(&tail,"/"))) {
        if(parent_count>=MAX_DEPTH+1 || strlen(part)>NAME_MAX) { close(parent); return -1; }
        struct ancestor *a=&parents[parent_count++];
        a->wd=wd;
        strcpy(a->name,part);
        int fd=pinned(parent,part,1);
        close(parent);
        if(fd<0) return -1;
        struct stat st;
        if(fstat(fd,&st) || st.st_uid!=owner || (st.st_mode&0022)) { close(fd); return -1; }
        if(!tail) return fd;
        wd=watch_directory(fd,IN_DELETE|IN_MOVED_FROM|IN_ATTRIB);
        if(wd<0) { close(fd); return -1; }
        parent=fd;
    }
    return -1;
}
static int downloads(int user_home, const char *home) {
    const uint32_t events=IN_CREATE|IN_MOVED_TO|IN_MOVED_FROM|IN_DELETE|IN_ATTRIB;
    home_wd=watch_directory(user_home,events);
    if(home_wd<0) gaps++;
    int config=pinned(user_home,".config",1);
    if(config<0) {
        if(errno!=ENOENT) return -1;
        return selected_root(user_home,"Downloads");
    }
    config_wd=watch_directory(config,events|IN_CLOSE_WRITE|IN_ATTRIB);
    if(config_wd<0) gaps++;
    struct open_how how={.flags=O_PATH|O_CLOEXEC,
        .resolve=RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_XDEV};
    int node=syscall(SYS_openat2,config,"user-dirs.dirs",&how,sizeof(how));
    int missing=node<0 && errno==ENOENT;
    close(config);
    // Only reopen an already pinned regular inode, never a device or FIFO.
    struct stat st, after;
    static char data[65537];
    const char *name=NULL;
    if(node>=0 && !fstat(node,&st) && S_ISREG(st.st_mode) && st.st_nlink==1 &&
       st.st_uid==owner && !(st.st_mode&0022) && st.st_size>=0 && st.st_size<=65536) {
        char path[64];
        snprintf(path,sizeof(path),"/proc/self/fd/%d",node);
        int fd=open(path,O_RDONLY|O_CLOEXEC|O_NONBLOCK);
        if(fd>=0) {
            ssize_t n=pread(fd,data,sizeof(data),0);
            if(n==st.st_size && !memchr(data,0,n) && utf8((unsigned char *)data,n) && !fstat(fd,&after) &&
               st.st_ctim.tv_sec==after.st_ctim.tv_sec && st.st_ctim.tv_nsec==after.st_ctim.tv_nsec) {
                data[n]=0;
                name=download_setting(data,home);
            }
            close(fd);
        }
    }
    if(node>=0) close(node);
    // The dedicated noexec profile is outside home and already enforced by
    // the VFS. Never substitute an unrelated home folder on an unsupported
    // setting, inaccessible file or malformed configuration.
    if(!name && !missing) { errno=EINVAL; return -1; }
    return selected_root(user_home,name ? name : "Downloads");
}
static int child_path(char *out, const char *parent, const char *name) {
    int n=snprintf(out,PATH_MAX,"%s%s%s",parent,*parent ? "/":"",name);
    return n>0 && n<PATH_MAX;
}
#define BRANCH_EVENTS (IN_CREATE|IN_MOVED_TO|IN_MOVED_FROM|IN_ATTRIB)
static void mark_tree(int fd, int depth, const char *relative) {
    struct stat st;
    if (fd<0) { gaps++; return; }
    int wd;
    // Scope only private, local, ordinary directories belonging to the enrolled user.
    if (fstat(fd,&st) || st.st_uid!=owner || (st.st_mode&0022) ||
        depth>MAX_DEPTH ||
        (wd=watch_directory(fd,BRANCH_EVENTS))<0) {
        gaps++; close(fd); return;
    }
    // A pending create event may already have been covered by enumeration.
    for(unsigned i=0;i<directories;i++) {
        if(branches[i].wd==wd) {
            if(strcmp(branches[i].relative,relative)) gaps++;
            close(fd);
            return;
        }
    }
    if(directories>=MAX_DIRS || fanotify_mark(barrier,FAN_MARK_ADD|FAN_MARK_ONLYDIR,
                     FAN_OPEN_EXEC_PERM|FAN_EVENT_ON_CHILD,fd,NULL)) {
        inotify_rm_watch(tree,wd);
        gaps++; close(fd); return;
    }
    struct branch *branch=&branches[directories++];
    branch->wd=wd;
    branch->depth=depth;
    strcpy(branch->relative,relative);
    // No dynamic memory mappings are allowed in the registration sandbox.
    _Alignas(struct dirent64) char buf[8192];
    ssize_t n=0, i=0;
    for (;;) {
        if(i==n) {
            n=getdents64(fd,buf,sizeof(buf));
            if(n<=0) { if(n) gaps++; break; }
            i=0;
        }
        struct dirent64 *e=(void *)(buf+i);
        if(e->d_reclen<=offsetof(struct dirent64,d_name) || e->d_reclen>n-i) _exit(1);
        i+=e->d_reclen;
        if (entries>=MAX_ENTRIES) { gaps++; break; }
        entries++;
        if (!strcmp(e->d_name,".") || !strcmp(e->d_name,"..")) continue;
        if (e->d_type==DT_DIR || e->d_type==DT_UNKNOWN) {
            char child[PATH_MAX];
            if(!child_path(child,relative,e->d_name)) { gaps++; continue; }
            int next=pinned(download_fd,child,1);
            if (next<0 && (errno==ENOTDIR || errno==ELOOP)) continue;
            mark_tree(next,depth+1,child);
        }
    }
    close(fd);
}
// Descendants receive no MOVE_SELF when their parent moves. Retire their
// inotify registrations together, keeping the root in slot zero. Never reopen
// an old pathname or remove a fanotify mark from a replacement inode.
static void retire_branch(const char *relative) {
    char prefix[PATH_MAX];
    strcpy(prefix,relative); // relative may point into the compacted array
    size_t n=strlen(prefix);
    for(unsigned i=1;i<directories;) {
        struct branch *b=&branches[i];
        if(strncmp(b->relative,prefix,n) || (b->relative[n] && b->relative[n]!='/')) {
            i++;
            continue;
        }
        if(inotify_rm_watch(tree,b->wd) && errno!=EINVAL) gaps=1;
        *b=branches[--directories];
    }
}
static void directory_event(const struct inotify_event *e) {
    if(!e->len && (e->mask&IN_ATTRIB)) gaps=1;
    for(unsigned i=0;i<parent_count;i++) {
        if(e->wd==parents[i].wd && ((!e->len && (e->mask&IN_ATTRIB)) ||
           (e->mask&(IN_MOVE_SELF|IN_DELETE_SELF|IN_IGNORED|IN_UNMOUNT)) ||
           ((e->mask&(IN_MOVED_FROM|IN_DELETE|IN_ATTRIB)) && e->len && !strcmp(e->name,parents[i].name)))) {
            download_fd=-1; // Keep the reserved fd pinned but stop adding marks.
            gaps=1;
            return;
        }
    }
    if(e->wd==home_wd || e->wd==config_wd) {
        if(e->mask&(IN_MOVE_SELF|IN_DELETE_SELF|IN_IGNORED|IN_UNMOUNT)) gaps=1;
        if(e->len && !strcmp(e->name,e->wd==home_wd ? ".config":"user-dirs.dirs")) gaps=1;
        return;
    }
    if(e->mask&(IN_MOVE_SELF|IN_DELETE_SELF|IN_IGNORED|IN_UNMOUNT)) {
        for(unsigned i=0;i<directories;i++) {
            if(e->wd!=branches[i].wd) continue;
            if(!i) { download_fd=-1; gaps=1; }
            else {
                if(!(e->mask&IN_DELETE_SELF)) gaps=1;
                retire_branch(branches[i].relative);
            }
            break;
        }
        // Ignore a trailing IN_IGNORED for a retired watch.
        return;
    }
    if(!(e->mask&IN_ISDIR) || !(e->mask&(IN_CREATE|IN_MOVED_TO|IN_MOVED_FROM)) || !e->len) return;
    for(unsigned i=0;i<directories;i++) {
        const struct branch *b=&branches[i];
        if(b->wd!=e->wd) continue;
        char child[PATH_MAX];
        if(!child_path(child,b->relative,e->name)) { gaps=1; return; }
        if(e->mask&IN_MOVED_FROM) {
            retire_branch(child);
            moved_from(e->cookie);
            return;
        }
        if(e->mask&IN_MOVED_TO) moved_to(e->cookie);
        if(download_fd<0 || entries>=MAX_ENTRIES) { gaps=1; return; }
        entries++; // include failed enrollments in the work budget
        // Always resolve from the original root, never from a moved-out parent.
        mark_tree(pinned(download_fd,child,1),b->depth+1,child);
        return;
    }
    gaps=1;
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
        if (e->mask & IN_Q_OVERFLOW) {
            overflow++;
            // A parent replacement may have been lost. Keep all established
            // marks but never extend coverage from a possibly detached root.
            if(fd==tree) { download_fd=-1; gaps=1; }
            continue;
        }
        if(fd==tree) {
            directory_event(e);
        } else {
            if (e->mask & (IN_IGNORED|IN_DELETE_SELF|IN_MOVE_SELF|IN_UNMOUNT)) gaps=1;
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
    // Failure to open one event fd need not mean the group has failed.
    // The kernel consumes that event. Do not release other pending requests.
    if(n<0 && (errno==ESTALE || errno==ENOENT || errno==EACCES || errno==EPERM)) {
        gaps=1;
        return;
    }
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
// The registrar has the desktop user's effective UID, but cannot run user
// programs or open files. The parent alone can consume permission requests.
#if defined(__x86_64__) && !defined(__ILP32__)
#define NATIVE_ABI AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define NATIVE_ABI AUDIT_ARCH_AARCH64
#elif defined(__riscv) && __riscv_xlen == 64
#define NATIVE_ABI AUDIT_ARCH_RISCV64
#elif defined(__powerpc64__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define NATIVE_ABI AUDIT_ARCH_PPC64LE
#else
#error Unsupported seccomp architecture
#endif
#define LOAD(field) BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,field))
#define REFUSE BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM)
#define ALLOW(call) BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_##call,0,1), \
    BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)
#define CHECK(call,word,value,match) BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_##call,0,4), \
    BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args)+(word)*4), \
    BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,(uint32_t)(value),match,1-(match)), REFUSE, LOAD(nr)
#define REQUIRE(call,arg,x) CHECK(call,(arg)*2,x,1)
#define PRESERVE(fd) CHECK(close,0,fd,0)
static void confine(int report) {
    int abi=syscall(SYS_landlock_create_ruleset,NULL,0,LANDLOCK_CREATE_RULESET_VERSION);
    if(abi<1) fail("Landlock ABI 1 required for registration");
    uint64_t fs_mask=(1ULL<<13)-1;
    if(abi>=2) fs_mask|=1ULL<<13; // LANDLOCK_ACCESS_FS_REFER
    if(abi>=3) fs_mask|=1ULL<<14; // LANDLOCK_ACCESS_FS_TRUNCATE
    struct landlock_ruleset_attr policy={.handled_access_fs=fs_mask};
    int set=syscall(SYS_landlock_create_ruleset,&policy,sizeof(policy),0);
    struct landlock_path_beneath_attr rule={.parent_fd=download_fd,.allowed_access=LANDLOCK_ACCESS_FS_READ_DIR};
    if(set<0 || syscall(SYS_landlock_add_rule,set,LANDLOCK_RULE_PATH_BENEATH,&rule,0) ||
       syscall(SYS_landlock_restrict_self,set,0)) fail("confine registration");
    close(set);
    if(open("/etc/passwd",O_RDONLY|O_CLOEXEC)!=-1 || errno!=EACCES) _exit(1);
    // Only allow openat2 from the pinned root with the exact constant options
    // in read-only memory. No descriptor duplication or remapping afterwards.
    struct sock_filter code[]={
        LOAD(arch), BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,NATIVE_ABI,1,0),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_KILL_PROCESS), LOAD(nr),
        REQUIRE(read,0,tree), ALLOW(read),
        REQUIRE(write,0,report), ALLOW(write),
        PRESERVE(report), PRESERVE(tree), PRESERVE(barrier), PRESERVE(download_fd), ALLOW(close),
        REQUIRE(openat2,0,download_fd), REQUIRE(openat2,2,(uintptr_t)&below),
        CHECK(openat2,5,(uintptr_t)&below>>32,1), REQUIRE(openat2,3,sizeof(below)),
        CHECK(openat2,7,0,1), ALLOW(openat2),
        REQUIRE(inotify_add_watch,0,tree),
        REQUIRE(inotify_add_watch,2,BRANCH_EVENTS|IN_MOVE_SELF|IN_DELETE_SELF|IN_ONLYDIR),
        ALLOW(inotify_add_watch),
        REQUIRE(inotify_rm_watch,0,tree), ALLOW(inotify_rm_watch),
        REQUIRE(fanotify_mark,0,barrier), REQUIRE(fanotify_mark,1,FAN_MARK_ADD|FAN_MARK_ONLYDIR),
        REQUIRE(fanotify_mark,2,FAN_OPEN_EXEC_PERM|FAN_EVENT_ON_CHILD), CHECK(fanotify_mark,5,0,1),
        REQUIRE(fanotify_mark,4,0), CHECK(fanotify_mark,9,0,1), ALLOW(fanotify_mark),
#ifdef SYS_poll
        ALLOW(poll),
#endif
#ifdef SYS_fstat
        ALLOW(fstat),
#endif
        ALLOW(newfstatat), ALLOW(getdents64), ALLOW(ppoll), ALLOW(clock_gettime),
        ALLOW(restart_syscall), ALLOW(rt_sigreturn), ALLOW(exit), ALLOW(exit_group), REFUSE
    };
    struct sock_fprog filter={.len=sizeof(code)/sizeof(code[0]),.filter=code};
    if(syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,0,&filter)) fail("registration filter");
    if(syscall(SYS_getpid)!=-1 || errno!=EPERM || read(barrier,NULL,0)!=-1 || errno!=EPERM ||
       write(barrier,"",0)!=-1 || errno!=EPERM || pinned(download_fd,".",0)!=-1 || errno!=EPERM)
        _exit(1);
}
struct registration { unsigned directories, gaps; unsigned long long overflow; };
static void registrar(pid_t parent, int report, int user_home, const char *home) {
    close(roots);
    close(runtime);
    close(notify_fd);
    // Keep real and saved IDs on the locked account, so the enrolled user
    // cannot signal or trace this process. Changing credentials clears PDEATHSIG.
    if(setresuid(-1,owner,-1) || geteuid()!=owner) fail("switch registration identity");
    drop();
    if(prctl(PR_SET_PDEATHSIG,SIGKILL) || getppid()!=parent) _exit(1);
    gaps=0;
    download_fd=downloads(user_home,home);
    close(user_home);
    if(download_fd<0 || home_wd<0) fail("unsafe or unavailable download tree");
    int initial=dup(download_fd);
    if(initial<0) fail("duplicate root");
    confine(report);
    maintain_tree(monotime());
    mark_tree(initial,0,"");
    if(!directories) _exit(1);
    struct pollfd p={tree,POLLIN,0};
    // Drain a bounded batch before announcing initial coverage.
    for(int i=0;i<8 && poll(&p,1,0)>0;i++) notices(tree);
    if(poll(&p,1,0)>0) gaps=1;
    struct registration last={0};
    long next=0;
    for(;;) {
        long now=monotime();
        maintain_tree(now);
        struct registration state={directories,!!gaps,overflow};
        if(now>=next || last.directories!=directories || last.gaps!=state.gaps || last.overflow!=overflow) {
            ssize_t n=write(report,&state,sizeof(state));
            if(n==sizeof(state)) { last=state; next=now+1000; }
            else if(n<0 && (errno==EAGAIN || errno==EINTR)) next=now+100;
            else _exit(1);
        }
        int rc=poll(&p,1,next-now);
        if(rc<0 && errno==EINTR) continue;
        if(rc<0 || (p.revents&~POLLIN)) _exit(1);
        if(rc) notices(tree);
    }
}
static void progress(long now, unsigned long long missed) {
    int fd=openat(runtime,"pending",O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    if(fd<0) fail("status");
    int rc=dprintf(fd,"{\"monotonic\":%ld,\"directories\":%u,\"watches\":%u,\"gaps\":%u,"
        "\"overflows\":%llu,\"blocked\":%llu,\"system_changes\":%llu}\n",
        now/1000,directories,protected,gaps,overflow+missed,denied,changes);
    if(rc<=0 || fchmod(fd,0644) || close(fd) ||
       renameat(runtime,"pending",runtime,"status.json")) fail("publish");
    const char *msg="READY=1\nWATCHDOG=1";
    if(send(notify_fd,msg,strlen(msg),MSG_DONTWAIT|MSG_NOSIGNAL)<0 &&
       errno!=EINTR && errno!=EAGAIN && errno!=ENOBUFS) fail("watchdog");
}
// Interpreter input gate. FAN_MARK_MOUNT must never extend to the root or
// home filesystem. Pin a separate, admin-owned noexec mount at a fixed path.
static uint64_t input_mount(int fd) {
    struct statx info;
    if(fd<0 || statx(fd,"",AT_EMPTY_PATH|AT_NO_AUTOMOUNT,STATX_MNT_ID,&info) ||
       !(info.stx_mask&STATX_MNT_ID) || !info.stx_mnt_id) fail("mount identity");
    return info.stx_mnt_id;
}
static int admin_dir(int base, const char *name) {
    struct stat st;
    int fd=openat(base,name,O_PATH|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(fd<0 || fstat(fd,&st) || st.st_uid || (st.st_mode&0022)) fail("untrusted mount parent");
    return fd;
}
static int input_root(int *base) {
    int srv=admin_dir(AT_FDCWD,"/srv");
    int parent=admin_dir(srv,"hearthav");
    char id[32];
    snprintf(id,sizeof(id),"%u",owner);
    int root=admin_dir(parent,id);
    uint64_t mount=input_mount(root);
    struct statfs fs;
    struct statvfs flags;
    unsigned long required=ST_NODEV|ST_NOSUID|ST_NOEXEC;
    if(mount==input_mount(parent) || fstatfs(root,&fs) ||
       (fs.f_type!=EXT4_SUPER_MAGIC && fs.f_type!=XFS_SUPER_MAGIC) ||
       fstatvfs(root,&flags) || (flags.f_flag&required)!=required) {
        errno=EINVAL; fail("expected separate restricted Downloads mount");
    }
    const char *names[]={"Downloads","Quarantine"};
    for(unsigned i=0;i<2;i++) {
        int fd=openat(root,names[i],O_PATH|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
        struct stat st;
        if(fd<0 || input_mount(fd)!=mount || fstat(fd,&st) || st.st_uid!=owner ||
           (st.st_mode&07777)!=0700) { errno=EINVAL; fail("unsafe input directory"); }
        close(fd);
    }
    // fanotify_mark with a null pathname requires a real directory FD.
    int directory=openat(root,".",O_RDONLY|O_DIRECTORY|O_NONBLOCK|O_CLOEXEC);
    if(input_mount(directory)!=mount) fail("changed input mount");
    close(root);
    *base=parent;
    close(srv);
    return directory;
}
// Read the kernel's executable link, never argv, comm, script contents or
// the path of the file being opened. The policy covers these names only.
static int input_interpreter(char *exe) {
    static const char *const names[]={
        "sh","bash","dash","zsh","ksh","ksh93","mksh","fish","yash","csh","tcsh",
        "node","nodejs","deno","bun","perl","ruby","php","lua","luajit","tclsh","pwsh"
    };
    char *name=strrchr(exe,'/');
    if(!name) return 0;
    name++;
    size_t n=strlen(name);
    if(n>10 && !strcmp(name+n-10," (deleted)")) name[n-10]=0;
    for(size_t i=0;i<sizeof(names)/sizeof(names[0]);i++)
        if(!strcmp(name,names[i])) return 1;
    static const char *const versioned[]={"perl","ruby","php","lua","tclsh","zsh"};
    for(size_t i=0;i<sizeof(versioned)/sizeof(versioned[0]);i++) {
        size_t len=strlen(versioned[i]);
        if(!strncmp(name,versioned[i],len) && name[len]>='0' && name[len]<='9' &&
           strspn(name+len,"0123456789.")==strlen(name+len)) return 1;
    }
    return 0;
}
static int input_deny(int proc, int pid) {
    char link[48], exe[PATH_MAX];
    snprintf(link,sizeof(link),"%d/exe",pid);
    ssize_t n=readlinkat(proc,link,exe,sizeof(exe));
    if(n<=0 || n>=(ssize_t)sizeof(exe)) {
        int err=errno;
        // Fail closed on EACCES for live same-UID processes (e.g. PR_SET_DUMPABLE=0
        // or child userns hiding /proc/<pid>/exe) while avoiding wedging other UIDs.
        gaps++;
        if(n<0 && err==EACCES) {
            char dir[32];
            struct statx info;
            snprintf(dir,sizeof(dir),"%d",pid);
            if(!statx(proc,dir,AT_SYMLINK_NOFOLLOW|AT_NO_AUTOMOUNT,STATX_UID,&info)) {
                if((info.stx_mask&STATX_UID) && info.stx_uid==owner) return 1;
                return 0;
            }
            if(errno==ENOENT || errno==ESRCH) return 0;
            return 1;
        }
        return 0;
    }
    exe[n]=0;
    return input_interpreter(exe);
}
static void input_filter(int proc, int base) {
    struct sock_filter code[]={
        LOAD(arch), BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,NATIVE_ABI,1,0),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_KILL_PROCESS), LOAD(nr),
        REQUIRE(read,0,barrier), ALLOW(read),
        REQUIRE(write,0,barrier), ALLOW(write),
        REQUIRE(readlinkat,0,proc), ALLOW(readlinkat),
        REQUIRE(statx,2,AT_SYMLINK_NOFOLLOW|AT_NO_AUTOMOUNT),
        // Allow mount-ID probe on base and UID probe on proc (for EACCES fail-closed check).
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_statx,0,11),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args)+0),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,(uint32_t)base,0,3),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args)+6*4),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,(uint32_t)STATX_MNT_ID,0,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args)+0),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,(uint32_t)proc,0,3),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args)+6*4),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,(uint32_t)STATX_UID,0,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
        REFUSE,
        REQUIRE(sendto,0,notify_fd), REQUIRE(sendto,4,0), CHECK(sendto,9,0,1), ALLOW(sendto),
        PRESERVE(proc), PRESERVE(base), PRESERVE(barrier), PRESERVE(notify_fd), ALLOW(close),
#ifdef SYS_poll
        ALLOW(poll),
#endif
        ALLOW(ppoll), ALLOW(clock_gettime), ALLOW(restart_syscall),
        ALLOW(rt_sigreturn), ALLOW(exit), ALLOW(exit_group), REFUSE
    };
    struct sock_fprog filter={.len=sizeof(code)/sizeof(code[0]),.filter=code};
    if(syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,0,&filter)) fail("input filter");
    if(syscall(SYS_getpid)!=-1 || errno!=EPERM || read(proc,NULL,0)!=-1 || errno!=EPERM ||
       open("/etc/passwd",O_RDONLY)!=-1 || errno!=EPERM) _exit(1);
}
static int input_gate(gid_t group) {
    int base;
    int root=input_root(&base);
    uint64_t original=input_mount(root);
    char id[32];
    snprintf(id,sizeof(id),"%u",owner);
    int proc=open("/proc",O_PATH|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    struct statfs fs;
    if(proc<0 || fstatfs(proc,&fs) || fs.f_type!=PROC_SUPER_MAGIC) fail("procfs");
    barrier=fanotify_init(FAN_CLOEXEC|FAN_NONBLOCK|FAN_CLASS_CONTENT,
                          O_RDONLY|O_LARGEFILE|O_NONBLOCK|O_CLOEXEC);
    if(barrier<0 || fanotify_mark(barrier,FAN_MARK_ADD|FAN_MARK_MOUNT|FAN_MARK_ONLYDIR,
                                  FAN_OPEN_PERM,root,NULL)) fail("mark restricted mount");
    close(root);
    // procfs checks both filesystem IDs when resolving another task's exe.
    // Keep real and saved IDs on the locked service account.
    if(!group || setresgid(-1,group,-1) || getegid()!=group ||
       setresuid(-1,owner,-1) || geteuid()!=owner) fail("input identity");
    drop();
    input_filter(proc,base);
    struct pollfd p={barrier,POLLIN,0};
    long next=0;
    for(;;) {
        long now=monotime();
        if(now>=next) {
            // A replacement mount does not inherit the permission mark.
            // Stop reporting readiness. A fresh service must validate it.
            struct statx info;
            if(statx(base,id,AT_SYMLINK_NOFOLLOW|AT_NO_AUTOMOUNT,STATX_MNT_ID,&info) ||
               !(info.stx_mask&STATX_MNT_ID) || info.stx_mnt_id!=original) _exit(1);
            char message[192];
            int n=snprintf(message,sizeof(message),"READY=1\nWATCHDOG=1\nSTATUS=Interpreter gate denied=%llu unknown=%u overflow=%llu",denied,gaps,overflow);
            if(n<=0 || n>=(int)sizeof(message) ||
               sendto(notify_fd,message,n,MSG_DONTWAIT|MSG_NOSIGNAL,NULL,0)!=n) _exit(1);
            next=now+1000;
        }
        int count=poll(&p,1,next-now);
        if(!count || (count<0 && errno==EINTR)) continue;
        if(count<0 || p.revents!=POLLIN) _exit(1);
        _Alignas(struct fanotify_event_metadata) unsigned char data[8192];
        ssize_t n=read(barrier,data,sizeof(data));
        if(n<0 && (errno==EAGAIN || errno==EINTR)) continue;
        if(n<0 && (errno==ESTALE || errno==ENOENT || errno==EACCES || errno==EPERM)) {
            gaps++; continue;
        }
        if(n<=0) _exit(1);
        for(struct fanotify_event_metadata *e=(void *)data; FAN_EVENT_OK(e,n);e=FAN_EVENT_NEXT(e,n)) {
            if(e->vers!=FANOTIFY_METADATA_VERSION) _exit(1);
            if(e->mask&FAN_Q_OVERFLOW) { overflow++; continue; }
            if(e->fd<0 || !(e->mask&FAN_OPEN_PERM)) _exit(1);
            int block=input_deny(proc,e->pid);
            struct fanotify_response response={.fd=e->fd,.response=block ? FAN_DENY : FAN_ALLOW};
            ssize_t rc;
            do rc=write(barrier,&response,sizeof(response)); while(rc<0 && errno==EINTR);
            int err=errno;
            close(e->fd);
            if(rc!=(ssize_t)sizeof(response)) {
                if(rc<0 && err==ENOENT) continue;
                _exit(1);
            }
            denied+=block;
        }
        if(n) _exit(1);
    }
}

int main(int argc, char **argv) {
    int inputs=argc==3 && !strcmp(argv[1],"--inputs");
    if(inputs) { argc--; argv++; }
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
    if(inputs) return input_gate(user->pw_gid);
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
    close(base);
    int channel[2];
    if(pipe2(channel,O_NONBLOCK|O_CLOEXEC) || signal(SIGCHLD,SIG_IGN)==SIG_ERR) fail("channel");
    pid_t parent=getpid(), child=fork();
    if(child<0) fail("fork");
    if(!child) {
        close(channel[0]);
        registrar(parent,channel[1],user_home,home);
        _exit(1);
    }
    close(channel[1]);
    close(user_home);
    close(tree);
    drop();
    if(unlinkat(runtime,"pending",0) && errno!=ENOENT) fail("stale status");
    struct pollfd p[3]={{barrier,POLLIN,0},{channel[0],POLLIN,0},{roots,POLLIN,0}};
    long last=0, heard=monotime();
    unsigned long long missed=0, old_missed=0, old_denied=0, old_changes=0;
    unsigned old_dirs=0, old_gaps=0;
    for(;;) {
        long now=monotime();
        if(now-heard>4000) gaps=1;
        int dirty=directories!=old_dirs || gaps!=old_gaps || old_denied!=denied ||
                  old_changes!=changes || old_missed!=overflow+missed;
        long next=last+(dirty ? 100 : 2000);
        if(directories && (!last || now>=next)) {
            progress(now,missed);
            old_dirs=directories; old_gaps=gaps; old_denied=denied;
            old_changes=changes; old_missed=overflow+missed;
            last=now; next=now+2000;
        }
        int ret=poll(p,3,directories ? next-now : 2000);
        if(ret<0 && errno==EINTR) continue;
        if(ret<0) fail("poll");
        if(p[0].revents&~POLLIN || p[2].revents&~POLLIN) exit(1);
        if(p[0].revents) answer();
        if(p[1].revents) {
            struct registration state;
            ssize_t n=read(p[1].fd,&state,sizeof(state));
            if(n<0 && (errno==EAGAIN || errno==EINTR)) continue;
            if(n!=sizeof(state) || !state.directories ||
               state.directories>MAX_DIRS || state.gaps>1 || state.overflow<missed ||
               state.overflow>UINT64_MAX/2) {
                fprintf(stderr,"Directory registration unavailable. Check Downloads policy and sandbox.\n");
                if(!directories) return 1;
                // Preserve existing kernel marks and keep answering, even if
                // the registrar fails. Recovery requires explicit restart.
                close(p[1].fd); p[1].fd=-1; gaps=1;
            } else {
                heard=monotime();
                directories=state.directories; missed=state.overflow;
                if(state.gaps) gaps=1;
            }
        }
        if(p[2].revents) notices(roots);
    }
}
