// SPDX-License-Identifier: GPL-2.0-only
// Unprivileged fixture. Real directory handles and inotify, simulated permission group.
#define _GNU_SOURCE
#include <assert.h>
#include <sys/fanotify.h>

static int marks;
static int fake_mark(int group, unsigned flags, uint64_t mask, int fd, const char *name);
#define fanotify_mark(...) fake_mark(__VA_ARGS__)
#define main shield_main
#include "../../native/shield/shield.c"
#undef main

static int fake_mark(int group, unsigned flags, uint64_t mask, int fd, const char *name) {
    struct stat st;
    assert(group==barrier && flags==(FAN_MARK_ADD|FAN_MARK_ONLYDIR));
    assert(mask==(FAN_OPEN_EXEC_PERM|FAN_EVENT_ON_CHILD) && !name);
    assert(!fstat(fd,&st) && S_ISDIR(st.st_mode) && st.st_uid==owner && !(st.st_mode&0022));
    marks++;
    return 0;
}

static void drain(void) {
    struct pollfd p={tree,POLLIN,0};
    assert(poll(&p,1,500)==1);
    do notices(tree); while(poll(&p,1,0)==1);
}

static void input_replies(int peer, int home) {
    // Simulate /proc/<pid>/exe links inside the private fixture tree.
    assert(!mkdir("4242",0700) && !mkdir("4243",0700));
    assert(!symlink("/usr/bin/bash","4242/exe"));
    assert(!symlink("/usr/bin/cat","4243/exe"));
    struct fanotify_event_metadata batch[3];
    for(int i=0;i<3;i++) {
        batch[i]=(struct fanotify_event_metadata){.event_len=sizeof(batch[i]),
            .metadata_len=sizeof(batch[i]),.vers=FANOTIFY_METADATA_VERSION,
            .mask=FAN_OPEN_PERM,.fd=dup(home),.pid=4242+i};
        assert(batch[i].fd>=0);
    }
    assert(write(peer,batch,sizeof(batch))==sizeof(batch));
    answer(home);
    for(int i=0;i<3;i++) {
        struct fanotify_response reply;
        assert(read(peer,&reply,sizeof(reply))==sizeof(reply));
        assert(reply.fd==batch[i].fd && reply.response==(i ? FAN_ALLOW : FAN_DENY));
        assert(fcntl(reply.fd,F_GETFD)==-1 && errno==EBADF);
    }
    assert(denied==2 && gaps==1 && !overflow);
}

int main(int argc, char **argv) {
    assert(argc==2 && getuid()!=0);
    char bash[]="/usr/bin/bash", php[]="/usr/bin/php8.1", ruby[]="/usr/bin/ruby3.0 (deleted)";
    char python[]="/usr/bin/python3.10", similar[]="/usr/bin/bashful", no[]="bash";
    assert(input_interpreter(bash) && input_interpreter(php) && input_interpreter(ruby));
    assert(!input_interpreter(python) && !input_interpreter(similar) && !input_interpreter(no));
    owner=getuid();
    int fds[2];
    assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_NONBLOCK,0,fds));
    barrier=fds[0];
    tree=inotify_init1(IN_NONBLOCK|IN_CLOEXEC);
    assert(tree>=0);
    int home=open(".",O_DIRECTORY|O_RDONLY);
    assert(home>=0);
    download_fd=downloads(home,argv[1]);
    if(download_fd<0) return 2;
    struct stat actual, expected;
    assert(!fstat(download_fd,&actual));
    // The test driver supplies a real temporary root. No account lookups.
    if(getenv("DEFAULT")) {
        assert(!gaps && !stat("Downloads",&expected) && actual.st_ino==expected.st_ino);
        return 0;
    }
    if(getenv("NESTED")) {
        assert(!stat("outer/inner",&expected) && actual.st_ino==expected.st_ino);
        mark_tree(dup(download_fd),0,"");
        assert(!gaps && directories==1 && marks==1);
        assert(!rename("outer","elsewhere"));
        drain();
        assert(gaps && download_fd<0);
        assert(!mkdir("elsewhere/inner/new",0700));
        drain();
        assert(marks==1);
        return 0;
    }
    assert(!stat("Incoming folder",&expected) && actual.st_ino==expected.st_ino);
    maintain_tree(monotime());
    mark_tree(dup(download_fd),0,"");
    assert(!gaps && directories==1 && marks==1);
    drop();
    if(getenv("CHURN")) {
        int root_wd=branches[0].wd;
        for(int i=0;i<MAX_DIRS+32;i++) {
            assert(!mkdir("Incoming folder/temp",0700));
            drain();
            assert(!gaps && directories==2);
            assert(!rmdir("Incoming folder/temp"));
            drain();
            assert(!gaps && directories==1 && branches[0].wd==root_wd);
        }
        assert(!mkdir("Incoming folder/a",0700));
        assert(!mkdir("Incoming folder/a/sub",0700));
        assert(!mkdir("Incoming folder/ab",0700));
        drain();
        assert(!gaps && directories==4);
        assert(!rename("Incoming folder/a","Incoming folder/c"));
        drain();
        maintain_tree(monotime()+1500);
        assert(!gaps && directories==4 && branches[0].wd==root_wd);
        assert(!rename("Incoming folder/c","detached"));
        drain();
        assert(!gaps && directories==2 && !strcmp(branches[1].relative,"ab"));
        maintain_tree(monotime()+1500);
        assert(gaps);
        assert(!mkdir("Incoming folder/ab/later",0700));
        drain();
        assert(directories==3 && !strcmp(branches[2].relative,"ab/later"));
        return 0;
    }
    assert(!mkdir("Incoming folder/added",0700));
    drain();
    assert(!gaps && directories==2 && marks==2);
    assert(!mkdir("Incoming folder/added/child",0700));
    drain();
    assert(!gaps && directories==3 && marks==3);
    assert(!mkdir("outside",0700) && !mkdir("outside/preexisting",0700));
    assert(!rename("outside","Incoming folder/bundle"));
    drain();
    assert(!gaps && directories==5 && marks==5);
    assert(!symlink("../.config","Incoming folder/link"));
    drain();
    assert(!gaps && directories==5);
    // Confirm fixed denial and descriptor cleanup with a synthetic request.
    struct fanotify_event_metadata e={.event_len=sizeof(e), .vers=FANOTIFY_METADATA_VERSION,
        .metadata_len=sizeof(e), .mask=FAN_OPEN_EXEC_PERM, .fd=dup(home), .pid=1};
    assert(e.fd>=0 && write(fds[1],&e,sizeof(e))==sizeof(e));
    answer(-1);
    struct fanotify_response reply;
    assert(read(fds[1],&reply,sizeof(reply))==sizeof(reply));
    assert(reply.fd==e.fd && reply.response==FAN_DENY && denied==1);
    assert(fcntl(e.fd,F_GETFD)==-1 && errno==EBADF);
    assert(!rename("Incoming folder/bundle","outside"));
    drain();
    maintain_tree(monotime()+1500);
    assert(gaps && directories==3);
    assert(!mkdir("outside/after",0700));
    struct pollfd pending={tree,POLLIN,0};
    assert(poll(&pending,1,0)==0);
    assert(marks==5);
    gaps=0;
    assert(!rename(".config/user-dirs.dirs",".config/old"));
    drain();
    assert(gaps);
    gaps=0;
    entries=MAX_ENTRIES;
    assert(!mkdir("Incoming folder/over-limit",0700));
    drain();
    assert(gaps && marks==5);
    maintain_tree(work_until-1);
    assert(entries==MAX_ENTRIES);
    maintain_tree(work_until);
    assert(gaps && !entries);
    assert(!mkdir("Incoming folder/next-window",0700));
    drain();
    assert(gaps && marks==6 && entries>0);
    gaps=0;
    input_replies(fds[1],home);
    return 0;
}
