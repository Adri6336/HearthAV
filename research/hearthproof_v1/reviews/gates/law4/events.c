// SPDX-License-Identifier: GPL-2.0-only
// A deterministic, memory-only queue for the three permission reply paths.
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fanotify.h>
#include <sys/stat.h>
#include <unistd.h>

enum { barrier=44, gate=45, links=46, proc_dir=47, owner=1018 };
static unsigned long long denied, overflow, allowed, unknown;
static unsigned gaps;
static const char *action;
static char **names, decisions[64];
static int execute, inputs, count, limit, replies, closes, attempts, reads;
static int is(const char *t) { return !strcmp(t,action); }
static void fail(const char *why) { (void)why; exit(1); }
static ssize_t mock_read(int fd, void *dst, size_t bytes) {
    assert(fd==(execute ? gate : barrier) && bytes==(size_t)limit);
    reads++;
    if(is("stale") || is("stale_twice")) { errno=ESTALE; return -1; }
    if(is("interrupted")) { errno=EINTR; return -1; }
    if(is("empty_queue")) { errno=EAGAIN; return -1; }
    struct fanotify_event_metadata meta[12]={0};
    int n=0;
    for(int i=0;i<count;i++) {
        struct fanotify_event_metadata event={
            .event_len=sizeof(event), .metadata_len=sizeof(event), .vers=FANOTIFY_METADATA_VERSION,
            .fd=50+i,.pid=710+i,.mask=inputs ? FAN_OPEN_PERM : FAN_OPEN_EXEC_PERM
        };
        if(i==1 && is("overflow")) {
            meta[n]=event;
            meta[n].fd=FAN_NOFD;
            meta[n++].mask=FAN_Q_OVERFLOW;
        }
        meta[n++]=event;
    }
    assert(n<12 && (size_t)n*sizeof(meta[0])<=bytes);
    memcpy(dst,meta,(size_t)n*sizeof(meta[0]));
    return n*sizeof(meta[0]);
}
static ssize_t mock_write(int fd, const void *src, size_t bytes) {
    assert(fd==(execute ? gate : barrier) && bytes==sizeof(struct fanotify_response));
    const struct fanotify_response *value=src;
    assert(value->fd==50+replies%count);
    attempts++;
    if(is("retry_write") && attempts==1) { errno=EINTR; return -1; }
    if(is("cancel_first") && !replies) { decisions[replies++]='X'; errno=ENOENT; return -1; }
    assert(value->response==FAN_ALLOW || value->response==FAN_DENY);
    decisions[replies++]=value->response==FAN_DENY ? 'D' : 'A';
    return bytes;
}
static int mock_close(int fd) {
    assert(fd==50+closes%count && closes<replies);
    closes++;
    return 0;
}
static ssize_t mock_readlinkat(int fd, const char *key, char *dest, size_t size) {
    assert((fd==links && execute) || (fd==proc_dir && inputs));
    int idx=atoi(key)-(execute ? 50 : 710);
    assert(idx>=0 && idx<count);
    if(is("no_link")) { errno=ENOENT; return -1; }
    if(is("unreadable_owner") || is("unreadable_other") || is("departed")) { errno=EACCES; return -1; }
    size_t n=strlen(names[idx]);
    assert(n<size);
    memcpy(dest,names[idx],n);
    return n;
}
static int mock_statx(int fd,const char *path,int flags,unsigned mask,struct statx *out) {
    assert(fd==proc_dir && !strcmp(path,"710") && mask==STATX_UID);
    assert(flags==(AT_SYMLINK_NOFOLLOW|AT_NO_AUTOMOUNT));
    if(is("departed")) { errno=ESRCH; return -1; }
    out->stx_mask=mask;
    out->stx_uid=is("unreadable_owner") ? owner : owner+1;
    return 0;
}

#define read mock_read
#define write mock_write
#define close mock_close
#define readlinkat mock_readlinkat
#define statx(...) mock_statx(__VA_ARGS__)
#include "events.inc"

int main(int argc, char **argv) {
    assert(argc>=5 && argc<=14);
    execute=!strcmp(argv[1],"exec");
    inputs=!strcmp(argv[1],"input");
    action=argv[2];
    limit=atoi(argv[3]);
    count=argc-4;
    names=argv+4;
    int steps=is("repeat") || is("stale_twice") ? 2 : 1;
    for(int j=0;j<steps;j++) {
        if(execute) exec_answer();
        else if(inputs) fixture_input(proc_dir);
        else fixture_shield();
    }
    printf("{\"replies\":\"%s\",\"reads\":%d,\"attempts\":%d,\"closes\":%d,"
           "\"denied\":%llu,\"allowed_counter\":%llu,\"unknown\":%llu,\"overflow\":%llu}\n",
           decisions,reads,attempts,closes,denied,allowed,execute ? unknown : gaps,overflow);
    return 0;
}
