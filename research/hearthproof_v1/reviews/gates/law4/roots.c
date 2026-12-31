// SPDX-License-Identifier: GPL-2.0-only
// In-memory startup model. No service starts and no device or mount is accessed.
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/magic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/vfs.h>
#include <unistd.h>

enum { ANCESTOR=11, HOME=12, SRV=13, BASE=14, VOLUME=15, DOWNLOADS=16, QUARANTINE=17, PROC_DIR=18 };
static const uid_t owner=1018;
static int root, links, closed[20], lookups;
static struct statx home;
static const char *test;
static int is(const char *name) { return !strcmp(test,name); }
static int mock_close(int fd) {
    assert(fd>=0 && fd<20 && !closed[fd]);
    closed[fd]=1;
    return 0;
}
static int mock_fcntl(int fd, int op) {
    assert(fd==0 && op==F_GETFL);
    return is("fd_missing") ? -1 : is("not_readonly") ? O_RDWR : O_RDONLY;
}
static int mock_statvfs(const char *path, struct statvfs *out) {
    assert(!strcmp(path,"/"));
    out->f_flag=is("no_root_isolation") ? 0 : ST_RDONLY;
    return 0;
}
static int mock_statx(int fd, const char *path, int flags, unsigned mask, struct statx *out) {
    *out=(struct statx){.stx_mask=mask,.stx_mode=S_IFDIR|0755,.stx_mnt_id=77,.stx_dev_major=8,
                        .stx_dev_minor=3,.stx_ino=510};
    if(fd==0) {
        assert(!*path && flags==AT_EMPTY_PATH && !closed[0]);
        if(is("host_id_missing")) out->stx_mask &= ~STATX_MNT_ID;
    } else if(fd==AT_FDCWD) {
        assert(!strcmp(path,"/") && !flags);
        out->stx_mnt_id=is("same_mount_id") ? 77 : 107;
        if(is("local_inode_missing")) out->stx_mask &= ~STATX_INO;
        if(is("different_device")) out->stx_dev_minor++;
        if(is("different_inode")) out->stx_ino++;
    } else if(fd==HOME || fd==ANCESTOR) {
        assert(!closed[fd]);
        out->stx_mnt_id=208;
        if(fd==ANCESTOR) {
            assert(!strcmp(path,"home") && (flags&AT_SYMLINK_NOFOLLOW));
            if(is("home_replaced")) out->stx_mnt_id++;
            if(is("inode_changed")) out->stx_ino++;
            if(is("readonly_owner")) out->stx_uid=owner;
            if(is("unexpected_permissions")) out->stx_mode|=0020;
        }
    } else {
        assert(fd>=BASE && fd<=QUARANTINE && !*path && !closed[fd]);
        out->stx_mnt_id=fd==BASE || is("same_volume") ? 203 : 204;
        if(fd==QUARANTINE && is("volume_mismatch")) out->stx_mnt_id++;
    }
    return 0;
}
static FILE *mock_fopen(const char *path, const char *mode) {
    assert(!strcmp(path,"/proc/1/mountinfo") && !strcmp(mode,"re"));
    if(is("table_unavailable")) return NULL;
    static char data[1024];
    const char *prefix=is("preceded_by_other_mount") ? "55 23 8:2 / /srv rw - ext4 dev rw\n" : "";
    const char *suffix=is("nested_account") ? "78 77 8:5 / /home/alba rw - ext4 dev rw\n" :
        is("nested_downloads") ? "78 77 8:5 / /home/alba/Downloads rw - ext4 dev rw\n" :
        is("misc_mount") ? "78 77 8:5 / /opt rw - ext4 dev rw\n" : "";
    int n=snprintf(data,sizeof(data),"%s%d 23 8:3 / %s rw - ext4 dev rw%s%s",
                   prefix,is("other_mount_id") ? 99 : 77,is("wrong_target") ? "/srv" : "/",
                   is("table_incomplete") ? "" : "\n",suffix);
    assert(n>0 && n<(int)sizeof(data));
    return fmemopen(data,n,"r");
}
static int mock_openat(int fd,const char *name,int flags) {
    int required=O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW;
    assert((flags&required)==required && fd>=0 && fd<20 && !closed[fd]);
    int path_only=(flags&O_PATH)!=0;
    lookups++;
    if(fd==0 && !strcmp(name,".")) { assert(path_only); return ANCESTOR; }
    if(fd==0 && !strcmp(name,"srv")) { assert(path_only); return SRV; }
    assert(closed[0]);
    if(fd==ANCESTOR && !strcmp(name,"home")) { assert(!path_only); return HOME; }
    if(fd==SRV && !strcmp(name,"hearthav")) { assert(path_only); return BASE; }
    if(fd==BASE && !strcmp(name,"1018")) { assert(!path_only && closed[SRV]); return VOLUME; }
    assert(path_only && fd==VOLUME);
    if(!strcmp(name,"Downloads")) return DOWNLOADS;
    assert(!strcmp(name,"Quarantine"));
    return is("no_quarantine") ? -1 : QUARANTINE;
}
static int mock_open(const char *name,int flags) {
    assert(!strcmp(name,"/proc/self/fd") && (flags&O_PATH));
    return is("no_proc") ? -1 : PROC_DIR;
}
static int mock_fstat(int fd,struct stat *out) {
    assert(fd>=ANCESTOR && fd<=QUARANTINE && !closed[fd]);
    int private=fd==DOWNLOADS || fd==QUARANTINE;
    out->st_uid=private ? owner : 0;
    out->st_mode=S_IFDIR | (private ? 0700 : 0755);
    if(fd==DOWNLOADS && is("owner_mismatch")) out->st_uid++;
    if(fd==QUARANTINE && is("unexpected_permissions")) out->st_mode|=0001;
    if(fd==BASE && is("changed_ancestor")) out->st_mode|=0002;
    return 0;
}
static int mock_fstatfs(int fd,struct statfs *out) {
    assert((fd==HOME || fd==VOLUME || fd==PROC_DIR) && !closed[fd]);
    out->f_type=fd==PROC_DIR ? PROC_SUPER_MAGIC : is("xfs") ? XFS_SUPER_MAGIC :
        is("btrfs") ? BTRFS_SUPER_MAGIC : is("other_fs") ? TMPFS_MAGIC : EXT4_SUPER_MAGIC;
    return 0;
}
static int mock_fstatvfs(int fd,struct statvfs *out) {
    assert((fd==VOLUME || fd==HOME) && !closed[fd]);
    out->f_flag=fd==VOLUME ? ST_NODEV|ST_NOSUID|ST_NOEXEC : 0;
    if(is("no_nodev")) out->f_flag&=~ST_NODEV;
    if(is("no_nosuid")) out->f_flag&=~ST_NOSUID;
    if(is("no_noexec")) out->f_flag&=~ST_NOEXEC;
    if(is("noexec")) out->f_flag|=ST_NOEXEC;
    return 0;
}
static ssize_t descriptor_path(int fd, char path[96]) {
    assert(fd==HOME && links==PROC_DIR);
    strcpy(path,"/home");
    return 5;
}
static void fail(const char *why) { (void)why; exit(1); }
#define close mock_close
#define fcntl mock_fcntl
#define fopen mock_fopen
#define open mock_open
#define openat mock_openat
#define fstat mock_fstat
#define fstatfs mock_fstatfs
#define fstatvfs mock_fstatvfs
#define statx(...) mock_statx(__VA_ARGS__)
#define statvfs(...) mock_statvfs(__VA_ARGS__)
#include "manager_root.h"
#include "setup.inc"

int main(int argc, char **argv) {
    assert(argc==3);
    test=argv[2];
    if(!manager_root()) return 2;
    if(!strcmp(argv[1],"manager")) return 0;
    if(!strcmp(argv[1],"exec_layout")) {
        if(setup_home()<0) return 2;
        assert(lookups==2 && root==ANCESTOR && closed[0] && !closed[HOME] && !closed[root]);
    } else {
        int base;
        assert(!strcmp(argv[1],"input_layout"));
        assert(input_root(&base,"1018")==VOLUME);
        assert(lookups==5 && base==BASE && closed[0] && closed[SRV] && !closed[base] && !closed[VOLUME]);
        assert(closed[DOWNLOADS] && closed[QUARANTINE]);
    }
    return 0;
}
