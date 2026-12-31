// SPDX-License-Identifier: GPL-2.0-only
// Only the argument and account checks preceding helper setup are included.
#define _GNU_SOURCE
#include <pwd.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static uid_t owner;
static int refuse(const char *why) { (void)why; return 2; }
static struct passwd *account_row(const char *name) {
    static struct passwd service={.pw_uid=951,.pw_gid=952,.pw_shell="/usr/sbin/nologin",.pw_dir="/nonexistent"};
    static struct passwd actor={.pw_uid=1018,.pw_gid=1018,.pw_dir="/home/fern"};
    if(!strcmp(name,"hearthav-shield")) return &service;
    return !strcmp(name,"fern") ? &actor : NULL;
}
#define getpwnam account_row
#define getuid() 951
#define geteuid() 951
#define getgid() 952
#define getegid() 952
#include "arguments.inc"
int main(int argc, char **argv) {
    if(argc<3) return 99;
    if(!strcmp(argv[1],"exec")) return exec_arguments(argc-2,argv+2);
    return shield_arguments(argc-2,argv+2);
}
