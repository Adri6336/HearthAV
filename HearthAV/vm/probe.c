// SPDX-License-Identifier: GPL-2.0-only
// Runs only inside the disposable guest. The fixture is a copy of this binary.
#define _GNU_SOURCE
#include <errno.h>
#include <grp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int compare(const void *a, const void *b) {
    int64_t x=*(const int64_t *)a, y=*(const int64_t *)b;
    return (x>y)-(x<y);
}
static int64_t now(void) {
    struct timespec ts;
    if(clock_gettime(CLOCK_MONOTONIC,&ts)) exit(2);
    return ts.tv_sec*1000000LL + ts.tv_nsec/1000;
}
int main(int argc, char **argv) {
    if(argc==1) return getuid()==1000 ? 73 : 74;
    if(argc!=3 || getuid()!=0 || setgroups(0,NULL) || setgid(1000) || setuid(1000)) return 2;
    if(!strcmp(argv[1],"allow")) {
        int status;
        int pid=fork();
        if(pid==0) { execl(argv[2],argv[2],NULL); _exit(75); }
        if(pid<0 || waitpid(pid,&status,0)!=pid || !WIFEXITED(status) || WEXITSTATUS(status)!=73) return 3;
        printf("ALLOWED %s\n",argv[2]);
        return 0;
    }
    int err=!strcmp(argv[1],"noexec") ? EACCES : EPERM;
    int n=!strcmp(argv[1],"bench") ? 100 : 1;
    int64_t us[100];
    for(int i=0;i<n;i++) {
        int64_t start=now();
        execl(argv[2],argv[2],NULL);
        int rc=errno;
        us[i]=now()-start;
        if(rc!=err) {
            fprintf(stderr,"Unexpected errno %d (expected %d) on %s\n",rc,err,argv[2]);
            return 4;
        }
    }
    qsort(us,n,sizeof(*us),compare);
    printf("DENIED %s errno=%d n=%d median_us=%ld p95_us=%ld max_us=%ld\n",
           argv[2],err,n,us[(n-1)/2],us[(95*n-1)/100],us[n-1]);
    return us[n-1]>=1000000 ? 5 : 0;
}
