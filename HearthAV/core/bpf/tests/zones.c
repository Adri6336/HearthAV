// SPDX-License-Identifier: GPL-2.0-only
// Used only inside the disconnected guest. Reuse its authenticated test peers.
#define main hearth_desktop_fixture
#include "desktop.c"
#undef main
#include "../include/daemon_identity.h"

static struct sockaddr_in resolver(void) {
    struct sockaddr_in addr={.sin_family=AF_INET,.sin_port=htons(53)};
    assert(inet_pton(AF_INET,"203.0.113.200",&addr.sin_addr)==1);
    return addr;
}
static int connected(void) {
    struct sockaddr_in addr=resolver();
    int fd=socket(AF_INET,SOCK_DGRAM|SOCK_CLOEXEC,0);
    assert(fd>=0 && !connect(fd,(void *)&addr,sizeof(addr)));
    return fd;
}
static void question(void) {
    int fd=connected();
    const unsigned char q[]={0,1,1,0,0,1,0,0,0,0,0,0,4,'t','e','s','t',7,'i','n','v','a','l','i','d',0,0,1,0,1};
    unsigned char r[64]={};
    assert(send(fd,q,sizeof(q),0)==sizeof(q));
    assert(recv(fd,r,sizeof(r),0)==12 && (r[3]&15)==5);
    close(fd);
    unix_resolver();
}
static void survivor(const char *name) {
    int fd=connected();
    assert(!mkdir(name,0700));
    while(access("/run/check-survivors",F_OK)) usleep(100000);
    // Even a privileged supervisor thaw must not implicitly release the
    // quarantine, a prior connection, or a local resolver path.
    assert(send(fd,"",0,MSG_NOSIGNAL)<0);
    close(fd);
    struct sockaddr_in addr=resolver();
    fd=socket(AF_INET,SOCK_DGRAM|SOCK_CLOEXEC,0);
    assert(fd>=0 && connect(fd,(void *)&addr,sizeof(addr))<0 && errno==EPERM);
    close(fd);
    unix_resolver();
    char checked[128];
    int len=snprintf(checked,sizeof(checked),"%s/held",name);
    assert(len>0 && (size_t)len<sizeof(checked) && !mkdir(checked,0700));
    for(;;) pause();
}
static void status(int paused) {
    int fd=channel("alerts");
    char response[8192]={};
    assert(recv(fd,response,sizeof(response)-1,0)>0);
    close(fd);
    char *end=strrchr(response,',');
    assert(end && !strcmp(end,paused?",true]":",false]"));
    assert(strstr(response,paused?"\"coverage.zone_paused\",0,":"\"coverage.zone_ready\",0,"));
    if(paused) assert(!strstr(response,"\"coverage.zone_ready\""));
    if(!access("/run/module-btf-hidden",F_OK)) {
        assert(strstr(response,"\"coverage.udp_reporting\",0,"));
        puts("UDP_REPORTING_DEGRADED_PASS");
    }
}
int main(int argc,char **argv) {
    assert(argc==2 || argc==4);
    char line[2048]={};
    FILE *boot=fopen("/proc/cmdline","r");
    if(!boot || !fgets(line,sizeof(line),boot) || !strstr(line," hearth_vm_fixture ") || fclose(boot)) return 1;
    if(argc==4) {
        struct stat st;
        unsigned int id;
        assert(!getuid() && sscanf(argv[1],"%u",&id)==1 && id>=33 && id<=37);
        assert(!stat(argv[2],&st) && S_ISDIR(st.st_mode));
        char request[128];
        snprintf(request,sizeof(request),"zone-ready %u %llu",id,(unsigned long long)st.st_ino);
        const char *result=admin(request);
        if(!strcmp(argv[3],"yes")) assert(!strcmp(result,"ready"));
        else assert(!strcmp(argv[3],"no") && !strncmp(result,"refused ",8));
        return 0;
    }
    if(!strcmp(argv[1],"identity")) {
        assert(matches_daemon(101,7001,101,7001));
        assert(!matches_daemon(101,7001,101,7002));
        assert(!matches_daemon(101,7001,102,7001));
        assert(!matches_daemon(101,0,101,0));
        puts("DAEMON_START_IDENTITY_PASS");
        return 0;
    }
    if(!strncmp(argv[1],"refuse",6)) {
        char request[64];
        unsigned int id;
        assert(sscanf(argv[1]+6,"%u",&id)==1 && id>=33 && id<=37);
        snprintf(request,sizeof(request),"release %u",id);
        assert(!strncmp(admin(request),"refused ",8));
        return 0;
    }
    if(!strcmp(argv[1],"restore")) {
        assert(!strcmp(admin("release 35"),"released"));
        assert(!strcmp(admin("release 36"),"released"));
        return 0;
    }
    assert(getuid()==1000);
    if(!strcmp(argv[1],"resident")) survivor("/run/zone-results/one");
    else if(!strcmp(argv[1],"second")) survivor("/run/zone-results/two");
    else if(!strcmp(argv[1],"healthy")) {alarm(8);question();}
    else if(!strcmp(argv[1],"paused")) status(1);
    else if(!strcmp(argv[1],"ready")) status(0);
    else return 1;
}
