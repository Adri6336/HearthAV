// SPDX-License-Identifier: GPL-2.0-only
// Two processes in a disconnected guest, one listening on a private veth.
// No interface on the build host is used or configured by this test.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
int main(int argc,char **argv) {
    char cmd[2048]={};
    FILE *boot=fopen("/proc/cmdline","r");
    if (argc!=2 || !boot || !fgets(cmd,sizeof(cmd),boot) ||
        !strstr(cmd," hearth_vm_fixture ") || fclose(boot)) return 1;
    alarm(10);
    int s=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0);
    struct sockaddr_in sa={.sin_family=AF_INET,.sin_port=htons(4443)};
    assert(s>=0 && inet_pton(AF_INET,"198.51.100.2",&sa.sin_addr)==1);
    if(!strcmp(argv[1],"listen")) {
        // Stay available across a full 120-second service start plus
        // pre/post-restart assertions on a busy software-emulated guest.
        alarm(180);
        assert(!bind(s,(struct sockaddr*)&sa,sizeof(sa)) && !listen(s,8));
        assert(!access("/run",W_OK));
        FILE *f=fopen("/run/app-listener","wx");
        assert(f&&!fclose(f));
        for(;;) {
            int client=accept(s,NULL,NULL);
            assert(client>=0);
            close(client);
        }
    }
    assert(getuid()==1000);
    int rc=connect(s,(struct sockaddr*)&sa,sizeof(sa));
    if(!strcmp(argv[1],"allow")) {
        if(rc!=0) perror("approved connection");
        assert(rc==0);
    } else {
        assert(!strcmp(argv[1],"block"));
        assert(rc<0 && errno==EPERM);
    }
    close(s);
    return 0;
}
