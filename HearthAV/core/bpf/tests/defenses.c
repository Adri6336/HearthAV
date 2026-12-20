// SPDX-License-Identifier: GPL-2.0-only
// An inert test marker is appended to a copy of this executable in the VM.
// It runs only as the guest account. Both TCP endpoints are local to the
// fixture, with no QEMU networking backend or service outside the guest.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static void flow(void) {
    int listener = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    int one = 1;
    assert(listener >= 0 && !setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)));
    struct sockaddr_in addr = {.sin_family=AF_INET, .sin_port=htons(2375)};
    assert(inet_pton(AF_INET,"10.77.0.1",&addr.sin_addr)==1);
    assert(!bind(listener,(struct sockaddr *)&addr,sizeof(addr)));
    assert(!listen(listener,1));
    int client = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    assert(client >= 0 && !connect(client, (struct sockaddr *)&addr, sizeof(addr)));
    int server = accept4(listener,NULL,NULL,SOCK_CLOEXEC);
    assert(server >= 0);
    static const char message[] = "SSH-2.0-guest\r\n";
    char received[sizeof(message)] = {};
    for (int i=0; i<2; i++) {
        int writer = i ? server : client;
        int reader = i ? client : server;
        assert(send(writer, message, sizeof(message)-1, MSG_NOSIGNAL) == sizeof(message)-1);
        assert(recv(reader, received, sizeof(received)-1, MSG_WAITALL) == sizeof(message)-1);
        assert(!strcmp(received,message));
    }
    close(client);
    close(server);
    close(listener);
}

static void status(const char *token) {
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    struct sockaddr_un addr = {.sun_family=AF_UNIX,.sun_path="/run/hearthd/uid-1000/alerts-v3"};
    assert(fd>=0 && !connect(fd,(struct sockaddr *)&addr,sizeof(addr)));
    uint64_t cursor[2]={0,0};
    assert(send(fd,cursor,sizeof(cursor),MSG_NOSIGNAL)==sizeof(cursor));
    char buf[32769];
    ssize_t len=recv(fd,buf,sizeof(buf)-1,MSG_TRUNC);
    assert(len>0 && (size_t)len<sizeof(buf));
    buf[len]=0;
    assert(!strstr(buf,"/home/") && !strstr(buf,"10.77.0.1") && !strstr(buf,"SSH-2.0"));
    assert(strstr(buf,"\"gate\":{") && strstr(buf,"\"wall\":{") && strstr(buf,token));
    close(fd);
}

int main(int argc, char **argv) {
    alarm(10);
    assert(getuid()==1000 && geteuid()==1000 && argc>=2);
    char cmdline[4096] = {};
    int fd=open("/proc/cmdline",O_RDONLY|O_CLOEXEC);
    assert(fd>=0 && read(fd,cmdline,sizeof(cmdline)-1)>0 && strstr(cmdline,"hearth_vm_fixture"));
    close(fd);
    if (argc==2 && !strcmp(argv[1],"flow")) {
        flow();
    } else if (argc==3 && !strcmp(argv[1],"status")) {
        status(argv[2]);
    } else if (argc==3 && !strcmp(argv[1],"denied")) {
        // A script which runs successfully can itself exit zero. Count
        // only the errno returned directly by a failed execve in the child.
        pid_t child = fork();
        assert(child >= 0);
        if (!child) {
            execl(argv[2],argv[2],"unexpected",NULL);
            _exit(errno==EPERM || errno==EACCES ? 42 : 1);
        }
        int status;
        assert(waitpid(child,&status,0)==child);
        return WIFEXITED(status) && WEXITSTATUS(status)==42 ? 0 : 1;
    } else if (argc==2 && !strcmp(argv[1],"unexpected")) {
        // The kernel unexpectedly allowed an execution under test.
        return 1;
    } else {
        return 2;
    }
    return 0;
}
