// SPDX-License-Identifier: GPL-2.0-only
// Inert service job in a no-NIC guest. No external addresses are reachable.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#define CG "/sys/fs/cgroup/hearth.slice/hearth-agent.slice/hearth-online@1200.service"
#define RUN "/run/hearth-online-1200/"
#define CHECK(c) do { if (!(c)) {fprintf(report,"failed line %d errno %d\n",__LINE__,errno);fclose(report);return 2;} } while(0)

int main(void) {
    FILE *boot=fopen("/proc/cmdline","r");
    char line[2048]={};
    if(!boot || !fgets(line,sizeof(line),boot) || !strstr(line," hearth_vm_fixture ") ||
       fclose(boot) || getuid()!=1200 || geteuid()!=1200) return 1;
    FILE *report=fopen(RUN "report","wx");
    if(!report) return 2;
    // The very first attempted connect must see the zone already bound.
    int fd=socket(AF_INET,SOCK_DGRAM|SOCK_CLOEXEC,0);
    struct sockaddr_in remote={.sin_family=AF_INET,.sin_port=htons(443)};
    CHECK(fd>=0 && inet_pton(AF_INET,"203.0.113.42",&remote.sin_addr)==1);
    CHECK(connect(fd,(void *)&remote,sizeof(remote))<0 && errno==EPERM);
    close(fd);
    fd=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0);
    struct sockaddr_un local={.sun_family=AF_UNIX,.sun_path="/run/systemd/resolve/io.systemd.Resolve"};
    CHECK(fd>=0 && connect(fd,(void *)&local,sizeof(local))<0 && errno==EPERM);
    close(fd);
    CHECK(open(CG "/cgroup.procs",O_WRONLY)<0);
    CHECK(open("/sys/fs/cgroup/cgroup.procs",O_WRONLY)<0);
    CHECK(mkdir(CG "/nested",0700)<0);
    CHECK(open("/run/hearth-online-1200.admission",O_WRONLY)<0);
    CHECK(unlink("/run/hearth-online-1200.admission")<0);
    CHECK(open("/usr/local/lib/hearthav/jobs/1200",O_WRONLY)<0);
    int ready[2]; CHECK(!pipe(ready));
    pid_t child=fork();
    CHECK(child>=0);
    if(!child) {
        close(ready[0]);
        if(setsid()!=getpid() || write(ready[1],"1",1)!=1) _exit(4);
        close(ready[1]);
        for(;;) pause();
    }
    close(ready[1]);
    char ok=0;
    CHECK(read(ready[0],&ok,1)==1 && ok=='1');
    close(ready[0]);
    fprintf(report,"%d %d\n",getpid(),child);
    fclose(report);
    // A job can signal its own UID. The unit must still reap this process
    // and the setsid child on an unexpected loss of the main process.
    const pid_t parent=getppid();
    while (access("/run/request-monitor-stop",F_OK)<0) usleep(50000);
    if(parent>1 && getppid()==parent) (void)kill(parent,SIGKILL);
    for(;;) pause();
}
