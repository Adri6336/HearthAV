// SPDX-License-Identifier: GPL-2.0-only
// Guest-only synthetic desktop and configuration checks.
#define _GNU_SOURCE
#include <assert.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <sched.h>
#include <linux/bpf.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#include "../include/udp_depth.h"

// The ordinary guest reserves 980. The packaged installer uses the
// distribution's sysusers allocator. Authenticate the exact guest account.
static uid_t daemon_uid(void) {
    FILE *file = fopen("/etc/passwd", "re");
    assert(file);
    uid_t uid = 0;
    struct passwd *entry;
    while ((entry = fgetpwent(file))) {
        if (!strcmp(entry->pw_name, "hearthd")) {
            assert(!uid && entry->pw_uid > 0 && entry->pw_uid < 1000);
            uid = entry->pw_uid;
        }
    }
    assert(!ferror(file) && !fclose(file) && uid);
    return uid;
}

static int channel(const char *role) {
    struct sockaddr_un address = {.sun_family = AF_UNIX};
    int n = snprintf(address.sun_path,sizeof(address.sun_path),"/run/hearthd/uid-1000/%s",role);
    assert(n>0 && (size_t)n<sizeof(address.sun_path));
    int fd = socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0);
    assert(fd>=0);
    int rc = connect(fd,(struct sockaddr *)&address,sizeof(address));
    if (getuid()==1001) {
        assert(rc<0 && errno==EACCES);
        close(fd);
        return -1;
    }
    assert(getuid()==1000 && rc==0);
    struct ucred peer;
    socklen_t len = sizeof(peer);
    assert(!getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&len) && peer.uid==daemon_uid());
    return fd;
}

static int snapshot(const char *mode) {
    int fd=channel("alerts");
    char reply[8192]={};
    assert(recv(fd,reply,sizeof(reply)-1,0)>0);
    close(fd);
    assert(reply[0]=='[' && strstr(reply,mode) && strstr(reply,"\"off\""));
    if (!access("/etc/hearthd/firewall",F_OK))
        assert(strstr(reply,",false,false,true,["));
    else
        assert(strstr(reply,",false,false,false,["));
    // A structured journal.ssh_* ID is allowed. Paths and addresses are not.
    assert(!strchr(reply,'/') && !strchr(reply,'\\') && !strstr(reply,"203.0."));
    for (char *p=reply;(p=strstr(p,".ssh"));p+=4) {
        assert(p>=reply+8 && !memcmp(p-8,"\"journal",8));
        assert(strstr(p,".ssh_unattributed\"")==p || strstr(p,".ssh_session\"")==p);
    }
    return strstr(reply,"\"protect.rogue_bpf\",0,")!=NULL;
}

// Never attach or execute this no-op program. The load must be allowed for
// guest root, even in guarded mode. Closing the sole fd destroys the object.
static void root_audit(void) {
    assert(!getuid());
    const struct bpf_insn noop[]={
        {.code=BPF_ALU64|BPF_MOV|BPF_K, .dst_reg=BPF_REG_0, .imm=0},
        {.code=BPF_JMP|BPF_EXIT}
    };
    union bpf_attr request={
        .prog_type=BPF_PROG_TYPE_RAW_TRACEPOINT, .insn_cnt=2,
        .insns=(uintptr_t)noop, .license=(uintptr_t)"GPL"
    };
    int fd=syscall(SYS_bpf,BPF_PROG_LOAD,&request,sizeof(request));
    assert(fd>=0 && !close(fd));
    puts("ROOT_LOAD_UNBLOCKED");
}

// Guest root or a test UID with DAC_OVERRIDE can normally open the inert
// fixture. Assert that only the non-root process is restricted while armed.
static void disk_check(int denied) {
    const char *file="/etc/hearthd/guard-fixture";
    const char *alias="/guard-alias";
    assert(getuid()==1000 || (!getuid() && !denied));
    int readfd=open(file,O_RDONLY|O_CLOEXEC);
    assert(readfd>=0);
    close(readfd);
    const char *names[]={file,alias};
    for (int i=0;i<2;i++) {
        int fd=open(names[i],O_WRONLY|O_CLOEXEC);
        if(denied) assert(fd<0 && errno==EPERM);
        else {assert(fd>=0);close(fd);}
    }
    if(denied) {
        assert(truncate(file,0)<0 && errno==EPERM);
        assert(rename(file,"/etc/hearthd/new-fixture")<0 && errno==EPERM);
        assert(unlink(file)<0 && errno==EPERM);
        assert(open("/etc/hearthd/extra-fixture",O_WRONLY|O_CREAT|O_EXCL,0600)<0 && errno==EPERM);
        assert(symlink("guard-fixture","/etc/hearthd/fake-fixture")<0 && errno==EPERM);
        puts("DISK_GUARD_DENIAL_PASS");
    } else {
        puts(getuid() ? "DISK_RELEASE_PASS" : "ROOT_RECOVERY_PASS");
    }
}
// A synthetic upstream in a machine without a network adapter. Each answer
// maps a different address assigned to the guest loopback, never an external
// peer. The target socket uses payload-free UDP connect only.
#define ANSWERS 16
static void upstream(void) {
    int fd=socket(AF_INET,SOCK_DGRAM|SOCK_CLOEXEC,0);
    assert(fd>=0 && getuid()==0);
    struct sockaddr_in local={.sin_family=AF_INET,.sin_port=htons(53)};
    assert(inet_pton(AF_INET,"127.0.0.53",&local.sin_addr)==1);
    assert(!bind(fd,(struct sockaddr *)&local,sizeof(local)));
    assert(!mkdir("/run/upstream",0700));
    for(int i=1;i<=ANSWERS;i++) {
        unsigned char packet[512]={};
        struct sockaddr_in peer={};
        socklen_t len=sizeof(peer);
        ssize_t n=recvfrom(fd,packet,480,0,(struct sockaddr *)&peer,&len);
        assert(n>12 && len==sizeof(peer) && ntohl(peer.sin_addr.s_addr)==0x7f000001);
        unsigned char answer[]={0xc0,12,0,1,0,1,0,0,0,5,0,4,192,31,196,i};
        packet[2]=0x81;
        packet[3]=0x80;
        packet[7]=1;
        memcpy(packet+n,answer,sizeof(answer));
        n+=sizeof(answer);
        assert(sendto(fd,packet,n,0,(struct sockaddr *)&peer,len)==n);
    }
    close(fd);
}
static void unix_resolver(void) {
    assert(getuid()==1000);
    int resolve=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0);
    struct sockaddr_un path={.sun_family=AF_UNIX,.sun_path="/run/systemd/resolve/io.systemd.Resolve"};
    assert(resolve>=0 && connect(resolve,(struct sockaddr *)&path,sizeof(path))<0 && errno==EPERM);
    close(resolve);
    puts("UNIX_RESOLVER_DENIED");
}
static void agent(void) {
    unix_resolver();
    int fd=socket(AF_INET,SOCK_DGRAM|SOCK_CLOEXEC,0);
    assert(fd>=0);
    // A disallowed DNS question must go to the dedicated loopback stub and
    // get a refusal. The guest has no network card.
    struct sockaddr_in dst={.sin_family=AF_INET,.sin_port=htons(53)};
    assert(inet_pton(AF_INET,"203.0.113.200",&dst.sin_addr)==1);
    unsigned char q[]={0,1,1,0,0,1,0,0,0,0,0,0,4,'t','e','s','t',7,'i','n','v','a','l','i','d',0,0,1,0,1};
    assert(sendto(fd,q,sizeof(q),0,(struct sockaddr *)&dst,sizeof(dst))==sizeof(q));
    unsigned char answer[32]={};
    assert(recv(fd,answer,sizeof(answer),0)==12 && (answer[3]&15)==5);
    puts("STUB_REFUSED");
    // Both UDP source restoration and the connected TCP peer must report
    // the caller's resolver, even though this VM has no route to it.
    struct sockaddr_in6 ns6={.sin6_family=AF_INET6,.sin6_port=htons(53)}, source={};
    assert(inet_pton(AF_INET6,"2001:db8::53",&ns6.sin6_addr)==1);
    int spec=socket(AF_INET6,SOCK_DGRAM|SOCK_CLOEXEC,0);
    assert(spec>=0);
    socklen_t n=sizeof(source);
    assert(sendto(spec,q,sizeof(q),0,(struct sockaddr *)&ns6,sizeof(ns6))==sizeof(q));
    assert(recvfrom(spec,answer,sizeof(answer),0,(struct sockaddr *)&source,&n)==12);
    assert((answer[3]&15)==5 && source.sin6_port==htons(53));
    assert(!memcmp(&source.sin6_addr,&ns6.sin6_addr,16));
    ns6.sin6_addr.s6_addr[15]++;
    assert(sendto(spec,q,sizeof(q),0,(struct sockaddr *)&ns6,sizeof(ns6))<0 && errno==EPERM);
    close(spec);
    spec=socket(AF_INET6,SOCK_STREAM|SOCK_CLOEXEC,0);
    assert(spec>=0 && !connect(spec,(struct sockaddr *)&ns6,sizeof(ns6)));
    n=sizeof(source);
    assert(!getpeername(spec,(struct sockaddr *)&source,&n));
    assert(source.sin6_port==htons(53) && !memcmp(&source.sin6_addr,&ns6.sin6_addr,16));
    unsigned char framed[2+sizeof(q)]={0,sizeof(q)};
    memcpy(framed+2,q,sizeof(q));
    assert(send(spec,framed,sizeof(framed),0)==sizeof(framed));
    assert(recv(spec,answer,14,MSG_WAITALL)==14 && answer[1]==12 && (answer[5]&15)==5);
    close(spec);
    puts("DNS6_UDP_TCP_PASS");
    unsigned char allowed[]={0,1,1,0,0,1,0,0,0,0,0,0,7,'a','l','l','o','w','e','d',7,'e','x','a','m','p','l','e',0,0,1,0,1};
    for(int i=1;i<=ANSWERS;i++){
        struct sockaddr_in peer={.sin_family=AF_INET,.sin_port=htons(443)};
        peer.sin_addr.s_addr=htonl(0xc01fc400u+i);
        int client=socket(AF_INET,SOCK_DGRAM|SOCK_CLOEXEC,0);
        assert(client>=0);
        assert(connect(client,(struct sockaddr *)&peer,sizeof(peer))<0 && errno==EPERM);
        assert(sendto(fd,allowed,sizeof(allowed),0,(struct sockaddr *)&dst,sizeof(dst))==sizeof(allowed));
        unsigned char reply[sizeof(allowed)+16]={};
        assert(recv(fd,reply,sizeof(reply),0)==sizeof(reply) && reply[7]==1 && reply[sizeof(reply)-1]==i);
        assert(!connect(client,(struct sockaddr *)&peer,sizeof(peer)));
        close(client);
    }
    puts("SYNCHRONOUS_GRANTS_PASS");
    // A separate session inside the same private guest scope updates a
    // heartbeat. The supervising shell checks that it stops during freeze.
    int ready[2];
    assert(!pipe(ready));
    pid_t child=fork();
    assert(child>=0);
    if (!child) {
        close(fd);
        close(ready[0]);
        assert(setsid()==getpid());
        FILE *heart=fopen("/run/fixture-heartbeat","wx");
        assert(heart);
        for (int tick=0;tick<500;tick++) {
            assert(fputc('.',heart)!=EOF && !fflush(heart));
            if (!tick) assert(write(ready[1],"1",1)==1);
            if (!access("/run/released",F_OK)) {
                assert(fputc('R',heart)!=EOF && !fclose(heart));
                _exit(0);
            }
            usleep(20000);
        }
        _exit(1);
    }
    close(ready[1]);
    char value=0;
    assert(read(ready[0],&value,1)==1 && value=='1');
    close(ready[0]);
    // Payload-free datagram connect to the Tier 0 fixture address.
    dst.sin_port=htons(443);
    assert(inet_pton(AF_INET,"169.254.169.254",&dst.sin_addr)==1);
    assert(connect(fd,(struct sockaddr *)&dst,sizeof(dst))<0 && errno==EPERM);
    close(fd);
    for (int n=0;n<150;n++){
        if (!access("/run/released",F_OK)) {
            int status;
            assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
            puts("SCOPE_SESSION_RELEASE_PASS");
            return;
        }
        usleep(50000);
    }
    assert(0 && "no release");
}
enum { ADMIN_REPLY = 2049 };
static const char *admin(const char *command) {
    assert(!getuid());
    int fd=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0);
    struct sockaddr_un addr={.sun_family=AF_UNIX,.sun_path="/run/hearthd/control"};
    assert(fd>=0 && !connect(fd,(struct sockaddr *)&addr,sizeof(addr)));
    size_t n=strlen(command);
    assert(send(fd,command,n,MSG_NOSIGNAL)==(ssize_t)n);
    static char reply[ADMIN_REPLY];
    memset(reply,0,sizeof(reply));
    ssize_t received=recv(fd,reply,sizeof(reply)-1,MSG_TRUNC);
    assert(received>0 && (size_t)received<sizeof(reply));
    close(fd);
    if (!strncmp(reply,"refused ",8)) fprintf(stderr,"%s\n",reply);
    return reply;
}
// The guest veth pair terminates inside the VM. No host interface or outside
// peer is involved. UDP connect exercises the BPF hooks without sending a
// packet. A separate port-specific rule applies at nftables OUTPUT only.
static void datapath(int blocked) {
    assert(!getuid());
    struct sockaddr_in target={.sin_family=AF_INET,.sin_port=htons(8080)};
    assert(inet_pton(AF_INET,"203.0.113.42",&target.sin_addr)==1);
    int fd=socket(AF_INET,SOCK_DGRAM|SOCK_CLOEXEC,0);
    assert(fd>=0);
    int rc=connect(fd,(struct sockaddr *)&target,sizeof(target));
    assert(blocked ? (rc<0 && errno==EPERM) : rc==0);
    close(fd);
    assert(inet_pton(AF_INET,"198.51.100.2",&target.sin_addr)==1);
    fd=socket(AF_INET,SOCK_DGRAM|SOCK_CLOEXEC,0);
    assert(fd>=0 && !connect(fd,(struct sockaddr *)&target,sizeof(target)));
    rc=send(fd,"",0,MSG_NOSIGNAL);
    assert(blocked ? (rc<0 && errno==EPERM) : rc==0);
    close(fd);
}
static void revision(const char *change,const char *action,const char *expected,int blocked) {
    const char *reply=admin(change);
    assert(!strncmp(reply,"pending ",8) && strlen(reply)==72);
    char command[100]={};
    int n=snprintf(command,sizeof(command),"%s %s",action,reply+8);
    assert(n>0 && (size_t)n<sizeof(command));
    datapath(blocked);
    assert(!strcmp(admin(command),expected));
    assert(!strcmp(admin(command),"refused revision expired")); // replay
}
static void connect_service(int port, int denied) {
    struct sockaddr_in target={.sin_family=AF_INET,.sin_port=htons(port)};
    assert(inet_pton(AF_INET,"203.0.113.42",&target.sin_addr)==1);
    int fd=socket(AF_INET,SOCK_DGRAM|SOCK_CLOEXEC,0);
    assert(fd>=0);
    int rc=connect(fd,(struct sockaddr *)&target,sizeof(target));
    assert(denied ? (rc<0 && errno==EPERM) : rc==0);
    close(fd);
    if(denied) {
        // An unmatched TCP connection should fail before the handshake.
        fd=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
        assert(fd>=0);
        assert(connect(fd,(struct sockaddr *)&target,sizeof(target))<0 && errno==EPERM);
        close(fd);
    }
}
// Sample a payload-free UDP connect across the crash and replacement.
// nftables OUTPUT cannot satisfy this assertion since no packet is sent.
static void continuity(void) {
    assert(!getuid());
    alarm(330);
    unsigned samples=0;
    while(access("/run/end-handover",F_OK)) {
        struct sockaddr_in dst={.sin_family=AF_INET,.sin_port=htons(8080)};
        assert(inet_pton(AF_INET,"203.0.113.42",&dst.sin_addr)==1);
        int fd=socket(AF_INET,SOCK_DGRAM|SOCK_CLOEXEC,0);
        assert(fd>=0 && connect(fd,(struct sockaddr *)&dst,sizeof(dst))<0 && errno==EPERM);
        close(fd);
        if(!samples++) assert(!mkdir("/run/monitor-ready",0700));
        usleep(20000);
    }
    assert(samples>10);
    printf("CONTINUOUS_DENIAL_SAMPLES=%u\n",samples);
}
static void no_links(void) {
    assert(!getuid());
    // Admin stop must drop the BPF-only denial. The separate firewall
    // retains the confirmed output rule for this local veth destination.
    connect_service(8080,0);
    struct sockaddr_in dst={.sin_family=AF_INET,.sin_port=htons(8080)};
    assert(inet_pton(AF_INET,"198.51.100.2",&dst.sin_addr)==1);
    int fd=socket(AF_INET,SOCK_DGRAM|SOCK_CLOEXEC,0);
    assert(fd>=0 && !connect(fd,(struct sockaddr *)&dst,sizeof(dst)));
    assert(send(fd,"",0,MSG_NOSIGNAL)<0 && errno==EPERM);
    close(fd);
    puts("KERNEL_RELEASED_NFTABLES_RETAINED");
}
// Check the redacted desktop packet, rather than an internal BPF counter.
static void reported(int preview, int expected) {
    char denied[64];
    int n=snprintf(denied,sizeof(denied),"\"fw.uncategorized\",%ld,",(long)getpid());
    assert(n>0 && (size_t)n<sizeof(denied));
    for(int i=0;i<50;i++) {
        usleep(expected ? 30000 : 250000);
        int fd=channel("alerts");
        char reply[4097]={};
        assert(recv(fd,reply,sizeof(reply)-1,0)>0);
        close(fd);
        if(strstr(reply,"\"cgroup\"")) {
            assert(!preview);
            return; // no desktop network stream in reduced mode
        }
        assert(strstr(reply,"\"lsm\"") && !strstr(reply,"203.0."));
        if(preview) {
            const char *count=strstr(reply,"]],");
            if(!count) count=strstr(reply,"[],");
            unsigned long long value=0;
            assert(count && sscanf(count+3,"%llu",&value)==1);
            if(!expected) assert(!value);
            if(!!value==expected) return;
        } else if(strstr(reply,denied)) return;
    }
    assert(0 && "missing policy report");
}
// One process and a unique destination port per case. Require exactly one
// visible app report, an exact Preview increment, and the syscall result.
static void udp_report(int preview, unsigned expected) {
    char event[80];
    int n=snprintf(event,sizeof(event),"\"fw.%s\",%ld,",preview?"shadow":"uncategorized",(long)getpid());
    assert(n>0 && (size_t)n<sizeof(event));
    int seen=0;
    for(int i=0;i<50;i++) {
        usleep(seen ? 120000 : 30000);
        int fd=channel("alerts");
        char reply[4097]={};
        assert(recv(fd,reply,sizeof(reply)-1,0)>0);
        close(fd);
        if(strstr(reply,"\"cgroup\"")) { assert(!preview); return; }
        assert(strstr(reply,"\"lsm\"") && !strstr(reply,"203.0.") && !strstr(reply,"2001:db8"));
        const char *row=strstr(reply,event);
        if(preview) {
            const char *count=strstr(reply,"]],");
            if(!count) count=strstr(reply,"[],");
            unsigned value=0;
            assert(count && sscanf(count+3,"%u",&value)==1 && value<=expected);
            if(value<expected) {
                if(i==49) fprintf(stderr,"missing preview %u: %s\n",expected,reply);
                continue;
            }
        } else {
            if(!row) {
                if(i==49) fprintf(stderr,"missing %s: %s\n",event,reply);
                continue;
            }
            assert(!strstr(row+1,event));
        }
        if(seen) return;
        seen=1;
    }
    assert(0 && "missing UDP report");
}
static struct sockaddr_storage address(int family,const char *ip,int port) {
    struct sockaddr_storage addr={.ss_family=family};
    if(family==AF_INET) {
        struct sockaddr_in *v4=(void *)&addr;
        v4->sin_port=htons(port);
        if(ip) assert(inet_pton(family,ip,&v4->sin_addr)==1);
    } else {
        struct sockaddr_in6 *v6=(void *)&addr;
        v6->sin6_port=htons(port);
        if(ip) assert(inet_pton(family,ip,&v6->sin6_addr)==1);
    }
    return addr;
}
static void udp_trial(int family,int mode,int preview,unsigned expected) {
    int fd=socket(family,SOCK_DGRAM|SOCK_CLOEXEC,0);
    assert(fd>=0);
    int v6=family==AF_INET6;
    socklen_t len=v6?sizeof(struct sockaddr_in6):sizeof(struct sockaddr_in);
    int port=8500+mode;
    struct sockaddr_storage target=address(family,v6?"2001:db8:7::2":"203.0.113.42",port);
    if(mode==1 || mode==3) {
        struct sockaddr_storage local=address(family,NULL,mode==3?16812:0);
        assert(!bind(fd,(struct sockaddr *)&local,len));
    } else if(mode==2) {
        struct sockaddr_storage local=address(family,v6?"::1":"127.0.0.1",port);
        assert(!sendto(fd,"",0,0,(struct sockaddr *)&local,len));
    }
    int rc;
    if(mode==4) {
        rc=connect(fd,(struct sockaddr *)&target,len);
        if(!rc) assert(!send(fd,"",0,MSG_NOSIGNAL));
    } else rc=sendto(fd,"",0,0,(struct sockaddr *)&target,len);
    assert(preview ? rc==0 : rc<0 && errno==EPERM);
    close(fd);
    udp_report(preview,expected);
}
// The same socket replies to an inbound datagram, then contacts a different
// port. Only the latter is a new outbound connection. Use a separate flow
// for the fixed DHCP source/destination exemption. All addresses are on the
// VM's veth pair. No host or Internet interface is involved.
static int udp_listener(int family, int port) {
    int s=socket(family,SOCK_DGRAM|SOCK_CLOEXEC,0);
    struct sockaddr_storage local=address(family,NULL,port);
    assert(s>=0 && !bind(s,(struct sockaddr *)&local,
                         family==AF_INET6?sizeof(struct sockaddr_in6):sizeof(struct sockaddr_in)));
    return s;
}
static unsigned long long metric(const char *snapshot,const char *key);
// Exercise the exact depth logic even on a guest where no packet happens
// to interrupt another. Neither missing entries nor overflow can authorize
// a report. An inner return leaves the outer decision pending.
static void udp_pairing(void) {
    unsigned depth=0;
    assert(!udp_outer_return(&depth));
    for(unsigned nested=1;nested<=UDP_MAX_DEPTH;nested++) {
        for(unsigned i=0;i<nested;i++) {
            depth=udp_enter(depth);
            assert(depth==i+1);
        }
        for(unsigned i=1;i<nested;i++) assert(!udp_outer_return(&depth));
        assert(udp_outer_return(&depth) && !depth);
        assert(!udp_outer_return(&depth));
    }
    depth=udp_enter(UDP_MAX_DEPTH);
    assert(!depth && !udp_outer_return(&depth));
    puts("UDP_PAIRING_PASS");
}
// Exercise many distinct flows per lineage, alternating address families.
// The reply/DHCP checks and per-process polls remain required.
static void udp_load(int preview,unsigned before_count) {
    enum { ACTORS=8, FLOWS=64 };
    char before[ADMIN_REPLY];
    strcpy(before,admin("delivery"));
    pid_t workers[ACTORS];
    for(int i=0;i<ACTORS;i++) {
        pid_t child=workers[i]=fork();
        assert(child>=0);
        if(!child) {
            assert(!setgroups(0,NULL) && !setgid(1000) && !setuid(1000));
            int family=(i%2)?AF_INET6:AF_INET;
            const char *peer=(i%2)?"2001:db8:7::2":"198.51.100.2";
            socklen_t len=(i%2)?sizeof(struct sockaddr_in6):sizeof(struct sockaddr_in);
            int fd=udp_listener(family,16100+i);
            for(int j=0;j<FLOWS;j++) {
                struct sockaddr_storage dst=address(family,peer,17000+j);
                int rc=sendto(fd,"",0,0,(struct sockaddr *)&dst,len);
                assert(preview ? rc==0 : rc<0 && errno==EPERM);
            }
            close(fd);
            _exit(0);
        }
    }
    for(int i=0;i<ACTORS;i++) {
        int status=0;
        assert(waitpid(workers[i],&status,0)==workers[i] && WIFEXITED(status) && !WEXITSTATUS(status));
    }
    const char *after=admin("delivery");
#define DELTA(key) (metric(after,"\"" key "\":")-metric(before,"\"" key "\":"))
    const unsigned attempts=ACTORS*FLOWS;
    for(int n=0;n<50;n++) {
        if((preview ? DELTA("preview_received") : DELTA("received"))>=attempts) break;
        usleep(30000);
        after=admin("delivery");
    }
    fprintf(stderr,"UDP load baseline: %s\nUDP load output: %s\n",before,after);
    assert(DELTA("udp_candidates")==attempts && DELTA("udp_matched")==attempts);
    assert(DELTA("udp_output")==attempts && DELTA("udp_returned")==attempts);
    assert(!DELTA("udp_store_fail") && !DELTA("udp_overflow") && !DELTA("udp_lost"));
    assert(!DELTA("all_ring_drops") && !DELTA("udp_expired") && !DELTA("udp_changed"));
    if(preview) {
        assert(DELTA("preview_packet")==attempts && DELTA("preview_queued")==attempts);
        assert(DELTA("preview_received")==attempts && DELTA("preview_grouped")==attempts-ACTORS);
        pid_t poller=fork();
        assert(poller>=0);
        if(!poller) {
            assert(!setgroups(0,NULL) && !setgid(1000) && !setuid(1000));
            udp_report(1,before_count+ACTORS);
            _exit(0);
        }
        int status=0;
        assert(waitpid(poller,&status,0)==poller && WIFEXITED(status) && !WEXITSTATUS(status));
    } else {
        assert(DELTA("packet_denied")==attempts && DELTA("queued")==attempts);
        assert(DELTA("received")==attempts && DELTA("grouped")==attempts-ACTORS);
    }
#undef DELTA
}
static void udp_reply(int family,int preview,unsigned before,int round) {
    alarm(12);
    int v6=family==AF_INET6;
    const char *host=v6?"2001:db8:7::1":"198.51.100.1";
    const char *peer=v6?"2001:db8:7::2":"198.51.100.2";
    socklen_t len=v6?sizeof(struct sockaddr_in6):sizeof(struct sockaddr_in);
    int service=udp_listener(family,16003), dhcp=udp_listener(family,v6?546:68);
    pid_t client=fork();
    assert(client>=0);
    if(!client) {
        alarm(8);
        close(service);
        close(dhcp);
        int ns=open("/run/netns/server",O_RDONLY|O_CLOEXEC);
        assert(ns>=0 && !setns(ns,CLONE_NEWNET));
        close(ns);
        int s=udp_listener(family,16004);
        struct sockaddr_storage target=address(family,host,16003);
        char c=0;
        assert(sendto(s,"q",1,0,(struct sockaddr *)&target,len)==1);
        assert(recv(s,&c,1,0)==1 && c=='r');
        _exit(0);
    }
    // Only this enrolled unprivileged process is observed.
    assert(!setgroups(0,NULL) && !setgid(1000) && !setuid(1000));
    char c=0;
    struct sockaddr_storage origin={};
    socklen_t used=sizeof(origin);
    assert(recvfrom(service,&c,1,0,(struct sockaddr *)&origin,&used)==1 && c=='q');
    assert(sendto(service,"r",1,0,(struct sockaddr *)&origin,used)==1);
    int status=0;
    assert(waitpid(client,&status,0)==client && WIFEXITED(status) && !WEXITSTATUS(status));
    struct sockaddr_storage request=address(family,peer,v6?547:67);
    assert(!sendto(dhcp,"",0,0,(struct sockaddr *)&request,len));
    close(dhcp);
    // Let both decisions reach the desktop before testing the new peer.
    usleep(200000);
    int fd=channel("alerts");
    char reply[4097]={}, event[80]={};
    assert(recv(fd,reply,sizeof(reply)-1,0)>0);
    close(fd);
    snprintf(event,sizeof(event),"\"fw.uncategorized\",%ld,",(long)getpid());
    assert(!strstr(reply,event));
    if(preview) {
        const char *count=strstr(reply,"]],");
        if(!count) count=strstr(reply,"[],");
        unsigned value=0;
        assert(count && sscanf(count+3,"%u",&value)==1 && value==before);
    }
    struct sockaddr_storage other=address(family,peer,16005+round);
    int rc=sendto(service,"",0,0,(struct sockaddr *)&other,len);
    assert(preview ? rc==0 : rc<0 && errno==EPERM);
    close(service);
    udp_report(preview,before+1);
}

static void udp_replies(void) {
    alarm(75);
    int load=!access("/udp-load",F_OK);
    if(load) udp_pairing();
    const char *profiles[]={"shadow","strict","lockdown"};
    for(unsigned i=0;i<3;i++) {
        char change[1024], rollback[100];
        int n=snprintf(change,sizeof(change),"apply\nprofile='%s'\n"
            "[[rules]]\naction='allow'\ndirection='out'\nprotocol='udp'\nport=53\n"
            "[[rules]]\naction='allow'\ndirection='out'\nprotocol='tcp'\nport=53\n"
            "[[rules]]\naction='allow'\ndirection='in'\nprotocol='udp'\nport=16003\n"
            "[[rules]]\naction='allow'\ndirection='out'\nprotocol='udp'\nport=16003",profiles[i]);
        assert(n>0 && (size_t)n<sizeof(change));
        const char *reply=admin(change);
        assert(!strncmp(reply,"pending ",8) && strlen(reply)==72);
        n=snprintf(rollback,sizeof(rollback),"rollback %s",reply+8);
        assert(n>0 && (size_t)n<sizeof(rollback));
        // Ordinary opens occupy the normal ring while the two original
        // per-socket checks and fresh destinations exercise the other lane.
        pid_t reader=0;
        if(load) {
            reader=fork();
            assert(reader>=0);
            if(!reader) {
                assert(!setgroups(0,NULL) && !setgid(1000) && !setuid(1000));
                for(int n=0;n<8192;n++) {
                    int fd=open("/home/alex/Downloads/udp-load",O_RDONLY|O_CLOEXEC);
                    assert(fd>=0 && !close(fd));
                }
                _exit(0);
            }
        }
        unsigned checks=load?8:2;
        for(unsigned trial=0;trial<checks;trial++) {
            unsigned stack=trial%2;
            pid_t child=fork();
            assert(child>=0);
            if(!child) {
                udp_reply(stack?AF_INET6:AF_INET,i==0,trial,trial/2);
                _exit(0);
            }
            int status=0;
            assert(waitpid(child,&status,0)==child);
            if(!WIFEXITED(status) || WEXITSTATUS(status)) {
                fprintf(stderr,"UDP %s v%d reply failure, stage counts: %s\n",
                        profiles[i],stack?6:4,admin("delivery"));
                assert(0 && "UDP reply trial failed");
            }
        }
        if(load) {
            int status=0;
            assert(waitpid(reader,&status,0)==reader && WIFEXITED(status) && !WEXITSTATUS(status));
            udp_load(i==0,checks);
        }
        assert(!strcmp(admin(rollback),"restored"));
        printf("UDP_%s_DUAL_REPLY_DHCP_NEW_PEER_PASS\n",profiles[i]);
    }
    if(load) puts("UDP_LOAD_PASS");
}

// The fixture is the only source of Strict/Lockdown attempts. Two refused
// connects by one actor yield one visible row and one cooldown suppression.
static unsigned long long metric(const char *snapshot,const char *key) {
    const char *field=strstr(snapshot,key);
    unsigned long long count;
    assert(field && sscanf(field+strlen(key),"%llu",&count)==1);
    return count;
}
static void delivery_check(const char *before,int stacks,int preview) {
    const char *after=admin("delivery");
    fprintf(stderr,"%s delivery: %s\n",preview?"preview":"strict",after);
#define DELTA(key) (metric(after,"\"" key "\":")-metric(before,"\"" key "\":"))
    assert(DELTA("udp_output")==3ULL*stacks && DELTA("udp_returned")==3ULL*stacks);
    assert(!DELTA("udp_store_fail") && !DELTA("udp_overflow") && !DELTA("udp_lost"));
    if(preview) {
        unsigned long long attempts=1+5*stacks;
        assert(DELTA("preview_socket")==attempts-3*stacks && DELTA("preview_packet")==3ULL*stacks);
        assert(DELTA("preview_queued")==attempts && DELTA("preview_received")==attempts);
        assert(!DELTA("preview_grouped") && !DELTA("preview_invalid"));
        puts("PREVIEW_DELIVERY_ACCOUNTING_PASS");
        return;
    }
    unsigned long long attempts=2+5*stacks;
    assert(DELTA("socket_denied")==attempts-3*stacks && DELTA("packet_denied")==3ULL*stacks);
    assert(DELTA("queued")==attempts && DELTA("received")==attempts);
    assert(DELTA("grouped")==1 && DELTA("published")==attempts-1);
    assert(DELTA("sent")==attempts-1 && !DELTA("evicted_unsent") && !DELTA("invalid"));
#undef DELTA
    puts("STRICT_DELIVERY_ACCOUNTING_PASS");
}
static void profile_trial(const char *profile) {
    char change[1024],rollback[100];
    int preview=!strcmp(profile,"shadow");
    int n=snprintf(change,sizeof(change),"apply\nprofile='%s'\n"
        "[[rules]]\naction='allow'\ndirection='out'\nprotocol='udp'\nport=53\n"
        "[[rules]]\naction='allow'\ndirection='out'\nprotocol='tcp'\nport=53\n"
        "[[rules]]\naction='allow'\ndirection='out'\nprotocol='udp'\nport=443\n"
        "[[rules]]\naction='deny'\ndirection='out'\nprotocol='udp'\nport=443\ncidr='203.0.113.42'",profile);
    assert(n>0 && (size_t)n<sizeof(change));
    const char *reply=admin(change);
    if(preview && !strcmp(reply,"refused preview requires LSM monitoring")) {
        FILE *mode=fopen("/etc/hearthd/kernel","r");
        char name[32];
        assert(mode && fgets(name,sizeof(name),mode) && !strcmp(name,"cgroup\n") && !fclose(mode));
        puts("REDUCED_PREVIEW_REFUSED_PASS");
        return;
    }
    assert(!strncmp(reply,"pending ",8) && strlen(reply)==72);
    n=snprintf(rollback,sizeof(rollback),"rollback %s",reply+8);
    assert(n>0 && (size_t)n<sizeof(rollback));
    char before[ADMIN_REPLY];
    strcpy(before,admin("delivery"));
    pid_t child=fork();
    assert(child>=0);
    if(!child) {
        assert(!setgroups(0,NULL) && !setgid(1000) && !setuid(1000));
        connect_service(443,0); // earlier allow beats the narrower deny
        if(preview) reported(1,0);
        connect_service(444,!preview);
        reported(preview,1);
        _exit(0);
    }
    int status=0;
    assert(waitpid(child,&status,0)==child && WIFEXITED(status) && WEXITSTATUS(status)==0);
    unsigned expected=1;
    int dual=!access("/run/udp6-fixture",F_OK);
    for(int stack=0;stack<=dual;stack++) {
        for(int mode=0;mode<5;mode++) {
            expected++;
            child=fork();
            assert(child>=0);
            if(!child) {
                assert(!setgroups(0,NULL) && !setgid(1000) && !setuid(1000));
                udp_trial(stack?AF_INET6:AF_INET,mode,preview,expected);
                _exit(0);
            }
            assert(waitpid(child,&status,0)==child);
            if(!WIFEXITED(status) || WEXITSTATUS(status)) {
                fprintf(stderr,"UDP failure, stage counts: %s\n",admin("delivery"));
                assert(0 && "UDP trial failed");
            }
        }
        printf("UDP_%s_V%d_FRESH_BOUND_AUTOMATIC_FIXED_CONNECTED_PASS\n",profile,stack?6:4);
    }
    if(strstr(before,"\"udp_observer\":1")) delivery_check(before,dual+1,preview);
    if(dual) {
        child=fork();
        assert(child>=0);
        if(!child) {
            execl("/bin/packet-counts","packet-counts",profile,NULL);
            _exit(1);
        }
        assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    }
    assert(!strcmp(admin(rollback),"restored"));
    datapath(1);
    printf("ORDERED_%s_PASS\n",profile);
}
static void policy(void) {
    alarm(100);
    const char *apply="apply\nprofile='balanced'\nc2=['203.0.113.42']\n"
        "[[rules]]\naction='deny'\ndirection='out'\nprotocol='udp'\nport=8080\ncidr='198.51.100.2'";
    datapath(0);
    revision(apply,"rollback","restored",1);
    datapath(0);
    revision(apply,"confirm","confirmed",1);
    datapath(1);
    assert(!strncmp(admin("apply\nprofile='balanced'\nc2=['0.0.0.0/0']"),"refused ",8));
    datapath(1);
    assert(!strncmp(admin("apply\nprofile='balanced'\ninbound=['::/0']"),"refused ",8));
    datapath(1);
    puts("INVALID_POLICY_PRESERVES_BOTH_PLANES_PASS");
    revision("profile public","rollback","restored",1);
    datapath(1);
    puts("PROFILE_KEEPS_CUSTOM_RULES_PASS");
    revision("apply\nprofile='balanced'","rollback","restored",0);
    datapath(1);
    profile_trial("shadow");
    profile_trial("strict");
    profile_trial("lockdown");
    puts("BPF_NFTABLES_APPLY_CONFIRM_ROLLBACK_PASS");
}
// Only the enrolled user may query the daemon. Inspect the same bounded
// packet the desktop receives, including the host-wide redaction boundary.
static void provider_alerts(int expired) {
    for (int n=0;n<50;n++) {
        int fd=channel("alerts");
        char data[4097]={};
        assert(recv(fd,data,sizeof(data)-1,0)>0);
        close(fd);
        assert(!strstr(data,"sshd") && !strstr(data,"fixture-private"));
        assert(!strstr(data,expired ? "learning_integrity" : "learning_expired"));
        if (strstr(data,expired ? "\"coverage.learning_expired\",0," : "\"coverage.learning_integrity\",0,")
            && strstr(data,"\"journal.auth_failed\",0,")
            && strstr(data,"\"journal.ssh_unattributed\",0,")
            && strstr(data,"\"coverage.journal_loss\",0,")) {
            puts(expired ? "EXPIRED_ARCHIVE_NOTICE" : "INTEGRITY_PAUSE_NOTICE");
            return;
        }
        usleep(100000);
    }
    assert(0 && "missing provider alert");
}
int main(int argc,char **argv) {
    alarm(10);
    assert(argc==2);
    char cmdline[2048]={};
    FILE *boot=fopen("/proc/cmdline","r");
    if (!boot || !fgets(cmdline,sizeof(cmdline),boot) ||
        !strstr(cmdline," hearth_vm_fixture ") || fclose(boot)) return 1;
    if (!strcmp(argv[1],"upstream")) {upstream();return 0;}
    if (!strcmp(argv[1],"root-audit")) {root_audit();return 0;}
    if (!strcmp(argv[1],"--guarded")) {disk_check(1);return 0;}
    if (!strcmp(argv[1],"--disk-open")) {disk_check(0);return 0;}
    if (!strcmp(argv[1],"--vault-exec")) {
        assert(getuid()==1000);
        const char *path="/home/alex/.local/state/hearthav/quarantine/sample/fixture";
        assert(!access(path,X_OK));
        execl(path,path,NULL);
        assert(errno==EPERM);
        puts("VAULT_EXEC_DENIED");
        return 0;
    }
    if (!strcmp(argv[1],"--dns-open") || !strcmp(argv[1],"--dns-closed")) {
        int closed=!strcmp(argv[1],"--dns-closed");
        for(int i=0;i<2;i++) {
            int s=socket(AF_INET,SOCK_DGRAM|SOCK_CLOEXEC,0);
            struct sockaddr_storage dst=address(AF_INET,i?"198.51.100.2":"127.0.0.1",53);
            assert(s>=0);
            int rc=sendto(s,"",0,0,(struct sockaddr *)&dst,sizeof(struct sockaddr_in));
            assert(i && closed ? rc<0 && errno==EPERM : rc==0);
            close(s);
        }
        return 0;
    }
    if (!strcmp(argv[1],"--read-marker")) {
        assert(getuid()==1002);
        char marker[8]={};
        int fd=open("/home/sam/.ssh/fixture",O_RDONLY|O_CLOEXEC);
        assert(fd>=0 && read(fd,marker,sizeof(marker))==7 && !strcmp(marker,"marker\n"));
        assert(!close(fd));
        return 0;
    }
    if (!strcmp(argv[1],"unix-resolver")) {unix_resolver();return 0;}
    if (!strcmp(argv[1],"agent")) {agent();return 0;}
    if (!strcmp(argv[1],"release")) {assert(!strcmp(admin("release 33"),"released"));return 0;}
    if (!strcmp(argv[1],"udp-replies")) {udp_replies();return 0;}
    if (!strcmp(argv[1],"policy")) {policy();return 0;}
    if (!strcmp(argv[1],"--monitor")) {continuity();return 0;}
    if (!strcmp(argv[1],"--retained")) {datapath(1);return 0;}
    if (!strcmp(argv[1],"--expired")) {provider_alerts(1);return 0;}
    if (!strcmp(argv[1],"--integrity")) {provider_alerts(0);return 0;}
    if (!strcmp(argv[1],"--released")) {no_links();return 0;}
    if (!strcmp(argv[1],"--safe")) {
        datapath(0);
        assert(!strncmp(admin("apply\nprofile='strict'"),"refused ",8));
        return 0;
    }
    if (!strcmp(argv[1],"--pending")) {
        assert(!strncmp(admin("apply\nprofile='balanced'"),"pending ",8));
        datapath(0);
        return 0;
    }
    if (getuid()==1001) {
        assert(channel("alerts")==-1);
        assert(channel("alerts-v2")==-1);
        puts("OTHER_UID_DENIED");
        return 0;
    }
    struct stat st;
    assert(lstat("/run/hearthd/uid-1000/home",&st)<0 && errno==ENOENT);
    int audit=snapshot(argv[1]);
    if (!strcmp(argv[1],"lsm")) {
        for(int i=0;i<50 && !audit;i++) {
            usleep(30000);
            audit=snapshot(argv[1]);
        }
        assert(audit);
        puts("ROOT_AUDIT_REDACTED_PASS");
    }
    puts("STATUS_AND_HOME_PASS");
    return 0;
}
