// SPDX-License-Identifier: GPL-2.0-only
// Guest-only synthetic desktop and configuration checks.
#define _GNU_SOURCE
#include <assert.h>
#include <arpa/inet.h>
#include <errno.h>
#include <grp.h>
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
    assert(!getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&len) && peer.uid==980);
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
    assert(!strstr(reply,".ssh") && !strstr(reply,"/home") && !strstr(reply,"203.0."));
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
static const char *admin(const char *command) {
    assert(!getuid());
    int fd=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0);
    struct sockaddr_un addr={.sun_family=AF_UNIX,.sun_path="/run/hearthd/control"};
    assert(fd>=0 && !connect(fd,(struct sockaddr *)&addr,sizeof(addr)));
    size_t n=strlen(command);
    assert(send(fd,command,n,MSG_NOSIGNAL)==(ssize_t)n);
    static char reply[256];
    memset(reply,0,sizeof(reply));
    assert(recv(fd,reply,sizeof(reply)-1,0)>0);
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
    assert(!strcmp(admin(rollback),"restored"));
    datapath(1);
    printf("ORDERED_%s_PASS\n",profile);
}
static void policy(void) {
    alarm(45);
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
int main(int argc,char **argv) {
    alarm(10);
    assert(argc==2);
    char cmdline[2048]={};
    FILE *boot=fopen("/proc/cmdline","r");
    if (!boot || !fgets(cmdline,sizeof(cmdline),boot) ||
        !strstr(cmdline," hearth_vm_fixture ") || fclose(boot)) return 1;
    if (!strcmp(argv[1],"upstream")) {upstream();return 0;}
    if (!strcmp(argv[1],"root-audit")) {root_audit();return 0;}
    if (!strcmp(argv[1],"unix-resolver")) {unix_resolver();return 0;}
    if (!strcmp(argv[1],"agent")) {agent();return 0;}
    if (!strcmp(argv[1],"release")) {assert(!strcmp(admin("release 33"),"released"));return 0;}
    if (!strcmp(argv[1],"policy")) {policy();return 0;}
    if (getuid()==1001) {
        assert(channel("alerts")==-1);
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
