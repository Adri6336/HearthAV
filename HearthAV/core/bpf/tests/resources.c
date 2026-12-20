// SPDX-License-Identifier: GPL-2.0-only
// Guest-only measurements for the real daemon and packaged systemd unit.
#define main desktop_main
#include "desktop.c"
#undef main
#include <dirent.h>
#include <stdlib.h>
#include <time.h>

static long long monotonic_us(void) {
    struct timespec t;
    assert(!clock_gettime(CLOCK_MONOTONIC,&t));
    return t.tv_sec * 1000000LL + t.tv_nsec/1000;
}

static long long file_metric(const char *path, const char *key) {
    FILE *f=fopen(path,"r");
    assert(f);
    char line[512];
    long long value=-1;
    while (fgets(line,sizeof(line),f))
        if (!strncmp(line,key,strlen(key))) {
            assert(sscanf(line+strlen(key),"%lld",&value)==1);
            break;
        }
    assert(value>=0 && !fclose(f));
    return value;
}

// Count work performed by the verifier independently of TCG scheduling.
// Restrict the query to program descriptors held by this fixture's daemon.
// No program bytes, identifiers, addresses or names leave the guest.
static void programs(int pid) {
    char directory[96];
    snprintf(directory,sizeof(directory),"/proc/%d/fdinfo",pid);
    DIR *d=opendir(directory);
    assert(d);
    unsigned count=0;
    unsigned long long verified=0;
    struct dirent *entry;
    while ((entry=readdir(d))) {
        if (entry->d_name[0]=='.') continue;
        int fd=openat(dirfd(d),entry->d_name,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
        if (fd<0 && errno==ENOENT) continue;
        assert(fd>=0);
        FILE *f=fdopen(fd,"r");
        assert(f);
        char line[256];
        unsigned type=0, id=0;
        while (fgets(line,sizeof(line),f)) {
            sscanf(line,"prog_type: %u",&type);
            sscanf(line,"prog_id: %u",&id);
        }
        assert(!fclose(f));
        if (!type || !id) continue;
        union bpf_attr get={.prog_id=id};
        int bpf=syscall(SYS_bpf,BPF_PROG_GET_FD_BY_ID,&get,sizeof(get));
        assert(bpf>=0);
        struct bpf_prog_info info={};
        union bpf_attr query={.info={.bpf_fd=bpf,.info_len=sizeof(info),.info=(uintptr_t)&info}};
        assert(!syscall(SYS_bpf,BPF_OBJ_GET_INFO_BY_FD,&query,sizeof(query)));
        assert(!close(bpf));
        count++;
        verified+=info.verified_insns;
    }
    assert(!closedir(d) && count && verified);
    printf("HEARTH_VERIFIER programs=%u verified_insns=%llu\n",count,verified);
}

static int compare(const void *a, const void *b) {
    long long x=*(const long long *)a, y=*(const long long *)b;
    return (x>y)-(x<y);
}

int main(int argc,char **argv) {
    alarm(45);
    assert((argc==3 || (argc==4 && !strcmp(argv[3],"balanced"))) && !getuid());
    char cmdline[2048]={}, status[128];
    FILE *boot=fopen("/proc/cmdline","r");
    assert(boot && fgets(cmdline,sizeof(cmdline),boot) &&
           strstr(cmdline," hearth_vm_fixture ") && !fclose(boot));
    int pid=atoi(argv[1]);
    assert(pid>1);
    snprintf(status,sizeof(status),"/proc/%d/status",pid);
    assert(file_metric(status,"Uid:")==980);
    const char *cpu="/sys/fs/cgroup/system.slice/hearthd.service/cpu.stat";
    programs(pid);
    if(argc==4) datapath(1);
    sleep(2);
    long long start=monotonic_us();
    long long before=file_metric(cpu,"usage_usec ");
    long long wake=file_metric(status,"voluntary_ctxt_switches:");
    sleep(10);
    long long after=file_metric(cpu,"usage_usec ");
    long long elapsed=monotonic_us()-start;
    printf("HEARTH_IDLE users=%s elapsed_us=%lld cpu_us=%lld voluntary_switches=%lld rss_kib=%lld\n",
           argv[2],elapsed,after-before,file_metric(status,"voluntary_ctxt_switches:")-wake,
           file_metric(status,"VmRSS:"));
    assert(elapsed>=10000000 && after>=before);
    // A confirmed policy must stay enforced through idle, without a
    // permanent 20 ms timer. Status snapshots below expect a fresh profile.
    if(argc==4) {
        datapath(1);
        puts("HEARTH_BALANCED_IDLE_PASS");
        return 0;
    }
    // Time full, authenticated, parsed status round trips after the idle window.
    assert(!setgroups(0,NULL) && !setgid(1000) && !setuid(1000));
    long long us[32];
    for (size_t i=0; i<32; i++) {
        start=monotonic_us();
        snapshot("lsm");
        us[i]=monotonic_us()-start;
    }
    qsort(us,32,sizeof(*us),compare);
    printf("HEARTH_STATUS samples=32 p50_us=%lld p95_us=%lld max_us=%lld\n",us[15],us[30],us[31]);
    puts("HEARTH_RESOURCE_PASS");
    return 0;
}
