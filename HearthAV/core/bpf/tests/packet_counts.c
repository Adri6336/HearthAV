// SPDX-License-Identifier: GPL-2.0-only
// Inspect only the known fixture table in the disconnected controls VM.
// Verify aggregates without exporting addresses or the ruleset.
#include <assert.h>
#include <stdio.h>
#include <string.h>
extern void *nft_ctx_new(unsigned int);
extern void nft_ctx_free(void *);
extern int nft_ctx_buffer_output(void *);
extern const char *nft_ctx_get_output_buffer(void *);
extern int nft_run_cmd_from_buffer(void *,const char *);

int main(int argc, char **argv) {
    char boot[4096]={};
    FILE *cmd=fopen("/proc/cmdline","r");
    if(argc!=2 || !cmd || !fgets(boot,sizeof(boot),cmd) ||
       !strstr(boot," hearth_vm_fixture ") || fclose(cmd)) return 1;
    void *ctx=nft_ctx_new(0);
    assert(ctx && !nft_ctx_buffer_output(ctx));
    assert(!nft_run_cmd_from_buffer(ctx,"list table inet avfw"));
    const char *rules=nft_ctx_get_output_buffer(ctx);
    assert(rules);
    if(!strcmp(argv[1],"granted")) {
        assert(strstr(rules,"set app_uid0 {") && strstr(rules,"@app_uid0"));
    } else if(!strcmp(argv[1],"revoked")) {
        assert(!strstr(rules,"set app_uid") && !strstr(rules,"@app_uid"));
        puts("APP_REVOCATION_NO_ORPHAN_SET_PASS");
    } else {
        int preview=!strcmp(argv[1],"shadow");
        assert(preview || !strcmp(argv[1],"strict") || !strcmp(argv[1],"lockdown"));
        const char *start=strstr(rules,"chain host_output {");
        assert(start);
        const char *end=strstr(start,"\n\t}");
        assert(end);
        unsigned long long packets=0;
        unsigned hits=0;
        for(const char *r=start;(r=strstr(r,"counter packets ")) && r<end;r+=16) {
            unsigned long long n=0;
            assert(sscanf(r,"counter packets %llu",&n)==1);
            if(n) {
                const char *verdict=strstr(r,preview?" return":" drop");
                assert(verdict && verdict<strchr(r,'\n'));
                packets+=n;
                hits++;
            }
        }
        printf("UDP_%s_OUTPUT_PACKETS=%llu\n",argv[1],packets);
        // Two families. Fresh sendto and connect stop in the LSM on
        // enforcement. All five modes reach the packet hook in Preview.
        assert(hits==1 && packets==(preview?10:6));
    }
    nft_ctx_free(ctx);
}
