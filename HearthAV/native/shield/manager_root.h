// SPDX-License-Identifier: GPL-2.0-only
#pragma once
// systemd opens StandardInput=file:/ before making the service root read-only.
// A directory in another copy of the same filesystem has a different mount ID.
static int manager_root(void) {
    struct statx host, local;
    struct statvfs fs;
    const unsigned mask=STATX_INO|STATX_MNT_ID;
    if((fcntl(STDIN_FILENO,F_GETFL)&O_ACCMODE)!=O_RDONLY ||
       statvfs("/",&fs) || !(fs.f_flag&ST_RDONLY) ||
       statx(STDIN_FILENO,"",AT_EMPTY_PATH,mask,&host) || (host.stx_mask&mask)!=mask ||
       statx(AT_FDCWD,"/",0,mask,&local) || (local.stx_mask&mask)!=mask ||
       host.stx_dev_major!=local.stx_dev_major || host.stx_dev_minor!=local.stx_dev_minor ||
       host.stx_ino!=local.stx_ino || host.stx_mnt_id==local.stx_mnt_id) return 0;
    FILE *table=fopen("/proc/1/mountinfo","re");
    if(!table) return 0;
    char line[16384], target[3];
    unsigned long long id;
    int found=0;
    for(int i=0;i<4096 && fgets(line,sizeof(line),table);i++) {
        if(!strchr(line,'\n') || sscanf(line,"%llu %*s %*s %*s %2s",&id,target)!=2) break;
        if(id==host.stx_mnt_id) { found=!strcmp(target,"/"); break; }
    }
    return !fclose(table) && found;
}
