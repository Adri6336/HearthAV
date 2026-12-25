#define _GNU_SOURCE
#include <dlfcn.h>
#include <dirent.h>
struct dirent *readdir(DIR *d) {
    static struct dirent *(*orig)(DIR*) = 0;
    if (!orig) orig = dlsym(RTLD_NEXT, "readdir");
    return orig(d);
}
/* compiled to /etc/ld.so.preload hook for getdents64 */
