// SPDX-License-Identifier: GPL-2.0-only
// Guest-only private terminal for the standard Polkit text authentication agent.
#include <pty.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void) {
    char cmdline[2048], secret[35], line[2048];
    FILE *cmd = fopen("/proc/cmdline", "r");
    if (getuid() != 1000 || !cmd || !fgets(cmdline, sizeof(cmdline), cmd) ||
        !strstr(cmdline, " hearth_vm_fixture ") || !fgets(secret, sizeof(secret), stdin) ||
        strspn(secret, "0123456789abcdef") != 32 || strcmp(secret + 32, "\n"))
        return 1;
    fclose(cmd);
    int master, status;
    pid_t child = forkpty(&master, NULL, NULL, NULL);
    if (child < 0) return 1;
    if (!child) {
        execl("/bin/sh", "sh", "/approval.sh", (char *)NULL);
        _exit(127);
    }
    alarm(35);
    int sent = 0;
    size_t n = 0;
    while (read(master, line+n, 1) == 1) {
        if (++n >= sizeof(line)) return 1;
        line[n] = 0;
        if (!sent && strstr(line, "Password:")) {
            // pkttyagent can print the prompt just before switching modes
            // and flushing pending terminal input. Wait for echo to stop.
            struct termios term;
            do {
                usleep(20000);
                if (tcgetattr(master, &term) < 0) return 1;
            } while (term.c_lflag & ECHO);
            if (write(master, secret, 33) != 33) return 1;
            sent = 1;
        }
        if (sent && strstr(line, "AUTHENTICATION FAILED")) return 1;
        if (line[n-1] == '\n') n = 0;
    }
    close(master);
    if (waitpid(child, &status, 0) < 0 || !sent || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "Guest session failed (prompt=%d)\n", sent);
        return 1;
    }
    return 0;
}
