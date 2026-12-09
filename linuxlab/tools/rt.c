// Gives every thread of a process the first real-time FIFO priority, or the previous policy back:
// rt <pid> [fifo|other]
#define _GNU_SOURCE
#include <dirent.h>
#include <sched.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char** argv) {
    if (argc < 2) return 2;
    const int fifo = argc < 3 || strcmp(argv[2], "fifo") == 0;
    char path[64];
    snprintf(path, sizeof(path), "/proc/%s/task", argv[1]);
    DIR* directory = opendir(path);
    if (directory == NULL) {
        perror("opendir");
        return 1;
    }
    struct sched_param parameter;
    parameter.sched_priority = fifo ? 1 : 0;
    int changed = 0;
    int failed = 0;
    struct dirent* entry;
    while ((entry = readdir(directory)) != NULL) {
        if (entry->d_name[0] < '0' || entry->d_name[0] > '9') continue;
        if (sched_setscheduler(atoi(entry->d_name), fifo ? SCHED_FIFO : SCHED_OTHER, &parameter) == 0) {
            ++changed;
        } else {
            ++failed;
        }
    }
    closedir(directory);
    printf("pid %s: %d thread(s) now %s, %d failed\n", argv[1], changed, fifo ? "SCHED_FIFO 1" : "SCHED_OTHER", failed);
    return failed ? 1 : 0;
}
