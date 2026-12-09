// Sets the CPU affinity of every thread of a process: pin <pid> <cpu>
#define _GNU_SOURCE
#include <dirent.h>
#include <sched.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char** argv) {
    if (argc != 3) return 2;
    const long cpu = strtol(argv[2], NULL, 10);
    if (cpu < 0 || cpu >= CPU_SETSIZE) return 2;
    char path[64];
    snprintf(path, sizeof(path), "/proc/%s/task", argv[1]);
    DIR* directory = opendir(path);
    if (directory == NULL) {
        perror("opendir");
        return 1;
    }
    cpu_set_t mask;
    CPU_ZERO(&mask);
    CPU_SET(cpu, &mask);
    int changed = 0;
    int failed = 0;
    struct dirent* entry;
    while ((entry = readdir(directory)) != NULL) {
        if (entry->d_name[0] < '0' || entry->d_name[0] > '9') continue;
        if (sched_setaffinity(atoi(entry->d_name), sizeof(mask), &mask) == 0) {
            ++changed;
        } else {
            ++failed;
        }
    }
    closedir(directory);
    printf("pid %s: %d thread(s) pinned to cpu %ld, %d failed\n", argv[1], changed, cpu, failed);
    return failed ? 1 : 0;
}
