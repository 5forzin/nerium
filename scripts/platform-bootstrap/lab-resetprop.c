/*
 * Minimal read-only property setter for the platform bootstrap and runtime.
 *
 * The stock userdebug image boots with ro.adb.secure=0 and adb root publishes
 * service.adb.root=1. init's property service refuses both, and bionic maps the
 * shared property areas read-only in every process, root included; only init
 * maps them writable. This tool therefore re-maps the area file that holds a
 * property with PROT_WRITE and updates the entry the way bionic's own
 * SystemProperties::Update does, without notifying the property service.
 *
 * The runtime also execs `resetprop -n -f <file>` inside an app's private mount
 * namespace, where the property area files are already private clones, to write
 * the reference identity into them.
 *
 * Supported invocation (the subset of Magisk resetprop the project uses):
 *   resetprop -n <name> <value>     set <name> to <value> without triggers
 *   resetprop -n -f <file>          set every `name=value` line of <file>
 *   resetprop <name>               print the current value of <name>
 *
 * Layout reference: bionic libc/system_properties at android-14.0.0_r1
 * (96-byte prop_info followed by the name, PROP_VALUE_MAX 92, long flag in
 * serial bit 16). The published serial keeps the change counter at zero, which
 * is what an entry written once at boot carries. This tool never deletes or
 * adds property entries and never touches persistent properties.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/system_properties.h>
#include <unistd.h>

#define PROP_VALUE_MAX_LOCAL 92
#define PROP_INFO_SIZE 96
#define PROP_AREA_MAGIC 0x504f5250u /* "PROP" */
#define SERIAL_AREA "/dev/__properties__/properties_serial"
#define SERIAL_DIRTY 1u

/* Bionic prop_info: the name follows the structure. */
struct local_prop_info {
    _Atomic uint32_t serial;
    union {
        char value[PROP_VALUE_MAX_LOCAL];
        struct {
            char error_message[56];
            uint32_t offset;
        } long_property;
    };
};

/* Bionic prop_area header at the start of each area file. */
struct local_prop_area {
    uint32_t bytes_used;
    _Atomic uint32_t serial;
    uint32_t magic;
    uint32_t version;
};

/* A whole property area file mapped writable, plus how to reach one entry. */
struct area {
    uint8_t* base;
    size_t size;
    uint64_t entry; /* file offset of the entry the caller located */
};

static int is_area_prefix(const char* text) {
    static const char prefix[] = "/dev/__properties__/";
    return strncmp(text, prefix, sizeof(prefix) - 1) == 0;
}

/* Map the area file that backs libc's read-only mapping of `address`. */
static struct area open_area_of(uintptr_t address, char* path, size_t capacity) {
    struct area result = {0, 0, 0};
    FILE* maps = fopen("/proc/self/maps", "re");
    if (!maps) return result;
    char line[1024];
    int found = 0;
    uintptr_t start = 0;
    uint64_t offset = 0;
    while (fgets(line, sizeof(line), maps)) {
        unsigned long first = 0, last = 0;
        unsigned long long file_offset = 0;
        char pathname[512] = {0};
        if (sscanf(line, "%lx-%lx %*s %llx %*s %*s %511[^\n]", &first, &last, &file_offset, pathname) < 3) continue;
        if (address < first || address >= last) continue;
        const char* name = pathname;
        while (*name == ' ') ++name;
        if (!is_area_prefix(name) || strlen(name) >= capacity) continue;
        strcpy(path, name);
        /* The runtime unlinks each private clone after bind-mounting it; the mount path still resolves. */
        char* deleted = strstr(path, " (deleted)");
        if (deleted && deleted[strlen(" (deleted)")] == '\0') *deleted = '\0';
        start = (uintptr_t)first;
        offset = (uint64_t)file_offset;
        found = 1;
        break;
    }
    fclose(maps);
    if (!found) return result;
    result.entry = (address - start) + offset;
    return result;
}

static struct area map_writable(const char* path) {
    struct area result = {0, 0, 0};
    const int fd = open(path, O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return result;
    off_t size = lseek(fd, 0, SEEK_END);
    uint8_t* writable = size > 0 ? mmap(NULL, (size_t)size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0) : MAP_FAILED;
    close(fd);
    if (writable == MAP_FAILED) return result;
    if (((struct local_prop_area*)writable)->magic != PROP_AREA_MAGIC) {
        fprintf(stderr, "%s is not a property area.\n", path);
        munmap(writable, (size_t)size);
        return result;
    }
    result.base = writable;
    result.size = (size_t)size;
    return result;
}

/* Mirrors bionic SystemProperties::Update on a writable copy of the area. */
static int update_entry(struct area* area, uint64_t entry, const char* name, const char* value) {
    if (entry + PROP_INFO_SIZE >= area->size) return -1;
    struct local_prop_info* info = (struct local_prop_info*)(area->base + entry);
    if (strncmp((const char*)info + PROP_INFO_SIZE, name, PROP_NAME_MAX) != 0) {
        fprintf(stderr, "[%s]: the located entry does not carry this name.\n", name);
        return -1;
    }
    const size_t length = strlen(value);
    if (length >= PROP_VALUE_MAX_LOCAL) {
        fprintf(stderr, "[%s]: value is too long for an in-place update.\n", name);
        return -1;
    }
    /* Dirty while the value changes, then publish the new length the way init's one-time
       add does: an untouched change counter and no tail from a previous value. Readers
       treat any other counter or residue on an ro.* entry as an after-boot rewrite. */
    uint32_t serial = atomic_load_explicit(&info->serial, memory_order_relaxed) | SERIAL_DIRTY;
    atomic_store_explicit(&info->serial, serial, memory_order_relaxed);
    memset(info->value, 0, sizeof(info->value));
    memcpy(info->value, value, length + 1);
    atomic_store_explicit(&info->serial, (uint32_t)length << 24, memory_order_release);
    return 0;
}

static int set_property(const char* name, const char* value) {
    prop_info* found = (prop_info*)__system_property_find(name);
    if (!found) {
        fprintf(stderr, "[%s]: not found; this tool never adds properties\n", name);
        return -1;
    }
    char path[512] = {0};
    struct area located = open_area_of((uintptr_t)found, path, sizeof(path));
    if (!path[0]) {
        fprintf(stderr, "[%s]: no /dev/__properties__ mapping holds this entry.\n", name);
        return -1;
    }
    struct area area = map_writable(path);
    if (!area.base) {
        fprintf(stderr, "[%s]: could not map %s writable (%s)\n", name, path, strerror(errno));
        return -1;
    }
    int result = update_entry(&area, located.entry, name, value);
    if (result == 0) {
        /* Readers poll the global serial area for changes. */
        struct area serial = map_writable(SERIAL_AREA);
        if (!serial.base) result = -1;
        else {
            struct local_prop_area* header = (struct local_prop_area*)serial.base;
            atomic_store_explicit(&header->serial, atomic_load_explicit(&header->serial, memory_order_relaxed) + 1U,
                                  memory_order_release);
            munmap(serial.base, serial.size);
        }
    }
    munmap(area.base, area.size);
    char current[PROP_VALUE_MAX_LOCAL] = {0};
    /* An empty value reads back as length zero, which is a valid result. */
    if (result == 0 && (__system_property_get(name, current) < 0 || strcmp(current, value) != 0)) result = -1;
    if (result != 0) fprintf(stderr, "[%s]: could not be updated.\n", name);
    return result;
}

static int load_file(const char* filename) {
    FILE* file = fopen(filename, "re");
    if (!file) { fprintf(stderr, "Could not open %s.\n", filename); return -1; }
    char* line = NULL;
    size_t capacity = 0;
    int result = 0;
    ssize_t length;
    unsigned changed = 0;
    while (result == 0 && (length = getline(&line, &capacity, file)) >= 0) {
        while (length > 0 && (line[length - 1] == '\n' || line[length - 1] == '\r')) line[--length] = '\0';
        if (length == 0 || line[0] == '#') continue;
        char* separator = strchr(line, '=');
        if (!separator) { fprintf(stderr, "Ignoring a line without '=' in %s.\n", filename); continue; }
        *separator = '\0';
        result = set_property(line, separator + 1);
        ++changed;
    }
    free(line);
    fclose(file);
    if (result == 0) printf("Updated %u propert%s from %s.\n", changed, changed == 1 ? "y" : "ies", filename);
    return result;
}

int main(int argc, char** argv) {
    int index = 1;
    const char* file = NULL;
    while (index < argc && argv[index][0] == '-') {
        if (strcmp(argv[index], "-n") == 0 || strcmp(argv[index], "--skip-svc") == 0) { /* every update skips the property service */ }
        else if (strcmp(argv[index], "-f") == 0 || strcmp(argv[index], "--file") == 0) {
            if (index + 1 >= argc) { fprintf(stderr, "-f needs a file.\n"); return 2; }
            file = argv[++index];
        } else if (strcmp(argv[index], "-v") == 0 || strcmp(argv[index], "--verbose") == 0) { /* accepted */ }
        else { fprintf(stderr, "Unsupported option %s\n", argv[index]); return 2; }
        ++index;
    }
    if (getuid() != 0) { fprintf(stderr, "This tool requires root.\n"); return 1; }
    if (file) return load_file(file) == 0 ? 0 : 1;
    if (argc - index < 1 || argc - index > 2) { fprintf(stderr, "Usage: resetprop [-n] (-f <file> | <name> [value])\n"); return 2; }
    const char* name = argv[index];
    char current[PROP_VALUE_MAX_LOCAL] = {0};
    if (__system_property_find(name) == NULL) { fprintf(stderr, "[%s]: not found; this tool never adds properties\n", name); return 1; }
    if (argc - index == 1) {
        if (__system_property_get(name, current) < 0) return 1;
        printf("[%s]: [%s]\n", name, current);
        return 0;
    }
    if (set_property(name, argv[index + 1]) != 0) return 1;
    printf("[%s]: [%s]\n", name, argv[index + 1]);
    return 0;
}
