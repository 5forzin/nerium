#include "property_namespace.hpp"

#include "profile.hpp"

#include <android/log.h>
#include <fcntl.h>
#include <sys/mount.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/system_properties.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <string>
#include <vector>

namespace {
constexpr char area_directory[] = "/dev/__properties__/";

std::string property_area(const prop_info* info) {
    FILE* maps = fopen("/proc/self/maps", "re");
    if (maps == nullptr) return {};
    char* line = nullptr;
    size_t capacity = 0;
    std::string result;
    while (getline(&line, &capacity, maps) >= 0) {
        unsigned long start, finish;
        char path[4096];
        if (std::sscanf(line, "%lx-%lx %*s %*s %*s %*s %4095s", &start, &finish, path) != 3) continue;
        const auto address = reinterpret_cast<uintptr_t>(info);
        if (address >= start && address < finish && std::strncmp(path, area_directory, sizeof(area_directory) - 1) == 0) {
            result = path;
            break;
        }
    }
    free(line);
    fclose(maps);
    return result;
}

int write_all(int fd, const char* data, size_t length) {
    size_t offset = 0;
    while (offset < length) {
        const ssize_t count = write(fd, data + offset, length - offset);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) return count < 0 ? errno : EIO;
        offset += static_cast<size_t>(count);
    }
    return 0;
}

// One area's clone, created on the scratch tmpfs mounted at `directory`. init gives every
// area 0444 and the context named by its own file; the clone takes that context at
// creation and becomes read-only once the profile is in it.
struct Source { timespec stamps[2]; dev_t device; ino_t inode; off_t size; };

int clone_area(const std::string& path, const std::string& directory, Source& source) {
    const int original = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (original < 0) return errno;
    struct stat info {};
    int result = fstat(original, &info) == 0 ? 0 : errno;
    if (result == 0) {
        source.stamps[0] = info.st_atim;
        source.stamps[1] = info.st_mtim;
        source.device = info.st_dev;
        source.inode = info.st_ino;
        source.size = info.st_size;
    }
    std::string temporary = directory + "/property.XXXXXX";
    const int destination = result == 0 ? mkstemp(temporary.data()) : -1;
    if (destination < 0) { const int failure = result != 0 ? result : errno; close(original); return failure; }
    // The label is read from the source: context areas are named after their label, but the
    // serial area is not, and a name stored as a label leaves the clone unreadable to apps.
    char context[128]{};
    const ssize_t context_size = fgetxattr(original, "security.selinux", context, sizeof(context));
    result = context_size > 1 && context_size < static_cast<ssize_t>(sizeof(context)) ? 0 : EINVAL;
    if (result == 0 && (fchmod(destination, 0644) != 0
            || fsetxattr(destination, "security.selinux", context, static_cast<size_t>(context_size), 0) != 0)) result = errno;
    if (result == 0) {
        char applied[sizeof(context)]{};
        const ssize_t applied_size = fgetxattr(destination, "security.selinux", applied, sizeof(applied));
        if (applied_size != context_size || std::memcmp(applied, context, static_cast<size_t>(context_size)) != 0) result = EACCES;
    }
    char buffer[4096];
    ssize_t count = 0;
    while (result == 0 && (count = read(original, buffer, sizeof(buffer))) > 0) {
        result = write_all(destination, buffer, static_cast<size_t>(count));
    }
    if (result == 0 && count < 0) result = errno;
    if (result == 0 && mount(temporary.c_str(), path.c_str(), nullptr, MS_BIND, nullptr) != 0) result = errno;
    // The scratch link stays: without it the clone reports no links, unlike an area init created.
    close(destination);
    close(original);
    return result;
}

int seal_area(const std::string& path, const Source& source) {
    // Writable only until the helper has written the entries; init leaves every area 0444
    // with its boot-time stamps, so the writes are not left in the clone's modification time.
    if (utimensat(AT_FDCWD, path.c_str(), source.stamps, 0) != 0) return errno;
    return chmod(path.c_str(), 0444) == 0 ? 0 : errno;
}

// The layout bionic keeps a property area in: a header, then the nodes of a trie, each node
// naming the entry that hangs on it. A lookup by name and the walk behind every enumeration
// both follow the trie, so a node emptied of its entry is reached by neither.
constexpr size_t area_header = 128;
constexpr uint32_t node_property = 4, node_left = 8, node_right = 12, node_children = 16, node_name = 20;
constexpr uint32_t entry_name = 96;

uint32_t word(const unsigned char* data, uint32_t offset) {
    uint32_t value = 0;
    std::memcpy(&value, data + offset, sizeof(value));
    return value;
}

// Hands every entry of the trie at `data` to `visit`, which receives the owning node's offset
// and the entry's. The root is the node at offset zero; a link that is zero ends a branch, as
// does an offset outside the area.
template <typename Visit>
size_t walk(const unsigned char* data, size_t size, const Visit& visit) {
    size_t count = 0;
    auto branch = [&](auto&& self, uint32_t node) -> void {
        if (node > size || node + node_name > size) return;
        const uint32_t length = word(data, node);
        if (length > 255 || static_cast<size_t>(node) + node_name + length >= size) return;
        const uint32_t left = word(data, node + node_left);
        if (left != 0) self(self, left);
        const uint32_t entry = word(data, node + node_property);
        if (entry != 0 && entry < size && entry + entry_name < size && visit(node, entry)) ++count;
        const uint32_t children = word(data, node + node_children);
        if (children != 0) self(self, children);
        const uint32_t right = word(data, node + node_right);
        if (right != 0) self(self, right);
    };
    branch(branch, 0);
    return count;
}

void* map_area(const std::string& path, int protection, size_t& size, int& descriptor) {
    descriptor = open(path.c_str(), (protection & PROT_WRITE ? O_RDWR : O_RDONLY) | O_CLOEXEC);
    if (descriptor < 0) return MAP_FAILED;
    struct stat info{};
    if (fstat(descriptor, &info) != 0 || !S_ISREG(info.st_mode) || info.st_size <= static_cast<off_t>(area_header)) {
        close(descriptor);
        descriptor = -1;
        return MAP_FAILED;
    }
    size = static_cast<size_t>(info.st_size);
    void* mapping = mmap(nullptr, size, protection, MAP_SHARED, descriptor, 0);
    if (mapping == MAP_FAILED) { close(descriptor); descriptor = -1; }
    return mapping;
}

bool holds_removed_entry(const std::string& path) {
    size_t size = 0;
    int descriptor = -1;
    void* mapping = map_area(path, PROT_READ, size, descriptor);
    if (mapping == MAP_FAILED) return false;
    bool held = false;
    walk(static_cast<const unsigned char*>(mapping) + area_header, size - area_header,
         [&](uint32_t, uint32_t entry) {
             if (device_lab::removed_property(reinterpret_cast<const char*>(mapping) + area_header + entry + entry_name)) held = true;
             return held;
         });
    munmap(mapping, size);
    close(descriptor);
    return held;
}

// Empties every entry the profile takes out. The entry stays where init wrote it, linked from
// its node as before: the region init fills has no gap to find in it afterwards, which is
// what unlinking an entry left behind (a detector that walks the area's bytes took each gap
// for a modified system). The name remains; the value says nothing.
int remove_entries(const std::string& path, size_t& removed) {
    size_t size = 0;
    int descriptor = -1;
    void* mapping = map_area(path, PROT_READ | PROT_WRITE, size, descriptor);
    if (mapping == MAP_FAILED) return errno;
    const auto* data = static_cast<unsigned char*>(mapping) + area_header;
    constexpr uint32_t value_size = 92, long_flag = 1u << 16;
    walk(data, size - area_header, [&](uint32_t, uint32_t entry) {
        if (!device_lab::removed_property(reinterpret_cast<const char*>(data) + entry + entry_name)) return false;
        unsigned char* info = const_cast<unsigned char*>(data) + entry;
        uint32_t serial = word(data, entry) & ~long_flag;
        std::memcpy(info, &serial, sizeof(serial));
        std::memset(info + sizeof(serial), 0, value_size);
        ++removed;
        return false;
    });
    munmap(mapping, size);
    close(descriptor);
    return 0;
}
}

// Called only by a root worker inside a fresh private mount namespace.
int prepare_property_profile(PropertyArea* areas, size_t capacity) {
    constexpr char standalone[] = "/data/misc/device-lab/bootstrap/bin/resetprop";
    struct stat helper{};
    const bool standalone_ready = lstat(standalone, &helper) == 0;
    if (standalone_ready && (!S_ISREG(helper.st_mode) || helper.st_uid != 0 || (helper.st_mode & 0777) != 0700)) return EPERM;
    if (!standalone_ready && errno != ENOENT) return errno;
    std::vector<std::string> paths{std::string(area_directory) + "properties_serial"};
    std::string profile;
    for (const auto& property : device_lab::properties) {
        const prop_info* info = __system_property_find(property.name);
        if (info == nullptr) {
            if (property.value[0] == '\0') continue;
            return ENOENT;
        }
        const std::string area = property_area(info);
        if (area.empty()) return ENOENT;
        if (std::find(paths.begin(), paths.end(), area) == paths.end()) paths.push_back(area);
        profile += std::string(property.name) + "=" + property.value + "\n";
    }
    // An entry to take out may sit in an area no replacement touches, so every area is asked
    // whether it holds one; the order of the directory is not left to decide the result.
    std::vector<std::string> further;
    if (DIR* directory = opendir(area_directory)) {
        while (const dirent* entry = readdir(directory)) {
            const std::string name(entry->d_name);
            if (name == "." || name == ".." || name == "properties_serial" || name == "property_contexts") continue;
            const std::string path = std::string(area_directory) + name;
            struct stat info{};
            if (stat(path.c_str(), &info) != 0 || !S_ISREG(info.st_mode)) continue;
            if (std::find(paths.begin(), paths.end(), path) == paths.end() && holds_removed_entry(path)) further.push_back(path);
        }
        closedir(directory);
    }
    std::sort(further.begin(), further.end());
    paths.insert(paths.end(), further.begin(), further.end());
    if (paths.size() > capacity) return E2BIG;

    // The areas are files on the device tmpfs and carry contexts that only a tmpfs accepts.
    // A scratch tmpfs covers the lab tmp directory for the duration of this call. Only
    // descriptors leave the worker, so nothing stays in any process's shared filesystem.
    const std::string scratch = std::string(device_lab::profile_directory) + "/tmp";
    if (mkdir(scratch.c_str(), 0700) != 0 && errno != EEXIST) return errno;
    if (mount("tmpfs", scratch.c_str(), "tmpfs", MS_NOSUID | MS_NODEV, "mode=0700,size=8388608") != 0) return errno;

    std::vector<std::pair<std::string, Source>> mounted;
    int result = 0;
    for (const auto& path : paths) {
        Source source{};
        result = clone_area(path, scratch, source);
        if (result != 0) break;
        mounted.emplace_back(path, source);
    }
    std::string temporary = std::string(device_lab::profile_directory) + "/profile.XXXXXX";
    int fd = -1;
    if (result == 0) {
        fd = mkstemp(temporary.data());
        if (fd < 0) result = errno;
        else { result = write_all(fd, profile.data(), profile.size()); close(fd); }
    }
    if (result == 0) {
        const pid_t writer = fork();
        if (writer == 0) {
            // Exec discards inherited mappings, so resetprop opens only the private clones.
            if (standalone_ready)
                execl(standalone, "resetprop", "-n", "-f", temporary.c_str(), nullptr);
            else
                execl("/system/bin/magisk", "magisk", "resetprop", "-n", "-f", temporary.c_str(), nullptr);
            _exit(127);
        }
        if (writer < 0) result = errno;
        else {
            int status = 0;
            pid_t waited;
            do { waited = waitpid(writer, &status, 0); } while (waited < 0 && errno == EINTR);
            if (waited < 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) result = EIO;
        }
    }
    if (fd >= 0) unlink(temporary.c_str());
    size_t removed = 0;
    for (const auto& area : mounted) {
        if (result != 0) break;
        result = remove_entries(area.first, removed);
    }
    if (result == 0 && removed != 0) {
        __android_log_print(ANDROID_LOG_INFO, "DeviceLabNamespace", "property profile emptied %zu entries", removed);
    }
    for (const auto& area : mounted) {
        if (result != 0) break;
        result = seal_area(area.first, area.second);
    }
    for (const auto& area : mounted) {
        if (result != 0) break;
        if (mount(nullptr, area.first.c_str(), nullptr, MS_BIND | MS_REMOUNT | MS_RDONLY, nullptr) != 0) result = errno;
    }
    // Each descriptor is opened through the path its clone covers, which is the name it
    // then reports, and must be the clone rather than the area init created.
    size_t count = 0;
    for (const auto& area : mounted) {
        if (result != 0) break;
        const int descriptor = open(area.first.c_str(), O_RDONLY | O_CLOEXEC);
        struct stat info{};
        if (descriptor < 0) { result = errno; break; }
        const bool clone = fstat(descriptor, &info) == 0 && info.st_size == area.second.size
                && (info.st_dev != area.second.device || info.st_ino != area.second.inode);
        const size_t length = area.first.size() - (sizeof(area_directory) - 1);
        if (!clone || length >= sizeof(areas[count].name)) {
            close(descriptor);
            result = clone ? ENAMETOOLONG : EINVAL;
            break;
        }
        std::memcpy(areas[count].name, area.first.c_str() + sizeof(area_directory) - 1, length);
        areas[count].name[length] = '\0';
        areas[count].fd = descriptor;
        ++count;
    }
    if (result != 0) {
        for (size_t index = count; index > 0; --index) close(areas[index - 1].fd);
        __android_log_print(ANDROID_LOG_ERROR, "DeviceLabNamespace", "property profile failed: %d", result);
        return -result;
    }
    return static_cast<int>(count);
}

namespace {
// Replaces this process's mappings of the areas with the descriptors' files. An area whose
// descriptor is the file already mapped means the broker did not answer its path.
int map_property_profile(const PropertyArea* areas, size_t count) {
    if (count == 0) return 0;
    bool unchanged = false;
    std::vector<dev_t> devices(count);
    std::vector<ino_t> inodes(count);
    for (size_t index = 0; index < count; ++index) {
        struct stat info{};
        if (fstat(areas[index].fd, &info) != 0) return errno;
        devices[index] = info.st_dev;
        inodes[index] = info.st_ino;
    }
    struct Mapping { uintptr_t start; size_t length; off_t offset; size_t index; };
    std::vector<Mapping> mappings;
    FILE* maps = fopen("/proc/self/maps", "re");
    if (maps == nullptr) return errno;
    char* line = nullptr;
    size_t capacity = 0;
    while (getline(&line, &capacity, maps) >= 0) {
        unsigned long start, finish, offset, inode;
        unsigned int major, minor;
        char permissions[5], path[4096];
        if (std::sscanf(line, "%lx-%lx %4s %lx %x:%x %lu %4095s", &start, &finish, permissions,
                        &offset, &major, &minor, &inode, path) != 8) continue;
        if (std::strncmp(path, area_directory, sizeof(area_directory) - 1) != 0) continue;
        if (permissions[0] != 'r' || permissions[1] != '-' || permissions[2] != '-') continue;
        size_t index = count;
        for (size_t candidate = 0; candidate < count; ++candidate) {
            const std::string expected = std::string(area_directory) + areas[candidate].name;
            if (expected == path) { index = candidate; break; }
        }
        if (index == count) continue;
        if (inode == inodes[index] && makedev(major, minor) == devices[index]) { unchanged = true; break; }
        mappings.push_back({start, finish - start, static_cast<off_t>(offset), index});
    }
    free(line);
    fclose(maps);
    if (unchanged) return ESTALE;
    // Keep the virtual addresses stable for Bionic's inherited property-area pointers.
    for (const auto& mapping : mappings) {
        void* result = mmap(reinterpret_cast<void*>(mapping.start), mapping.length, PROT_READ,
                            MAP_SHARED | MAP_FIXED, areas[mapping.index].fd, mapping.offset);
        if (result == MAP_FAILED) return errno;
    }
    return 0;
}
}

int adopt_property_profile(PropertyArea* areas, size_t count) {
    if (count == 0) return 0;
    int result = 0;
    size_t opened = 0;
    for (size_t index = 0; index < count && result == 0; ++index) {
        PropertyArea area = areas[index];
        area.fd = open((std::string(area_directory) + area.name).c_str(), O_RDONLY | O_CLOEXEC);
        struct stat info{};
        // An area the policy keeps from this process was never part of its view: it is left
        // out, as init made it unreadable, instead of failing every other area with it.
        if (area.fd < 0 || fstat(area.fd, &info) != 0) {
            const int error = errno;
            if (area.fd >= 0) close(area.fd);
            if (error == EACCES) {
                __android_log_print(ANDROID_LOG_INFO, "DeviceLabNamespace", "area left out: %s", area.name);
                continue;
            }
            result = error;
            break;
        }
        areas[opened++] = area;
    }
    if (result == 0) result = map_property_profile(areas, opened);
    for (size_t index = 0; index < opened; ++index) close(areas[index].fd);
    // One read per entry proves the pages carry the profile, areas zygote never mapped included.
    if (result == 0) {
        for (const auto& property : device_lab::properties) {
            if (property.value[0] == '\0') continue;
            char value[PROP_VALUE_MAX]{};
            if (__system_property_get(property.name, value) <= 0 || std::strcmp(value, property.value) != 0) {
                __android_log_print(ANDROID_LOG_ERROR, "DeviceLabNamespace", "profile check failed: %s", property.name);
                result = ESTALE;
                break;
            }
        }
    }
    return result;
}
