#include <sys/types.h>
#include "vendor/zygisk.hpp"
#include "profile.hpp"
#include "property_namespace.hpp"
#include "uname_broker.hpp"
#include "policy_gate.hpp"
#include "startup_options.hpp"

#include <android/log.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <sched.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <algorithm>
#include <array>
#include <dirent.h>
#include <sys/sysmacros.h>

namespace {
struct Request { pid_t target; pid_t parent; int operation; };
// Every request has one size, so the daemon reads a whole message and nothing else.
// An area count of property_area_capacity asks for the profile; the message that brings
// the listener repeats the count the reply named.
struct Message { Request request; int area_count; PropertyArea areas[property_area_capacity]; };
// The reply carries the names; nothing travels beside it.
struct ProfileReply { int status; int platform_supervisor; int area_count; char runtime_apk[4096]; PropertyArea areas[property_area_capacity]; };
constexpr size_t descriptors_capacity = 2 + property_area_capacity;

size_t receive_descriptors(msghdr& message, int* descriptors, size_t capacity) {
    size_t count = 0;
    for (cmsghdr* header = CMSG_FIRSTHDR(&message); header != nullptr && count < capacity; header = CMSG_NXTHDR(&message, header)) {
        if (header->cmsg_level != SOL_SOCKET || header->cmsg_type != SCM_RIGHTS || header->cmsg_len < CMSG_LEN(0)) continue;
        const auto* start = reinterpret_cast<const int*>(CMSG_DATA(header));
        const size_t available = (header->cmsg_len - CMSG_LEN(0)) / sizeof(int);
        for (size_t index = 0; index < available && count < capacity; ++index) descriptors[count++] = start[index];
    }
    return count;
}

ssize_t send_descriptors(int socket, const void* data, size_t size, const int* descriptors, size_t count) {
    char control[CMSG_SPACE(sizeof(int) * descriptors_capacity)]{};
    iovec vector{const_cast<void*>(data), size};
    msghdr message{};
    message.msg_iov = &vector;
    message.msg_iovlen = 1;
    message.msg_control = control;
    message.msg_controllen = CMSG_SPACE(sizeof(int) * count);
    cmsghdr* header = CMSG_FIRSTHDR(&message);
    header->cmsg_level = SOL_SOCKET;
    header->cmsg_type = SCM_RIGHTS;
    header->cmsg_len = CMSG_LEN(sizeof(int) * count);
    std::memcpy(CMSG_DATA(header), descriptors, sizeof(int) * count);
    return sendmsg(socket, &message, MSG_NOSIGNAL);
}

bool platform_supervisor_ready() {
    const int marker = open("/data/misc/device-lab/platform-supervisor-boot", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (marker < 0) return false;
    struct stat info{};
    const bool trusted = fstat(marker, &info) == 0 && S_ISREG(info.st_mode) && info.st_uid == 0 && (info.st_mode & 0777) == 0600;
    char qualified[64]{};
    const ssize_t expected = trusted ? read(marker, qualified, sizeof(qualified)) : -1;
    close(marker);
    if (expected <= 0 || expected >= static_cast<ssize_t>(sizeof(qualified))) return false;
    const int boot = open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC);
    if (boot < 0) return false;
    char current[64]{};
    const ssize_t length = read(boot, current, sizeof(current));
    close(boot);
    return expected == length && std::memcmp(qualified, current, static_cast<size_t>(expected)) == 0;
}

int repair_detached_null_descriptors() {
    DIR* descriptors = opendir("/proc/self/fd");
    if (!descriptors) return -errno;
    int repaired = 0;
    while (dirent* entry = readdir(descriptors)) {
        char* end = nullptr;
        const long number = std::strtol(entry->d_name, &end, 10);
        if (!end || *end || number < 0 || number == dirfd(descriptors)) continue;
        const int fd = static_cast<int>(number);
        struct stat info{};
        if (fstat(fd, &info) != 0 || !S_ISCHR(info.st_mode) || info.st_rdev != makedev(1, 3)) continue;
        char path[64], target[4096];
        std::snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
        const ssize_t size = readlink(path, target, sizeof(target) - 1);
        if (size < 0) continue;
        target[size] = '\0';
        if (std::strcmp(target, "/null") != 0) continue;
        const int status = fcntl(fd, F_GETFL);
        const int descriptor = fcntl(fd, F_GETFD);
        if (status < 0 || descriptor < 0) continue;
        const int replacement = open("/dev/null", (status & (O_ACCMODE | O_APPEND | O_NONBLOCK)) | O_CLOEXEC);
        if (replacement < 0) continue;
        if (dup3(replacement, fd, (descriptor & FD_CLOEXEC) ? O_CLOEXEC : 0) >= 0) ++repaired;
        close(replacement);
    }
    closedir(descriptors);
    return repaired;
}

int unmount_app_zygote_overlays() {
    FILE* mounts = fopen("/proc/self/mountinfo", "re");
    if (!mounts) return errno;
    std::vector<std::string> targets;
    char* line = nullptr;
    size_t capacity = 0;
    while (getline(&line, &capacity, mounts) >= 0) {
        char root[4096]{}, point[4096]{}, source[4096]{};
        const char* separator = std::strstr(line, " - ");
        if (!separator || std::sscanf(line, "%*u %*u %*s %4095s %4095s", root, point) != 2
                || std::sscanf(separator + 3, "%*s %4095s", source) != 1) continue;
        if (std::strcmp(source, "magisk") == 0 || std::strcmp(source, "worker") == 0
                || std::strncmp(root, "/adb/modules/", 13) == 0) targets.emplace_back(point);
    }
    free(line);
    fclose(mounts);
    // Nothing to take down means nothing to hide: a private namespace of its own would make
    // the zygote and every process it starts differ from the system's other processes.
    if (targets.empty()) return 0;
    if (unshare(CLONE_NEWNS) != 0) return errno;
    if (mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) != 0) return errno;
    std::sort(targets.begin(), targets.end(), [](const auto& left, const auto& right) { return left.size() > right.size(); });
    int result = 0;
    for (const auto& target : targets) {
        if (umount2(target.c_str(), MNT_DETACH) != 0 && errno != EINVAL && errno != ENOENT) result = errno;
    }
    return result;
}

int prepare_profile_directory() {
    // Applications traverse this directory to the runtime they are handed and may not list it:
    // what else lives here is the platform's own business.
    if (mkdir(device_lab::profile_directory, 0711) != 0 && errno != EEXIST) return errno;
    const int directory = open(device_lab::profile_directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (directory < 0) return errno;
    struct stat info{};
    int result = fstat(directory, &info) == 0 && info.st_uid == 0 && (info.st_mode & 0777) == 0711 ? 0 : EPERM;
    constexpr char context[] = "u:object_r:system_file:s0";
    if (result == 0 && fsetxattr(directory, "security.selinux", context, sizeof(context), 0) != 0) result = errno;
    close(directory);
    return result;
}

int stage_runtime(char* destination, size_t capacity) {
    int config = open("/data/misc/device-lab/modules/device_lab_cpu/runtime-library", O_RDONLY | O_CLOEXEC);
    if (config < 0 && errno == ENOENT) {
        config = open("/data/adb/modules/device_lab_cpu/runtime-library", O_RDONLY | O_CLOEXEC);
    }
    if (config < 0) return 0;
    char text[4097];
    const ssize_t count = read(config, text, sizeof(text) - 1);
    close(config);
    if (count <= 0) return EIO;
    text[count] = '\0';
    const std::string source_path = std::string(text).substr(0, std::string(text).find("!/"));
    const int source = open(source_path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (source < 0) return errno;
    struct stat info{};
    if (fstat(source, &info) != 0 || !S_ISREG(info.st_mode)) { close(source); return EINVAL; }
    const std::string staged = std::string(device_lab::profile_directory) + "/runtime-" + std::to_string(info.st_ino)
            + "-" + std::to_string(info.st_mtim.tv_sec) + "-" + std::to_string(info.st_mtim.tv_nsec) + ".apk";
    struct stat existing{};
    if (lstat(staged.c_str(), &existing) != 0) {
        std::string temporary = std::string(device_lab::profile_directory) + "/runtime.XXXXXX";
        const int output = mkstemp(temporary.data());
        if (output < 0) { const int error = errno; close(source); return error; }
        constexpr char context[] = "u:object_r:system_file:s0";
        int result = fchmod(output, 0644) == 0 && fsetxattr(output, "security.selinux", context, sizeof(context), 0) == 0 ? 0 : errno;
        char buffer[65536];
        ssize_t size = 0;
        while (result == 0 && (size = read(source, buffer, sizeof(buffer))) > 0) {
            ssize_t offset = 0;
            while (offset < size) {
                const ssize_t written = write(output, buffer + offset, static_cast<size_t>(size - offset));
                if (written < 0 && errno == EINTR) continue;
                if (written <= 0) { result = written < 0 ? errno : EIO; break; }
                offset += written;
            }
        }
        if (result == 0 && size < 0) result = errno;
        close(output);
        if (result == 0 && link(temporary.c_str(), staged.c_str()) != 0 && errno != EEXIST) result = errno;
        unlink(temporary.c_str());
        if (result != 0) { close(source); return result; }
        if (lstat(staged.c_str(), &existing) != 0) { close(source); return errno; }
        // A new build replaces the previous copies. A process that still maps one keeps it.
        if (DIR* folder = opendir(device_lab::profile_directory)) {
            const std::string own = staged.substr(staged.find_last_of('/') + 1);
            while (const dirent* entry = readdir(folder)) {
                const std::string name(entry->d_name);
                const bool copy = name.compare(0, 8, "runtime-") == 0 && name.size() > 4 && name.compare(name.size() - 4, 4, ".apk") == 0;
                if (copy && name != own) unlinkat(dirfd(folder), entry->d_name, 0);
            }
            closedir(folder);
        }
    }
    close(source);
    if (!S_ISREG(existing.st_mode) || existing.st_uid != 0 || (existing.st_mode & 0777) != 0644 || existing.st_size != info.st_size) return EPERM;
    if (staged.size() >= capacity) return ENAMETOOLONG;
    std::memcpy(destination, staged.c_str(), staged.size() + 1);
    return 0;
}

// A worker of the root companion. It takes a private copy of the mounts, covers the
// property areas with the profile's clones there, and opens each clone through the path it
// covers, which is the name it then reports. The namespace stays alive while the broker
// holds its descriptor, and no descriptor leaves the root side: the scoped process keeps the
// mounts it inherited and reaches the clones as answers of the broker. Returns the area
// count, or -errno.
int install_profile(PropertyArea* areas, size_t capacity, int* namespace_fd) {
    if (unshare(CLONE_NEWNS) != 0) return -errno;
    if (mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) != 0) return -errno;
    const int prepared = prepare_profile_directory();
    if (prepared != 0) return -prepared;
    const int count = prepare_property_profile(areas, capacity);
    if (count < 0) return count;
    *namespace_fd = open("/proc/self/ns/mnt", O_RDONLY | O_CLOEXEC);
    return *namespace_fd >= 0 ? count : -errno;
}

void companion(int socket) {
    Message message{};
    int descriptors[descriptors_capacity];
    char control[CMSG_SPACE(sizeof(int) * descriptors_capacity)]{};
    iovec data{&message, sizeof(message)};
    msghdr incoming{};
    incoming.msg_iov = &data;
    incoming.msg_iovlen = 1;
    incoming.msg_control = control;
    incoming.msg_controllen = sizeof(control);
    const ssize_t received = recvmsg(socket, &incoming, MSG_WAITALL | MSG_CMSG_CLOEXEC);
    if (received != static_cast<ssize_t>(sizeof(message))) {
        __android_log_print(ANDROID_LOG_ERROR, "DeviceLabNamespace", "companion request unreadable received=%zd errno=%d",
                            received, errno);
        return;
    }
    // A profile request carries no descriptor: the scoped process could not receive what a
    // root worker opens (SELinux refuses the namespace's file to the zygote domain), and it
    // needs none. It reaches the areas through the broker, which answers their paths.
    const size_t count = receive_descriptors(incoming, descriptors, descriptors_capacity);
    const Request& request = message.request;
    const bool valid = message.area_count >= 0 && message.area_count <= static_cast<int>(property_area_capacity) && count == 0;
    if (!valid) {
        for (size_t index = 0; index < count; ++index) close(descriptors[index]);
        __android_log_print(ANDROID_LOG_ERROR, "DeviceLabNamespace", "companion request=%d areas=%d descriptors=%zu", request.operation, message.area_count, count);
        return;
    }
    if (request.operation != 0) return;
    // A full area count asks for the property profile, which only the broker can deliver;
    // a zero stages the runtime alone.
    const bool profile = message.area_count == static_cast<int>(property_area_capacity);
    if (!profile && message.area_count != 0) return;
    // A worker builds the profile in its own namespace and answers the requester itself;
    // the companion daemon keeps its namespace and takes the next request. The worker then
    // stays on the connection until the listener arrives: its namespace keeps every clone at
    // its area's path, and only the broker, which starts there, inherits it.
    const pid_t worker = fork();
    if (worker == 0) {
        ProfileReply reply{};
        int namespace_fd = -1;
        const int prepared = profile ? install_profile(reply.areas, property_area_capacity, &namespace_fd) : 0;
        reply.status = prepared < 0 ? -prepared : 0;
        reply.area_count = prepared < 0 ? 0 : prepared;
        if (reply.status == 0) reply.status = stage_runtime(reply.runtime_apk, sizeof(reply.runtime_apk));
        if (reply.status == 0) reply.platform_supervisor = platform_supervisor_ready() ? 1 : 0;
        const ssize_t sent = send(socket, &reply, sizeof(reply), MSG_NOSIGNAL);
        __android_log_print(reply.status == 0 ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, "DeviceLabNamespace",
                            "companion profile status=%d areas=%d sent=%zd errno=%d", reply.status, reply.area_count, sent, errno);
        if (reply.status != 0 || reply.area_count == 0) _exit(reply.status == 0 ? 0 : 1);
        // The listener comes on the same connection. A requester that will not bring one
        // closes it, and the worker then leaves with its namespace.
        timeval patience{30, 0};
        setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, &patience, sizeof(patience));
        Message handover{};
        iovec handover_data{&handover, sizeof(handover)};
        msghdr handover_incoming{};
        handover_incoming.msg_iov = &handover_data;
        handover_incoming.msg_iovlen = 1;
        handover_incoming.msg_control = control;
        handover_incoming.msg_controllen = sizeof(control);
        const ssize_t received = recvmsg(socket, &handover_incoming, MSG_WAITALL | MSG_CMSG_CLOEXEC);
        int taken[descriptors_capacity];
        const size_t taken_count = received == static_cast<ssize_t>(sizeof(handover)) ? receive_descriptors(handover_incoming, taken, descriptors_capacity) : 0;
        const bool complete = received == static_cast<ssize_t>(sizeof(handover)) && handover.request.operation == 1
                && handover.area_count == reply.area_count && taken_count == 1;
        // Detach the broker so the worker can answer for it and leave.
        const pid_t broker = complete ? fork() : -1;
        if (broker == 0) {
            serve_uname_listener(taken[0], socket, namespace_fd, reply.areas, static_cast<size_t>(reply.area_count));
            _exit(0);
        }
        if (!complete || broker < 0) {
            int result = complete ? errno : EPROTO;
            send(socket, &result, sizeof(result), MSG_NOSIGNAL);
        }
        _exit(complete && broker > 0 ? 0 : 1);
    }
    if (worker > 0) {
        while (waitpid(worker, nullptr, 0) < 0 && errno == EINTR) {}
    }
}

class CpuNamespace : public zygisk::ModuleBase {
public:
    void onLoad(zygisk::Api* api, JNIEnv* env) override {
        api_ = api;
        env_ = env;
    }

    void preAppSpecialize(zygisk::AppSpecializeArgs* args) override {
        const char* name = env_->GetStringUTFChars(args->nice_name, nullptr);
        if (name == nullptr) return;
        const std::string process(name);
        const bool detector = std::strcmp(name, "com.reveny.emulator.detection.sample") == 0;
        bool scoped = std::strcmp(name, "dev.androidlab.probe") == 0 || detector;
        env_->ReleaseStringUTFChars(args->nice_name, name);
        const int directory = api_->getModuleDir();
        if (directory < 0) return;
        const int scope_fd = openat(directory, "scope", O_RDONLY | O_CLOEXEC);
        if (scope_fd >= 0) {
            char scope[4097];
            const ssize_t size = read(scope_fd, scope, sizeof(scope) - 1);
            close(scope_fd);
            scoped = false;
            if (size > 0) {
                scope[size] = '\0';
                const std::string packages(scope);
                size_t start = 0;
                while (start < packages.size()) {
                    const size_t end = packages.find('\n', start);
                    const std::string package = packages.substr(start, end == std::string::npos ? end : end - start);
                    if (!package.empty() && (process == package || process == package + "_zygote"
                            || process.compare(0, package.size() + 1, package + ":") == 0)) scoped = true;
                    if (end == std::string::npos) break;
                    start = end + 1;
                }
            }
        }
        if (!scoped) { close(directory); return; }
        const int restrict_proc = openat(directory, "restrict-isolated-proc-enabled", O_RDONLY | O_CLOEXEC);
        if (restrict_proc >= 0) {
            close(restrict_proc);
            const int app_id = args->uid % 100000;
            if (app_id >= 99000 && app_id <= 99999) {
                std::vector<jint> groups;
                if (args->gids) {
                    const jsize count = env_->GetArrayLength(args->gids);
                    groups.resize(static_cast<size_t>(count));
                    env_->GetIntArrayRegion(args->gids, 0, count, groups.data());
                } else {
                    const int count = getgroups(0, nullptr);
                    if (count > 0) {
                        std::vector<gid_t> inherited(static_cast<size_t>(count));
                        if (getgroups(count, inherited.data()) == count) groups.assign(inherited.begin(), inherited.end());
                    }
                }
                const auto end = std::remove(groups.begin(), groups.end(), 3009);
                if (end != groups.end()) {
                    groups.erase(end, groups.end());
                    jintArray restricted = env_->NewIntArray(static_cast<jsize>(groups.size()));
                    if (restricted) {
                        if (!groups.empty()) env_->SetIntArrayRegion(restricted, 0, static_cast<jsize>(groups.size()), groups.data());
                        args->gids = restricted;
                        __android_log_print(ANDROID_LOG_INFO, "DeviceLabNamespace", "isolated READPROC grant removed uid=%d pid=%d", args->uid, getpid());
                    }
                }
            }
        }
        if (args->is_child_zygote && *args->is_child_zygote) {
            app_zygote_ = true;
            const int enabled = openat(directory, "enabled", O_RDONLY | O_CLOEXEC);
            close(directory);
            if (enabled >= 0) {
                close(enabled);
                api_->setOption(zygisk::FORCE_DENYLIST_UNMOUNT);
                const int result = unmount_app_zygote_overlays();
                __android_log_print(result == 0 ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR,
                                    "DeviceLabNamespace", "app zygote private unmount status=%d pid=%d", result, getpid());
            }
            api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }
        const int arm_scope = openat(directory, "runtime-arm-scope", O_RDONLY | O_CLOEXEC);
        if (arm_scope >= 0) {
            char text[4097];
            const ssize_t size = read(arm_scope, text, sizeof(text) - 1);
            close(arm_scope);
            if (size > 0) {
                text[size] = '\0';
                const std::string packages = std::string("\n") + text;
                const std::string base = process.substr(0, process.find(':'));
                if (packages.find("\n" + base + "\n") != std::string::npos) setenv("DEVICE_LAB_ARM_GUEST", "1", 1);
            }
        }
        const int runtime_scope = openat(directory, "runtime-scope", O_RDONLY | O_CLOEXEC);
        if (runtime_scope >= 0) {
            char buffer[4097];
            const ssize_t size = read(runtime_scope, buffer, sizeof(buffer) - 1);
            close(runtime_scope);
            if (size > 0) {
                buffer[size] = '\0';
                const std::string packages(buffer);
                size_t start = 0;
                while (start < packages.size()) {
                    const size_t end = packages.find('\n', start);
                    const std::string package = packages.substr(start, end == std::string::npos ? end : end - start);
                    if (!package.empty() && (process == package || process.compare(0, package.size() + 1, package + ":") == 0)) {
                        const int profile = openat(directory, "runtime-library", O_RDONLY | O_CLOEXEC);
                        if (profile >= 0) {
                            char path[4097];
                            const ssize_t length = read(profile, path, sizeof(path) - 1);
                            close(profile);
                            if (length > 0) {
                                path[length] = '\0';
                                runtime_library_ = path;
                            }
                        }
                    }
                    if (end == std::string::npos) break;
                    start = end + 1;
                }
            }
        }
        const int enabled = openat(directory, "enabled", O_RDONLY | O_CLOEXEC);
        const int uname_enabled = openat(directory, "uname-enabled", O_RDONLY | O_CLOEXEC);
        const bool broker_enabled = uname_enabled >= 0;
        if (uname_enabled >= 0) close(uname_enabled);
        const int proc_enabled = openat(directory, "proc-enabled", O_RDONLY | O_CLOEXEC);
        const bool proc_broker_enabled = proc_enabled >= 0;
        if (proc_enabled >= 0) close(proc_enabled);
        const int openat2_enabled = openat(directory, "openat2-enabled", O_RDONLY | O_CLOEXEC);
        const bool policy_enabled = openat2_enabled >= 0;
        if (openat2_enabled >= 0) close(openat2_enabled);
        const int diagnostics = openat(directory, "diagnostics-enabled", O_RDONLY | O_CLOEXEC);
        if (diagnostics >= 0) close(diagnostics);
        diagnostics_ = diagnostics >= 0;
        if (detector) {
            const int detector_enabled = openat(directory, "detector-enabled", O_RDONLY | O_CLOEXEC);
            if (detector_enabled < 0) {
                if (enabled >= 0) close(enabled);
                close(directory);
                return;
            }
            close(detector_enabled);
        }
        close(directory);
        if (enabled < 0) return;
        close(enabled);
        // The property profile lives in the root worker's namespace and reaches this process
        // only as the broker's answers to the areas' paths: without a broker there is no profile.
        PropertyArea areas[property_area_capacity]{};
        size_t area_count = 0;
        int result = 0;
        int socket = api_->connectCompanion();
        if (socket < 0) result = ECONNREFUSED;
        else {
            timeval timeout{3, 0};
            setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
            Message request{};
            request.request = Request{getpid(), getppid(), 0};
            request.area_count = broker_enabled ? static_cast<int>(property_area_capacity) : 0;
            ProfileReply reply{};
            const ssize_t sent = send(socket, &request, sizeof(request), MSG_NOSIGNAL);
            const ssize_t received = sent == static_cast<ssize_t>(sizeof(request)) ? recv(socket, &reply, sizeof(reply), MSG_WAITALL) : -1;
            if (received != static_cast<ssize_t>(sizeof(reply)) || reply.area_count < 0
                    || reply.area_count > static_cast<int>(property_area_capacity)) result = EIO;
            else {
                result = reply.status;
                staged_apk_ = reply.runtime_apk;
                platform_supervisor_ = reply.platform_supervisor == 1;
                area_count = static_cast<size_t>(reply.area_count);
                for (size_t index = 0; index < area_count; ++index)
                    std::snprintf(areas[index].name, sizeof(areas[index].name), "%s", reply.areas[index].name);
            }
            // The worker keeps its namespace until this connection brings the listener.
            // A requester that has none closes it here.
            if (result != 0 || !broker_enabled) close(socket);
        }
        configured_ = result == 0;
        if (configured_) {
            const bool retired = device_lab::retire_native_bridge_option();
            __android_log_print(ANDROID_LOG_INFO, "DeviceLabNamespace", "startup native bridge option retired=%d pid=%d", retired, getpid());
        }
        if (configured_ && !runtime_library_.empty()) {
            const std::string apk = runtime_library_.substr(0, runtime_library_.find("!/"));
            jclass path_loader = env_->FindClass("dalvik/system/PathClassLoader");
            jclass class_loader = env_->FindClass("java/lang/ClassLoader");
            jclass runtime = env_->FindClass("java/lang/Runtime");
            jmethodID constructor = env_->GetMethodID(path_loader, "<init>", "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V");
            jmethodID system_loader = env_->GetStaticMethodID(class_loader, "getSystemClassLoader", "()Ljava/lang/ClassLoader;");
            jmethodID load_class = env_->GetMethodID(class_loader, "loadClass", "(Ljava/lang/String;)Ljava/lang/Class;");
            jmethodID load = env_->GetStaticMethodID(runtime, "nativeLoad", "(Ljava/lang/String;Ljava/lang/ClassLoader;Ljava/lang/Class;)Ljava/lang/String;");
            jstring apk_path = env_->NewStringUTF(staged_apk_.c_str());
            jstring search = env_->NewStringUTF((staged_apk_ + "!/lib/x86_64").c_str());
            jobject parent = env_->CallStaticObjectMethod(class_loader, system_loader);
            jobject loader = env_->NewObject(path_loader, constructor, apk_path, search, parent);
            jstring class_name = env_->NewStringUTF("dev.androidlab.module.RuntimeProfile");
            auto helper = static_cast<jclass>(env_->CallObjectMethod(loader, load_class, class_name));
            if (helper && !env_->ExceptionCheck()) {
                jstring library = env_->NewStringUTF((staged_apk_ + "!/lib/x86_64/libruntimeprofile.so").c_str());
                setenv("DEVICE_LAB_PREPARE_RUNTIME", "1", 1);
                auto error = static_cast<jstring>(env_->CallStaticObjectMethod(runtime, load, library, loader, helper));
                unsetenv("DEVICE_LAB_PREPARE_RUNTIME");
                if (!error && !env_->ExceptionCheck()) {
                    jmethodID prepare = env_->GetStaticMethodID(helper, "prepare", "(JLjava/lang/String;)Z");
                    jstring original_apk = env_->NewStringUTF(apk.c_str());
                    if (prepare && env_->CallStaticBooleanMethod(helper, prepare, reinterpret_cast<jlong>(api_), original_apk))
                        runtime_class_ = static_cast<jclass>(env_->NewGlobalRef(helper));
                } else if (error) {
                    const char* text = env_->GetStringUTFChars(error, nullptr);
                    if (text) { __android_log_print(ANDROID_LOG_ERROR, "DeviceLabRuntime", "prepare load: %s", text); env_->ReleaseStringUTFChars(error, text); }
                }
            }
            if (env_->ExceptionCheck()) { env_->ExceptionDescribe(); env_->ExceptionClear(); }
        }
        if (configured_ && broker_enabled) {
            int broker_result = socket >= 0 ? 0 : ECONNREFUSED;
            if (socket >= 0) {
                const int listener = install_uname_listener(proc_broker_enabled, platform_supervisor_);
                if (listener < 0) broker_result = errno;
                else {
                    // The listener is the one descriptor the root side takes from this process;
                    // the worker answers for the broker it starts, and leaves.
                    Message request{};
                    request.request = Request{getpid(), getppid(), 1};
                    request.area_count = static_cast<int>(area_count);
                    for (size_t index = 0; index < area_count; ++index)
                        std::snprintf(request.areas[index].name, sizeof(request.areas[index].name), "%s", areas[index].name);
                    const int passing[] = {listener};
                    if (send_descriptors(socket, &request, sizeof(request), passing, 1) != static_cast<ssize_t>(sizeof(request))
                            || recv(socket, &broker_result, sizeof(broker_result), MSG_WAITALL) != static_cast<ssize_t>(sizeof(broker_result))) broker_result = EIO;
                    close(listener);
                }
                close(socket);
            }
            if (broker_result != 0 && configured_) configured_ = false;
            __android_log_print(broker_result == 0 ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR,
                                "DeviceLabNamespace", "uname broker status=%d pid=%d", broker_result, getpid());
            __android_log_print(ANDROID_LOG_INFO, "DeviceLabNamespace", "notification domain=%s pid=%d",
                                platform_supervisor_ ? "platform" : "legacy", getpid());
            if (broker_result == 0 && proc_broker_enabled) setenv("DEVICE_LAB_PROC_BROKER", "1", 1);
            __android_log_print(ANDROID_LOG_INFO, "DeviceLabNamespace", "proc broker enabled=%d", broker_result == 0 && proc_broker_enabled);
            if (broker_result == 0 && proc_broker_enabled && policy_enabled) {
                const bool hooked = install_openat2_policy(api_);
                __android_log_print(hooked ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, "DeviceLabPolicy", "policy PLT installed=%d", hooked);
            }
            // The broker now answers the areas' paths. Each is opened again, and the profile's
            // copy is mapped over the pages zygote left, at the addresses Bionic keeps pointing to.
            int remapped = 0;
            if (broker_result == 0 && configured_) remapped = adopt_property_profile(areas, area_count);
            if (remapped != 0 && configured_) configured_ = false;
            __android_log_print(remapped == 0 ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR,
                                "DeviceLabNamespace", "profile status=%d areas=%zu remap=%d pid=%d", result, area_count, remapped, getpid());
        }
        if (configured_ && runtime_class_) api_->setOption(zygisk::FORCE_DENYLIST_UNMOUNT);
    }

    void postAppSpecialize(const zygisk::AppSpecializeArgs* args) override {
        if (app_zygote_) {
            const int repaired = repair_detached_null_descriptors();
            __android_log_print(ANDROID_LOG_INFO, "DeviceLabNamespace", "app zygote null descriptors repaired=%d pid=%d", repaired, getpid());
            return;
        }
        const bool restored = restore_openat2_policy(api_);
        // The two programs are a diagnostic of the policy change, not part of the runtime.
        if (args->app_data_dir && diagnostics_) {
            const char* directory = env_->GetStringUTFChars(args->app_data_dir, nullptr);
            if (directory) { save_openat2_policy(directory); env_->ReleaseStringUTFChars(args->app_data_dir, directory); }
        }
        if (restored) api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
        if (!configured_) return;
        if (runtime_class_) {
            jmethodID configure = env_->GetStaticMethodID(runtime_class_, "configure", "()V");
            if (configure) env_->CallStaticVoidMethod(runtime_class_, configure);
            if (env_->ExceptionCheck()) { env_->ExceptionDescribe(); env_->ExceptionClear(); }
        } else if (!runtime_library_.empty()) {
            jclass runtime = env_->FindClass("java/lang/Runtime");
            jmethodID load = runtime ? env_->GetStaticMethodID(runtime, "nativeLoad",
                    "(Ljava/lang/String;Ljava/lang/ClassLoader;Ljava/lang/Class;)Ljava/lang/String;") : nullptr;
            if (load) {
                jstring path = env_->NewStringUTF(runtime_library_.c_str());
                auto error = static_cast<jstring>(env_->CallStaticObjectMethod(runtime, load, path, nullptr, nullptr));
                if (error) {
                    const char* text = env_->GetStringUTFChars(error, nullptr);
                    if (text) { __android_log_print(ANDROID_LOG_ERROR, "DeviceLabRuntime", "native load: %s", text); env_->ReleaseStringUTFChars(error, text); }
                }
            }
            if (env_->ExceptionCheck()) { env_->ExceptionDescribe(); env_->ExceptionClear(); }
        }
    }
    void postServerSpecialize(const zygisk::ServerSpecializeArgs*) override {
        api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
    }
private:
    zygisk::Api* api_ = nullptr;
    JNIEnv* env_ = nullptr;
    bool configured_ = false;
    bool app_zygote_ = false;
    bool platform_supervisor_ = false;
    bool diagnostics_ = false;
    std::string runtime_library_;
    std::string staged_apk_;
    jclass runtime_class_ = nullptr;
};
}

REGISTER_ZYGISK_MODULE(CpuNamespace)
REGISTER_ZYGISK_COMPANION(companion)
