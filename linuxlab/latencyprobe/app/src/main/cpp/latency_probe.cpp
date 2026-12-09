// Latency of intercepted system calls in this process. The first part reproduces the
// statx/newfstatat observation of Duck Detector 1173 (feature/nativeroot, statx_timing_probe.cpp):
// a forked child, ten ENOENT calls per batch, twenty interleaved pairs, ratio of medians.
#include <jni.h>

#include <android/log.h>
#include <fcntl.h>
#include <linux/stat.h>
#include <poll.h>
#include <sched.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {
constexpr const char kMissing[] = "/NTR";
constexpr const char kExisting[] = "/system/build.prop";
constexpr int kPairs = 20;
constexpr int kCalls = 10;

struct Sample {
    unsigned long long statx_ns[kPairs]{};
    unsigned long long fstatat_ns[kPairs]{};
    int error = 0;
};

unsigned long long now() {
    timespec value{};
    clock_gettime(CLOCK_MONOTONIC, &value);
    return static_cast<unsigned long long>(value.tv_sec) * 1000000000ull + static_cast<unsigned long long>(value.tv_nsec);
}

long statx_missing() {
    struct statx stats {};
    return syscall(SYS_statx, AT_FDCWD, kMissing, AT_NO_AUTOMOUNT, STATX_BASIC_STATS, &stats);
}

long fstatat_missing() {
    struct stat stats {};
    return syscall(SYS_newfstatat, AT_FDCWD, kMissing, &stats, 0);
}

unsigned long long batch(bool use_statx) {
    const unsigned long long start = now();
    for (int index = 0; index < kCalls; ++index) {
        const long result = use_statx ? statx_missing() : fstatat_missing();
        if (result != -1 || errno != ENOENT) return 0;
    }
    return now() - start;
}

// One child: warm-up, then twenty interleaved pairs with the detector's order alternation.
bool child_sample(Sample& out) {
    int fds[2] = {-1, -1};
    if (pipe2(fds, O_CLOEXEC) != 0) return false;
    const pid_t pid = fork();
    if (pid == 0) {
        close(fds[0]);
        Sample sample {};
        if (!batch(true) || !batch(false)) sample.error = EIO;
        for (int index = 0; index < kPairs && sample.error == 0; ++index) {
            const unsigned long long first = batch((index & 1) != 0);
            const unsigned long long second = batch((index & 1) == 0);
            if (first == 0 || second == 0) {
                sample.error = EIO;
                break;
            }
            sample.statx_ns[index] = (index & 1) ? first : second;
            sample.fstatat_ns[index] = (index & 1) ? second : first;
        }
        const bool success = write(fds[1], &sample, sizeof(sample)) == static_cast<ssize_t>(sizeof(sample));
        _exit(success ? 0 : 4);
    }
    close(fds[1]);
    pollfd descriptor {fds[0], POLLIN, 0};
    int ready = 0;
    do {
        ready = poll(&descriptor, 1, 2000);
    } while (ready < 0 && errno == EINTR);
    ssize_t count = -1;
    if (ready == 1) count = read(fds[0], &out, sizeof(out));
    close(fds[0]);
    int status = 0;
    waitpid(pid, &status, 0);
    return ready == 1 && count == static_cast<ssize_t>(sizeof(out)) && WIFEXITED(status) != 0 && WEXITSTATUS(status) == 0;
}

unsigned long long median(unsigned long long* values, int count) {
    std::sort(values, values + count);
    return count % 2 ? values[count / 2] : (values[count / 2 - 1] + values[count / 2]) / 2;
}

struct Kind {
    const char* name;
    int number;
    bool intercepted;
};

// One call of the given kind; a descriptor it opened is returned through `opened`.
long invoke(int kind, int& opened) {
    struct stat stats {};
    struct statx statsx {};
    char buffer[256];
    struct utsname uts {};
    switch (kind) {
        case 0: return syscall(SYS_statx, AT_FDCWD, kMissing, AT_NO_AUTOMOUNT, STATX_BASIC_STATS, &statsx);
        case 1: return syscall(SYS_newfstatat, AT_FDCWD, kMissing, &stats, 0);
        case 2: return syscall(SYS_statx, AT_FDCWD, kExisting, AT_NO_AUTOMOUNT, STATX_BASIC_STATS, &statsx);
        case 3: return syscall(SYS_newfstatat, AT_FDCWD, kExisting, &stats, 0);
        case 4: return syscall(SYS_stat, kExisting, &stats);
        case 5:
            opened = static_cast<int>(syscall(SYS_openat, AT_FDCWD, kMissing, O_RDONLY | O_CLOEXEC));
            return opened;
        case 6:
            opened = static_cast<int>(syscall(SYS_openat, AT_FDCWD, kExisting, O_RDONLY | O_CLOEXEC));
            return opened;
        case 7: return syscall(SYS_readlinkat, AT_FDCWD, kMissing, buffer, sizeof(buffer));
        case 8: return syscall(SYS_readlinkat, AT_FDCWD, "/proc/self/exe", buffer, sizeof(buffer));
        case 9: return syscall(SYS_uname, &uts);
        case 10: return syscall(SYS_getpid);
        case 11: return syscall(SYS_gettid);
        // The application seccomp policy ends the process on the legacy access() entry point.
        case 12: return syscall(SYS_faccessat, AT_FDCWD, kMissing, R_OK, 0);
        default: return syscall(SYS_getrandom, buffer, 16, 0);
    }
}

std::string table() {
    const Kind kinds[] = {
        {"statx missing", 0, true}, {"newfstatat missing", 1, true}, {"statx existing", 2, true},
        {"newfstatat existing", 3, true}, {"stat existing", 4, true}, {"openat missing", 5, true},
        {"openat existing", 6, true}, {"readlinkat missing", 7, true}, {"readlinkat /proc/self/exe", 8, true},
        {"uname", 9, true}, {"getpid (control)", 10, false}, {"gettid (control)", 11, false},
        {"faccessat missing (control)", 12, false}, {"getrandom (control)", 13, false},
    };
    std::string result = "  per-call latency, 300 calls each: name median p90 max ns (cpu " + std::to_string(sched_getcpu()) + ")\n";
    for (const Kind& kind : kinds) {
        std::vector<unsigned long long> samples;
        samples.reserve(300);
        int opened = -1;
        for (int index = 0; index < 300; ++index) {
            const unsigned long long start = now();
            const long value = invoke(kind.number, opened);
            samples.push_back(now() - start);
            if (opened >= 0) {
                close(opened);
                opened = -1;
            }
            (void) value;
        }
        std::sort(samples.begin(), samples.end());
        char line[192];
        std::snprintf(line, sizeof(line), "  %-28s %7llu %7llu %8llu%s\n", kind.name,
                      static_cast<unsigned long long>(samples[150]), static_cast<unsigned long long>(samples[270]),
                      samples.back(), kind.intercepted ? "" : "  (not intercepted)");
        result += line;
    }
    return result;
}
}  // namespace

extern "C" JNIEXPORT jstring JNICALL
Java_dev_androidlab_latencyprobe_MainActivity_run(JNIEnv* environment, jobject, jint rounds) {
    std::string text = std::string("statx/newfstatat observation, forked child, 20 interleaved pairs of 10 calls on ") + kMissing + "\n";
    int failures = 0;
    for (int round = 0; round < rounds; ++round) {
        Sample sample {};
        if (!child_sample(sample)) {
            ++failures;
            text += std::string("  round failed: ") + std::strerror(sample.error) + "\n";
            continue;
        }
        const unsigned long long statx = median(sample.statx_ns, kPairs);
        const unsigned long long fstatat = median(sample.fstatat_ns, kPairs);
        char line[200];
        std::snprintf(line, sizeof(line), "  round %d: ratio=%.4f statx=%llu fstatat=%llu ns per batch\n", round,
                      statx != 0 ? static_cast<double>(fstatat) / static_cast<double>(statx) : 0.0, statx, fstatat);
        text += line;
    }
    if (failures != 0) text += "  failed rounds: " + std::to_string(failures) + "\n";
    text += table();
    // The log service cuts long messages: one entry per line keeps every row readable.
    size_t start = 0;
    while (start < text.size()) {
        const size_t end = text.find('\n', start);
        const std::string line = text.substr(start, end == std::string::npos ? std::string::npos : end - start);
        __android_log_print(ANDROID_LOG_INFO, "LatencyProbe", "%s", line.c_str());
        if (end == std::string::npos) break;
        start = end + 1;
    }
    return environment->NewStringUTF(text.c_str());
}
