#include "startup_options.hpp"

#include <sys/system_properties.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <dlfcn.h>

namespace {
// AndroidRuntime begins with its vptr and Vector<JavaVMOption>; the inspected API 34
// VectorImpl header carries a vptr, storage, count, flags and the item size.
struct RuntimePrefix { uintptr_t vptr, vector_vptr, storage, count; uint32_t flags, padding; uintptr_t item_size; };
struct Option { const char* string; const void* extra; };
struct Mapping { uintptr_t start, end; std::string path; };
constexpr size_t max_options = 512;
// A startVm option buffer holds its option prefix and a property value, stack-aligned.
constexpr size_t option_slot = (sizeof("-XX:NativeBridge=") - 1 + PROP_VALUE_MAX + 15) & ~size_t(15);

std::vector<Mapping> mappings() {
    std::vector<Mapping> result;
    FILE* file = fopen("/proc/self/maps", "re");
    if (!file) return result;
    char* line = nullptr;
    size_t capacity = 0;
    while (getline(&line, &capacity, file) >= 0) {
        unsigned long start = 0, end = 0;
        char permissions[5]{}, path[96]{};
        if (std::sscanf(line, "%lx-%lx %4s %*s %*s %*s %95s", &start, &end, permissions, path) != 4 || permissions[0] != 'r') continue;
        result.push_back({start, end, path});
    }
    free(line);
    fclose(file);
    return result;
}

const Mapping* find(const std::vector<Mapping>& mappings, uintptr_t address, size_t size) {
    if (!address) return nullptr;
    for (const auto& mapping : mappings)
        if (address >= mapping.start && address < mapping.end && size <= mapping.end - address) return &mapping;
    return nullptr;
}
}

namespace device_lab {
// The image starts the VM with a native-bridge option that reference hardware never
// passes. The vector only serves VM creation, so in this process the entry is dropped.
// The option strings stay where they are; the VM may still refer to them.
bool retire_native_bridge_option() {
    using Getter = RuntimePrefix* (*)();
    const auto getter = reinterpret_cast<Getter>(dlsym(RTLD_DEFAULT, "_ZN7android14AndroidRuntime10getRuntimeEv"));
    const auto maps = mappings();
    RuntimePrefix* object = getter ? getter() : nullptr;
    RuntimePrefix prefix{};
    if (find(maps, reinterpret_cast<uintptr_t>(object), sizeof(RuntimePrefix))) std::memcpy(&prefix, object, sizeof(prefix));
    const bool layout = prefix.item_size == sizeof(Option) && prefix.count > 0 && prefix.count <= max_options;
    const Option* storage = layout ? reinterpret_cast<const Option*>(prefix.storage) : nullptr;
    const size_t count = layout && find(maps, prefix.storage, prefix.count * sizeof(Option)) ? prefix.count : 0;
    if (count == 0) return false;
    // The option strings were startVm scratch and are stale, so the ABI slot is found by
    // position: the last stack-backed entry, less one for each optional property the
    // image appends after it.
    const auto on_stack = [&](const Option& option) {
        const Mapping* mapping = find(maps, reinterpret_cast<uintptr_t>(option.string), 1);
        return mapping && mapping->path == "[stack]";
    };
    size_t abi = count - 1;
    if (!on_stack(storage[abi])) {
        if (abi == 0) return false;
        --abi;
    }
    for (const char* property : {"persist.debug.dalvik.vm.core_platform_api_policy", "dalvik.vm.zygote.max-boot-retry"}) {
        char value[PROP_VALUE_MAX]{};
        if (__system_property_get(property, value) <= 0) continue;
        if (abi == 0) return false;
        --abi;
    }
    // The native-bridge buffer is the startup slot directly above the ABI buffer.
    if (abi == 0 || !on_stack(storage[abi]) || !on_stack(storage[abi - 1])) return false;
    const uintptr_t buffer = reinterpret_cast<uintptr_t>(storage[abi].string);
    const uintptr_t bridge = reinterpret_cast<uintptr_t>(storage[abi - 1].string);
    if (bridge - buffer != option_slot) return false;
    std::memmove(const_cast<Option*>(storage) + abi - 1, storage + abi, (count - abi) * sizeof(Option));
    object->count = count - 1;
    return true;
}
}
