#pragma once

#include <cstring>

namespace device_lab {
inline constexpr char profile_directory[] = "/data/misc/device-lab";
// Captured from the stock API 34 image's ARM native-bridge view, not physical hardware.
inline constexpr char arm64_cpuinfo[] =
    "processor\t: 1\nBogoMIPS\t: 1.00\n"
    "Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp\n"
    "CPU implementer\t: 0x41\nCPU architecture: 8\nCPU variant\t: 0x6\n"
    "CPU part\t: 0x802\nCPU revision\t: 13\n";

struct Property { const char* name; const char* value; };

inline constexpr Property properties[] = {
    {"ro.product.manufacturer", "Google"}, {"ro.product.brand", "google"},
    {"ro.product.model", "Pixel 8"}, {"ro.product.device", "shiba"},
    {"ro.product.name", "shiba"}, {"ro.hardware", "shiba"},
    {"ro.product.board", "zuma"}, {"ro.boot.hardware", "shiba"},
    {"ro.build.fingerprint", "google/shiba/shiba:14/AP1A.240505.005/11677807:user/release-keys"},
    {"ro.build.id", "AP1A.240505.005"}, {"ro.build.type", "user"},
    {"ro.build.flavor", "shiba-user"},
    {"ro.build.tags", "release-keys"}, {"ro.build.version.incremental", "11677807"},
    {"ro.product.cpu.abi", "arm64-v8a"},
    {"ro.product.cpu.abilist", "arm64-v8a"}, {"ro.product.cpu.abilist64", "arm64-v8a"},
    {"ro.product.cpu.abilist32", ""}, {"ro.dalvik.vm.native.bridge", "0"},
    {"ro.dalvik.vm.isa.arm", ""}, {"ro.dalvik.vm.isa.arm64", ""},
    // What the image says of itself elsewhere. An application that reads one partition's copy
    // of the build, or of the product, must meet the same build as above: every value here is
    // derived from that build's public fingerprint and the layout Google builds its partitions
    // in. A captured phone is to replace each of them.
    {"ro.build.characteristics", "nosdcard"},
    {"ro.build.description", "shiba-user 14 AP1A.240505.005 11677807 release-keys"},
    {"ro.build.display.id", "AP1A.240505.005"}, {"ro.build.product", "shiba"},
    {"ro.build.version.security_patch", "2024-05-05"},
    {"ro.board.platform", "zuma"}, {"ro.soc.manufacturer", "Google"}, {"ro.soc.model", "Tensor G3"},
    {"ro.system.build.fingerprint", "google/shiba/shiba:14/AP1A.240505.005/11677807:user/release-keys"},
    {"ro.system.build.id", "AP1A.240505.005"}, {"ro.system.build.type", "user"},
    {"ro.system.build.tags", "release-keys"}, {"ro.system.build.version.incremental", "11677807"},
    {"ro.system_ext.build.fingerprint", "google/system_ext/shiba:14/AP1A.240505.005/11677807:user/release-keys"},
    {"ro.system_ext.build.id", "AP1A.240505.005"}, {"ro.system_ext.build.type", "user"},
    {"ro.system_ext.build.tags", "release-keys"}, {"ro.system_ext.build.version.incremental", "11677807"},
    {"ro.product.build.fingerprint", "google/shiba/shiba:14/AP1A.240505.005/11677807:user/release-keys"},
    {"ro.product.build.id", "AP1A.240505.005"}, {"ro.product.build.type", "user"},
    {"ro.product.build.tags", "release-keys"}, {"ro.product.build.version.incremental", "11677807"},
    {"ro.vendor.build.fingerprint", "google/shiba/shiba:14/AP1A.240505.005/11677807:user/release-keys"},
    {"ro.vendor.build.id", "AP1A.240505.005"}, {"ro.vendor.build.type", "user"},
    {"ro.vendor.build.tags", "release-keys"}, {"ro.vendor.build.version.incremental", "11677807"},
    {"ro.odm.build.fingerprint", "google/odm/shiba:14/AP1A.240505.005/11677807:user/release-keys"},
    {"ro.odm.build.version.incremental", "11677807"},
    {"ro.system_dlkm.build.fingerprint", "google/shiba/shiba:14/AP1A.240505.005/11677807:user/release-keys"},
    {"ro.system_dlkm.build.id", "AP1A.240505.005"}, {"ro.system_dlkm.build.type", "user"},
    {"ro.system_dlkm.build.tags", "release-keys"}, {"ro.system_dlkm.build.version.incremental", "11677807"},
    {"ro.vendor_dlkm.build.fingerprint", "google/shiba/shiba:14/AP1A.240505.005/11677807:user/release-keys"},
    {"ro.vendor_dlkm.build.id", "AP1A.240505.005"}, {"ro.vendor_dlkm.build.type", "user"},
    {"ro.vendor_dlkm.build.tags", "release-keys"}, {"ro.vendor_dlkm.build.version.incremental", "11677807"},
    {"ro.product.system.brand", "google"}, {"ro.product.system.manufacturer", "Google"},
    {"ro.product.system.model", "Pixel 8"}, {"ro.product.system.device", "shiba"}, {"ro.product.system.name", "shiba"},
    {"ro.product.system_ext.brand", "google"}, {"ro.product.system_ext.manufacturer", "Google"},
    {"ro.product.system_ext.model", "Pixel 8"}, {"ro.product.system_ext.device", "shiba"}, {"ro.product.system_ext.name", "shiba"},
    {"ro.product.product.brand", "google"}, {"ro.product.product.manufacturer", "Google"},
    {"ro.product.product.model", "Pixel 8"}, {"ro.product.product.device", "shiba"}, {"ro.product.product.name", "shiba"},
    {"ro.product.vendor.brand", "google"}, {"ro.product.vendor.manufacturer", "Google"},
    {"ro.product.vendor.model", "Pixel 8"}, {"ro.product.vendor.device", "shiba"}, {"ro.product.vendor.name", "shiba"},
    {"ro.product.odm.brand", "google"}, {"ro.product.odm.manufacturer", "Google"},
    {"ro.product.odm.model", "Pixel 8"}, {"ro.product.odm.device", "shiba"}, {"ro.product.odm.name", "shiba"},
    {"ro.product.system_dlkm.brand", "google"}, {"ro.product.system_dlkm.manufacturer", "Google"},
    {"ro.product.system_dlkm.model", "Pixel 8"}, {"ro.product.system_dlkm.device", "shiba"}, {"ro.product.system_dlkm.name", "shiba"},
    {"ro.product.vendor_dlkm.brand", "google"}, {"ro.product.vendor_dlkm.manufacturer", "Google"},
    {"ro.product.vendor_dlkm.model", "Pixel 8"}, {"ro.product.vendor_dlkm.device", "shiba"}, {"ro.product.vendor_dlkm.name", "shiba"},
    {"ro.system.product.cpu.abilist", "arm64-v8a"}, {"ro.system.product.cpu.abilist64", "arm64-v8a"},
    {"ro.vendor.product.cpu.abilist", "arm64-v8a"}, {"ro.vendor.product.cpu.abilist64", "arm64-v8a"}
};

inline const char* replacement_property(const char* name) {
    if (name == nullptr) return nullptr;
    for (const auto& property : properties) {
        if (std::strcmp(name, property.name) == 0) return property.value;
    }
    return nullptr;
}

// Entries the emulator has and a phone does not, the two that only answer "no" included: a
// phone has none of them. In the areas the scoped process sees each keeps its place and its
// name, and says nothing: init leaves no gap in an area, and a gap would say more than the
// name does. Taking the entries out whole needs the area rebuilt without them, which is not
// done yet. The entries the graphics loaders inside an application name their drivers by are
// left alone: emptying them would take the drivers out with them.
inline bool removed_property(const char* name) {
    if (name == nullptr) return false;
    constexpr const char* prefixes[]{"ro.boot.qemu.", "vendor.qemu."};
    for (const auto* prefix : prefixes) {
        if (std::strncmp(name, prefix, std::strlen(prefix)) == 0) return true;
    }
    constexpr const char* entries[]{"ro.kernel.qemu", "ro.boot.qemu", "dalvik.vm.isa.x86_64.features",
            "dalvik.vm.isa.x86_64.variant", "ro.hardware.power"};
    for (const auto* entry : entries) {
        if (std::strcmp(name, entry) == 0) return true;
    }
    if (std::strncmp(name, "init.svc.", 9) == 0) {
        const char* service = name + 9;
        return std::strstr(service, "qemu") != nullptr || std::strstr(service, "ranchu") != nullptr
                || std::strstr(service, "goldfish") != nullptr;
    }
    return false;
}
}
