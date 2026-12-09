#include <jni.h>
#include <android/log.h>
#include <dlfcn.h>
#include <elf.h>
#include <link.h>
#include <EGL/egl.h>
#include <GLES2/gl2.h>
#include <GLES3/gl3.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <unistd.h>
#include "vendor/zygisk.hpp"

#include <array>
#include <cstdint>
#include <cstring>
#include <cstdlib>
#include <map>
#include <mutex>
#include <sstream>
#include <string>
#include <vector>

namespace {
using GlString = const GLubyte* (*)(GLenum);
GlString original_string = nullptr;
using GlStringIndexed = const GLubyte* (*)(GLenum, GLuint);
GlStringIndexed original_indexed = nullptr;
GlString original_context_string = nullptr;
using GetIntegerv = void (*)(GLenum, GLint*);
GetIntegerv original_integer = nullptr;
// The loader's tables of the driver's entry points, one for each GLES version, which it hands a
// thread together with the thread's context. Where the three entries asked about extensions
// sit in a table is read from the stubs of their neighbours, and the tables themselves from
// the connection, when the graphics are configured.
unsigned char* graphics_connection = nullptr;
std::array<void*, 2> original_table_string{}, original_table_indexed{}, original_table_integer{};
bool graphics_tables = false;
std::array<Elf64_auxv_t, 130> auxiliary{};
constexpr char platform[] = "aarch64";
using SensorAtIndex = jboolean (*)(JNIEnv*, jclass, jlong, jobject, jint);
SensorAtIndex original_sensor = nullptr;
std::string module_apk;
bool guest_ready = false;
thread_local bool guest_initializing = false;
std::mutex guest_mutex;

bool configure_guest(JNIEnv* env) {
    const char* arm = std::getenv("DEVICE_LAB_ARM_GUEST");
    if (!arm || std::strcmp(arm, "1") != 0) return true;
    if (guest_initializing || module_apk.empty()) return false;
    std::lock_guard<std::mutex> lock(guest_mutex);
    if (guest_ready) return true;
    guest_initializing = true;
    struct Reset { ~Reset() { guest_initializing = false; } } reset;
    jclass loader_class = env->FindClass("dalvik/system/PathClassLoader");
    jclass class_loader = env->FindClass("java/lang/ClassLoader");
    jclass runtime = env->FindClass("java/lang/Runtime");
    if (!loader_class || !class_loader || !runtime) return false;
    jmethodID constructor = env->GetMethodID(loader_class, "<init>",
            "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V");
    jmethodID system_loader = env->GetStaticMethodID(class_loader, "getSystemClassLoader", "()Ljava/lang/ClassLoader;");
    jmethodID load_class = env->GetMethodID(class_loader, "loadClass", "(Ljava/lang/String;)Ljava/lang/Class;");
    if (!constructor || !system_loader || !load_class) return false;
    jobject parent = env->CallStaticObjectMethod(class_loader, system_loader);
    jstring apk = env->NewStringUTF(module_apk.c_str());
    jstring search = env->NewStringUTF((module_apk + "!/lib/arm64-v8a").c_str());
    jobject loader = env->NewObject(loader_class, constructor, apk, search, parent);
    if (!loader || env->ExceptionCheck()) return false;
    jstring class_name = env->NewStringUTF("dev.androidlab.module.GuestProfile");
    auto guest = static_cast<jclass>(env->CallObjectMethod(loader, load_class, class_name));
    if (!guest || env->ExceptionCheck()) return false;
    jstring library = env->NewStringUTF((module_apk + "!/lib/arm64-v8a/libguestprofile.so").c_str());
    jmethodID native_load = env->GetStaticMethodID(runtime, "nativeLoad", "(Ljava/lang/String;Ljava/lang/ClassLoader;Ljava/lang/Class;)Ljava/lang/String;");
    auto error = native_load ? static_cast<jstring>(env->CallStaticObjectMethod(runtime, native_load, library, loader, guest)) : nullptr;
    if (error || env->ExceptionCheck()) {
        if (error) {
            const char* text = env->GetStringUTFChars(error, nullptr);
            if (text) { __android_log_print(ANDROID_LOG_WARN, "DeviceLabRuntime", "guest load: %s", text); env->ReleaseStringUTFChars(error, text); }
        }
        return false;
    }
    jmethodID configure = env->GetStaticMethodID(guest, "configurePlatform", "()Ljava/lang/String;");
    auto result = configure ? static_cast<jstring>(env->CallStaticObjectMethod(guest, configure)) : nullptr;
    if (!result || env->ExceptionCheck()) return false;
    const char* text = env->GetStringUTFChars(result, nullptr);
    if (text) {
        guest_ready = std::strcmp(text, "configured") == 0 || std::strcmp(text, "already_configured") == 0;
        __android_log_print(guest_ready ? ANDROID_LOG_INFO : ANDROID_LOG_WARN, "DeviceLabRuntime", "guest auxv: %s", text);
        env->ReleaseStringUTFChars(result, text);
    }
    if (guest_ready) env->NewGlobalRef(loader);
    return guest_ready;
}

void try_guest(JNIEnv* env) {
    configure_guest(env);
    if (env->ExceptionCheck()) { env->ExceptionDescribe(); env->ExceptionClear(); }
}

jboolean sensor_profile(JNIEnv* env, jclass type, jlong manager, jobject sensor, jint index) {
    if (!original_sensor || original_sensor == sensor_profile) {
        env->ThrowNew(env->FindClass("java/lang/IllegalStateException"), "Original sensor JNI entry unavailable");
        return false;
    }
    const jboolean result = original_sensor(env, type, manager, sensor, index);
    if (!result || env->ExceptionCheck()) return result;
    jclass sensor_class = env->GetObjectClass(sensor);
    for (const char* field_name : {"mName", "mVendor"}) {
        jfieldID field = env->GetFieldID(sensor_class, field_name, "Ljava/lang/String;");
        if (!field) break;
        auto value = static_cast<jstring>(env->GetObjectField(sensor, field));
        if (!value) continue;
        const char* text = env->GetStringUTFChars(value, nullptr);
        if (!text) break;
        const char* replacement = nullptr;
        if (std::strcmp(field_name, "mName") == 0 && std::strncmp(text, "Goldfish ", 9) == 0) replacement = text + 9;
        if (std::strcmp(field_name, "mVendor") == 0 && (std::strcmp(text, "AOSP") == 0
                || std::strcmp(text, "The Android Open Source Project") == 0)) replacement = "Google";
        if (replacement) {
            jstring label = env->NewStringUTF(replacement);
            env->SetObjectField(sensor, field, label);
            env->DeleteLocalRef(label);
        }
        env->ReleaseStringUTFChars(value, text);
        env->DeleteLocalRef(value);
    }
    env->DeleteLocalRef(sensor_class);
    return result;
}

// The extensions the emulator's driver adds for its own host protocol name it; no phone
// driver lists them.
bool emulator_extension(const char* name) { return std::strncmp(name, "ANDROID_EMU", 11) == 0; }

std::string without_emulator_extensions(const std::string& value) {
    std::istringstream input(value);
    std::ostringstream kept;
    std::string name;
    while (input >> name) {
        if (emulator_extension(name.c_str())) continue;
        if (kept.tellp() > 0) kept << ' ';
        kept << name;
    }
    return kept.str();
}

// The strings of a phone's driver where the emulator's would name it, and the driver's own
// for everything else.
const GLubyte* profile_gl_string(GLenum name, const GLubyte* value) {
    if (!value) return nullptr;
    if (name == GL_VENDOR) return reinterpret_cast<const GLubyte*>("ARM");
    if (name == GL_RENDERER) return reinterpret_cast<const GLubyte*>("Mali-G715");
    if (name == GL_VERSION) {
        static std::mutex mutex;
        static std::map<std::string, std::string> versions;
        std::lock_guard<std::mutex> lock(mutex);
        const std::string actual(reinterpret_cast<const char*>(value));
        auto entry = versions.try_emplace(actual, actual).first;
        std::string& version = entry->second;
        const size_t suffix = version.find(" (");
        if (suffix != std::string::npos) version.resize(suffix);
        return reinterpret_cast<const GLubyte*>(version.c_str());
    }
    if (name == GL_EXTENSIONS) {
        static std::mutex mutex;
        static std::map<std::string, std::string> filtered;
        std::lock_guard<std::mutex> lock(mutex);
        const std::string actual(reinterpret_cast<const char*>(value));
        auto entry = filtered.try_emplace(actual, without_emulator_extensions(actual)).first;
        return reinterpret_cast<const GLubyte*>(entry->second.c_str());
    }
    return value;
}

// The extension names of the list a driver without the emulator's would give, in its order;
// one list for each list the driver gave.
const std::vector<std::string>* profile_extensions(const GLubyte* value) {
    static std::mutex mutex;
    static std::map<std::string, std::vector<std::string>> lists;
    std::lock_guard<std::mutex> lock(mutex);
    const std::string actual(reinterpret_cast<const char*>(value));
    auto entry = lists.find(actual);
    if (entry == lists.end()) {
        std::vector<std::string> names;
        std::istringstream input(actual);
        std::string name;
        while (input >> name) {
            if (!emulator_extension(name.c_str())) names.push_back(name);
        }
        entry = lists.emplace(actual, std::move(names)).first;
    }
    return &entry->second;
}

// The extension at `index`, or nothing past the end, as glGetString(GL_EXTENSIONS) lists them.
const GLubyte* profile_extension_at(GLuint index, const GLubyte* all) {
    const auto* names = profile_extensions(all);
    return index < names->size() ? reinterpret_cast<const GLubyte*>((*names)[index].c_str()) : nullptr;
}

// The same answers for a call that reaches a table of the loader directly. The wrappers of
// either GLES version read glGetStringi and glGetIntegerv from the table a thread holds with
// its context, and glGetString from it whenever the loader has no list for the thread — that
// is, for every name but GL_EXTENSIONS. libandroid_runtime binds all three to the GLES1
// wrapper, so this is the way the Java bindings come in.
template <unsigned Table>
const GLubyte* table_string(GLenum name) {
    const auto driver = reinterpret_cast<GlString>(original_table_string[Table]);
    return profile_gl_string(name, driver ? driver(name) : nullptr);
}

template <unsigned Table>
const GLubyte* table_indexed(GLenum name, GLuint index) {
    const auto driver = reinterpret_cast<GlString>(original_table_string[Table]);
    if (name == GL_EXTENSIONS && driver) {
        if (const GLubyte* all = driver(GL_EXTENSIONS)) return profile_extension_at(index, all);
    }
    const auto indexed = reinterpret_cast<GlStringIndexed>(original_table_indexed[Table]);
    return indexed ? indexed(name, index) : nullptr;
}

template <unsigned Table>
void table_integer(GLenum pname, GLint* params) {
    const auto driver = reinterpret_cast<GlString>(original_table_string[Table]);
    if (pname == GL_NUM_EXTENSIONS && params && driver) {
        if (const GLubyte* all = driver(GL_EXTENSIONS)) {
            *params = static_cast<GLint>(profile_extensions(all)->size());
            return;
        }
    }
    const auto integer = reinterpret_cast<GetIntegerv>(original_table_integer[Table]);
    if (integer) integer(pname, params);
}

// In the connection, the two tables follow its driver handle; in a table, the three entries
// each sit where the platform's list has them.
constexpr size_t connection_hooks = 0x8;
constexpr size_t table_string_offset = 0xDD0, table_indexed_offset = 0xDD8, table_integer_offset = 0xB78;

// Points the three entries of both tables at the hooks, keeping what they held. The loader
// fills the tables when it loads a driver, and again whenever it loads another, so every call
// through the slots and the GLES1 wrapper's entry looks once more; a call that comes to a
// table by no other way, after such a load, gets the driver's own answer until then.
void retarget_driver_entries() {
    if (!graphics_tables) return;
    for (unsigned table = 0; table < 2; ++table) {
        unsigned char* entries = __atomic_load_n(reinterpret_cast<unsigned char**>(graphics_connection + connection_hooks) + table,
                __ATOMIC_ACQUIRE);
        if (!entries) continue;
        // An entry holds the hook already, the driver's function, or — for one the driver does
        // not have — a stand-in of the loader's own, which stays.
        auto point = [&](size_t offset, void* replacement, void** original) {
            void** entry = reinterpret_cast<void**>(entries + offset);
            void* value = __atomic_load_n(entry, __ATOMIC_ACQUIRE);
            if (value == replacement) return;
            Dl_info image{};
            if (!dladdr(value, &image) || std::strstr(image.dli_fname ? image.dli_fname : "", "/libEGL.so") != nullptr) return;
            *original = value;
            __atomic_store_n(entry, replacement, __ATOMIC_RELEASE);
        };
        point(table_string_offset, table == 0 ? reinterpret_cast<void*>(&table_string<0>) : reinterpret_cast<void*>(&table_string<1>),
                &original_table_string[table]);
        point(table_indexed_offset, table == 0 ? reinterpret_cast<void*>(&table_indexed<0>) : reinterpret_cast<void*>(&table_indexed<1>),
                &original_table_indexed[table]);
        point(table_integer_offset, table == 0 ? reinterpret_cast<void*>(&table_integer<0>) : reinterpret_cast<void*>(&table_integer<1>),
                &original_table_integer[table]);
    }
}

const GLubyte* graphics_string(GLenum name) {
    retarget_driver_entries();
    return profile_gl_string(name, original_string(name));
}

const GLubyte* graphics_string_indexed(GLenum name, GLuint index) {
    retarget_driver_entries();
    // The loader answers from the list it built for the context, which holds every name the
    // driver gave; the count of these names is answered the same way (graphics_integer).
    if (name == GL_EXTENSIONS) {
        if (const GLubyte* all = original_string(GL_EXTENSIONS)) return profile_extension_at(index, all);
    }
    return original_indexed(name, index);
}

// GL_NUM_EXTENSIONS counts the list glGetString(GL_EXTENSIONS) gives, not the driver's.
void graphics_integer(GLenum pname, GLint* params) {
    retarget_driver_entries();
    if (pname == GL_NUM_EXTENSIONS && params) {
        if (const GLubyte* all = original_string(GL_EXTENSIONS)) {
            *params = static_cast<GLint>(profile_extensions(all)->size());
            return;
        }
    }
    original_integer(pname, params);
}

const GLubyte* graphics_string_current(GLenum name) {
    retarget_driver_entries();
    return original_context_string ? profile_gl_string(name, original_context_string(name)) : nullptr;
}

// The offset a stub of libGLESv2 jumps through (`jmp *offset(%rax)`: FF A0, then the offset),
// or -1 when the stub does not.
long jump_offset(const unsigned char* code) {
    for (size_t index = 0; code && index < 24; ++index) {
        if (code[index] != 0xff || code[index + 1] != 0xa0) continue;
        uint32_t offset = 0;
        std::memcpy(&offset, code + index + 2, sizeof(offset));
        return offset;
    }
    return -1;
}

// Whether the first bytes of the code hold the pattern.
bool holds(const unsigned char* code, const unsigned char* pattern, size_t length) {
    for (size_t index = 0; code && index + length <= 24; ++index) {
        if (std::memcmp(code + index, pattern, length) == 0) return true;
    }
    return false;
}

// Points the entry through which `library` reaches `symbol` at `replacement`. The entry is
// looked up in the library's own relocation tables and must hold `symbol`'s address; its page
// is made writable for the store, and sealed again only where a relro segment covers it.
// Returns what the entry held, or nullptr when there is no such entry holding that address.
// Points the entry through which a library reaches `symbol` at `replacement`. The library is
// the one that owns `known`, an address inside it; the entry is looked up in its own relocation
// tables and must hold `symbol`'s address; its page is made writable for the store, and sealed
// again only where a relro segment covers it. Returns what the entry held, or nullptr when
// there is no such entry holding that address.
void* retarget(const void* known, const char* symbol, void* expected, void* replacement) {
    Dl_info image{};
    if (!known || !dladdr(known, &image) || !image.dli_fbase) return nullptr;
    const uintptr_t base = reinterpret_cast<uintptr_t>(image.dli_fbase);
    // The program headers of that mapping, found by the address it is loaded at.
    struct Layout { uintptr_t base; const Elf64_Phdr* headers; unsigned count; } layout{base, nullptr, 0};
    dl_iterate_phdr([](dl_phdr_info* info, size_t, void* data) -> int {
        auto* found = static_cast<Layout*>(data);
        if (info->dlpi_addr != found->base) return 0;
        found->headers = info->dlpi_phdr;
        found->count = info->dlpi_phnum;
        return 1;
    }, &layout);
    if (layout.headers == nullptr) return nullptr;
    const Elf64_Dyn* dynamic = nullptr;
    uintptr_t sealed_start = 0, sealed_size = 0;
    for (unsigned index = 0; index < layout.count; ++index) {
        const Elf64_Phdr& header = layout.headers[index];
        if (header.p_type == PT_DYNAMIC) dynamic = reinterpret_cast<const Elf64_Dyn*>(base + header.p_vaddr);
        else if (header.p_type == PT_GNU_RELRO) { sealed_start = base + header.p_vaddr; sealed_size = header.p_memsz; }
    }
    if (dynamic == nullptr) return nullptr;
    const Elf64_Rela* tables[2]{};
    size_t sizes[2]{};
    const Elf64_Sym* symbols = nullptr;
    uintptr_t strings = 0;
    for (const Elf64_Dyn* entry = dynamic; entry->d_tag != DT_NULL; ++entry) {
        // An address in the table is as the file has it until the load base is added.
        const uintptr_t address = entry->d_un.d_ptr < base ? base + entry->d_un.d_ptr : entry->d_un.d_ptr;
        switch (entry->d_tag) {
            case DT_JMPREL: tables[0] = reinterpret_cast<const Elf64_Rela*>(address); break;
            case DT_PLTRELSZ: sizes[0] = entry->d_un.d_val; break;
            case DT_RELA: tables[1] = reinterpret_cast<const Elf64_Rela*>(address); break;
            case DT_RELASZ: sizes[1] = entry->d_un.d_val; break;
            case DT_SYMTAB: symbols = reinterpret_cast<const Elf64_Sym*>(address); break;
            case DT_STRTAB: strings = address; break;
            default: break;
        }
    }
    if (symbols == nullptr || strings == 0) return nullptr;
    for (unsigned table = 0; table < 2; ++table) {
        for (size_t index = 0; tables[table] != nullptr && index < sizes[table] / sizeof(Elf64_Rela); ++index) {
            const Elf64_Rela& relocation = tables[table][index];
            const uint32_t kind = ELF64_R_TYPE(relocation.r_info);
            if (kind != R_X86_64_JUMP_SLOT && kind != R_X86_64_GLOB_DAT) continue;
            const char* name = reinterpret_cast<const char*>(strings + symbols[ELF64_R_SYM(relocation.r_info)].st_name);
            if (std::strcmp(name, symbol) != 0) continue;
            void** entry = reinterpret_cast<void**>(base + relocation.r_offset);
            if (*entry != expected) return nullptr;
            const uintptr_t page = static_cast<uintptr_t>(sysconf(_SC_PAGESIZE));
            void* start = reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(entry) & ~(page - 1));
            const bool sealed = sealed_size != 0 && reinterpret_cast<uintptr_t>(entry) - sealed_start < sealed_size;
            if (sealed && mprotect(start, static_cast<size_t>(page), PROT_READ | PROT_WRITE) != 0) return nullptr;
            __atomic_store_n(entry, replacement, __ATOMIC_RELEASE);
            if (sealed) mprotect(start, static_cast<size_t>(page), PROT_READ);
            return expected;
        }
    }
    return nullptr;
}

bool configure_graphics() {
    // The pinned API 34 wrappers call a shared data slot, not an inline trampoline.
    void* gles = dlopen("libGLESv2.so", RTLD_NOW | RTLD_LOCAL);
    void* egl = dlopen("libEGL.so", RTLD_NOW | RTLD_LOCAL);
    if (!gles || !egl) return false;
    const auto* getter = static_cast<const unsigned char*>(dlsym(gles, "glGetString"));
    const auto* indexed = static_cast<const unsigned char*>(dlsym(gles, "glGetStringi"));
    constexpr unsigned char prefix[] = {0x53, 0x89, 0xfb, 0xe8};
    constexpr unsigned char suffix[] = {0x89, 0xdf, 0x5b, 0xff, 0xa0, 0x10, 0x05, 0, 0};
    constexpr unsigned char indexed_prefix[] = {0x55, 0x53, 0x50, 0x89, 0xf3, 0x89, 0xfd, 0xe8};
    constexpr unsigned char indexed_load[] = {0x48, 0x8b, 0x80, 0x18, 0x05, 0, 0};
    if (!getter || !indexed || std::memcmp(getter, prefix, sizeof(prefix)) != 0
            || std::memcmp(getter + 8, suffix, sizeof(suffix)) != 0
            || std::memcmp(indexed, indexed_prefix, sizeof(indexed_prefix)) != 0
            || std::memcmp(indexed + 12, indexed_load, sizeof(indexed_load)) != 0) return false;
    using Connection = unsigned char* (*)();
    auto connection = reinterpret_cast<Connection>(dlsym(egl, "_ZN7android18egl_get_connectionEv"));
    if (!connection || eglGetDisplay(EGL_DEFAULT_DISPLAY) == EGL_NO_DISPLAY) return false;
    auto** slot = reinterpret_cast<GlString*>(connection() + 0x510);
    auto** indexed_slot = reinterpret_cast<GlStringIndexed*>(connection() + 0x518);
    Dl_info target{};
    if (!*slot || !dladdr(reinterpret_cast<void*>(*slot), &target) || !target.dli_fname
            || std::strstr(target.dli_fname, "/libEGL.so") == nullptr) return false;
    original_string = *slot;
    __atomic_store_n(slot, graphics_string, __ATOMIC_RELEASE);
    if (*indexed_slot) {
        original_indexed = *indexed_slot;
        __atomic_store_n(indexed_slot, graphics_string_indexed, __ATOMIC_RELEASE);
    }
    // GL_NUM_EXTENSIONS is answered by the platform's own glGetIntegerv, from the list the
    // loader built for the context; the stub of libGLESv2 loads it from the connection.
    constexpr unsigned char integer_load[] = {0x48, 0x8b, 0x80, 0x30, 0x05, 0, 0};
    auto** integer_slot = reinterpret_cast<GetIntegerv*>(connection() + 0x530);
    const bool integer_stub = holds(static_cast<const unsigned char*>(dlsym(gles, "glGetIntegerv")), integer_load,
            sizeof(integer_load));
    if (integer_stub && *integer_slot && dladdr(reinterpret_cast<void*>(*integer_slot), &target) && target.dli_fname
            && std::strstr(target.dli_fname, "/libEGL.so") != nullptr) {
        original_integer = *integer_slot;
        __atomic_store_n(integer_slot, graphics_integer, __ATOMIC_RELEASE);
    }
    // The two tables of the driver's entry points: every other way to the strings ends in them.
    // Each entry is placed by the stubs of the entries on either side of it in the platform's
    // list, which jump through their own places.
    const auto* before_string = static_cast<const unsigned char*>(dlsym(gles, "glGetShaderiv"));
    const auto* after_string = static_cast<const unsigned char*>(dlsym(gles, "glGetSynciv"));
    const auto* before_integer = static_cast<const unsigned char*>(dlsym(gles, "glGetIntegeri_vEXT"));
    const auto* after_integer = static_cast<const unsigned char*>(dlsym(gles, "glGetInternalformatSampleivNV"));
    graphics_connection = connection();
    const long string_offset = table_string_offset, integer_offset = table_integer_offset;
    graphics_tables = jump_offset(before_string) == string_offset - 8 && jump_offset(after_string) == string_offset + 16
            && jump_offset(before_integer) == integer_offset - 8 && jump_offset(after_integer) == integer_offset + 8;
    if (graphics_tables) retarget_driver_entries();
    // The list of extensions comes in from Java another way: libandroid_runtime holds
    // glGetString from libGLESv1_CM, whose wrapper asks libEGL for the list the loader built
    // for the current context before it reads a table. The wrapper is taken as
    // libandroid_runtime takes it, by name and version through the global scope, so it is the
    // copy its calls reach even where a loader namespace holds another. Asking for the display
    // above has the loader bind the driver in this process, as it does in any process that
    // draws; no context is made here.
    constexpr char symbol[] = "_ZN7android34egl_get_string_for_current_contextEj";
    const void* wrapper = dlvsym(RTLD_DEFAULT, "glGetString", "LIBGLESv1_CM");
    if (!wrapper) {
        if (void* gles1 = dlopen("libGLESv1_CM.so", RTLD_NOW | RTLD_LOCAL | RTLD_NOLOAD)) wrapper = dlsym(gles1, "glGetString");
    }
    void* ask = wrapper ? dlsym(egl, symbol) : nullptr;
    if (ask) original_context_string = reinterpret_cast<GlString>(
            retarget(wrapper, symbol, ask, reinterpret_cast<void*>(graphics_string_current)));
    __android_log_print(ANDROID_LOG_INFO, "DeviceLabRuntime", "graphics java path=%d tables=%d count=%d",
            original_context_string != nullptr, graphics_tables, original_integer != nullptr);
    return true;
}

bool configure_auxiliary() {
    const auto* getter = static_cast<const unsigned char*>(dlsym(RTLD_DEFAULT, "getauxval"));
    constexpr unsigned char prefix[] = {0x53, 0x48, 0x89, 0xfb, 0xe8};
    constexpr unsigned char load[] = {0x48, 0x8b, 0x80, 0x18, 0x04, 0, 0};
    if (!getter || std::memcmp(getter, prefix, sizeof(prefix)) != 0
            || std::memcmp(getter + 9, load, sizeof(load)) != 0) return false;
    int32_t displacement = 0;
    std::memcpy(&displacement, getter + 5, sizeof(displacement));
    using Globals = unsigned char* (*)();
    auto globals = reinterpret_cast<Globals>(const_cast<unsigned char*>(getter + 9) + displacement);
    auto** slot = reinterpret_cast<Elf64_auxv_t**>(globals() + 0x418);
    if (!*slot) return false;
    size_t count = 0;
    bool page_size_matches = false, replaced = false;
    for (; count < auxiliary.size() - 2 && (*slot)[count].a_type != AT_NULL; ++count) {
        auxiliary[count] = (*slot)[count];
        if (auxiliary[count].a_type == AT_PAGESZ)
            page_size_matches = auxiliary[count].a_un.a_val == static_cast<unsigned long>(sysconf(_SC_PAGESIZE));
        if (auxiliary[count].a_type == AT_PLATFORM) {
            auxiliary[count].a_un.a_val = reinterpret_cast<uintptr_t>(platform);
            replaced = true;
        }
    }
    if (count == auxiliary.size() - 2 || !page_size_matches) return false;
    if (!replaced) auxiliary[count++] = {AT_PLATFORM, {reinterpret_cast<uintptr_t>(platform)}};
    auxiliary[count] = {};
    __atomic_store_n(slot, auxiliary.data(), __ATOMIC_RELEASE);
    return true;
}

bool set_string(JNIEnv* env, jclass type, const char* name, const char* value) {
    jfieldID field = env->GetStaticFieldID(type, name, "Ljava/lang/String;");
    if (!field) return false;
    jstring text = env->NewStringUTF(value);
    env->SetStaticObjectField(type, field, text);
    env->DeleteLocalRef(text);
    return !env->ExceptionCheck();
}

bool configure_build(JNIEnv* env) {
    jclass build = env->FindClass("android/os/Build");
    jclass version = env->FindClass("android/os/Build$VERSION");
    if (!build || !version) return false;
    const jfieldID sdk = env->GetStaticFieldID(version, "SDK_INT", "I");
    if (!sdk || env->GetStaticIntField(version, sdk) != 34) return false;
    const std::pair<const char*, const char*> fields[] = {
        {"MANUFACTURER", "Google"}, {"BRAND", "google"}, {"MODEL", "Pixel 8"},
        {"DEVICE", "shiba"}, {"PRODUCT", "shiba"}, {"HARDWARE", "shiba"}, {"BOARD", "zuma"},
        {"FINGERPRINT", "google/shiba/shiba:14/AP1A.240505.005/11677807:user/release-keys"},
        {"ID", "AP1A.240505.005"}, {"DISPLAY", "AP1A.240505.005"}, {"TYPE", "user"}, {"TAGS", "release-keys"},
        {"SOC_MANUFACTURER", "Google"}, {"SOC_MODEL", "Tensor G3"}
    };
    for (const auto& field : fields) if (!set_string(env, build, field.first, field.second)) return false;
    if (!set_string(env, version, "INCREMENTAL", "11677807")) return false;
    // The security patch level of that build, as the property areas say it too.
    if (!set_string(env, version, "SECURITY_PATCH", "2024-05-05")) return false;
    jclass string = env->FindClass("java/lang/String");
    jstring abi = env->NewStringUTF("arm64-v8a");
    if (!set_string(env, build, "CPU_ABI", "arm64-v8a")) return false;
    if (!set_string(env, build, "CPU_ABI2", "")) return false;
    for (const char* name : {"SUPPORTED_ABIS", "SUPPORTED_64_BIT_ABIS", "SUPPORTED_32_BIT_ABIS"}) {
        jfieldID field = env->GetStaticFieldID(build, name, "[Ljava/lang/String;");
        if (!field) return false;
        jobjectArray values = env->NewObjectArray(std::strcmp(name, "SUPPORTED_32_BIT_ABIS") == 0 ? 0 : 1, string, abi);
        env->SetStaticObjectField(build, field, values);
        env->DeleteLocalRef(values);
    }
    env->DeleteLocalRef(abi);
    // Zygote cached these from the image's own build type and QEMU property.
    const std::pair<const char*, jboolean> flags[] = {
        {"IS_EMULATOR", JNI_FALSE}, {"IS_ENG", JNI_FALSE}, {"IS_USER", JNI_TRUE}, {"IS_USERDEBUG", JNI_FALSE}
    };
    for (const auto& flag : flags) {
        jfieldID field = env->GetStaticFieldID(build, flag.first, "Z");
        if (!field) { if (env->ExceptionCheck()) env->ExceptionClear(); return false; }
        env->SetStaticBooleanField(build, field, flag.second);
        if (env->ExceptionCheck()) return false;
    }
    return !env->ExceptionCheck();
}
}

extern "C" JNIEXPORT jboolean JNICALL
Java_dev_androidlab_module_RuntimeProfile_prepare(JNIEnv* env, jclass, jlong address, jstring apk) {
    auto* api = reinterpret_cast<zygisk::Api*>(address);
    const char* path = env->GetStringUTFChars(apk, nullptr);
    if (!path || !api) return false;
    module_apk = path;
    env->ReleaseStringUTFChars(apk, path);
    // Magisk 27's native-bridge callback can omit boot-native originals on this image.
    // Validate the pinned ART method's native data pointer before registering a replacement.
    jclass owner = env->FindClass("android/hardware/SystemSensorManager");
    jclass executable = env->FindClass("java/lang/reflect/Executable");
    jmethodID method = owner ? env->GetStaticMethodID(owner, "nativeGetSensorAtIndex", "(JLandroid/hardware/Sensor;I)Z") : nullptr;
    jfieldID art_field = executable ? env->GetFieldID(executable, "artMethod", "J") : nullptr;
    jobject reflected = method ? env->ToReflectedMethod(owner, method, true) : nullptr;
    const jlong art = reflected && art_field ? env->GetLongField(reflected, art_field) : 0;
    SensorAtIndex verified = nullptr;
    if (art && !env->ExceptionCheck()) {
        const auto* bytes = reinterpret_cast<const unsigned char*>(art);
        uint32_t flags = 0;
        std::memcpy(&flags, bytes + 4, sizeof(flags));
        if ((flags & 0x108) == 0x108) {
            void* pointer = nullptr;
            std::memcpy(&pointer, bytes + 16, sizeof(pointer));
            Dl_info info{};
            if (pointer && dladdr(pointer, &info) && info.dli_fname && std::strstr(info.dli_fname, "/libandroid_runtime.so"))
                verified = reinterpret_cast<SensorAtIndex>(pointer);
        }
    }
    if (!verified) {
        __android_log_print(ANDROID_LOG_ERROR, "DeviceLabRuntime", "sensor ART layout validation failed");
        return false;
    }
    JNINativeMethod sensor[] = {{const_cast<char*>("nativeGetSensorAtIndex"),
            const_cast<char*>("(JLandroid/hardware/Sensor;I)Z"), reinterpret_cast<void*>(sensor_profile)}};
    api->hookJniNativeMethods(env, "android/hardware/SystemSensorManager", sensor, 1);
    original_sensor = verified;
    const bool ready = original_sensor && original_sensor != sensor_profile;
    __android_log_print(ready ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR,
                        "DeviceLabRuntime", "JNI preparation sensors=%d original_is_replacement=%d", ready, original_sensor == sensor_profile);
    return ready;
}

extern "C" JNIEXPORT void JNICALL
Java_dev_androidlab_module_RuntimeProfile_configure(JNIEnv* env, jclass) {
    const bool build = configure_build(env);
    if (env->ExceptionCheck()) { env->ExceptionDescribe(); env->ExceptionClear(); }
    const bool auxiliary = configure_auxiliary();
    const bool graphics = configure_graphics();
    try_guest(env);
    __android_log_print(build && auxiliary && graphics ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR,
                        "DeviceLabRuntime", "profile build=%d auxv=%d graphics_dispatch=%d", build, auxiliary, graphics);
}

extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void*) {
    JNIEnv* env = nullptr;
    if (vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK) return JNI_ERR;
    if (!std::getenv("DEVICE_LAB_PREPARE_RUNTIME")) Java_dev_androidlab_module_RuntimeProfile_configure(env, nullptr);
    // The published auxv and EGL pointers require this library to remain loaded even on a partial setup.
    return JNI_VERSION_1_6;
}
