// Native C++17 implementations of all 91 KERNEL32.dll imports used by Tradewinds2.exe.
// Strong extern "C" symbols automatically override the weak stubs in recomp_imports.c.

#include "guest_arena.h"
#include "recomp_runtime.h"
#include "win32_vfs.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <thread>

#if defined(__ANDROID__) && !defined(TW2_HOST_BUILD)
#include <android/log.h>
#define K32_LOG(...) __android_log_print(ANDROID_LOG_INFO, "tw2-k32", __VA_ARGS__)
#else
#define K32_LOG(...) std::fprintf(stderr, "[tw2-k32] " __VA_ARGS__), std::fprintf(stderr, "\n")
#endif

using namespace tw2;

namespace {

constexpr uint32_t kFakeProcessHandle = 0xFFFFFFFFu;
constexpr uint32_t kFakeHeapHandle = 0x0000BEEFu;

uint16_t charTypeC1(uint16_t ch) {
    uint16_t flags = 0;
    if (ch < 128) {
        unsigned char c = static_cast<unsigned char>(ch);
        if (std::isupper(c)) flags |= 0x0001u;  // C1_UPPER
        if (std::islower(c)) flags |= 0x0002u;  // C1_LOWER
        if (std::isdigit(c)) flags |= 0x0004u;  // C1_DIGIT
        if (std::isspace(c)) flags |= 0x0008u;  // C1_SPACE
        if (std::ispunct(c)) flags |= 0x0010u;  // C1_PUNCT
        if (std::iscntrl(c)) flags |= 0x0020u;  // C1_CNTRL
        if (c == ' ' || c == '\t') flags |= 0x0040u;  // C1_BLANK
        if (std::isxdigit(c)) flags |= 0x0080u;  // C1_XDIGIT
        if (std::isalpha(c)) flags |= 0x0100u;  // C1_ALPHA
    }
    return flags;
}

void writeFindDataA(uint8_t* mem, uint32_t va, const FindItem& item) {
    std::memset(mem + va, 0, 320);
    mem_wr32(mem, va + 0x00, item.isDir ? 0x10u : 0x80u);
    mem_wr32(mem, va + 0x1C, static_cast<uint32_t>(item.size >> 32));
    mem_wr32(mem, va + 0x20, static_cast<uint32_t>(item.size & 0xFFFFFFFFu));
    const size_t n = std::min<size_t>(item.name.size(), 259);
    std::memcpy(mem + va + 0x2C, item.name.c_str(), n);
    mem[va + 0x2C + n] = '\0';
}

uint64_t unixToFileTime(time_t t) {
    // 100-ns intervals between 1601-01-01 and 1970-01-01
    return (static_cast<uint64_t>(t) + 11644473600ULL) * 10000000ULL;
}

void writeSystemTime(uint8_t* mem, uint32_t va, const struct tm& tmVal) {
    mem_wr16(mem, va + 0, static_cast<uint16_t>(tmVal.tm_year + 1900));
    mem_wr16(mem, va + 2, static_cast<uint16_t>(tmVal.tm_mon + 1));
    mem_wr16(mem, va + 4, static_cast<uint16_t>(tmVal.tm_wday));
    mem_wr16(mem, va + 6, static_cast<uint16_t>(tmVal.tm_mday));
    mem_wr16(mem, va + 8, static_cast<uint16_t>(tmVal.tm_hour));
    mem_wr16(mem, va + 10, static_cast<uint16_t>(tmVal.tm_min));
    mem_wr16(mem, va + 12, static_cast<uint16_t>(tmVal.tm_sec));
    mem_wr16(mem, va + 14, 0);
}

}  // namespace

extern "C" {

/* ---------- Process, Startup, & Environment ---------- */

void imp_KERNEL32_GetVersionExA(CpuContext* ctx) {
    uint32_t lpInfo = w32_arg(ctx, 0);
    if (lpInfo != 0) {
        mem_wr32(ctx->mem, lpInfo + 0x04, 5u);     // Major = 5 (WinXP)
        mem_wr32(ctx->mem, lpInfo + 0x08, 1u);     // Minor = 1
        mem_wr32(ctx->mem, lpInfo + 0x0C, 2600u);  // Build
        mem_wr32(ctx->mem, lpInfo + 0x10, 2u);     // VER_PLATFORM_WIN32_NT
        const char sp[] = "Service Pack 2";
        std::memcpy(ctx->mem + lpInfo + 0x14, sp, sizeof(sp));
    }
    w32_ret(ctx, 1, 1u);
}

void imp_KERNEL32_GetSystemInfo(CpuContext* ctx) {
    uint32_t lpSi = w32_arg(ctx, 0);
    if (lpSi != 0) {
        std::memset(ctx->mem + lpSi, 0, 36);
        mem_wr32(ctx->mem, lpSi + 4, 4096u);        // dwPageSize
        mem_wr32(ctx->mem, lpSi + 8, 0x00010000u);  // lpMinimumApplicationAddress
        mem_wr32(ctx->mem, lpSi + 12, 0x7FFEFFFFu); // lpMaximumApplicationAddress
        mem_wr32(ctx->mem, lpSi + 16, 1u);          // dwActiveProcessorMask
        mem_wr32(ctx->mem, lpSi + 20, 2u);          // dwNumberOfProcessors
        mem_wr32(ctx->mem, lpSi + 24, 586u);        // PROCESSOR_INTEL_PENTIUM
        mem_wr32(ctx->mem, lpSi + 28, 65536u);      // dwAllocationGranularity
    }
    w32_ret(ctx, 1, 0u);
}

void imp_KERNEL32_GetCommandLineA(CpuContext* ctx) {
    w32_ret(ctx, 0, guestArena().cmdLineVa());
}

void imp_KERNEL32_GetStartupInfoA(CpuContext* ctx) {
    uint32_t lpSi = w32_arg(ctx, 0);
    if (lpSi != 0) {
        std::memset(ctx->mem + lpSi, 0, 68);
        mem_wr32(ctx->mem, lpSi + 0, 68u);
        mem_wr32(ctx->mem, lpSi + 44, 1u);   // STARTF_USESHOWWINDOW
        mem_wr16(ctx->mem, lpSi + 48, 1u);   // SW_SHOWNORMAL
    }
    w32_ret(ctx, 1, 0u);
}

void imp_KERNEL32_GetEnvironmentStrings(CpuContext* ctx) {
    w32_ret(ctx, 0, guestArena().envAVa());
}

void imp_KERNEL32_GetEnvironmentStringsW(CpuContext* ctx) {
    w32_ret(ctx, 0, guestArena().envWVa());
}

void imp_KERNEL32_FreeEnvironmentStringsA(CpuContext* ctx) {
    w32_ret(ctx, 1, 1u);
}

void imp_KERNEL32_FreeEnvironmentStringsW(CpuContext* ctx) {
    w32_ret(ctx, 1, 1u);
}

void imp_KERNEL32_SetEnvironmentVariableA(CpuContext* ctx) {
    w32_ret(ctx, 2, 1u);
}

void imp_KERNEL32_GetModuleHandleA(CpuContext* ctx) {
    uint32_t nameVa = w32_arg(ctx, 0);
    if (nameVa == 0) {
        w32_ret(ctx, 1, kGuestImageBase);
        return;
    }
    std::string nm = w32_read_cstr(ctx->mem, nameVa);
    if (nm.find("Tradewinds") != std::string::npos || nm.find("tradewinds") != std::string::npos) {
        w32_ret(ctx, 1, kGuestImageBase);
        return;
    }
    // CRT probes kernel32.dll for optional APIs (IsProcessorFeaturePresent, etc.); return fake handle.
    if (nm.find("kernel32") != std::string::npos || nm.find("KERNEL32") != std::string::npos) {
        w32_ret(ctx, 1, 0x7C800000u);
        return;
    }
    if (nm.find("user32") != std::string::npos || nm.find("USER32") != std::string::npos) {
        w32_ret(ctx, 1, 0x7E410000u);
        return;
    }
    w32_ret(ctx, 1, 0u);
}

void imp_KERNEL32_GetModuleFileNameA(CpuContext* ctx) {
    uint32_t bufVa = w32_arg(ctx, 1);
    uint32_t bufSz = w32_arg(ctx, 2);
    const std::string path = "C:\\TW2\\Tradewinds2.exe";
    uint32_t n = 0;
    if (bufVa != 0 && bufSz > 0) {
        n = static_cast<uint32_t>(std::min<size_t>(path.size(), bufSz - 1));
        std::memcpy(ctx->mem + bufVa, path.c_str(), n);
        ctx->mem[bufVa + n] = '\0';
    }
    w32_ret(ctx, 3, n);
}

void imp_KERNEL32_LoadLibraryA(CpuContext* ctx) {
    uint32_t nameVa = w32_arg(ctx, 0);
    std::string nm = w32_read_cstr(ctx->mem, nameVa);
    if (nm.find("user32") != std::string::npos || nm.find("USER32") != std::string::npos) {
        w32_ret(ctx, 1, 0x7E410000u);
        return;
    }
    if (nm.find("kernel32") != std::string::npos || nm.find("KERNEL32") != std::string::npos) {
        w32_ret(ctx, 1, 0x7C800000u);
        return;
    }
    K32_LOG("LoadLibraryA(%s) -> 0", nm.c_str());
    w32_ret(ctx, 1, 0u);
}

void imp_KERNEL32_GetProcAddress(CpuContext* ctx) {
    uint32_t hMod = w32_arg(ctx, 0);
    uint32_t procVa = w32_arg(ctx, 1);
    if (procVa > 0xFFFFu) {
        std::string nm = w32_read_cstr(ctx->mem, procVa);
        if (hMod == 0x7E410000u && nm == "MessageBoxA") {
            w32_ret(ctx, 2, 0x00471228u);  // USER32!MessageBoxA IAT slot
            return;
        }
    }
    w32_ret(ctx, 2, 0u);
}

void imp_KERNEL32_GetCurrentProcess(CpuContext* ctx) { w32_ret(ctx, 0, kFakeProcessHandle); }
void imp_KERNEL32_GetCurrentProcessId(CpuContext* ctx) { w32_ret(ctx, 0, 1000u); }
void imp_KERNEL32_GetCurrentThreadId(CpuContext* ctx) { w32_ret(ctx, 0, Win32Runtime::currentThreadId()); }

void imp_KERNEL32_GetExitCodeProcess(CpuContext* ctx) {
    uint32_t lpCode = w32_arg(ctx, 1);
    if (lpCode) mem_wr32(ctx->mem, lpCode, 0u);
    w32_ret(ctx, 2, 1u);
}

void imp_KERNEL32_ExitProcess(CpuContext* ctx) {
    uint32_t code = w32_arg(ctx, 0);
    K32_LOG("ExitProcess(%u)", code);
    std::exit(static_cast<int>(code));
}

void imp_KERNEL32_TerminateProcess(CpuContext* ctx) {
    uint32_t code = w32_arg(ctx, 1);
    K32_LOG("TerminateProcess(%u)", code);
    std::exit(static_cast<int>(code));
}

void imp_KERNEL32_GetLastError(CpuContext* ctx) { w32_ret(ctx, 0, ctx->last_error); }
void imp_KERNEL32_SetLastError(CpuContext* ctx) {
    ctx->last_error = w32_arg(ctx, 0);
    w32_ret(ctx, 1, 0u);
}

void imp_KERNEL32_OutputDebugStringA(CpuContext* ctx) {
    std::string msg = w32_read_cstr(ctx->mem, w32_arg(ctx, 0));
    if (!msg.empty()) K32_LOG("DBG: %s", msg.c_str());
    w32_ret(ctx, 1, 0u);
}

void imp_KERNEL32_SetUnhandledExceptionFilter(CpuContext* ctx) { w32_ret(ctx, 1, 0u); }
void imp_KERNEL32_UnhandledExceptionFilter(CpuContext* ctx) { w32_ret(ctx, 1, 1u); }

void imp_KERNEL32_RaiseException(CpuContext* ctx) {
    uint32_t code = w32_arg(ctx, 0);
    K32_LOG("RaiseException(code=0x%08x esp=0x%08x)", code, ctx->esp);
    std::abort();
}

void imp_KERNEL32_RtlUnwind(CpuContext* ctx) {
    K32_LOG("RtlUnwind(target=0x%08x)", w32_arg(ctx, 0));
    w32_ret(ctx, 4, 0u);
}

/* ---------- Memory Management ---------- */

void imp_KERNEL32_HeapCreate(CpuContext* ctx) { w32_ret(ctx, 3, kFakeHeapHandle); }
void imp_KERNEL32_HeapDestroy(CpuContext* ctx) { w32_ret(ctx, 1, 1u); }

void imp_KERNEL32_HeapAlloc(CpuContext* ctx) {
    uint32_t flags = w32_arg(ctx, 1);
    uint32_t bytes = w32_arg(ctx, 2);
    uint32_t p = guestArena().alloc(bytes, (flags & 0x8u) != 0);
    w32_ret(ctx, 3, p);
}

void imp_KERNEL32_HeapReAlloc(CpuContext* ctx) {
    uint32_t flags = w32_arg(ctx, 1);
    uint32_t ptr = w32_arg(ctx, 2);
    uint32_t bytes = w32_arg(ctx, 3);
    uint32_t p = guestArena().realloc(ptr, bytes, (flags & 0x8u) != 0);
    w32_ret(ctx, 4, p);
}

void imp_KERNEL32_HeapFree(CpuContext* ctx) {
    uint32_t ptr = w32_arg(ctx, 2);
    w32_ret(ctx, 3, guestArena().free(ptr) ? 1u : 0u);
}

void imp_KERNEL32_HeapSize(CpuContext* ctx) {
    uint32_t ptr = w32_arg(ctx, 2);
    size_t sz = guestArena().blockSize(ptr);
    w32_ret(ctx, 3, sz ? static_cast<uint32_t>(sz) : 0xFFFFFFFFu);
}

void imp_KERNEL32_VirtualAlloc(CpuContext* ctx) {
    uint32_t addr = w32_arg(ctx, 0);
    uint32_t sz = w32_arg(ctx, 1);
    w32_ret(ctx, 4, guestArena().virtualAlloc(addr, sz));
}

void imp_KERNEL32_VirtualFree(CpuContext* ctx) {
    uint32_t addr = w32_arg(ctx, 0);
    uint32_t freeType = w32_arg(ctx, 2);
    if (freeType & 0x8000u) guestArena().virtualFree(addr);  // MEM_RELEASE
    w32_ret(ctx, 3, 1u);
}

void imp_KERNEL32_VirtualProtect(CpuContext* ctx) {
    uint32_t lpOld = w32_arg(ctx, 3);
    if (lpOld) mem_wr32(ctx->mem, lpOld, 0x04u);  // PAGE_READWRITE
    w32_ret(ctx, 4, 1u);
}

void imp_KERNEL32_VirtualQuery(CpuContext* ctx) {
    uint32_t addr = w32_arg(ctx, 0);
    uint32_t bufVa = w32_arg(ctx, 1);
    uint32_t len = w32_arg(ctx, 2);
    if (bufVa && len >= 28) {
        std::memset(ctx->mem + bufVa, 0, 28);
        mem_wr32(ctx->mem, bufVa + 0, addr & ~0xFFFu);
        mem_wr32(ctx->mem, bufVa + 4, addr & ~0xFFFu);
        mem_wr32(ctx->mem, bufVa + 8, 0x04u);
        mem_wr32(ctx->mem, bufVa + 12, 0x10000u);
        mem_wr32(ctx->mem, bufVa + 16, 0x1000u);  // MEM_COMMIT
        mem_wr32(ctx->mem, bufVa + 20, 0x04u);    // PAGE_READWRITE
        mem_wr32(ctx->mem, bufVa + 24, 0x20000u); // MEM_PRIVATE
        w32_ret(ctx, 3, 28u);
        return;
    }
    w32_ret(ctx, 3, 0u);
}

void imp_KERNEL32_IsBadReadPtr(CpuContext* ctx) {
    uint32_t p = w32_arg(ctx, 0);
    uint32_t sz = w32_arg(ctx, 1);
    w32_ret(ctx, 2, (sz == 0 || guestArena().isReadable(p, sz)) ? 0u : 1u);
}

void imp_KERNEL32_IsBadWritePtr(CpuContext* ctx) {
    uint32_t p = w32_arg(ctx, 0);
    uint32_t sz = w32_arg(ctx, 1);
    w32_ret(ctx, 2, (sz == 0 || guestArena().isWritable(p, sz)) ? 0u : 1u);
}

void imp_KERNEL32_IsBadCodePtr(CpuContext* ctx) {
    uint32_t p = w32_arg(ctx, 0);
    w32_ret(ctx, 1, guestArena().isReadable(p, 1) ? 0u : 1u);
}

/* ---------- Threading, Synchronization, & TLS ---------- */

void imp_KERNEL32_CreateThread(CpuContext* ctx) {
    uint32_t startVa = w32_arg(ctx, 2);
    uint32_t param = w32_arg(ctx, 3);
    uint32_t flags = w32_arg(ctx, 4);
    uint32_t tidPtr = w32_arg(ctx, 5);
    uint32_t tid = 0;
    uint32_t h = win32Runtime().createThread(startVa, param, (flags & 0x4u) != 0, tid);
    if (tidPtr) mem_wr32(ctx->mem, tidPtr, tid);
    w32_ret(ctx, 6, h);
}

void imp_KERNEL32_ResumeThread(CpuContext* ctx) {
    w32_ret(ctx, 1, win32Runtime().resumeThread(w32_arg(ctx, 0)));
}

void imp_KERNEL32_ExitThread(CpuContext* ctx) {
    uint32_t code = w32_arg(ctx, 0);
    win32ExitCurrentThread(code);
}

void imp_KERNEL32_CreateEventA(CpuContext* ctx) {
    bool manualReset = w32_arg(ctx, 1) != 0;
    bool initState = w32_arg(ctx, 2) != 0;
    std::string nm = w32_read_cstr(ctx->mem, w32_arg(ctx, 3));
    w32_ret(ctx, 4, win32Runtime().createEvent(manualReset, initState, nm));
}

void imp_KERNEL32_SetEvent(CpuContext* ctx) {
    w32_ret(ctx, 1, win32Runtime().setEvent(w32_arg(ctx, 0)) ? 1u : 0u);
}

void imp_KERNEL32_ResetEvent(CpuContext* ctx) {
    w32_ret(ctx, 1, win32Runtime().resetEvent(w32_arg(ctx, 0)) ? 1u : 0u);
}

void imp_KERNEL32_WaitForSingleObject(CpuContext* ctx) {
    w32_ret(ctx, 2, win32Runtime().waitForSingleObject(w32_arg(ctx, 0), w32_arg(ctx, 1)));
}

void imp_KERNEL32_InitializeCriticalSection(CpuContext* ctx) {
    // Lazily created on first EnterCriticalSection.
    w32_ret(ctx, 1, 0u);
}

void imp_KERNEL32_EnterCriticalSection(CpuContext* ctx) {
    win32Runtime().enterCriticalSection(w32_arg(ctx, 0));
    w32_ret(ctx, 1, 0u);
}

void imp_KERNEL32_LeaveCriticalSection(CpuContext* ctx) {
    win32Runtime().leaveCriticalSection(w32_arg(ctx, 0));
    w32_ret(ctx, 1, 0u);
}

void imp_KERNEL32_DeleteCriticalSection(CpuContext* ctx) {
    win32Runtime().deleteCriticalSection(w32_arg(ctx, 0));
    w32_ret(ctx, 1, 0u);
}

void imp_KERNEL32_InterlockedExchange(CpuContext* ctx) {
    uint32_t targetVa = w32_arg(ctx, 0);
    uint32_t val = w32_arg(ctx, 1);
    auto* ptr = reinterpret_cast<std::atomic<uint32_t>*>(ctx->mem + targetVa);
    uint32_t prev = ptr->exchange(val, std::memory_order_seq_cst);
    w32_ret(ctx, 2, prev);
}

void imp_KERNEL32_TlsAlloc(CpuContext* ctx) { w32_ret(ctx, 0, win32Runtime().tlsAlloc()); }
void imp_KERNEL32_TlsFree(CpuContext* ctx) { w32_ret(ctx, 1, win32Runtime().tlsFree(w32_arg(ctx, 0)) ? 1u : 0u); }
void imp_KERNEL32_TlsGetValue(CpuContext* ctx) {
    ctx->last_error = 0;
    w32_ret(ctx, 1, win32Runtime().tlsGet(w32_arg(ctx, 0)));
}
void imp_KERNEL32_TlsSetValue(CpuContext* ctx) {
    w32_ret(ctx, 2, win32Runtime().tlsSet(w32_arg(ctx, 0), w32_arg(ctx, 1)) ? 1u : 0u);
}

/* ---------- Time ---------- */

void imp_KERNEL32_GetTickCount(CpuContext* ctx) { w32_ret(ctx, 0, Win32Runtime::tickCountMs()); }

void imp_KERNEL32_Sleep(CpuContext* ctx) {
    uint32_t ms = w32_arg(ctx, 0);
    if (ms > 0) std::this_thread::sleep_for(std::chrono::milliseconds(ms));
    else std::this_thread::yield();
    w32_ret(ctx, 1, 0u);
}

void imp_KERNEL32_QueryPerformanceCounter(CpuContext* ctx) {
    uint32_t lpCount = w32_arg(ctx, 0);
    auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                  std::chrono::steady_clock::now().time_since_epoch())
                  .count();
    if (lpCount) mem_wr64(ctx->mem, lpCount, static_cast<uint64_t>(ns));
    w32_ret(ctx, 1, 1u);
}

void imp_KERNEL32_QueryPerformanceFrequency(CpuContext* ctx) {
    uint32_t lpFreq = w32_arg(ctx, 0);
    if (lpFreq) mem_wr64(ctx->mem, lpFreq, 1000000000ULL);
    w32_ret(ctx, 1, 1u);
}

void imp_KERNEL32_GetSystemTimeAsFileTime(CpuContext* ctx) {
    uint32_t lpFt = w32_arg(ctx, 0);
    if (lpFt) mem_wr64(ctx->mem, lpFt, unixToFileTime(std::time(nullptr)));
    w32_ret(ctx, 1, 0u);
}

void imp_KERNEL32_FileTimeToLocalFileTime(CpuContext* ctx) {
    uint32_t lpIn = w32_arg(ctx, 0);
    uint32_t lpOut = w32_arg(ctx, 1);
    if (lpIn && lpOut) mem_wr64(ctx->mem, lpOut, mem_rd64(ctx->mem, lpIn));
    w32_ret(ctx, 2, 1u);
}

void imp_KERNEL32_FileTimeToSystemTime(CpuContext* ctx) {
    uint32_t lpFt = w32_arg(ctx, 0);
    uint32_t lpSt = w32_arg(ctx, 1);
    if (lpFt && lpSt) {
        uint64_t ft = mem_rd64(ctx->mem, lpFt);
        time_t t = static_cast<time_t>((ft / 10000000ULL) - 11644473600ULL);
        struct tm tmVal {};
        gmtime_r(&t, &tmVal);
        writeSystemTime(ctx->mem, lpSt, tmVal);
    }
    w32_ret(ctx, 2, 1u);
}

void imp_KERNEL32_GetTimeZoneInformation(CpuContext* ctx) {
    uint32_t lpTz = w32_arg(ctx, 0);
    if (lpTz) std::memset(ctx->mem + lpTz, 0, 172);
    w32_ret(ctx, 1, 0u);  // TIME_ZONE_ID_UNKNOWN (UTC)
}

/* ---------- File I/O & Directory Search ---------- */

void imp_KERNEL32_GetStdHandle(CpuContext* ctx) {
    uint32_t nStd = w32_arg(ctx, 0);
    if (nStd == 0xFFFFFFF6u) w32_ret(ctx, 1, kStdInputHandle);
    else if (nStd == 0xFFFFFFF5u) w32_ret(ctx, 1, kStdOutputHandle);
    else if (nStd == 0xFFFFFFF4u) w32_ret(ctx, 1, kStdErrorHandle);
    else w32_ret(ctx, 1, kInvalidHandle);
}

void imp_KERNEL32_SetStdHandle(CpuContext* ctx) { w32_ret(ctx, 2, 1u); }
void imp_KERNEL32_SetHandleCount(CpuContext* ctx) { w32_ret(ctx, 1, w32_arg(ctx, 0)); }

void imp_KERNEL32_GetFileType(CpuContext* ctx) {
    w32_ret(ctx, 1, win32Runtime().getFileType(w32_arg(ctx, 0)));
}

void imp_KERNEL32_CreateFileA(CpuContext* ctx) {
    std::string path = w32_read_cstr(ctx->mem, w32_arg(ctx, 0));
    uint32_t access = w32_arg(ctx, 1);
    uint32_t disp = w32_arg(ctx, 4);
    uint32_t err = 0;
    uint32_t h = win32Runtime().openFile(path, access, disp, err);
    ctx->last_error = err;
    w32_ret(ctx, 7, h);
}

void imp_KERNEL32_ReadFile(CpuContext* ctx) {
    uint32_t h = w32_arg(ctx, 0);
    uint32_t bufVa = w32_arg(ctx, 1);
    uint32_t toRead = w32_arg(ctx, 2);
    uint32_t lpRead = w32_arg(ctx, 3);
    uint32_t got = 0;
    bool ok = win32Runtime().readFile(h, ctx->mem + bufVa, toRead, got);
    if (lpRead) mem_wr32(ctx->mem, lpRead, got);
    w32_ret(ctx, 5, ok ? 1u : 0u);
}

void imp_KERNEL32_WriteFile(CpuContext* ctx) {
    uint32_t h = w32_arg(ctx, 0);
    uint32_t bufVa = w32_arg(ctx, 1);
    uint32_t toWrite = w32_arg(ctx, 2);
    uint32_t lpWritten = w32_arg(ctx, 3);
    uint32_t written = 0;
    bool ok = win32Runtime().writeFile(h, ctx->mem + bufVa, toWrite, written);
    if (lpWritten) mem_wr32(ctx->mem, lpWritten, written);
    w32_ret(ctx, 5, ok ? 1u : 0u);
}

void imp_KERNEL32_SetFilePointer(CpuContext* ctx) {
    uint32_t h = w32_arg(ctx, 0);
    int32_t dist = static_cast<int32_t>(w32_arg(ctx, 1));
    uint32_t lpHigh = w32_arg(ctx, 2);
    uint32_t method = w32_arg(ctx, 3);
    bool ok = false;
    uint32_t pos = win32Runtime().seekFile(h, dist, method, ok);
    if (lpHigh && ok) mem_wr32(ctx->mem, lpHigh, 0u);
    ctx->last_error = ok ? 0u : 6u;
    w32_ret(ctx, 4, pos);
}

void imp_KERNEL32_SetEndOfFile(CpuContext* ctx) {
    w32_ret(ctx, 1, win32Runtime().setEndOfFile(w32_arg(ctx, 0)) ? 1u : 0u);
}

void imp_KERNEL32_FlushFileBuffers(CpuContext* ctx) {
    w32_ret(ctx, 1, win32Runtime().flushFile(w32_arg(ctx, 0)) ? 1u : 0u);
}

void imp_KERNEL32_CloseHandle(CpuContext* ctx) {
    w32_ret(ctx, 1, win32Runtime().closeHandle(w32_arg(ctx, 0)) ? 1u : 0u);
}

void imp_KERNEL32_FindFirstFileA(CpuContext* ctx) {
    std::string pat = w32_read_cstr(ctx->mem, w32_arg(ctx, 0));
    uint32_t lpData = w32_arg(ctx, 1);
    FindItem item;
    uint32_t h = win32Runtime().findFirstFile(pat, item);
    if (h != kInvalidHandle && lpData) {
        writeFindDataA(ctx->mem, lpData, item);
        ctx->last_error = 0;
    } else {
        ctx->last_error = 2u;  // ERROR_FILE_NOT_FOUND
    }
    w32_ret(ctx, 2, h);
}

void imp_KERNEL32_FindNextFileA(CpuContext* ctx) {
    uint32_t h = w32_arg(ctx, 0);
    uint32_t lpData = w32_arg(ctx, 1);
    FindItem item;
    if (win32Runtime().findNextFile(h, item)) {
        if (lpData) writeFindDataA(ctx->mem, lpData, item);
        ctx->last_error = 0;
        w32_ret(ctx, 2, 1u);
        return;
    }
    ctx->last_error = 18u;  // ERROR_NO_MORE_FILES
    w32_ret(ctx, 2, 0u);
}

void imp_KERNEL32_FindClose(CpuContext* ctx) {
    w32_ret(ctx, 1, win32Runtime().closeHandle(w32_arg(ctx, 0)) ? 1u : 0u);
}

void imp_KERNEL32_GetCurrentDirectoryA(CpuContext* ctx) {
    uint32_t bufLen = w32_arg(ctx, 0);
    uint32_t bufVa = w32_arg(ctx, 1);
    const std::string dir = win32Runtime().currentDir();
    if (bufVa && bufLen > dir.size()) {
        std::memcpy(ctx->mem + bufVa, dir.c_str(), dir.size() + 1);
        w32_ret(ctx, 2, static_cast<uint32_t>(dir.size()));
        return;
    }
    w32_ret(ctx, 2, static_cast<uint32_t>(dir.size() + 1));
}

void imp_KERNEL32_SetCurrentDirectoryA(CpuContext* ctx) {
    win32Runtime().setCurrentDir(w32_read_cstr(ctx->mem, w32_arg(ctx, 0)));
    w32_ret(ctx, 1, 1u);
}

/* ---------- Codepages, Locale, & String Conversion ---------- */

void imp_KERNEL32_GetACP(CpuContext* ctx) { w32_ret(ctx, 0, 1252u); }
void imp_KERNEL32_GetOEMCP(CpuContext* ctx) { w32_ret(ctx, 0, 437u); }

void imp_KERNEL32_GetCPInfo(CpuContext* ctx) {
    uint32_t lpInfo = w32_arg(ctx, 1);
    if (lpInfo) {
        std::memset(ctx->mem + lpInfo, 0, 20);
        mem_wr32(ctx->mem, lpInfo + 0, 1u);   // MaxCharSize = 1 (SBCS)
        ctx->mem[lpInfo + 4] = '?';           // DefaultChar
    }
    w32_ret(ctx, 2, 1u);
}

void imp_KERNEL32_GetLocaleInfoA(CpuContext* ctx) {
    uint32_t lctype = w32_arg(ctx, 1) & 0xFFFFu;
    uint32_t bufVa = w32_arg(ctx, 2);
    uint32_t cch = w32_arg(ctx, 3);
    std::string val = "1252";
    if (lctype == 0x000Eu) val = ".";       // LOCALE_SDECIMAL
    else if (lctype == 0x000Fu) val = ",";  // LOCALE_STHOUSAND
    uint32_t need = static_cast<uint32_t>(val.size() + 1);
    if (cch == 0) {
        w32_ret(ctx, 4, need);
        return;
    }
    if (bufVa && cch >= need) {
        std::memcpy(ctx->mem + bufVa, val.c_str(), need);
        w32_ret(ctx, 4, need);
        return;
    }
    w32_ret(ctx, 4, 0u);
}

void imp_KERNEL32_MultiByteToWideChar(CpuContext* ctx) {
    uint32_t srcVa = w32_arg(ctx, 2);
    int32_t cbSrc = static_cast<int32_t>(w32_arg(ctx, 3));
    uint32_t dstVa = w32_arg(ctx, 4);
    int32_t cchDst = static_cast<int32_t>(w32_arg(ctx, 5));
    if (!srcVa) {
        w32_ret(ctx, 6, 0u);
        return;
    }
    size_t len = (cbSrc < 0) ? (w32_read_cstr(ctx->mem, srcVa).size() + 1) : static_cast<size_t>(cbSrc);
    if (cchDst == 0) {
        w32_ret(ctx, 6, static_cast<uint32_t>(len));
        return;
    }
    size_t n = std::min<size_t>(len, static_cast<size_t>(cchDst));
    for (size_t i = 0; i < n; ++i) {
        mem_wr16(ctx->mem, dstVa + static_cast<uint32_t>(i * 2), ctx->mem[srcVa + i]);
    }
    w32_ret(ctx, 6, static_cast<uint32_t>(n));
}

void imp_KERNEL32_WideCharToMultiByte(CpuContext* ctx) {
    uint32_t srcVa = w32_arg(ctx, 2);
    int32_t cchSrc = static_cast<int32_t>(w32_arg(ctx, 3));
    uint32_t dstVa = w32_arg(ctx, 4);
    int32_t cbDst = static_cast<int32_t>(w32_arg(ctx, 5));
    uint32_t lpUsedDef = w32_arg(ctx, 7);
    if (lpUsedDef) mem_wr32(ctx->mem, lpUsedDef, 0u);
    if (!srcVa) {
        w32_ret(ctx, 8, 0u);
        return;
    }
    size_t len = (cchSrc < 0) ? (w32_read_wstr(ctx->mem, srcVa).size() + 1) : static_cast<size_t>(cchSrc);
    if (cbDst == 0) {
        w32_ret(ctx, 8, static_cast<uint32_t>(len));
        return;
    }
    size_t n = std::min<size_t>(len, static_cast<size_t>(cbDst));
    for (size_t i = 0; i < n; ++i) {
        uint16_t wc = mem_rd16(ctx->mem, srcVa + static_cast<uint32_t>(i * 2));
        ctx->mem[dstVa + i] = (wc < 256u) ? static_cast<uint8_t>(wc) : static_cast<uint8_t>('?');
    }
    w32_ret(ctx, 8, static_cast<uint32_t>(n));
}

void imp_KERNEL32_GetStringTypeA(CpuContext* ctx) {
    // 5 args: Locale, dwInfoType, lpSrcStr, cchSrc, lpCharType
    uint32_t infoType = w32_arg(ctx, 1);
    uint32_t srcVa = w32_arg(ctx, 2);
    int32_t cch = static_cast<int32_t>(w32_arg(ctx, 3));
    uint32_t dstVa = w32_arg(ctx, 4);
    size_t len = (cch < 0) ? (w32_read_cstr(ctx->mem, srcVa).size() + 1) : static_cast<size_t>(cch);
    for (size_t i = 0; i < len; ++i) {
        uint16_t v = (infoType == 1u) ? charTypeC1(ctx->mem[srcVa + i]) : 0u;
        mem_wr16(ctx->mem, dstVa + static_cast<uint32_t>(i * 2), v);
    }
    w32_ret(ctx, 5, 1u);
}

void imp_KERNEL32_GetStringTypeW(CpuContext* ctx) {
    // 4 args: dwInfoType, lpSrcStr, cchSrc, lpCharType
    uint32_t infoType = w32_arg(ctx, 0);
    uint32_t srcVa = w32_arg(ctx, 1);
    int32_t cch = static_cast<int32_t>(w32_arg(ctx, 2));
    uint32_t dstVa = w32_arg(ctx, 3);
    size_t len = (cch < 0) ? (w32_read_wstr(ctx->mem, srcVa).size() + 1) : static_cast<size_t>(cch);
    for (size_t i = 0; i < len; ++i) {
        uint16_t ch = mem_rd16(ctx->mem, srcVa + static_cast<uint32_t>(i * 2));
        uint16_t v = (infoType == 1u) ? charTypeC1(ch) : 0u;
        mem_wr16(ctx->mem, dstVa + static_cast<uint32_t>(i * 2), v);
    }
    w32_ret(ctx, 4, 1u);
}

void imp_KERNEL32_CompareStringA(CpuContext* ctx) {
    uint32_t flags = w32_arg(ctx, 1);
    uint32_t s1Va = w32_arg(ctx, 2);
    int32_t n1 = static_cast<int32_t>(w32_arg(ctx, 3));
    uint32_t s2Va = w32_arg(ctx, 4);
    int32_t n2 = static_cast<int32_t>(w32_arg(ctx, 5));
    std::string a = (n1 < 0) ? w32_read_cstr(ctx->mem, s1Va)
                             : std::string(reinterpret_cast<const char*>(ctx->mem + s1Va), n1);
    std::string b = (n2 < 0) ? w32_read_cstr(ctx->mem, s2Va)
                             : std::string(reinterpret_cast<const char*>(ctx->mem + s2Va), n2);
    const bool nocase = (flags & 1u) != 0;  // NORM_IGNORECASE
    size_t m = std::min(a.size(), b.size());
    for (size_t i = 0; i < m; ++i) {
        unsigned char ca = static_cast<unsigned char>(a[i]);
        unsigned char cb = static_cast<unsigned char>(b[i]);
        if (nocase) {
            ca = static_cast<unsigned char>(std::tolower(ca));
            cb = static_cast<unsigned char>(std::tolower(cb));
        }
        if (ca < cb) { w32_ret(ctx, 6, 1u); return; }  // CSTR_LESS_THAN
        if (ca > cb) { w32_ret(ctx, 6, 3u); return; }  // CSTR_GREATER_THAN
    }
    if (a.size() < b.size()) w32_ret(ctx, 6, 1u);
    else if (a.size() > b.size()) w32_ret(ctx, 6, 3u);
    else w32_ret(ctx, 6, 2u);  // CSTR_EQUAL
}

void imp_KERNEL32_CompareStringW(CpuContext* ctx) {
    uint32_t flags = w32_arg(ctx, 1);
    uint32_t s1Va = w32_arg(ctx, 2);
    int32_t n1 = static_cast<int32_t>(w32_arg(ctx, 3));
    uint32_t s2Va = w32_arg(ctx, 4);
    int32_t n2 = static_cast<int32_t>(w32_arg(ctx, 5));
    std::u16string a = (n1 < 0) ? w32_read_wstr(ctx->mem, s1Va) : std::u16string(n1, 0);
    if (n1 >= 0) for (int32_t i = 0; i < n1; ++i) a[i] = mem_rd16(ctx->mem, s1Va + i * 2);
    std::u16string b = (n2 < 0) ? w32_read_wstr(ctx->mem, s2Va) : std::u16string(n2, 0);
    if (n2 >= 0) for (int32_t i = 0; i < n2; ++i) b[i] = mem_rd16(ctx->mem, s2Va + i * 2);
    const bool nocase = (flags & 1u) != 0;
    size_t m = std::min(a.size(), b.size());
    for (size_t i = 0; i < m; ++i) {
        uint16_t ca = a[i], cb = b[i];
        if (nocase) {
            if (ca >= 'A' && ca <= 'Z') ca += 32;
            if (cb >= 'A' && cb <= 'Z') cb += 32;
        }
        if (ca < cb) { w32_ret(ctx, 6, 1u); return; }
        if (ca > cb) { w32_ret(ctx, 6, 3u); return; }
    }
    if (a.size() < b.size()) w32_ret(ctx, 6, 1u);
    else if (a.size() > b.size()) w32_ret(ctx, 6, 3u);
    else w32_ret(ctx, 6, 2u);
}

void imp_KERNEL32_LCMapStringA(CpuContext* ctx) {
    uint32_t flags = w32_arg(ctx, 1);
    uint32_t srcVa = w32_arg(ctx, 2);
    int32_t cchSrc = static_cast<int32_t>(w32_arg(ctx, 3));
    uint32_t dstVa = w32_arg(ctx, 4);
    int32_t cchDst = static_cast<int32_t>(w32_arg(ctx, 5));
    size_t len = (cchSrc < 0) ? (w32_read_cstr(ctx->mem, srcVa).size() + 1) : static_cast<size_t>(cchSrc);
    if (cchDst == 0) { w32_ret(ctx, 6, static_cast<uint32_t>(len)); return; }
    size_t n = std::min<size_t>(len, static_cast<size_t>(cchDst));
    for (size_t i = 0; i < n; ++i) {
        unsigned char c = ctx->mem[srcVa + i];
        if (flags & 0x100u) c = static_cast<unsigned char>(std::tolower(c));       // LCMAP_LOWERCASE
        else if (flags & 0x200u) c = static_cast<unsigned char>(std::toupper(c));  // LCMAP_UPPERCASE
        ctx->mem[dstVa + i] = c;
    }
    w32_ret(ctx, 6, static_cast<uint32_t>(n));
}

void imp_KERNEL32_LCMapStringW(CpuContext* ctx) {
    uint32_t flags = w32_arg(ctx, 1);
    uint32_t srcVa = w32_arg(ctx, 2);
    int32_t cchSrc = static_cast<int32_t>(w32_arg(ctx, 3));
    uint32_t dstVa = w32_arg(ctx, 4);
    int32_t cchDst = static_cast<int32_t>(w32_arg(ctx, 5));
    size_t len = (cchSrc < 0) ? (w32_read_wstr(ctx->mem, srcVa).size() + 1) : static_cast<size_t>(cchSrc);
    if (cchDst == 0) { w32_ret(ctx, 6, static_cast<uint32_t>(len)); return; }
    size_t n = std::min<size_t>(len, static_cast<size_t>(cchDst));
    for (size_t i = 0; i < n; ++i) {
        uint16_t c = mem_rd16(ctx->mem, srcVa + static_cast<uint32_t>(i * 2));
        if ((flags & 0x100u) && c >= 'A' && c <= 'Z') c += 32;
        else if ((flags & 0x200u) && c >= 'a' && c <= 'z') c -= 32;
        mem_wr16(ctx->mem, dstVa + static_cast<uint32_t>(i * 2), c);
    }
    w32_ret(ctx, 6, static_cast<uint32_t>(n));
}

}  // extern "C"
