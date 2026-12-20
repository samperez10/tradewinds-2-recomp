#ifndef TW2_GUEST_ARENA_H
#define TW2_GUEST_ARENA_H

#include "recomp_runtime.h"

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace tw2 {

// Guest virtual address map inside the 4 GB PROT_NONE mmap reservation.
constexpr uint32_t kGuestTebBase     = 0x000F0000u;  // 16 x 4 KB fake TIBs
constexpr uint32_t kGuestTebStride   = 0x00001000u;
constexpr uint32_t kGuestStackBase   = 0x00100000u;  // Main + 16 worker stacks (1 MB each)
constexpr uint32_t kGuestStackStride = 0x00100000u;
constexpr uint32_t kGuestImageBase   = 0x00400000u;  // Retail Tradewinds2.exe preferred base
constexpr uint32_t kGuestStaticBase  = 0x02000000u;  // CmdLine, EnvA/W, ModuleName, etc.
constexpr uint32_t kGuestStaticSize  = 0x00100000u;
constexpr uint32_t kGuestHeapBase    = 0x10000000u;  // 1 GB dynamic heap + VirtualAlloc
constexpr uint32_t kGuestHeapLimit   = 0x50000000u;

class GuestArena {
public:
    GuestArena() = default;
    ~GuestArena();

    GuestArena(const GuestArena&) = delete;
    GuestArena& operator=(const GuestArena&) = delete;

    // Reserve 4 GB virtual window and commit static + initial heap regions.
    bool init();

    // Load PE image bytes into kGuestImageBase (0x00400000).
    bool loadPeFromBytes(const uint8_t* raw, size_t size);
    bool loadPeFromFile(const std::string& path);

    uint8_t* base() const { return base_; }
    uint32_t imageSize() const { return imageSize_; }

    // Allocate a thread stack + TIB slot (slot 0 = main thread).
    bool allocThreadSlot(uint32_t& outStackTop, uint32_t& outTebVa);

    // Static string bump allocator in kGuestStaticBase (never freed).
    uint32_t allocStaticBytes(const void* data, size_t len, size_t align = 4);
    uint32_t allocStaticStringA(const std::string& s);
    uint32_t allocStaticStringW(const std::string& ascii);

    // Pre-allocated standard Win32 strings.
    uint32_t cmdLineVa() const { return cmdLineVa_; }
    uint32_t envAVa() const { return envAVa_; }
    uint32_t envWVa() const { return envWVa_; }

    // Thread-safe dynamic allocator backing HeapAlloc / VirtualAlloc.
    uint32_t alloc(size_t size, bool zero);
    uint32_t realloc(uint32_t ptr, size_t newSize, bool zero);
    bool free(uint32_t ptr);
    size_t blockSize(uint32_t ptr) const;

    // Page-aligned VirtualAlloc / VirtualFree / VirtualQuery support.
    uint32_t virtualAlloc(uint32_t desiredAddr, size_t size);
    bool virtualFree(uint32_t addr);
    bool isReadable(uint32_t addr, size_t len) const;
    bool isWritable(uint32_t addr, size_t len) const;

private:
    bool ensureHeapCommittedLocked(uint32_t endVa);

    uint8_t* base_ = nullptr;
    uint32_t imageSize_ = 0;

    mutable std::mutex mu_;
    uint32_t nextThreadSlot_ = 0;
    uint32_t staticCursor_ = kGuestStaticBase;

    uint32_t cmdLineVa_ = 0;
    uint32_t envAVa_ = 0;
    uint32_t envWVa_ = 0;

    uint32_t heapCursor_ = kGuestHeapBase;
    uint32_t heapCommittedEnd_ = kGuestHeapBase;
    std::unordered_map<uint32_t, size_t> allocSizes_;
    std::unordered_map<size_t, std::vector<uint32_t>> freeBuckets_;
};

// Global singleton arena & runtime helpers shared across Win32/GapiDraw/BASS shims.
GuestArena& guestArena();

// Win32 __stdcall argument / return helpers.
static inline uint32_t w32_arg(const CpuContext* ctx, uint32_t idx) {
    return mem_rd32(ctx->mem, ctx->esp + 4u + idx * 4u);
}

static inline void w32_ret(CpuContext* ctx, uint32_t nargs, uint32_t retval) {
    ctx->eax = retval;
    (void)pop32(ctx);
    ctx->esp += nargs * 4u;
}

static inline std::string w32_read_cstr(const uint8_t* mem, uint32_t va, size_t maxLen = 4096) {
    if (va == 0) return "";
    std::string out;
    out.reserve(64);
    for (size_t i = 0; i < maxLen; ++i) {
        char c = static_cast<char>(mem[va + i]);
        if (c == '\0') break;
        out.push_back(c);
    }
    return out;
}

static inline std::u16string w32_read_wstr(const uint8_t* mem, uint32_t va, size_t maxChars = 4096) {
    if (va == 0) return u"";
    std::u16string out;
    out.reserve(64);
    for (size_t i = 0; i < maxChars; ++i) {
        char16_t c = static_cast<char16_t>(mem_rd16(mem, va + static_cast<uint32_t>(i * 2)));
        if (c == 0) break;
        out.push_back(c);
    }
    return out;
}

}  // namespace tw2

#endif  // TW2_GUEST_ARENA_H
