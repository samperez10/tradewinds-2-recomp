// M1 Host Smoke Runner: maps retail Tradewinds2.exe into a 4 GB PROT_NONE
// mmap guest arena, initializes CpuContext, calls real OEP sub_45cabe(&ctx),
// and verifies execution reaches the first Win32 import (KERNEL32!GetVersionExA).

#include "recomp_decls.h"
#include "recomp_imports.h"
#include "recomp_runtime.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <sys/mman.h>
#include <vector>

namespace {

constexpr uint32_t kImageBase = 0x00400000u;
constexpr uint32_t kStackBase = 0x00100000u;
constexpr uint32_t kStackSize = 0x00100000u;
constexpr uint32_t kTebBase   = 0x000F0000u;
constexpr uint32_t kTebSize   = 0x00001000u;

uint16_t rd16(const uint8_t* p) {
    uint16_t v;
    std::memcpy(&v, p, 2);
    return v;
}

uint32_t rd32(const uint8_t* p) {
    uint32_t v;
    std::memcpy(&v, p, 4);
    return v;
}

uint32_t pageDown(uint32_t v) { return v & ~0xFFFu; }
uint32_t pageUp(uint32_t v) { return (v + 0xFFFu) & ~0xFFFu; }

bool mapPeIntoArena(uint8_t* arena, const std::string& path) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) {
        std::fprintf(stderr, "smoke: cannot open %s\n", path.c_str());
        return false;
    }
    const size_t fileSize = static_cast<size_t>(f.tellg());
    f.seekg(0);
    std::vector<uint8_t> raw(fileSize);
    if (!f.read(reinterpret_cast<char*>(raw.data()), static_cast<std::streamsize>(fileSize))) {
        std::fprintf(stderr, "smoke: short read\n");
        return false;
    }
    if (fileSize < 0x100 || raw[0] != 'M' || raw[1] != 'Z') {
        std::fprintf(stderr, "smoke: bad MZ header\n");
        return false;
    }
    const uint32_t peOff = rd32(raw.data() + 0x3C);
    if (peOff + 0xF8 > fileSize || std::memcmp(raw.data() + peOff, "PE\0\0", 4) != 0) {
        std::fprintf(stderr, "smoke: bad PE header\n");
        return false;
    }
    const uint16_t numSections = rd16(raw.data() + peOff + 6);
    const uint16_t optSize = rd16(raw.data() + peOff + 20);
    const uint32_t imageBase = rd32(raw.data() + peOff + 24 + 28);
    const uint32_t sizeOfImage = rd32(raw.data() + peOff + 24 + 56);
    const uint32_t sizeOfHeaders = rd32(raw.data() + peOff + 24 + 60);
    if (imageBase != kImageBase) {
        std::fprintf(stderr, "smoke: unexpected ImageBase 0x%08x\n", imageBase);
        return false;
    }

    // Commit full image RW while loading headers + sections
    if (mprotect(arena + imageBase, pageUp(sizeOfImage), PROT_READ | PROT_WRITE) != 0) {
        std::perror("mprotect image");
        return false;
    }
    std::memset(arena + imageBase, 0, pageUp(sizeOfImage));
    std::memcpy(arena + imageBase, raw.data(), std::min<size_t>(sizeOfHeaders, fileSize));

    const uint32_t secOff = peOff + 24 + optSize;
    for (uint16_t i = 0; i < numSections; ++i) {
        const uint8_t* sh = raw.data() + secOff + i * 40;
        const uint32_t vaddr = rd32(sh + 12);
        const uint32_t rawSize = rd32(sh + 16);
        const uint32_t rawPtr = rd32(sh + 20);
        if (rawSize > 0 && rawPtr + rawSize <= fileSize) {
            std::memcpy(arena + imageBase + vaddr, raw.data() + rawPtr, rawSize);
        }
    }

    // Protect read-only sections (.text, .rsrc; keep .rdata/.data RW if needed for IAT/globals)
    for (uint16_t i = 0; i < numSections; ++i) {
        const uint8_t* sh = raw.data() + secOff + i * 40;
        const uint32_t vsize = rd32(sh + 8);
        const uint32_t vaddr = rd32(sh + 12);
        const uint32_t chars = rd32(sh + 36);
        const bool writable = (chars & 0x80000000u) != 0;
        if (!writable) {
            mprotect(arena + pageDown(imageBase + vaddr), pageUp(vsize), PROT_READ);
        }
    }
    return true;
}

}  // namespace

extern "C" {

void tw2_cpuid(CpuContext* ctx) {
    // Report standard 32-bit x86 without SSE2 so CRT takes scalar paths.
    if (ctx->eax == 0) {
        ctx->eax = 1;
        ctx->ebx = 0x756e6547u;  // "Genu"
        ctx->edx = 0x49656e69u;  // "ineI"
        ctx->ecx = 0x6c65746eu;  // "ntel"
    } else {
        ctx->eax = 0x00000680u;
        ctx->ebx = 0;
        ctx->ecx = 0;
        ctx->edx = 0x00000001u;  // FPU present, SSE/SSE2 = 0
    }
}

void tw2_import_call(CpuContext* ctx, uint32_t iat_va, const char* dll, const char* sym) {
    const uint32_t ret_va = mem_rd32(ctx->mem, ctx->esp);
    const uint32_t arg0 = mem_rd32(ctx->mem, ctx->esp + 4);
    const uint32_t arg0_dword0 = (arg0 >= kStackBase && arg0 < kStackBase + kStackSize)
                                     ? mem_rd32(ctx->mem, arg0)
                                     : 0;
    std::printf("M1 SMOKE HIT IMPORT: %s!%s (IAT=0x%08x, ret=0x%08x, esp=0x%08x, arg0=0x%08x [*arg0=0x%x])\n",
                dll, sym, iat_va, ret_va, ctx->esp, arg0, arg0_dword0);
    std::printf("  regs: eax=0x%08x ebp=0x%08x fs0=0x%08x\n", ctx->eax, ctx->ebp, ctx->fs0);
    if (std::strcmp(dll, "KERNEL32.dll") == 0 && std::strcmp(sym, "GetVersionExA") == 0 &&
        ret_va == 0x0045CAE4u && arg0_dword0 == 0x94u) {
        std::printf("M1 SMOKE PASS: OEP 0x0045CABE executed __SEH_prolog + _alloca_probe and reached GetVersionExA(dwOSVersionInfoSize=0x94)!\n");
        std::exit(0);
    }
    std::fprintf(stderr, "M1 SMOKE FAIL: unexpected import %s!%s\n", dll, sym);
    std::exit(1);
}

void tw2_unimplemented(CpuContext* ctx, uint32_t va, const char* msg) {
    std::fprintf(stderr, "M1 SMOKE TRAP at 0x%08x: %s (esp=0x%08x)\n", va, msg, ctx->esp);
    std::exit(2);
}

}  // extern "C"

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: %s /path/to/Tradewinds2.exe\n", argv[0]);
        return 2;
    }

    void* rawArena = mmap(nullptr, 1ULL << 32, PROT_NONE,
                          MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (rawArena == MAP_FAILED) {
        std::perror("mmap 4GB arena");
        return 2;
    }
    uint8_t* arena = static_cast<uint8_t*>(rawArena);

    if (!mapPeIntoArena(arena, argv[1])) return 2;

    if (mprotect(arena + kStackBase, kStackSize, PROT_READ | PROT_WRITE) != 0 ||
        mprotect(arena + kTebBase, kTebSize, PROT_READ | PROT_WRITE) != 0) {
        std::perror("mprotect stack/teb");
        return 2;
    }

    CpuContext ctx{};
    ctx.mem = arena;
    ctx.esp = kStackBase + kStackSize - 0x1000u;
    ctx.fs0 = 0xFFFFFFFFu;
    ctx.teb_self = kTebBase;
    ctx.fpu_cw = 0x027Fu;
    mem_wr32(arena, kTebBase + 0x00, ctx.fs0);
    mem_wr32(arena, kTebBase + 0x18, kTebBase);

    // Push synthetic return address and enter real OEP 0x0045CABE (WinMainCRTStartup)
    push32(&ctx, 0xDEAD0001u);
    sub_45cabe(&ctx);

    std::fprintf(stderr, "M1 SMOKE FAIL: sub_45cabe returned unexpectedly\n");
    return 1;
}
