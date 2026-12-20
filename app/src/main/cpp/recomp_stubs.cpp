// Android runtime hooks for tw2_recomp (M1 bridge; replaced by full Win32,
// GapiDraw36, and BASS12 shims in M3-M6).

#include "recomp_decls.h"
#include "recomp_runtime.h"

#include <android/log.h>
#include <cstdlib>

#define RECOMP_TAG "tw2-recomp"

extern "C" {

void tw2_cpuid(CpuContext* ctx) {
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
    __android_log_print(ANDROID_LOG_ERROR, RECOMP_TAG,
                        "unimplemented import %s!%s (IAT=0x%08x esp=0x%08x)",
                        dll, sym, iat_va, ctx->esp);
    std::abort();
}

void tw2_unimplemented(CpuContext* ctx, uint32_t va, const char* msg) {
    __android_log_print(ANDROID_LOG_ERROR, RECOMP_TAG,
                        "unimplemented trap at 0x%08x: %s (esp=0x%08x)",
                        va, msg, ctx->esp);
    std::abort();
}

// Keep a reference to the real OEP symbol so the linker verifies full closure.
void (*tw2_get_oep_fn(void))(CpuContext*) {
    return &sub_45cabe;
}

}  // extern "C"
