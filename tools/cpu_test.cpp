// M2 CPU Semantics Verification Suite for recomp_runtime.h.
// Exercises every x86 semantic relied upon by lifted Tradewinds2.exe code:
// partial registers, CF/OF/SF/ZF/PF flags, adc/sbb/neg-sbb-inc, inc/dec CF
// preservation, shifts/rcr, mul/imul/div/idiv, DF=0/1 string ops, x87 stack +
// fnstsw comparisons + fldcw rounding modes + 80-bit tbyte conversion, fs:[0].

#include "recomp_runtime.h"

#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// Stub callbacks required by recomp_runtime.h declarations (unused here)
extern "C" {
void tw2_dispatch(CpuContext*, uint32_t) {}
void tw2_import_call(CpuContext*, uint32_t, const char*, const char*) {}
void tw2_unimplemented(CpuContext*, uint32_t, const char*) {}
void tw2_cpuid(CpuContext*) {}
}

namespace {

int g_failures = 0;

#define CHECK(cond, msg)                                                           \
    do {                                                                           \
        if (!(cond)) {                                                             \
            std::fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
            ++g_failures;                                                          \
        }                                                                          \
    } while (0)

CpuContext makeCtx(uint8_t* mem) {
    CpuContext ctx{};
    ctx.mem = mem;
    ctx.esp = 0x2000u;
    ctx.fpu_cw = 0x027Fu;
    ctx.fs0 = 0xFFFFFFFFu;
    ctx.teb_self = 0x1000u;
    mem_wr32(mem, ctx.teb_self + 0x00, ctx.fs0);
    mem_wr32(mem, ctx.teb_self + 0x18, ctx.teb_self);
    return ctx;
}

void testPartialRegs() {
    uint32_t r = 0x12345678u;
    CHECK(reg_get8l(r) == 0x78u, "al");
    CHECK(reg_get8h(r) == 0x56u, "ah");
    CHECK(reg_get16(r) == 0x5678u, "ax");
    reg_set8l(&r, 0xABu);
    CHECK(r == 0x123456ABu, "set al preserves upper bytes");
    reg_set8h(&r, 0xCDu);
    CHECK(r == 0x1234CDABu, "set ah preserves other bytes");
    reg_set16(&r, 0x9988u);
    CHECK(r == 0x12349988u, "set ax preserves upper 16 bits");
}

void testAddSubAdcSbbNeg(uint8_t* mem) {
    CpuContext c = makeCtx(mem);

    // Signed overflow + no carry: 0x7FFFFFFF + 1 -> 0x80000000
    uint32_t r = alu_add32(&c, 0x7FFFFFFFu, 1u);
    CHECK(r == 0x80000000u, "add32 0x7FFFFFFF+1");
    CHECK(!cc_cf(&c) && cc_of(&c) && cc_sf(&c) && !cc_zf(&c) && cc_pf(&c), "add32 flags");
    CHECK(cc_l(&c) == false && cc_g(&c) == true, "signed comparisons after SF=1 OF=1");

    // Unsigned carry + zero: 0xFFFFFFFF + 1 -> 0
    r = alu_add32(&c, 0xFFFFFFFFu, 1u);
    CHECK(r == 0u && cc_cf(&c) && !cc_of(&c) && cc_zf(&c) && !cc_sf(&c) && cc_pf(&c), "add32 wrap");

    // 64-bit adc chain using CF=1 from previous add
    r = alu_adc32(&c, 0x00000005u, 0x00000003u);
    CHECK(r == 9u && !cc_cf(&c) && !cc_of(&c), "adc32 propagates CF=1");

    // MSVC boolean idiom: neg eax; sbb eax, eax; inc eax  (returns 1 if eax==0 else 0)
    // Case 1: eax == 0 -> CF=0 -> sbb=0 -> inc=1
    uint32_t x = alu_neg32(&c, 0u);
    CHECK(x == 0u && !cc_cf(&c), "neg 0 clears CF");
    x = alu_sbb32(&c, x, x);
    CHECK(x == 0u && !cc_cf(&c), "sbb 0,0 with CF=0");
    x = alu_inc32(&c, x);
    CHECK(x == 1u, "neg/sbb/inc(0) == 1");

    // Case 2: eax == 0x80004005 (E_FAIL) -> CF=1 -> sbb=-1 -> inc=0
    x = alu_neg32(&c, 0x80004005u);
    CHECK(cc_cf(&c), "neg nonzero sets CF");
    x = alu_sbb32(&c, x, x);
    CHECK(x == 0xFFFFFFFFu && cc_cf(&c), "sbb x,x with CF=1 gives -1");
    x = alu_inc32(&c, x);
    CHECK(x == 0u && cc_cf(&c), "inc preserves CF=1!");

    // dec preserves CF=0
    c.eflags &= ~TW2_FLAG_CF;
    uint32_t d = alu_dec32(&c, 0x80000000u);
    CHECK(d == 0x7FFFFFFFu && !cc_cf(&c) && cc_of(&c), "dec 0x80000000 sets OF, preserves CF=0");

    // Signed sub overflow: (-2147483648) - 1
    r = alu_sub32(&c, 0x80000000u, 1u);
    CHECK(r == 0x7FFFFFFFu && !cc_cf(&c) && cc_of(&c) && !cc_sf(&c) && cc_l(&c), "sub32 signed overflow");
}

void testShiftsAndRcr(uint8_t* mem) {
    CpuContext c = makeCtx(mem);
    c.eflags = TW2_FLAG_CF | TW2_FLAG_ZF;
    CHECK(alu_shl32(&c, 0x12345678u, 0u) == 0x12345678u && cc_cf(&c) && cc_zf(&c), "shl by 0 preserves flags");

    uint32_t r = alu_shl32(&c, 0x80000001u, 1u);
    CHECK(r == 2u && cc_cf(&c) && cc_of(&c), "shl32 0x80000001 << 1");

    r = alu_shr32(&c, 0x80000001u, 1u);
    CHECK(r == 0x40000000u && cc_cf(&c) && cc_of(&c), "shr32 0x80000001 >> 1");

    r = alu_sar32(&c, 0x80000001u, 1u);
    CHECK(r == 0xC0000000u && cc_cf(&c) && !cc_of(&c) && cc_sf(&c), "sar32 negative");

    // rcr32 with CF=1: 0x00000003 rcr 1 -> 0x80000001, CF=1, OF=1^0=1
    c.eflags |= TW2_FLAG_CF;
    r = alu_rcr32(&c, 0x00000003u, 1u);
    CHECK(r == 0x80000001u && cc_cf(&c) && cc_of(&c), "rcr32 by 1");

    // rcr8 with CF=0: 0x01 rcr 1 -> 0x00, CF=1
    c.eflags &= ~TW2_FLAG_CF;
    uint8_t r8 = alu_rcr8(&c, 0x01u, 1u);
    CHECK(r8 == 0x00u && cc_cf(&c), "rcr8 by 1");
}

void testMulDiv(uint8_t* mem) {
    CpuContext c = makeCtx(mem);
    c.eax = 0x10000000u;
    alu_mul32(&c, 0x20u);
    CHECK(c.eax == 0u && c.edx == 2u && cc_cf(&c) && cc_of(&c), "mul32 64-bit overflow");

    c.eax = static_cast<uint32_t>(-100);
    alu_imul32_1(&c, static_cast<uint32_t>(-5));
    CHECK(c.eax == 500u && c.edx == 0u && !cc_cf(&c) && !cc_of(&c), "imul32_1 (-100)*(-5)");

    // Signed division: -17 / 5 = -3 rem -2
    c.eax = static_cast<uint32_t>(-17);
    c.edx = 0xFFFFFFFFu;  // cdq
    alu_idiv32(&c, 5u);
    CHECK(static_cast<int32_t>(c.eax) == -3 && static_cast<int32_t>(c.edx) == -2, "idiv32 -17/5");

    // Unsigned 64/32 division: 0x00000001_00000005 / 2 = 0x80000002 rem 1
    c.edx = 1u;
    c.eax = 5u;
    alu_div32(&c, 2u);
    CHECK(c.eax == 0x80000002u && c.edx == 1u, "div32 64-bit dividend");
}

void testStringOps(uint8_t* mem) {
    CpuContext c = makeCtx(mem);
    const char* src = "Tradewinds2!";
    std::memcpy(mem + 0x3000, src, 13);

    // Forward rep movsb
    c.eflags &= ~TW2_FLAG_DF;
    c.esi = 0x3000;
    c.edi = 0x3100;
    c.ecx = 13;
    op_rep_movsb(&c);
    CHECK(std::memcmp(mem + 0x3100, src, 13) == 0 && c.ecx == 0 && c.edi == 0x310D, "rep movsb DF=0");

    // Backward overlapping rep movsb (DF=1)
    std::memcpy(mem + 0x3200, "ABCDEF", 6);
    c.eflags |= TW2_FLAG_DF;
    c.esi = 0x3205;
    c.edi = 0x3207;
    c.ecx = 6;
    op_rep_movsb(&c);
    CHECK(std::memcmp(mem + 0x3202, "ABCDEF", 6) == 0 && c.ecx == 0, "rep movsb DF=1");

    // rep stosd
    c.eflags &= ~TW2_FLAG_DF;
    c.eax = 0xCAFEBABEu;
    c.edi = 0x3300;
    c.ecx = 4;
    op_rep_stosd(&c);
    CHECK(mem_rd32(mem, 0x3300) == 0xCAFEBABEu && mem_rd32(mem, 0x330C) == 0xCAFEBABEu && c.edi == 0x3310, "rep stosd");

    // repne scasb (strlen)
    c.eax = 0;
    c.edi = 0x3100;
    c.ecx = 0xFFFFFFFFu;
    op_repne_scasb(&c);
    uint32_t len = (~c.ecx) - 1u;
    CHECK(len == 12u && cc_zf(&c), "repne scasb strlen == 12");

    // repe cmpsb
    std::memcpy(mem + 0x3400, "ABCD", 4);
    std::memcpy(mem + 0x3410, "ABCE", 4);
    c.esi = 0x3400;
    c.edi = 0x3410;
    c.ecx = 4;
    op_repe_cmpsb(&c);
    CHECK(!cc_zf(&c) && cc_cf(&c), "repe cmpsb 'D' < 'E'");
}

void testX87(uint8_t* mem) {
    CpuContext c = makeCtx(mem);

    // Push/arith/pop
    fpu_push(&c, 3.5);
    fpu_push(&c, 2.0);
    *fpu_st(&c, 1) *= *fpu_st(&c, 0);
    (void)fpu_pop(&c);
    CHECK(std::fabs(*fpu_st(&c, 0) - 7.0) < 1e-12, "x87 fmul 3.5*2.0 == 7.0");

    // MSVC fcomp + fnstsw ax + test ah, 0x41 / 0x05 idioms
    fpu_cmp(&c, 7.0, 10.0);  // < -> C0=1 (ah = 0x01)
    uint16_t sw = fpu_fnstsw(&c);
    CHECK(((sw >> 8) & 0x45u) == 0x01u, "x87 fcomp < sets C0");

    fpu_cmp(&c, 7.0, 7.0);  // == -> C3=1 (ah = 0x40)
    sw = fpu_fnstsw(&c);
    CHECK(((sw >> 8) & 0x45u) == 0x40u, "x87 fcomp == sets C3");

    fpu_cmp(&c, 12.0, 7.0);  // > -> 0 (ah = 0x00)
    sw = fpu_fnstsw(&c);
    CHECK(((sw >> 8) & 0x45u) == 0x00u, "x87 fcomp > clears C3/C2/C0");

    fpu_cmp(&c, NAN, 7.0);  // unordered -> C3|C2|C0 = 0x45
    sw = fpu_fnstsw(&c);
    CHECK(((sw >> 8) & 0x45u) == 0x45u, "x87 fcomp NaN sets C3|C2|C0");

    // Rounding modes (MSVC _ftol2 sets RC=3 trunc)
    c.fpu_cw = 0x027Fu;  // RC=0 nearest-even
    CHECK(fpu_to_i32(&c, 2.5) == 2 && fpu_to_i32(&c, 3.5) == 4, "x87 RC=0 round-to-even");
    c.fpu_cw = 0x0E7Fu;  // RC=3 truncate toward zero
    CHECK(fpu_to_i32(&c, 2.9) == 2 && fpu_to_i32(&c, -2.9) == -2, "x87 RC=3 truncate (_ftol2)");

    // 80-bit extended float conversion (10.0 = exp 16383+3=0x4002, mant=0xA000000000000000)
    uint64_t mant10 = 0xA000000000000000ULL;
    uint16_t se10 = 0x4002u;
    std::memcpy(mem + 0x3500, &mant10, 8);
    std::memcpy(mem + 0x3508, &se10, 2);
    CHECK(std::fabs(mem_rd_f80_to_f64(mem, 0x3500) - 10.0) < 1e-12, "80-bit tbyte +10.0");

    uint16_t se_neg10 = 0xC002u;
    std::memcpy(mem + 0x3510, &mant10, 8);
    std::memcpy(mem + 0x3518, &se_neg10, 2);
    CHECK(std::fabs(mem_rd_f80_to_f64(mem, 0x3510) - (-10.0)) < 1e-12, "80-bit tbyte -10.0");
}

void testFsAndUnaligned(uint8_t* mem) {
    CpuContext c = makeCtx(mem);
    CHECK(fs_rd32(&c, 0) == 0xFFFFFFFFu, "fs:[0] initial");
    CHECK(fs_rd32(&c, 0x18) == 0x1000u, "fs:[0x18] TEB self");
    fs_wr32(&c, 0, 0x1FF0u);
    CHECK(fs_rd32(&c, 0) == 0x1FF0u && mem_rd32(mem, 0x1000u) == 0x1FF0u, "fs:[0] write syncs TEB");

    // Unaligned 32-bit read/write
    mem_wr32(mem, 0x3601, 0xDEADBEEFu);
    CHECK(mem_rd32(mem, 0x3601) == 0xDEADBEEFu, "unaligned 32-bit rw");
}

}  // namespace

int main() {
    static uint8_t mem[0x4000];
    std::memset(mem, 0, sizeof(mem));

    testPartialRegs();
    testAddSubAdcSbbNeg(mem);
    testShiftsAndRcr(mem);
    testMulDiv(mem);
    testStringOps(mem);
    testX87(mem);
    testFsAndUnaligned(mem);

    if (g_failures == 0) {
        std::printf("CPU SEMANTICS TEST OK (all suites passed)\n");
        return 0;
    }
    std::fprintf(stderr, "CPU SEMANTICS TEST FAILED (%d failure(s))\n", g_failures);
    return 1;
}
