#!/usr/bin/env python3
"""Static x86 -> C11 Lifter for Tradewinds 2 (Option A1, M1).

Reuses the M0 code-discovery engine (OEP 0x0045CABE + .rdata/.data pointers +
MSVC 7.1 FuncInfo EH tables + switch jump/index tables) to translate every
discovered function in Tradewinds2.exe into deterministic C11 translation units.

Outputs in <out_dir>:
  - recomp_decls.h        : prototypes for all lifted functions
  - recomp_imports.h      : prototypes for all 173 Win32 / GapiDraw36 / BASS12 imports
  - recomp_imports.c      : __attribute__((weak)) default stubs -> tw2_import_call
  - recomp_dispatch.c     : tw2_dispatch(ctx, va) switch over all entry/indirect VAs
  - recomp_00.c .. _19.c  : ~20 deterministic C11 translation units
  - recomp_manifest.json  : machine-readable import & function manifest

Usage:
  python3 tools/lift.py "/path/to/Tradewinds 2/Tradewinds2.exe" -o work/generated
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import os
import re
import struct
import sys
from typing import Dict, List, Optional, Set, Tuple

import capstone
from capstone import x86 as cx86
import pefile

# Allow importing m0_census from same directory
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import m0_census

NUM_TUS = 20

# Register mapping tables
REG32_MAP = {
    cx86.X86_REG_EAX: "eax",
    cx86.X86_REG_ECX: "ecx",
    cx86.X86_REG_EDX: "edx",
    cx86.X86_REG_EBX: "ebx",
    cx86.X86_REG_ESP: "esp",
    cx86.X86_REG_EBP: "ebp",
    cx86.X86_REG_ESI: "esi",
    cx86.X86_REG_EDI: "edi",
}
REG16_MAP = {
    cx86.X86_REG_AX: "eax",
    cx86.X86_REG_CX: "ecx",
    cx86.X86_REG_DX: "edx",
    cx86.X86_REG_BX: "ebx",
    cx86.X86_REG_SP: "esp",
    cx86.X86_REG_BP: "ebp",
    cx86.X86_REG_SI: "esi",
    cx86.X86_REG_DI: "edi",
}
REG8L_MAP = {
    cx86.X86_REG_AL: "eax",
    cx86.X86_REG_CL: "ecx",
    cx86.X86_REG_DL: "edx",
    cx86.X86_REG_BL: "ebx",
}
REG8H_MAP = {
    cx86.X86_REG_AH: "eax",
    cx86.X86_REG_CH: "ecx",
    cx86.X86_REG_DH: "edx",
    cx86.X86_REG_BH: "ebx",
}
ST_REG_MAP = {
    cx86.X86_REG_ST0: 0,
    cx86.X86_REG_ST1: 1,
    cx86.X86_REG_ST2: 2,
    cx86.X86_REG_ST3: 3,
    cx86.X86_REG_ST4: 4,
    cx86.X86_REG_ST5: 5,
    cx86.X86_REG_ST6: 6,
    cx86.X86_REG_ST7: 7,
}

JCC_PRED = {
    "je": "cc_e", "jz": "cc_e",
    "jne": "cc_ne", "jnz": "cc_ne",
    "jb": "cc_b", "jc": "cc_b", "jnae": "cc_b",
    "jae": "cc_ae", "jnb": "cc_ae", "jnc": "cc_ae",
    "jbe": "cc_be", "jna": "cc_be",
    "ja": "cc_a", "jnbe": "cc_a",
    "js": "cc_s", "jns": "cc_ns",
    "jp": "cc_p", "jpe": "cc_p",
    "jnp": "cc_np", "jpo": "cc_np",
    "jo": "cc_o", "jno": "cc_no",
    "jl": "cc_l", "jnge": "cc_l",
    "jge": "cc_ge", "jnl": "cc_ge",
    "jle": "cc_le", "jng": "cc_le",
    "jg": "cc_g", "jnle": "cc_g",
}

SETCC_PRED = {
    "sete": "cc_e", "setz": "cc_e",
    "setne": "cc_ne", "setnz": "cc_ne",
    "setb": "cc_b", "setc": "cc_b", "setnae": "cc_b",
    "setae": "cc_ae", "setnb": "cc_ae", "setnc": "cc_ae",
    "setbe": "cc_be", "setna": "cc_be",
    "seta": "cc_a", "setnbe": "cc_a",
    "sets": "cc_s", "setns": "cc_ns",
    "setp": "cc_p", "setpe": "cc_p",
    "setnp": "cc_np", "setpo": "cc_np",
    "seto": "cc_o", "setno": "cc_no",
    "setl": "cc_l", "setnge": "cc_l",
    "setge": "cc_ge", "setnl": "cc_ge",
    "setle": "cc_le", "setng": "cc_le",
    "setg": "cc_g", "setnle": "cc_g",
}

CRT_SSE2_MNEMS = {
    "movq", "movd", "movapd", "andpd", "orpd", "psrlq", "psllq",
    "psubd", "cmpltpd", "ucomisd", "subsd", "stmxcsr",
}


def sanitize_ident(dll: str, sym: str, used: Set[str], iat_va: int) -> str:
    dll_base = re.sub(r"\.dll$", "", dll, flags=re.IGNORECASE)
    dll_clean = re.sub(r"[^A-Za-z0-9_]", "_", dll_base)
    sym_clean = re.sub(r"[^A-Za-z0-9_]", "_", sym)
    sym_clean = re.sub(r"_+", "_", sym_clean).strip("_")
    cand = f"imp_{dll_clean}_{sym_clean}"
    if cand in used:
        cand = f"{cand}_{iat_va:06x}"
    used.add(cand)
    return cand


def discover_image(pe: pefile.PE) -> dict:
    """Run M0-grade discovery and return decoded instructions, jump tables, and function entries."""
    image_base = pe.OPTIONAL_HEADER.ImageBase
    img = pe.get_memory_mapped_image()
    text_sec = next(s for s in pe.sections if s.Name.rstrip(b"\x00") == b".text")
    text_lo = image_base + text_sec.VirtualAddress
    text_size = text_sec.Misc_VirtualSize
    text_hi = text_lo + text_size
    tdata = text_sec.get_data()[:text_size]

    rdata_sec = next(s for s in pe.sections if s.Name.rstrip(b"\x00") == b".rdata")
    rdata_lo = image_base + rdata_sec.VirtualAddress
    rdata_hi = rdata_lo + rdata_sec.Misc_VirtualSize

    iat_map: Dict[int, Tuple[str, str, str]] = {}
    used_names: Set[str] = set()
    for imp in pe.DIRECTORY_ENTRY_IMPORT:
        dll = imp.dll.decode("latin1")
        for s in imp.imports:
            sym = s.name.decode("latin1") if s.name else f"ord#{s.ordinal}"
            cname = sanitize_ident(dll, sym, used_names, s.address)
            iat_map[s.address] = (dll, sym, cname)

    eh_unwinds, eh_catches, _, _ = m0_census.parse_msvc_funcinfo(
        pe, img, image_base, text_lo, text_hi
    )

    func_entries: Set[int] = {m0_census.REAL_OEP}
    func_entries.update(eh_unwinds)
    func_entries.update(eh_catches)

    # .rdata / .data pointers into .text (vtables, function tables, callbacks)
    for sec in pe.sections:
        sname = sec.Name.rstrip(b"\x00")
        if sname in (b".rdata", b".data"):
            sdata = sec.get_data()[: sec.Misc_VirtualSize]
            for off in range(0, len(sdata) - 3, 4):
                val = struct.unpack_from("<I", sdata, off)[0]
                if text_lo <= val < text_hi:
                    func_entries.add(val)

    # EH stubs: mov eax, FuncInfo; jmp ___CxxFrameHandler
    eh_stubs: Set[int] = set()
    for i in range(len(tdata) - 10):
        if tdata[i] == 0xB8 and tdata[i + 5] == 0xE9:
            fi_va = struct.unpack_from("<I", tdata, i + 1)[0]
            rel = struct.unpack_from("<i", tdata, i + 6)[0]
            if rdata_lo <= fi_va < rdata_hi and (text_lo + i + 10 + rel) == m0_census.CXX_FRAME_HANDLER_VA:
                eh_stubs.add(text_lo + i)
    func_entries.update(eh_stubs)

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True

    code_mask = bytearray(text_size)
    data_mask = bytearray(text_size)
    visited_starts: Set[int] = set()
    work: List[int] = sorted(func_entries)

    insns_by_addr: Dict[int, capstone.CsInsn] = {}
    jump_tables_by_jmp_va: Dict[int, Tuple[int, List[int], int]] = {}  # jmp_va -> (tbl_va, targets, base_bias)
    jump_tables: Dict[int, List[int]] = {}

    def add_seed(va: int, is_func: bool = False) -> None:
        if text_lo <= va < text_hi:
            if is_func:
                func_entries.add(va)
            if va not in visited_starts:
                work.append(va)

    def read_jump_table(tbl_va: int, max_entries: int = 256) -> List[int]:
        if tbl_va in jump_tables:
            return jump_tables[tbl_va]
        targets: List[int] = []
        off = tbl_va - text_lo
        for k in range(max_entries):
            if off + (k + 1) * 4 > text_size:
                break
            if any(code_mask[off + k * 4 : off + (k + 1) * 4]):
                break
            tgt = struct.unpack_from("<I", tdata, off + k * 4)[0]
            if text_lo <= tgt < text_hi:
                targets.append(tgt)
                for b in range(4):
                    data_mask[off + k * 4 + b] = 1
            else:
                break
        if targets:
            jump_tables[tbl_va] = targets
            for t in targets:
                add_seed(t, is_func=False)
        return targets

    while work:
        pc = work.pop()
        if not (text_lo <= pc < text_hi) or pc in visited_starts:
            continue
        rel = pc - text_lo
        if code_mask[rel] or data_mask[rel]:
            continue
        visited_starts.add(pc)

        recent: List[capstone.CsInsn] = []
        cur = pc
        while text_lo <= cur < text_hi:
            roff = cur - text_lo
            if code_mask[roff] or data_mask[roff]:
                break
            dec = list(md.disasm(tdata[roff : min(roff + 64, text_size)], cur, count=1))
            if not dec:
                break
            insn = dec[0]
            if roff + insn.size > text_size:
                break
            for k in range(insn.size):
                code_mask[roff + k] = 1
            insns_by_addr[insn.address] = insn
            recent.append(insn)
            if len(recent) > 8:
                recent.pop(0)

            m = insn.mnemonic
            for op in insn.operands:
                if op.type == cx86.X86_OP_IMM:
                    imm = op.imm & 0xFFFFFFFF
                    if text_lo <= imm < text_hi:
                        if m == "call":
                            add_seed(imm, is_func=True)
                        elif m.startswith("j"):
                            add_seed(imm, is_func=False)
                        else:
                            # Function pointer / EH stub / thread proc immediate
                            off_imm = imm - text_lo
                            prev = tdata[off_imm - 1] if imm > text_lo else 0xCC
                            b0 = tdata[off_imm]
                            is_prologue = (
                                tdata[off_imm : off_imm + 3] == b"\x55\x8b\xec"
                                or b0 in (0x55, 0x6A, 0x83, 0x81)
                            )
                            if prev in (0xCC, 0x90, 0xC3) or imm in eh_stubs or (m == "push" and is_prologue):
                                add_seed(imm, is_func=True)

            if m == "jmp" and insn.operands:
                op0 = insn.operands[0]
                if op0.type == cx86.X86_OP_MEM:
                    disp = op0.mem.disp & 0xFFFFFFFF
                    if op0.mem.base == 0 and op0.mem.index == 0 and disp in iat_map:
                        pass
                    elif op0.mem.scale == 4 and text_lo <= disp < text_hi:
                        tgts = read_jump_table(disp)
                        bias = 0
                        if not tgts and text_lo <= disp + 4 < text_hi:
                            tgts = read_jump_table(disp + 4)
                            bias = 1  # index starts at 1 (memcpy TrailUp/Down)
                        if not tgts and text_lo <= disp - 16 < text_hi:
                            cand = read_jump_table(disp - 16, max_entries=4)
                            if len(cand) == 4:
                                tgts = cand
                                bias = -4  # negative index -4..-1 (memcpy/memmove small copy)
                        if tgts:
                            jump_tables_by_jmp_va[insn.address] = (disp, tgts, bias)
                    elif op0.mem.scale == 4 and rdata_lo <= disp < rdata_hi:
                        roff_t = disp - image_base
                        tgts = []
                        for k in range(256):
                            if roff_t + (k + 1) * 4 > len(img):
                                break
                            tgt = struct.unpack_from("<I", img, roff_t + k * 4)[0]
                            if text_lo <= tgt < text_hi:
                                tgts.append(tgt)
                                add_seed(tgt, is_func=False)
                            else:
                                break
                        if tgts:
                            jump_tables_by_jmp_va[insn.address] = (disp, tgts, 0)
                elif op0.type == cx86.X86_OP_REG:
                    for prev_i in reversed(recent[:-1]):
                        if prev_i.mnemonic == "mov" and len(prev_i.operands) == 2:
                            pop1 = prev_i.operands[1]
                            if pop1.type == cx86.X86_OP_MEM and pop1.mem.scale == 4:
                                disp = pop1.mem.disp & 0xFFFFFFFF
                                if text_lo <= disp < text_hi:
                                    tgts = read_jump_table(disp)
                                    if tgts:
                                        # Register-indirect jump table targets become dispatchable
                                        for t in tgts:
                                            func_entries.add(t)
                                    break

            if m in ("ret", "retn", "jmp", "int3", "ud2", "iretd", "hlt"):
                break
            cur = insn.address + insn.size

    # Keep only func_entries that actually decoded to an instruction
    func_entries = {va for va in func_entries if va in insns_by_addr}

    return {
        "text_lo": text_lo,
        "text_hi": text_hi,
        "iat_map": iat_map,
        "insns": insns_by_addr,
        "func_entries": func_entries,
        "jump_tables_by_jmp_va": jump_tables_by_jmp_va,
    }


def collect_function_blocks(
    entry: int,
    insns: Dict[int, capstone.CsInsn],
    func_entries: Set[int],
    jump_tables_by_jmp_va: Dict[int, Tuple[int, List[int], int]],
    iat_map: Dict[int, Tuple[str, str, str]],
) -> Tuple[List[int], Set[int]]:
    """Walk intra-function CFG starting at `entry`, stopping at other func_entries.

    Returns (sorted_insn_vas, internal_label_vas).
    """
    owned: Set[int] = set()
    labels: Set[int] = set()
    work: List[int] = [entry]
    visited_heads: Set[int] = set()

    while work:
        pc = work.pop()
        if pc in visited_heads or pc not in insns:
            continue
        if pc != entry and pc in func_entries:
            continue
        visited_heads.add(pc)

        cur = pc
        while cur in insns:
            if cur != entry and cur in func_entries:
                break
            if cur in owned:
                break
            insn = insns[cur]
            owned.add(cur)
            m = insn.mnemonic
            nxt = insn.address + insn.size

            if m == "jmp":
                if insn.address in jump_tables_by_jmp_va:
                    _, tgts, _ = jump_tables_by_jmp_va[insn.address]
                    for t in tgts:
                        if t in insns and (t == entry or t not in func_entries):
                            labels.add(t)
                            work.append(t)
                elif insn.operands and insn.operands[0].type == cx86.X86_OP_IMM:
                    tgt = insn.operands[0].imm & 0xFFFFFFFF
                    if tgt in insns and (tgt == entry or tgt not in func_entries):
                        labels.add(tgt)
                        work.append(tgt)
                break
            elif m in JCC_PRED or m == "jecxz":
                tgt = insn.operands[0].imm & 0xFFFFFFFF
                if tgt in insns and (tgt == entry or tgt not in func_entries):
                    labels.add(tgt)
                    work.append(tgt)
                cur = nxt
            elif m in ("ret", "retn", "int3", "ud2", "iretd", "hlt"):
                break
            else:
                cur = nxt

    return sorted(owned), labels


class Lifter:
    def __init__(self, disc: dict) -> None:
        self.insns: Dict[int, capstone.CsInsn] = disc["insns"]
        self.func_entries: Set[int] = disc["func_entries"]
        self.iat_map: Dict[int, Tuple[str, str, str]] = disc["iat_map"]
        self.jump_tables: Dict[int, Tuple[int, List[int], int]] = disc["jump_tables_by_jmp_va"]
        self.text_lo: int = disc["text_lo"]
        self.text_hi: int = disc["text_hi"]
        self.unhandled: collections.Counter = collections.Counter()

    # ---------- Operand codegen helpers ----------

    def mem_ea(self, op) -> str:
        parts: List[str] = []
        if op.mem.base != 0:
            bname = REG32_MAP.get(op.mem.base)
            if not bname:
                raise ValueError(f"unsupported base reg {op.mem.base}")
            parts.append(f"ctx->{bname}")
        if op.mem.index != 0:
            iname = REG32_MAP.get(op.mem.index)
            if not iname:
                raise ValueError(f"unsupported index reg {op.mem.index}")
            if op.mem.scale == 1:
                parts.append(f"ctx->{iname}")
            else:
                parts.append(f"(ctx->{iname} * {op.mem.scale}u)")
        disp = op.mem.disp & 0xFFFFFFFF
        if disp != 0 or not parts:
            parts.append(f"0x{disp:08x}u")
        return "(" + " + ".join(parts) + ")" if len(parts) > 1 else parts[0]

    def read_op(self, op, size_override: Optional[int] = None) -> str:
        sz = size_override or op.size
        if op.type == cx86.X86_OP_REG:
            r = op.reg
            if r in REG32_MAP:
                return f"ctx->{REG32_MAP[r]}"
            if r in REG16_MAP:
                return f"reg_get16(ctx->{REG16_MAP[r]})"
            if r in REG8L_MAP:
                return f"reg_get8l(ctx->{REG8L_MAP[r]})"
            if r in REG8H_MAP:
                return f"reg_get8h(ctx->{REG8H_MAP[r]})"
            raise ValueError(f"unsupported read reg {r}")
        if op.type == cx86.X86_OP_IMM:
            if sz == 1:
                return f"0x{op.imm & 0xFF:02x}u"
            if sz == 2:
                return f"0x{op.imm & 0xFFFF:04x}u"
            return f"0x{op.imm & 0xFFFFFFFF:08x}u"
        if op.type == cx86.X86_OP_MEM:
            ea = self.mem_ea(op)
            if op.mem.segment == cx86.X86_REG_FS:
                if sz != 4:
                    raise ValueError(f"unsupported fs read size {sz}")
                return f"fs_rd32(ctx, {ea})"
            if sz == 1:
                return f"mem_rd8(ctx->mem, {ea})"
            if sz == 2:
                return f"mem_rd16(ctx->mem, {ea})"
            if sz == 4:
                return f"mem_rd32(ctx->mem, {ea})"
            if sz == 8:
                return f"mem_rd64(ctx->mem, {ea})"
            raise ValueError(f"unsupported mem read size {sz}")
        raise ValueError(f"unsupported op type {op.type}")

    def write_op(self, op, val_expr: str, size_override: Optional[int] = None) -> str:
        sz = size_override or op.size
        if op.type == cx86.X86_OP_REG:
            r = op.reg
            if r in REG32_MAP:
                return f"ctx->{REG32_MAP[r]} = ({val_expr});"
            if r in REG16_MAP:
                return f"reg_set16(&ctx->{REG16_MAP[r]}, (uint16_t)({val_expr}));"
            if r in REG8L_MAP:
                return f"reg_set8l(&ctx->{REG8L_MAP[r]}, (uint8_t)({val_expr}));"
            if r in REG8H_MAP:
                return f"reg_set8h(&ctx->{REG8H_MAP[r]}, (uint8_t)({val_expr}));"
            raise ValueError(f"unsupported write reg {r}")
        if op.type == cx86.X86_OP_MEM:
            ea = self.mem_ea(op)
            if op.mem.segment == cx86.X86_REG_FS:
                return f"fs_wr32(ctx, {ea}, (uint32_t)({val_expr}));"
            if sz == 1:
                return f"mem_wr8(ctx->mem, {ea}, (uint8_t)({val_expr}));"
            if sz == 2:
                return f"mem_wr16(ctx->mem, {ea}, (uint16_t)({val_expr}));"
            if sz == 4:
                return f"mem_wr32(ctx->mem, {ea}, (uint32_t)({val_expr}));"
            if sz == 8:
                return f"mem_wr64(ctx->mem, {ea}, (uint64_t)({val_expr}));"
            raise ValueError(f"unsupported mem write size {sz}")
        raise ValueError(f"unsupported write op type {op.type}")

    def read_fpu_mem(self, op) -> str:
        ea = self.mem_ea(op)
        if op.size == 4:
            return f"(double)mem_rd_f32(ctx->mem, {ea})"
        if op.size == 8:
            return f"mem_rd_f64(ctx->mem, {ea})"
        if op.size == 10:
            return f"mem_rd_f80_to_f64(ctx->mem, {ea})"
        raise ValueError(f"unsupported fpu mem size {op.size}")

    def read_fpu_int(self, op) -> str:
        ea = self.mem_ea(op)
        if op.size == 2:
            return f"(double)(int16_t)mem_rd16(ctx->mem, {ea})"
        if op.size == 4:
            return f"(double)(int32_t)mem_rd32(ctx->mem, {ea})"
        if op.size == 8:
            return f"(double)(int64_t)mem_rd64(ctx->mem, {ea})"
        raise ValueError(f"unsupported fpu int size {op.size}")

    def branch_target(self, target_va: int, entry: int, owned_set: Set[int]) -> str:
        if target_va in owned_set and (target_va == entry or target_va not in self.func_entries):
            return f"goto L_{target_va:06x};"
        if target_va in self.func_entries:
            return f"{{ sub_{target_va:06x}(ctx); return; }}"
        return f"{{ tw2_dispatch(ctx, 0x{target_va:08x}u); return; }}"

    def bits_suffix(self, sz: int) -> str:
        if sz == 1:
            return "8"
        if sz == 2:
            return "16"
        if sz == 4:
            return "32"
        raise ValueError(f"unsupported integer op size {sz}")

    # ---------- Single Instruction Lifter ----------

    def lift_insn(self, insn: capstone.CsInsn, entry: int, owned_set: Set[int]) -> str:
        m = insn.mnemonic
        ops = insn.operands
        va = insn.address
        nxt = va + insn.size

        # No-ops & markers
        if m in ("nop", "wait", "fwait"):
            return "/* nop */"
        if m == "int3":
            return f'tw2_unimplemented(ctx, 0x{va:08x}u, "int3"); return;'
        if m == "out":
            return f'tw2_unimplemented(ctx, 0x{va:08x}u, "privileged out"); return;'
        if m == "cpuid":
            return "tw2_cpuid(ctx);"
        if m in CRT_SSE2_MNEMS:
            return f'tw2_unimplemented(ctx, 0x{va:08x}u, "CRT SSE2 {m} (cpuid SSE2=0)");'

        # Data movement
        if m == "mov":
            return self.write_op(ops[0], self.read_op(ops[1], ops[0].size))
        if m == "movzx":
            return self.write_op(ops[0], f"(uint32_t)({self.read_op(ops[1])})")
        if m == "movsx":
            ssz = ops[1].size
            cast = "(int8_t)" if ssz == 1 else "(int16_t)"
            return self.write_op(ops[0], f"(uint32_t)(int32_t){cast}({self.read_op(ops[1])})")
        if m == "lea":
            return self.write_op(ops[0], self.mem_ea(ops[1]))
        if m == "xchg":
            sz = ops[0].size
            ctype = {1: "uint8_t", 2: "uint16_t", 4: "uint32_t"}[sz]
            if ops[0].type == cx86.X86_OP_MEM:
                ea = self.mem_ea(ops[0])
                b = self.bits_suffix(sz)
                return (
                    f"{{ uint32_t _ea = {ea}; {ctype} _t = mem_rd{b}(ctx->mem, _ea); "
                    f"mem_wr{b}(ctx->mem, _ea, {self.read_op(ops[1], sz)}); "
                    f"{self.write_op(ops[1], '_t', sz)} }}"
                )
            if ops[1].type == cx86.X86_OP_MEM:
                ea = self.mem_ea(ops[1])
                b = self.bits_suffix(sz)
                return (
                    f"{{ uint32_t _ea = {ea}; {ctype} _t = mem_rd{b}(ctx->mem, _ea); "
                    f"mem_wr{b}(ctx->mem, _ea, {self.read_op(ops[0], sz)}); "
                    f"{self.write_op(ops[0], '_t', sz)} }}"
                )
            return (
                f"{{ {ctype} _t = {self.read_op(ops[0], sz)}; "
                f"{self.write_op(ops[0], self.read_op(ops[1], sz), sz)} "
                f"{self.write_op(ops[1], '_t', sz)} }}"
            )
        if m == "cdq":
            return "ctx->edx = ((int32_t)ctx->eax < 0) ? 0xFFFFFFFFu : 0u;"

        # Stack
        if m == "push":
            if ops[0].type == cx86.X86_OP_IMM:
                # 32-bit x86 always pushes sign-extended 32-bit immediate
                return f"push32(ctx, 0x{ops[0].imm & 0xFFFFFFFF:08x}u);"
            if ops[0].size == 2:
                return f"push16(ctx, {self.read_op(ops[0], 2)});"
            return f"push32(ctx, {self.read_op(ops[0], 4)});"
        if m == "pop":
            if ops[0].size == 2:
                return self.write_op(ops[0], "pop16(ctx)", 2)
            return self.write_op(ops[0], "pop32(ctx)", 4)
        if m == "leave":
            return "ctx->esp = ctx->ebp; ctx->ebp = pop32(ctx);"
        if m == "pushfd":
            return "push32(ctx, ctx->eflags);"
        if m == "popfd":
            return "ctx->eflags = pop32(ctx);"

        # ALU binary ops
        if m in ("add", "adc", "sub", "sbb"):
            sz = ops[0].size
            b = self.bits_suffix(sz)
            if ops[0].type == cx86.X86_OP_MEM:
                ea = self.mem_ea(ops[0])
                rhs = self.read_op(ops[1], sz)
                return f"{{ uint32_t _ea = {ea}; mem_wr{b}(ctx->mem, _ea, alu_{m}{b}(ctx, mem_rd{b}(ctx->mem, _ea), {rhs})); }}"
            return self.write_op(ops[0], f"alu_{m}{b}(ctx, {self.read_op(ops[0], sz)}, {self.read_op(ops[1], sz)})", sz)

        if m == "cmp":
            sz = ops[0].size
            b = self.bits_suffix(sz)
            return f"(void)alu_sub{b}(ctx, {self.read_op(ops[0], sz)}, {self.read_op(ops[1], sz)});"

        if m == "test":
            sz = ops[0].size
            b = self.bits_suffix(sz)
            return f"(void)alu_logic{b}(ctx, ({self.read_op(ops[0], sz)}) & ({self.read_op(ops[1], sz)}));"

        if m in ("and", "or", "xor"):
            op_c = {"and": "&", "or": "|", "xor": "^"}[m]
            sz = ops[0].size
            b = self.bits_suffix(sz)
            if ops[0].type == cx86.X86_OP_MEM:
                ea = self.mem_ea(ops[0])
                rhs = self.read_op(ops[1], sz)
                return f"{{ uint32_t _ea = {ea}; mem_wr{b}(ctx->mem, _ea, alu_logic{b}(ctx, mem_rd{b}(ctx->mem, _ea) {op_c} ({rhs}))); }}"
            return self.write_op(ops[0], f"alu_logic{b}(ctx, ({self.read_op(ops[0], sz)}) {op_c} ({self.read_op(ops[1], sz)}))", sz)

        # Unary ALU
        if m in ("inc", "dec", "neg"):
            sz = ops[0].size
            b = self.bits_suffix(sz)
            if ops[0].type == cx86.X86_OP_MEM:
                ea = self.mem_ea(ops[0])
                return f"{{ uint32_t _ea = {ea}; mem_wr{b}(ctx->mem, _ea, alu_{m}{b}(ctx, mem_rd{b}(ctx->mem, _ea))); }}"
            return self.write_op(ops[0], f"alu_{m}{b}(ctx, {self.read_op(ops[0], sz)})", sz)

        if m == "not":
            sz = ops[0].size
            b = self.bits_suffix(sz)
            if ops[0].type == cx86.X86_OP_MEM:
                ea = self.mem_ea(ops[0])
                return f"{{ uint32_t _ea = {ea}; mem_wr{b}(ctx->mem, _ea, ~mem_rd{b}(ctx->mem, _ea)); }}"
            return self.write_op(ops[0], f"~({self.read_op(ops[0], sz)})", sz)

        # Shifts & rotates
        if m in ("shl", "sal", "shr", "sar", "rcr"):
            fn = "shl" if m == "sal" else m
            sz = ops[0].size
            b = self.bits_suffix(sz)
            cnt = self.read_op(ops[1], 1) if len(ops) == 2 else "1u"
            if ops[0].type == cx86.X86_OP_MEM:
                ea = self.mem_ea(ops[0])
                return f"{{ uint32_t _ea = {ea}; mem_wr{b}(ctx->mem, _ea, alu_{fn}{b}(ctx, mem_rd{b}(ctx->mem, _ea), (uint8_t)({cnt}))); }}"
            return self.write_op(ops[0], f"alu_{fn}{b}(ctx, {self.read_op(ops[0], sz)}, (uint8_t)({cnt}))", sz)

        # Multiply / Divide
        if m == "mul":
            b = self.bits_suffix(ops[0].size)
            return f"alu_mul{b}(ctx, {self.read_op(ops[0])});"
        if m == "imul":
            if len(ops) == 1:
                b = self.bits_suffix(ops[0].size)
                return f"alu_imul{b}_1(ctx, {self.read_op(ops[0])});"
            if len(ops) == 2:
                sz = ops[0].size
                b = self.bits_suffix(sz)
                return self.write_op(ops[0], f"alu_imul{b}(ctx, {self.read_op(ops[0], sz)}, {self.read_op(ops[1], sz)})", sz)
            if len(ops) == 3:
                sz = ops[0].size
                b = self.bits_suffix(sz)
                return self.write_op(ops[0], f"alu_imul{b}(ctx, {self.read_op(ops[1], sz)}, {self.read_op(ops[2], sz)})", sz)
        if m in ("div", "idiv"):
            b = self.bits_suffix(ops[0].size)
            return f"alu_{m}{b}(ctx, {self.read_op(ops[0])});"

        # Setcc
        if m in SETCC_PRED:
            return self.write_op(ops[0], f"({SETCC_PRED[m]}(ctx) ? 1u : 0u)", 1)

        # Control flow
        if m in JCC_PRED:
            tgt = ops[0].imm & 0xFFFFFFFF
            return f"if ({JCC_PRED[m]}(ctx)) {self.branch_target(tgt, entry, owned_set)}"
        if m == "jecxz":
            tgt = ops[0].imm & 0xFFFFFFFF
            return f"if (ctx->ecx == 0u) {self.branch_target(tgt, entry, owned_set)}"

        if m == "call":
            op0 = ops[0]
            if op0.type == cx86.X86_OP_IMM:
                tgt = op0.imm & 0xFFFFFFFF
                if tgt in self.func_entries:
                    return f"push32(ctx, 0x{nxt:08x}u); sub_{tgt:06x}(ctx);"
                return f"push32(ctx, 0x{nxt:08x}u); tw2_dispatch(ctx, 0x{tgt:08x}u);"
            if (
                op0.type == cx86.X86_OP_MEM
                and op0.mem.base == 0
                and op0.mem.index == 0
                and (op0.mem.disp & 0xFFFFFFFF) in self.iat_map
            ):
                _, _, cname = self.iat_map[op0.mem.disp & 0xFFFFFFFF]
                return f"push32(ctx, 0x{nxt:08x}u); {cname}(ctx);"
            return f"{{ uint32_t _t = {self.read_op(op0, 4)}; push32(ctx, 0x{nxt:08x}u); tw2_dispatch(ctx, _t); }}"

        if m == "jmp":
            op0 = ops[0]
            if op0.type == cx86.X86_OP_IMM:
                tgt = op0.imm & 0xFFFFFFFF
                return self.branch_target(tgt, entry, owned_set)
            if (
                op0.type == cx86.X86_OP_MEM
                and op0.mem.base == 0
                and op0.mem.index == 0
                and (op0.mem.disp & 0xFFFFFFFF) in self.iat_map
            ):
                _, _, cname = self.iat_map[op0.mem.disp & 0xFFFFFFFF]
                return f"{cname}(ctx); return;"
            if va in self.jump_tables and op0.type == cx86.X86_OP_MEM and op0.mem.index != 0:
                _, tgts, bias = self.jump_tables[va]
                idx_reg = REG32_MAP[op0.mem.index]
                cases = []
                for idx, tgt in enumerate(tgts):
                    cval = (idx + bias) & 0xFFFFFFFF
                    cases.append(f"case 0x{cval:x}u: {self.branch_target(tgt, entry, owned_set)}")
                cases_str = " ".join(cases)
                ea = self.mem_ea(op0)
                return f"switch (ctx->{idx_reg}) {{ {cases_str} default: tw2_dispatch(ctx, mem_rd32(ctx->mem, {ea})); return; }}"
            return f"tw2_dispatch(ctx, {self.read_op(op0, 4)}); return;"

        if m in ("ret", "retn"):
            if ops:
                imm = ops[0].imm & 0xFFFF
                return f"(void)pop32(ctx); ctx->esp += {imm}u; return;"
            return "(void)pop32(ctx); return;"

        # String operations
        if m == "cld":
            return "ctx->eflags &= ~TW2_FLAG_DF;"
        if m == "std":
            return "ctx->eflags |= TW2_FLAG_DF;"
        if m == "movsb":
            return "op_movsb(ctx);"
        if m == "movsw":
            return "op_movsw(ctx);"
        if m == "movsd":
            return "op_movsd_str(ctx);"
        if m == "rep movsb":
            return "op_rep_movsb(ctx);"
        if m == "rep movsd":
            return "op_rep_movsd(ctx);"
        if m == "stosb":
            return "op_stosb(ctx);"
        if m == "stosd":
            return "op_stosd(ctx);"
        if m == "rep stosb":
            return "op_rep_stosb(ctx);"
        if m == "rep stosd":
            return "op_rep_stosd(ctx);"
        if m == "repne scasb":
            return "op_repne_scasb(ctx);"
        if m == "repe cmpsb":
            return "op_repe_cmpsb(ctx);"

        # x87 FPU operations
        if m == "fldz":
            return "fpu_push(ctx, 0.0);"
        if m == "fld1":
            return "fpu_push(ctx, 1.0);"
        if m == "fldpi":
            return "fpu_push(ctx, 3.14159265358979323846);"
        if m == "fld":
            if ops[0].type == cx86.X86_OP_REG:
                idx = ST_REG_MAP[ops[0].reg]
                return f"{{ double _v = *fpu_st(ctx, {idx}); fpu_push(ctx, _v); }}"
            return f"fpu_push(ctx, {self.read_fpu_mem(ops[0])});"
        if m == "fild":
            return f"fpu_push(ctx, {self.read_fpu_int(ops[0])});"
        if m in ("fst", "fstp"):
            pop_s = " (void)fpu_pop(ctx);" if m == "fstp" else ""
            if ops[0].type == cx86.X86_OP_REG:
                idx = ST_REG_MAP[ops[0].reg]
                if idx == 0 and m == "fstp":
                    return "(void)fpu_pop(ctx);"
                return f"*fpu_st(ctx, {idx}) = *fpu_st(ctx, 0);{pop_s}"
            ea = self.mem_ea(ops[0])
            if ops[0].size == 4:
                return f"mem_wr_f32(ctx->mem, {ea}, (float)*fpu_st(ctx, 0));{pop_s}"
            if ops[0].size == 8:
                return f"mem_wr_f64(ctx->mem, {ea}, *fpu_st(ctx, 0));{pop_s}"
            raise ValueError(f"unsupported {m} size {ops[0].size}")
        if m in ("fist", "fistp"):
            pop_s = " (void)fpu_pop(ctx);" if m == "fistp" else ""
            ea = self.mem_ea(ops[0])
            if ops[0].size == 2:
                return f"mem_wr16(ctx->mem, {ea}, (uint16_t)fpu_to_i16(ctx, *fpu_st(ctx, 0)));{pop_s}"
            if ops[0].size == 4:
                return f"mem_wr32(ctx->mem, {ea}, (uint32_t)fpu_to_i32(ctx, *fpu_st(ctx, 0)));{pop_s}"
            if ops[0].size == 8:
                return f"mem_wr64(ctx->mem, {ea}, (uint64_t)fpu_to_i64(ctx, *fpu_st(ctx, 0)));{pop_s}"
            raise ValueError(f"unsupported {m} size {ops[0].size}")
        if m == "fxch":
            if len(ops) >= 2:
                idx = ST_REG_MAP[ops[1].reg]
            elif len(ops) == 1:
                idx = ST_REG_MAP[ops[0].reg]
            else:
                idx = 1
            return f"{{ double _t = *fpu_st(ctx, 0); *fpu_st(ctx, 0) = *fpu_st(ctx, {idx}); *fpu_st(ctx, {idx}) = _t; }}"
        if m == "fchs":
            return "*fpu_st(ctx, 0) = -(*fpu_st(ctx, 0));"
        if m == "fabs":
            return "*fpu_st(ctx, 0) = fabs(*fpu_st(ctx, 0));"
        if m == "fsqrt":
            return "*fpu_st(ctx, 0) = sqrt(*fpu_st(ctx, 0));"
        if m == "fsin":
            return "*fpu_st(ctx, 0) = sin(*fpu_st(ctx, 0));"
        if m == "fcos":
            return "*fpu_st(ctx, 0) = cos(*fpu_st(ctx, 0));"
        if m == "frndint":
            return "*fpu_st(ctx, 0) = fpu_round_cw(ctx, *fpu_st(ctx, 0));"
        if m in ("fnstsw", "fstsw"):
            return self.write_op(ops[0], "fpu_fnstsw(ctx)", 2)
        if m in ("fnstcw", "fstcw"):
            return f"mem_wr16(ctx->mem, {self.mem_ea(ops[0])}, ctx->fpu_cw);"
        if m == "fldcw":
            return f"ctx->fpu_cw = mem_rd16(ctx->mem, {self.mem_ea(ops[0])});"
        if m in ("fnclex", "fclex"):
            return "ctx->fpu_sw &= 0x7F00u;"

        # x87 arithmetic
        if m in ("fadd", "faddp", "fsub", "fsubp", "fsubr", "fsubrp", "fmul", "fmulp", "fdiv", "fdivp", "fdivr", "fdivrp"):
            pop_s = " (void)fpu_pop(ctx);" if m.endswith("p") else ""
            base = m[:-1] if m.endswith("p") else m
            if len(ops) == 0:
                di, si = 1, 0
            elif len(ops) == 1:
                if ops[0].type == cx86.X86_OP_MEM:
                    rhs = self.read_fpu_mem(ops[0])
                    if base == "fadd":
                        return f"*fpu_st(ctx, 0) += {rhs};{pop_s}"
                    if base == "fsub":
                        return f"*fpu_st(ctx, 0) -= {rhs};{pop_s}"
                    if base == "fsubr":
                        return f"*fpu_st(ctx, 0) = ({rhs}) - *fpu_st(ctx, 0);{pop_s}"
                    if base == "fmul":
                        return f"*fpu_st(ctx, 0) *= {rhs};{pop_s}"
                    if base == "fdiv":
                        return f"*fpu_st(ctx, 0) /= {rhs};{pop_s}"
                    if base == "fdivr":
                        return f"*fpu_st(ctx, 0) = ({rhs}) / *fpu_st(ctx, 0);{pop_s}"
                else:
                    # 1-op register form:
                    # - 0xD8 (non-popping: fadd/fmul/fsub/fsubr/fdiv/fdivr st(i)) -> dst=st(0), src=st(i)
                    # - 0xDE/0xDC (popping: faddp/fmulp/fsubp/fsubrp/fdivp/fdivrp st(i)) -> dst=st(i), src=st(0)
                    reg_idx = ST_REG_MAP[ops[0].reg]
                    if insn.bytes[0] == 0xD8:
                        di, si = 0, reg_idx
                    else:
                        di, si = reg_idx, 0
            else:
                di = ST_REG_MAP[ops[0].reg]
                si = ST_REG_MAP[ops[1].reg]
            if base == "fadd":
                return f"*fpu_st(ctx, {di}) += *fpu_st(ctx, {si});{pop_s}"
            if base == "fsub":
                return f"*fpu_st(ctx, {di}) -= *fpu_st(ctx, {si});{pop_s}"
            if base == "fsubr":
                return f"*fpu_st(ctx, {di}) = *fpu_st(ctx, {si}) - *fpu_st(ctx, {di});{pop_s}"
            if base == "fmul":
                return f"*fpu_st(ctx, {di}) *= *fpu_st(ctx, {si});{pop_s}"
            if base == "fdiv":
                return f"*fpu_st(ctx, {di}) /= *fpu_st(ctx, {si});{pop_s}"
            if base == "fdivr":
                return f"*fpu_st(ctx, {di}) = *fpu_st(ctx, {si}) / *fpu_st(ctx, {di});{pop_s}"

        if m in ("fiadd", "fisub", "fisubr", "fimul", "fidiv", "fidivr"):
            rhs = self.read_fpu_int(ops[0])
            if m == "fiadd":
                return f"*fpu_st(ctx, 0) += {rhs};"
            if m == "fisub":
                return f"*fpu_st(ctx, 0) -= {rhs};"
            if m == "fisubr":
                return f"*fpu_st(ctx, 0) = ({rhs}) - *fpu_st(ctx, 0);"
            if m == "fimul":
                return f"*fpu_st(ctx, 0) *= {rhs};"
            if m == "fidiv":
                return f"*fpu_st(ctx, 0) /= {rhs};"
            if m == "fidivr":
                return f"*fpu_st(ctx, 0) = ({rhs}) / *fpu_st(ctx, 0);"

        if m in ("fcom", "fcomp", "fucom", "fucomp"):
            pop_s = " (void)fpu_pop(ctx);" if m.endswith("p") else ""
            if len(ops) == 0:
                rhs = "*fpu_st(ctx, 1)"
            elif ops[0].type == cx86.X86_OP_REG:
                rhs = f"*fpu_st(ctx, {ST_REG_MAP[ops[0].reg]})"
            else:
                rhs = self.read_fpu_mem(ops[0])
            return f"fpu_cmp(ctx, *fpu_st(ctx, 0), {rhs});{pop_s}"

        if m in ("fcompp", "fucompp"):
            return "fpu_cmp(ctx, *fpu_st(ctx, 0), *fpu_st(ctx, 1)); (void)fpu_pop(ctx); (void)fpu_pop(ctx);"

        self.unhandled[m] += 1
        return f'tw2_unimplemented(ctx, 0x{va:08x}u, "UNHANDLED {m} {insn.op_str}");'

    def lift_function(self, entry: int) -> Tuple[str, int]:
        vas, labels = collect_function_blocks(
            entry, self.insns, self.func_entries, self.jump_tables, self.iat_map
        )
        owned_set = set(vas)
        lines: List[str] = [f"void sub_{entry:06x}(CpuContext* ctx) {{"]
        if vas and vas[0] != entry:
            labels.add(entry)
            lines.append(f"    goto L_{entry:06x};")

        for idx, va in enumerate(vas):
            insn = self.insns[va]
            if va in labels:
                lines.append(f"L_{va:06x}:")
            stmt = self.lift_insn(insn, entry, owned_set)
            lines.append(f"    {stmt} /* 0x{va:06x}: {insn.mnemonic} {insn.op_str} */")

            # Check fall-through if not a terminator
            m = insn.mnemonic
            if m not in ("ret", "retn", "jmp", "int3", "ud2", "iretd", "hlt"):
                nxt = va + insn.size
                next_emitted = vas[idx + 1] if (idx + 1 < len(vas)) else None
                if next_emitted != nxt:
                    if nxt in owned_set:
                        lines.append(f"    goto L_{nxt:06x};")
                    elif nxt in self.func_entries:
                        lines.append(f"    sub_{nxt:06x}(ctx); return;")
                    else:
                        lines.append(f"    tw2_dispatch(ctx, 0x{nxt:08x}u); return;")

        lines.append("}")
        return "\n".join(lines), len(vas)


def lift_exe(exe_path: str, out_dir: str, check_hash: bool = True, num_tus: int = NUM_TUS) -> dict:
    raw = open(exe_path, "rb").read()
    sha256 = hashlib.sha256(raw).hexdigest()
    if check_hash and sha256 != m0_census.EXPECTED_SHA256:
        raise RuntimeError(f"SHA-256 mismatch: got {sha256}, expected {m0_census.EXPECTED_SHA256}")

    pe = pefile.PE(data=raw)
    disc = discover_image(pe)
    lifter = Lifter(disc)

    sorted_entries = sorted(disc["func_entries"])
    os.makedirs(out_dir, exist_ok=True)

    # Emit recomp_decls.h
    decls_lines = [
        "#ifndef TW2_RECOMP_DECLS_H",
        "#define TW2_RECOMP_DECLS_H",
        '#include "recomp_runtime.h"',
        "#ifdef __cplusplus",
        'extern "C" {',
        "#endif",
    ]
    for va in sorted_entries:
        decls_lines.append(f"void sub_{va:06x}(CpuContext* ctx);")
    decls_lines += ["#ifdef __cplusplus", "}", "#endif", "#endif"]
    with open(os.path.join(out_dir, "recomp_decls.h"), "w", encoding="utf-8") as f:
        f.write("\n".join(decls_lines) + "\n")

    # Emit recomp_imports.h and recomp_imports.c (weak default stubs)
    imp_h = [
        "#ifndef TW2_RECOMP_IMPORTS_H",
        "#define TW2_RECOMP_IMPORTS_H",
        '#include "recomp_runtime.h"',
        "#ifdef __cplusplus",
        'extern "C" {',
        "#endif",
    ]
    imp_c = [
        '#include "recomp_imports.h"',
        "",
    ]
    manifest_imports = []
    for iat_va in sorted(disc["iat_map"]):
        dll, sym, cname = disc["iat_map"][iat_va]
        imp_h.append(f"void {cname}(CpuContext* ctx); /* 0x{iat_va:08x} {dll}!{sym} */")
        imp_c.append(f"__attribute__((weak)) void {cname}(CpuContext* ctx) {{")
        imp_c.append(f'    tw2_import_call(ctx, 0x{iat_va:08x}u, "{dll}", "{sym}");')
        imp_c.append("}")
        manifest_imports.append({"iat_va": hex(iat_va), "dll": dll, "sym": sym, "c_name": cname})
    imp_h += ["#ifdef __cplusplus", "}", "#endif", "#endif"]
    with open(os.path.join(out_dir, "recomp_imports.h"), "w", encoding="utf-8") as f:
        f.write("\n".join(imp_h) + "\n")
    with open(os.path.join(out_dir, "recomp_imports.c"), "w", encoding="utf-8") as f:
        f.write("\n".join(imp_c) + "\n")

    # Emit ~NUM_TUS deterministic translation units
    tu_chunks: List[List[int]] = [[] for _ in range(num_tus)]
    for i, va in enumerate(sorted_entries):
        tu_chunks[(i * num_tus) // max(1, len(sorted_entries))].append(va)

    total_emitted_insns = 0
    for tu_idx, chunk in enumerate(tu_chunks):
        tu_lines = [
            f"/* Generated by tools/lift.py — TU {tu_idx:02d}/{num_tus:02d} ({len(chunk)} functions) */",
            '#include "recomp_decls.h"',
            '#include "recomp_imports.h"',
            "",
        ]
        for va in chunk:
            code, cnt = lifter.lift_function(va)
            total_emitted_insns += cnt
            tu_lines.append(code)
            tu_lines.append("")
        tu_path = os.path.join(out_dir, f"recomp_{tu_idx:02d}.c")
        with open(tu_path, "w", encoding="utf-8") as f:
            f.write("\n".join(tu_lines))

    # Emit recomp_dispatch.c (includes both function VAs and bound IAT slot VAs
    # so MSVC's cached-register IAT calls like `mov edi, [IAT]; call edi` dispatch cleanly)
    disp_lines = [
        '#include "recomp_decls.h"',
        '#include "recomp_imports.h"',
        "",
        "void tw2_dispatch(CpuContext* ctx, uint32_t va) {",
        "    switch (va) {",
    ]
    for va in sorted_entries:
        disp_lines.append(f"        case 0x{va:08x}u: sub_{va:06x}(ctx); return;")
    for iat_va in sorted(disc["iat_map"]):
        _, _, cname = disc["iat_map"][iat_va]
        disp_lines.append(f"        case 0x{iat_va:08x}u: {cname}(ctx); return;")
    disp_lines += [
        '        default: tw2_unimplemented(ctx, va, "unresolved indirect dispatch target"); return;',
        "    }",
        "}",
    ]
    with open(os.path.join(out_dir, "recomp_dispatch.c"), "w", encoding="utf-8") as f:
        f.write("\n".join(disp_lines) + "\n")

    manifest = {
        "sha256": sha256,
        "real_oep": hex(m0_census.REAL_OEP),
        "functions": len(sorted_entries),
        "emitted_instructions": total_emitted_insns,
        "tus": num_tus,
        "unhandled_mnemonics": dict(lifter.unhandled),
        "imports": manifest_imports,
    }
    with open(os.path.join(out_dir, "recomp_manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)

    if lifter.unhandled:
        raise RuntimeError(f"Unhandled x86 mnemonics encountered: {dict(lifter.unhandled)}")
    return manifest


def main() -> int:
    ap = argparse.ArgumentParser(description="Tradewinds 2 x86 -> C11 Lifter (M1)")
    ap.add_argument("exe", help="Path to retail Tradewinds2.exe")
    ap.add_argument("-o", "--out", required=True, help="Output directory for generated C")
    ap.add_argument("--tus", type=int, default=NUM_TUS, help="Number of C translation units")
    ap.add_argument("--no-hash-check", action="store_true", help="Skip SHA-256 check")
    args = ap.parse_args()

    manifest = lift_exe(args.exe, args.out, check_hash=not args.no_hash_check, num_tus=args.tus)
    print(
        f"LIFT OK: {manifest['functions']} functions, {manifest['emitted_instructions']} emitted insns "
        f"across {manifest['tus']} TUs -> {args.out} (0 unhandled mnemonics)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
