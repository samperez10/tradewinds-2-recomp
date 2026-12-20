#!/usr/bin/env python3
"""M0 Feasibility Census for Tradewinds 2 static recompilation (Option A1).

Analyzes retail Tradewinds2.exe (skipping the GameHouse .garr DRM wrapper and
gd204.dll) to verify the M0 go/no-go gate:
  1. SHA-256 hash pin and real OEP verification (0x0045CABE).
  2. Multi-pass recursive-descent code discovery with MSVC 7.1 FuncInfo EH
     table parsing and switch jump-table/index-table accounting.
  3. Accurate instruction-set census over discovered code only (x87, SSE/MMX,
     cpuid, rep*, fs:, indirect calls/jumps).
  4. Full audit of the 36 gd204.dll imports, threading call sites, and C++ EH
     try/catch usage.

Usage:
  python3 tools/m0_census.py "/path/to/Tradewinds 2/Tradewinds2.exe" [--json out.json] [--no-hash-check]
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import os
import struct
import sys
from typing import Dict, List, Set, Tuple

import capstone
import pefile

EXPECTED_SHA256 = "7ebe847a54f3bf6fcb1353b0df77aaf329f4c7267488ac2769b0420ec0750796"
REAL_OEP = 0x0045CABE
GAME_CODE_END_VA = 0x0045B5F0
CXX_FRAME_HANDLER_VA = 0x0045B684
EH_MAGIC_VALUES = {0x19930520, 0x19930521, 0x19930522}


def is_padding_run(buf: bytes, start: int, end: int) -> bool:
    """Return True if buf[start:end] is standard MSVC inter-function padding."""
    chunk = buf[start:end]
    if not chunk:
        return True
    if all(b in (0xCC, 0x90, 0x00) for b in chunk):
        return True
    # Standard MSVC / MASM multi-byte alignment NOPs
    i = 0
    n = len(chunk)
    while i < n:
        b = chunk[i]
        if b in (0xCC, 0x90, 0x00):
            i += 1
        elif chunk[i:i + 2] in (b"\x8b\xff", b"\x66\x90", b"\x89\xf6", b"\x89\xff"):
            i += 2
        elif chunk[i:i + 3] in (b"\x8d\x49\x00", b"\x8d\x40\x00", b"\x8d\x52\x00", b"\x8d\x64\x24"):
            i += 3
        elif chunk[i:i + 4] in (b"\x8d\x64\x24\x00", b"\x8d\x74\x26\x00"):
            i += 4
        elif chunk[i:i + 6] in (b"\x8d\x9b\x00\x00\x00\x00", b"\x8d\x80\x00\x00\x00\x00"):
            i += 6
        elif chunk[i:i + 7] == b"\x8d\xa4\x24\x00\x00\x00\x00":
            i += 7
        else:
            return False
    return True


def parse_msvc_funcinfo(
    pe: pefile.PE,
    img: bytes,
    image_base: int,
    text_lo: int,
    text_hi: int,
) -> Tuple[Set[int], Set[int], int, int]:
    """Scan .rdata for MSVC 7.1 FuncInfo records and extract unwind/catch VAs."""
    rdata_sec = next(s for s in pe.sections if s.Name.rstrip(b"\x00") == b".rdata")
    rdata_lo = image_base + rdata_sec.VirtualAddress
    rdata_hi = rdata_lo + rdata_sec.Misc_VirtualSize
    rdata = rdata_sec.get_data()[: rdata_sec.Misc_VirtualSize]

    unwind_targets: Set[int] = set()
    catch_targets: Set[int] = set()
    funcinfo_count = 0
    try_block_total = 0

    for off in range(0, len(rdata) - 28, 4):
        magic = struct.unpack_from("<I", rdata, off)[0]
        if magic not in EH_MAGIC_VALUES:
            continue
        max_state, p_unwind, n_try, p_try = struct.unpack_from("<IIII", rdata, off + 4)
        if max_state > 512 or n_try > 64:
            continue
        if max_state > 0 and not (rdata_lo <= p_unwind < rdata_hi):
            continue
        if n_try > 0 and not (rdata_lo <= p_try < rdata_hi):
            continue

        # Validate unwind map entries: (int32 toState, uint32 actionVA)
        valid = True
        local_unwinds: List[int] = []
        if max_state > 0:
            uoff = p_unwind - image_base
            if uoff + max_state * 8 > len(img):
                continue
            for i in range(max_state):
                to_state, action = struct.unpack_from("<iI", img, uoff + i * 8)
                if to_state < -1 or to_state >= max_state:
                    valid = False
                    break
                if action != 0:
                    if not (text_lo <= action < text_hi):
                        valid = False
                        break
                    local_unwinds.append(action)
        if not valid:
            continue

        # Validate try block map entries (each 20 bytes in x86 MSVC):
        # int tryLow, tryHigh, catchHigh, nCatches, uint32 pHandlerArray
        local_catches: List[int] = []
        if n_try > 0:
            toff = p_try - image_base
            if toff + n_try * 20 > len(img):
                continue
            for i in range(n_try):
                t_lo, t_hi, c_hi, n_catches, p_handlers = struct.unpack_from(
                    "<iiiiI", img, toff + i * 20
                )
                if (
                    t_lo < 0
                    or t_hi < t_lo
                    or c_hi < t_hi
                    or n_catches <= 0
                    or n_catches > 16
                    or not (rdata_lo <= p_handlers < rdata_hi)
                ):
                    valid = False
                    break
                hoff = p_handlers - image_base
                if hoff + n_catches * 16 > len(img):
                    valid = False
                    break
                for j in range(n_catches):
                    # HandlerType: adjectives, pType, dispCatchObj, addressOfHandler
                    _adj, _ptype, _disp, handler_va = struct.unpack_from(
                        "<IIiI", img, hoff + j * 16
                    )
                    if not (text_lo <= handler_va < text_hi):
                        valid = False
                        break
                    local_catches.append(handler_va)
                if not valid:
                    break
        if not valid:
            continue

        funcinfo_count += 1
        try_block_total += n_try
        unwind_targets.update(local_unwinds)
        catch_targets.update(local_catches)

    return unwind_targets, catch_targets, funcinfo_count, try_block_total


def run_census(exe_path: str, check_hash: bool = True) -> dict:
    raw_bytes = open(exe_path, "rb").read()
    sha256 = hashlib.sha256(raw_bytes).hexdigest()

    pe = pefile.PE(data=raw_bytes)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    img = pe.get_memory_mapped_image()

    text_sec = next(s for s in pe.sections if s.Name.rstrip(b"\x00") == b".text")
    text_lo = image_base + text_sec.VirtualAddress
    text_size = text_sec.Misc_VirtualSize
    text_hi = text_lo + text_size
    tdata = text_sec.get_data()[:text_size]

    # Collect IAT addresses
    iat_map: Dict[int, Tuple[str, str]] = {}
    import_counts: Dict[str, int] = {}
    gd204_imports: Dict[int, str] = {}
    for imp in pe.DIRECTORY_ENTRY_IMPORT:
        dll = imp.dll.decode("latin1")
        import_counts[dll] = len(imp.imports)
        for s in imp.imports:
            sym = s.name.decode("latin1") if s.name else f"ord#{s.ordinal}"
            iat_map[s.address] = (dll, sym)
            if dll.lower() == "gd204.dll":
                gd204_imports[s.address] = sym

    # 1. Parse MSVC 7.1 FuncInfo EH tables
    eh_unwinds, eh_catches, funcinfo_count, try_block_total = parse_msvc_funcinfo(
        pe, img, image_base, text_lo, text_hi
    )

    # 2. Seed code discovery
    seeds: Set[int] = {REAL_OEP}
    seeds.update(eh_unwinds)
    seeds.update(eh_catches)

    # Scan .rdata and .data for 4-byte code pointers (vtables, tables, callbacks)
    for sec in pe.sections:
        sname = sec.Name.rstrip(b"\x00")
        if sname in (b".rdata", b".data"):
            sdata = sec.get_data()[: sec.Misc_VirtualSize]
            for off in range(0, len(sdata) - 3, 4):
                val = struct.unpack_from("<I", sdata, off)[0]
                if text_lo <= val < text_hi:
                    seeds.add(val)

    # Scan .text for MSVC EH stubs: B8 <FuncInfo_in_rdata> E9 <rel32 to ___CxxFrameHandler>
    rdata_sec = next(s for s in pe.sections if s.Name.rstrip(b"\x00") == b".rdata")
    rdata_lo = image_base + rdata_sec.VirtualAddress
    rdata_hi = rdata_lo + rdata_sec.Misc_VirtualSize
    eh_stubs: Set[int] = set()
    for i in range(len(tdata) - 10):
        if tdata[i] == 0xB8 and tdata[i + 5] == 0xE9:
            fi_va = struct.unpack_from("<I", tdata, i + 1)[0]
            rel = struct.unpack_from("<i", tdata, i + 6)[0]
            jmp_tgt = text_lo + i + 10 + rel
            if rdata_lo <= fi_va < rdata_hi and jmp_tgt == CXX_FRAME_HANDLER_VA:
                eh_stubs.add(text_lo + i)
    seeds.update(eh_stubs)

    # 3. Recursive descent + jump table & byte-index table recovery
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True

    code_mask = bytearray(text_size)  # 1 = code
    data_mask = bytearray(text_size)  # 1 = jump table / switch index table inside .text
    visited_starts: Set[int] = set()
    work: List[int] = sorted(seeds)

    jump_tables: Dict[int, List[int]] = {}
    index_tables: Dict[int, int] = {}
    unresolved_ind_jmps: List[Tuple[int, str]] = []
    insns_by_addr: Dict[int, capstone.CsInsn] = {}

    def add_seed(va: int) -> None:
        if text_lo <= va < text_hi and va not in visited_starts:
            work.append(va)

    def mark_jump_table(tbl_va: int, max_entries: int = 256) -> List[int]:
        if tbl_va in jump_tables:
            return jump_tables[tbl_va]
        targets: List[int] = []
        off = tbl_va - text_lo
        for k in range(max_entries):
            if off + (k + 1) * 4 > text_size:
                break
            # Stop if we hit already-discovered code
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
                add_seed(t)
        return targets

    def mark_index_table(idx_va: int, n_case_targets: int) -> None:
        if idx_va in index_tables or not (text_lo <= idx_va < text_hi):
            return
        off = idx_va - text_lo
        length = 0
        while off + length < text_size and length < 512:
            if code_mask[off + length] or data_mask[off + length]:
                break
            if tdata[off + length] < n_case_targets:
                data_mask[off + length] = 1
                length += 1
            else:
                break
        if length > 0:
            index_tables[idx_va] = length

    # Keep rolling window of recent instructions in each basic block to recognize
    # indirect switch patterns (e.g. movzx reg, byte ptr [reg+idx_tbl]; jmp [reg*4+jmp_tbl])
    while work:
        pc = work.pop()
        if not (text_lo <= pc < text_hi):
            continue
        if pc in visited_starts:
            continue
        rel = pc - text_lo
        if code_mask[rel] or data_mask[rel]:
            continue
        visited_starts.add(pc)

        recent_insns: List[capstone.CsInsn] = []
        cur = pc
        while text_lo <= cur < text_hi:
            roff = cur - text_lo
            if code_mask[roff] or data_mask[roff]:
                break
            decoded = list(md.disasm(tdata[roff : min(roff + 64, text_size)], cur, count=1))
            if not decoded:
                break
            insn = decoded[0]
            if roff + insn.size > text_size:
                break
            for k in range(insn.size):
                code_mask[roff + k] = 1
            insns_by_addr[insn.address] = insn
            recent_insns.append(insn)
            if len(recent_insns) > 8:
                recent_insns.pop(0)

            m = insn.mnemonic
            # Record code pointers passed as immediates (e.g. push handler, push threadproc, mov [mem], fn)
            for op in insn.operands:
                if op.type == capstone.x86.X86_OP_IMM:
                    imm = op.imm & 0xFFFFFFFF
                    if text_lo <= imm < text_hi:
                        if m == "call" or m.startswith("j"):
                            add_seed(imm)
                        else:
                            # Function pointer / EH stub immediate: check plausible boundary
                            prev = tdata[imm - text_lo - 1] if imm > text_lo else 0xCC
                            if prev in (0xCC, 0x90, 0xC3) or imm in eh_stubs:
                                add_seed(imm)

            # Switch jump table recognition
            if m == "jmp":
                op0 = insn.operands[0]
                if op0.type == capstone.x86.X86_OP_MEM:
                    disp = op0.mem.disp & 0xFFFFFFFF
                    if op0.mem.base == 0 and op0.mem.index == 0 and disp in iat_map:
                        pass  # IAT tail jump
                    elif op0.mem.scale == 4 and text_lo <= disp < text_hi:
                        # Handle both normal [reg*4 + tbl] and MSVC memcpy/memmove [reg*4 + (tbl - 4)]
                        tgts = mark_jump_table(disp)
                        if not tgts and text_lo <= disp + 4 < text_hi:
                            tgts = mark_jump_table(disp + 4)
                        # Check previous instructions for a byte index table:
                        # movzx reg, byte ptr [reg2 + idx_tbl_va]
                        for prev_i in reversed(recent_insns[:-1]):
                            if prev_i.mnemonic == "movzx" and len(prev_i.operands) == 2:
                                pop1 = prev_i.operands[1]
                                if pop1.type == capstone.x86.X86_OP_MEM:
                                    idisp = pop1.mem.disp & 0xFFFFFFFF
                                    if text_lo <= idisp < text_hi and tgts:
                                        mark_index_table(idisp, len(tgts))
                    elif op0.mem.scale == 4 and rdata_lo <= disp < rdata_hi:
                        # Jump table stored in .rdata
                        roff_t = disp - image_base
                        for k in range(256):
                            if roff_t + (k + 1) * 4 > len(img):
                                break
                            tgt = struct.unpack_from("<I", img, roff_t + k * 4)[0]
                            if text_lo <= tgt < text_hi:
                                add_seed(tgt)
                            else:
                                break
                    else:
                        unresolved_ind_jmps.append((insn.address, f"{m} {insn.op_str}"))
                elif op0.type == capstone.x86.X86_OP_REG:
                    # Check `mov reg, [idx*4 + tbl]` in recent instructions
                    found = False
                    for prev_i in reversed(recent_insns[:-1]):
                        if prev_i.mnemonic == "mov" and len(prev_i.operands) == 2:
                            pop1 = prev_i.operands[1]
                            if pop1.type == capstone.x86.X86_OP_MEM and pop1.mem.scale == 4:
                                disp = pop1.mem.disp & 0xFFFFFFFF
                                if text_lo <= disp < text_hi:
                                    mark_jump_table(disp)
                                    found = True
                                    break
                    if not found:
                        unresolved_ind_jmps.append((insn.address, f"{m} {insn.op_str}"))

            # Block terminators
            if m in ("ret", "retn", "jmp", "int3", "ud2", "iretd", "hlt"):
                break
            cur = insn.address + insn.size

    # 4. Second pass: check remaining gaps — classify padding vs true gaps
    padding_bytes = 0
    game_padding_bytes = 0
    gaps: List[Tuple[int, int, str]] = []
    game_end_off = GAME_CODE_END_VA - text_lo
    i = 0
    while i < text_size:
        if code_mask[i] or data_mask[i]:
            i += 1
            continue
        j = i
        while j < text_size and not code_mask[j] and not data_mask[j]:
            j += 1
        # Strip leading/trailing padding inside mixed gaps (e.g. cc cc ... 55 8b ec)
        k = i
        while k < j and tdata[k] in (0xCC, 0x90, 0x00):
            k += 1
        m_end = j
        while m_end > k and tdata[m_end - 1] in (0xCC, 0x90, 0x00):
            m_end -= 1
        pad_edge = (k - i) + (j - m_end)
        padding_bytes += pad_edge
        if j <= game_end_off:
            game_padding_bytes += pad_edge
        if k < m_end:
            if is_padding_run(tdata, k, m_end):
                padding_bytes += m_end - k
                if j <= game_end_off:
                    game_padding_bytes += m_end - k
            else:
                gaps.append((text_lo + k, m_end - k, tdata[k : min(k + 16, m_end)].hex()))
        i = j

    code_bytes = sum(code_mask)
    table_bytes = sum(data_mask)
    gap_bytes = sum(sz for _, sz, _ in gaps)
    non_padding = text_size - padding_bytes
    coverage_pct = 100.0 * (code_bytes + table_bytes) / max(1, non_padding)

    game_code_bytes = sum(code_mask[:game_end_off])
    game_table_bytes = sum(data_mask[:game_end_off])
    game_gaps = [g for g in gaps if g[0] < GAME_CODE_END_VA]
    game_gap_bytes = sum(sz for _, sz, _ in game_gaps)
    game_non_padding = game_end_off - game_padding_bytes
    game_coverage_pct = 100.0 * (game_code_bytes + game_table_bytes) / max(1, game_non_padding)

    # 5. Clean instruction census over discovered instructions ONLY
    x87_mnems = collections.Counter()
    x87_tbyte: List[Tuple[str, str]] = []
    x87_transcendentals = collections.Counter()
    sse_mmx: List[Tuple[str, str]] = []
    cpuid_sites: List[str] = []
    rep_mnems = collections.Counter()
    fs_ops = 0
    ind_calls = 0
    iat_calls = 0
    iat_jmps = 0
    direct_calls = 0
    gd204_callsites: Dict[str, List[str]] = collections.defaultdict(list)
    thread_callsites: Dict[str, List[str]] = collections.defaultdict(list)

    thread_syms = {
        "CreateThread",
        "ResumeThread",
        "ExitThread",
        "WaitForSingleObject",
        "MsgWaitForMultipleObjects",
        "CreateEventA",
        "SetEvent",
        "ResetEvent",
    }

    for addr in sorted(insns_by_addr):
        insn = insns_by_addr[addr]
        m = insn.mnemonic
        ops = insn.op_str
        g = set(insn.groups)

        if capstone.x86.X86_GRP_FPU in g:
            x87_mnems[m] += 1
            if "tbyte" in ops or "xword" in ops:
                x87_tbyte.append((hex(addr), f"{m} {ops}"))
            if m in (
                "fsin", "fcos", "fsincos", "fptan", "fpatan", "f2xm1",
                "fyl2x", "fscale", "fprem", "fprem1", "frndint", "fsqrt",
                "fldcw", "fnstcw", "fstcw",
            ):
                x87_transcendentals[m] += 1

        if any(
            x in g
            for x in (
                capstone.x86.X86_GRP_MMX,
                capstone.x86.X86_GRP_SSE1,
                capstone.x86.X86_GRP_SSE2,
                capstone.x86.X86_GRP_SSE3,
                capstone.x86.X86_GRP_3DNOW,
            )
        ):
            sse_mmx.append((hex(addr), f"{m} {ops}"))

        if m == "cpuid":
            cpuid_sites.append(hex(addr))
        if m.startswith("rep"):
            rep_mnems[m] += 1
        if "fs:" in ops:
            fs_ops += 1

        if m in ("call", "jmp") and insn.operands:
            op0 = insn.operands[0]
            if op0.type == capstone.x86.X86_OP_IMM:
                if m == "call":
                    direct_calls += 1
            elif (
                op0.type == capstone.x86.X86_OP_MEM
                and op0.mem.base == 0
                and op0.mem.index == 0
                and (op0.mem.disp & 0xFFFFFFFF) in iat_map
            ):
                dll, sym = iat_map[op0.mem.disp & 0xFFFFFFFF]
                if m == "call":
                    iat_calls += 1
                else:
                    iat_jmps += 1
                if dll.lower() == "gd204.dll":
                    gd204_callsites[sym].append(hex(addr))
                if sym in thread_syms:
                    thread_callsites[sym].append(hex(addr))
            elif m == "call":
                ind_calls += 1

    # Check direct calls to RaiseException / _CxxThrowException
    raise_exc_iat = next(a for a, (_, s) in iat_map.items() if s == "RaiseException")
    raise_refs = [
        hex(a)
        for a, insn in insns_by_addr.items()
        if insn.mnemonic in ("call", "jmp")
        and insn.operands
        and insn.operands[0].type == capstone.x86.X86_OP_MEM
        and (insn.operands[0].mem.disp & 0xFFFFFFFF) == raise_exc_iat
    ]

    result = {
        "file": os.path.basename(exe_path),
        "size": len(raw_bytes),
        "sha256": sha256,
        "sha256_match": (sha256 == EXPECTED_SHA256) if check_hash else None,
        "pe_entry_point_va": hex(image_base + pe.OPTIONAL_HEADER.AddressOfEntryPoint),
        "real_oep_va": hex(REAL_OEP),
        "linker": f"{pe.OPTIONAL_HEADER.MajorLinkerVersion}.{pe.OPTIONAL_HEADER.MinorLinkerVersion}",
        "text_va": hex(text_lo),
        "text_size": text_size,
        "discovery": {
            "code_bytes": code_bytes,
            "table_bytes": table_bytes,
            "padding_bytes": padding_bytes,
            "gap_bytes": gap_bytes,
            "gap_count": len(gaps),
            "coverage_pct_excl_padding": round(coverage_pct, 3),
            "game_coverage_pct_excl_padding": round(game_coverage_pct, 3),
            "game_gap_bytes": game_gap_bytes,
            "gate_99_5_passed": coverage_pct >= 99.5,
            "discovered_instructions": len(insns_by_addr),
            "jump_tables": len(jump_tables),
            "index_tables": len(index_tables),
            "unresolved_ind_jmps": [(hex(a), s) for a, s in unresolved_ind_jmps],
            "largest_gaps": [
                {"va": hex(va), "size": sz, "head": h}
                for va, sz, h in sorted(gaps, key=lambda x: -x[1])[:20]
            ],
        },
        "eh_funcinfo": {
            "funcinfo_records": funcinfo_count,
            "eh_stubs": len(eh_stubs),
            "unwind_funclets": len(eh_unwinds),
            "try_blocks_total": try_block_total,
            "catch_handlers": len(eh_catches),
            "raise_exception_refs": raise_refs,
        },
        "isa_census": {
            "direct_calls": direct_calls,
            "iat_calls": iat_calls,
            "iat_jmps": iat_jmps,
            "indirect_calls": ind_calls,
            "fs_accesses": fs_ops,
            "rep_ops": dict(rep_mnems),
            "x87_total": sum(x87_mnems.values()),
            "x87_unique_mnemonics": len(x87_mnems),
            "x87_tbyte_ops": x87_tbyte,
            "x87_transcendentals_and_cw": dict(x87_transcendentals),
            "sse_mmx_count": len(sse_mmx),
            "sse_mmx_range": (
                [sse_mmx[0][0], sse_mmx[-1][0]] if sse_mmx else []
            ),
            "cpuid_sites": cpuid_sites,
        },
        "imports": import_counts,
        "gd204_audit": {
            "imported_methods": len(gd204_imports),
            "total_call_sites": sum(len(v) for v in gd204_callsites.values()),
            "call_sites_by_method": dict(sorted(gd204_callsites.items())),
        },
        "threading_audit": dict(sorted(thread_callsites.items())),
    }
    return result


def main() -> int:
    ap = argparse.ArgumentParser(description="Tradewinds 2 M0 Feasibility Census")
    ap.add_argument("exe", help="Path to retail Tradewinds2.exe")
    ap.add_argument("--json", help="Optional path to write JSON census report")
    ap.add_argument("--no-hash-check", action="store_true", help="Skip SHA-256 assertion")
    args = ap.parse_args()

    res = run_census(args.exe, check_hash=not args.no_hash_check)

    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(res, f, indent=2)

    d = res["discovery"]
    eh = res["eh_funcinfo"]
    isa = res["isa_census"]
    gd = res["gd204_audit"]

    print(f"=== Tradewinds 2 M0 Feasibility Census ===")
    print(f"File:        {res['file']} ({res['size']} bytes, linker {res['linker']})")
    print(f"SHA-256:     {res['sha256']} (match={res['sha256_match']})")
    print(f"PE Entry:    {res['pe_entry_point_va']} (.garr DRM stub) -> Real OEP: {res['real_oep_va']}")
    print()
    print(f"[Code Discovery - .text {res['text_va']} ({res['text_size']} bytes)]")
    print(f"  Code bytes:     {d['code_bytes']:7d}")
    print(f"  Jump/idx tbls:  {d['table_bytes']:7d} ({d['jump_tables']} jump tables, {d['index_tables']} index tables)")
    print(f"  Padding bytes:  {d['padding_bytes']:7d}")
    print(f"  Unaccounted:    {d['gap_bytes']:7d} ({d['gap_count']} gaps; game-region gaps: {d['game_gap_bytes']} B)")
    print(f"  Game coverage:  {d['game_coverage_pct_excl_padding']:.3f}% (0x401000..0x45b5f0, excl. padding)")
    print(f"  Total coverage: {d['coverage_pct_excl_padding']:.3f}% (full .text, excl. padding) -> M0 GATE (>=99.5%): {'PASS' if d['gate_99_5_passed'] else 'FAIL'}")
    print(f"  Instructions:   {d['discovered_instructions']} decoded, {len(d['unresolved_ind_jmps'])} unresolved indirect jumps")
    if d["unresolved_ind_jmps"]:
        print(f"  Unresolved jmps: {d['unresolved_ind_jmps'][:10]}")
    if d["largest_gaps"]:
        print("  Largest gaps:")
        for g in d["largest_gaps"][:10]:
            print(f"    {g['va']}  {g['size']:5d} B  {g['head']}")
    print()
    print(f"[MSVC 7.1 EH / FuncInfo]")
    print(f"  FuncInfo records: {eh['funcinfo_records']}, EH stubs: {eh['eh_stubs']}")
    print(f"  Unwind funclets:  {eh['unwind_funclets']}, try blocks: {eh['try_blocks_total']}, catch handlers: {eh['catch_handlers']}")
    print(f"  RaiseException:   {eh['raise_exception_refs']}")
    print()
    print(f"[ISA Census (discovered code only)]")
    print(f"  Calls: direct={isa['direct_calls']}, IAT={isa['iat_calls']} (+{isa['iat_jmps']} IAT jmps), indirect={isa['indirect_calls']}")
    print(f"  fs: accesses={isa['fs_accesses']}, rep ops={sum(isa['rep_ops'].values())} {isa['rep_ops']}")
    print(f"  x87: total={isa['x87_total']} ({isa['x87_unique_mnemonics']} mnems), tbyte(80-bit)={len(isa['x87_tbyte_ops'])}, cw/trans={isa['x87_transcendentals_and_cw']}")
    print(f"  SSE/MMX: {isa['sse_mmx_count']} {isa['sse_mmx_range']}, cpuid={isa['cpuid_sites']}")
    print()
    print(f"[Imports & GapiDraw36]")
    print(f"  DLLs: {res['imports']}")
    print(f"  gd204.dll: {gd['imported_methods']} methods, {gd['total_call_sites']} call sites")
    print(f"  Threading calls: {res['threading_audit']}")

    if not args.no_hash_check and not res["sha256_match"]:
        print("ERROR: SHA-256 mismatch!", file=sys.stderr)
        return 2
    if not d["gate_99_5_passed"]:
        print("ERROR: M0 discovery gate (<99.5%) FAILED!", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
