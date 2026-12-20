#!/usr/bin/env python3
"""Regression tests for x87 FPU instruction lifting in tools/lift.py.

Ensures Capstone's operand layouts for fxch st(i) (2 operands: [st(0), st(i)])
and 0xD8 vs 0xDE 1-operand register arithmetic produce exact Intel SDM semantics.
"""

import os
import sys
import capstone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lift  # noqa: E402


def lift_bytes(raw: bytes) -> str:
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True
    insn = next(md.disasm(raw, 0x00401000))
    lifter = lift.Lifter({
        "insns": {},
        "func_entries": set(),
        "iat_map": {},
        "jump_tables_by_jmp_va": {},
        "text_lo": 0x00401000,
        "text_hi": 0x00470000,
    })
    return lifter.lift_insn(insn, 0x00401000, {0x00401000})


def main() -> int:
    cases = [
        # fxch st(1) / fxch st(2)
        (b"\xd9\xc9", "*fpu_st(ctx, 0) = *fpu_st(ctx, 1); *fpu_st(ctx, 1) = _t;"),
        (b"\xd9\xca", "*fpu_st(ctx, 0) = *fpu_st(ctx, 2); *fpu_st(ctx, 2) = _t;"),
        # 0xD8 non-popping 1-op register: ST(0) = ST(0) op ST(i)
        (b"\xd8\xc1", "*fpu_st(ctx, 0) += *fpu_st(ctx, 1);"),
        (b"\xd8\xc2", "*fpu_st(ctx, 0) += *fpu_st(ctx, 2);"),
        (b"\xd8\xc9", "*fpu_st(ctx, 0) *= *fpu_st(ctx, 1);"),
        (b"\xd8\xcb", "*fpu_st(ctx, 0) *= *fpu_st(ctx, 3);"),
        (b"\xd8\xe1", "*fpu_st(ctx, 0) -= *fpu_st(ctx, 1);"),
        (b"\xd8\xe9", "*fpu_st(ctx, 0) = *fpu_st(ctx, 1) - *fpu_st(ctx, 0);"),
        (b"\xd8\xf1", "*fpu_st(ctx, 0) /= *fpu_st(ctx, 1);"),
        (b"\xd8\xf9", "*fpu_st(ctx, 0) = *fpu_st(ctx, 1) / *fpu_st(ctx, 0);"),
        # 0xDE popping 1-op register: ST(i) = ST(i) op ST(0); pop
        (b"\xde\xc1", "*fpu_st(ctx, 1) += *fpu_st(ctx, 0); (void)fpu_pop(ctx);"),
        (b"\xde\xc9", "*fpu_st(ctx, 1) *= *fpu_st(ctx, 0); (void)fpu_pop(ctx);"),
        (b"\xde\xe9", "*fpu_st(ctx, 1) -= *fpu_st(ctx, 0); (void)fpu_pop(ctx);"),
        (b"\xde\xe1", "*fpu_st(ctx, 1) = *fpu_st(ctx, 0) - *fpu_st(ctx, 1); (void)fpu_pop(ctx);"),
        (b"\xde\xf9", "*fpu_st(ctx, 1) /= *fpu_st(ctx, 0); (void)fpu_pop(ctx);"),
        (b"\xde\xf1", "*fpu_st(ctx, 1) = *fpu_st(ctx, 0) / *fpu_st(ctx, 1); (void)fpu_pop(ctx);"),
        # 0xDC 2-op register: ST(i) = ST(i) op ST(0)
        (b"\xdc\xc0", "*fpu_st(ctx, 0) += *fpu_st(ctx, 0);"),
        (b"\xdc\xc1", "*fpu_st(ctx, 1) += *fpu_st(ctx, 0);"),
    ]
    for raw, expected_sub in cases:
        got = lift_bytes(raw)
        if expected_sub not in got:
            print(f"FAIL [{raw.hex()}]: expected substring {expected_sub!r}, got {got!r}", file=sys.stderr)
            return 1
    print(f"PASS: all {len(cases)} x87 FPU lifter regression checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
