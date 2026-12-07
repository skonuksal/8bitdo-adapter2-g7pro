#!/usr/bin/env python3
"""Build modded 8BitDo USB Wireless Adapter 2 v1.10 firmware directly from ARMv6-M Thumb-1 assembly.

This is the full, auditable developer/reproducibility script. End users do NOT need
Keystone or Capstone — run `../g7pro_adapter2_patcher.py` instead (pure Python stdlib).

Optional dev dependencies:
    pip install keystone-engine capstone

Usage:
    python tools/build_from_asm.py --input path/to/Adapter2_1.10.dat --output work/mod.dat
"""

import argparse
import hashlib
import os
import struct
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from keystone import Ks, KS_ARCH_ARM, KS_MODE_THUMB

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import adapter2_crypt

BASE = 0x01020000
CAVE_VA = 0x0104F2C0  # Exact original code_size of Adapter2 v1.10 (0x2f2c0); v1.09 was 0x2f61c

# Verified firmware addresses in stock Adapter2 v1.10 (SHA-256: f3c7c6189fc3cf134d8522922d3dd9106af4be1fa7b68b18f43dbbc2e304e191)
ADDR_STRNCASECMP = 0x0102034A
ADDR_SET_BT_TYPE1 = 0x01033E04
ADDR_SET_BT_TYPE2 = 0x01033DC4
ADDR_PACK_STICKS = 0x010247DC
ADDR_PARSE_XBOX_BLE = 0x01028010
ADDR_SAVED_PAD_RAM = 0x00020FDC

# Patch sites in stock Adapter2 v1.10
SITE_BLE_FALLBACK = 0x01021304      # orig: ff 20 f8 bd (movs r0,#0xff; pop {r3-r7,pc})
SITE_CLASSIC_FALLBACK = 0x010213C0  # orig: ff 20 70 bd (movs r0,#0xff; pop {r4-r6,pc})
SITE_COD_FILTER = 0x010330E4        # 28 bytes (0x010330e4..0x010330ff), accept=0x01033100, reject=0x0103302c
SITE_XBOX_CLASSIC_HOOK = 0x01022F5E # orig: bl 0x0103184c
SITE_XBOX_BLE_HOOK = 0x01022FDE     # orig: bl 0x01028010


def encode_bl(src_va: int, dst_va: int) -> bytes:
    """Encode ARMv6-M Thumb 32-bit BL instruction."""
    off = dst_va - (src_va + 4)
    assert -(1 << 24) <= off < (1 << 24) and (off & 1) == 0, f"BL out of range: {src_va:#x} -> {dst_va:#x}"
    S = (off >> 24) & 1
    I1 = (off >> 23) & 1
    I2 = (off >> 22) & 1
    J1 = (~I1 ^ S) & 1
    J2 = (~I2 ^ S) & 1
    imm10 = (off >> 12) & 0x3FF
    imm11 = (off >> 1) & 0x7FF
    hw1 = 0xF000 | (S << 10) | imm10
    hw2 = 0xD000 | (J1 << 13) | (1 << 12) | (J2 << 11) | imm11
    return struct.pack("<HH", hw1, hw2)


def asm_thumb1(src: str, va: int) -> bytes:
    """Assemble Thumb code with Keystone and strictly verify every instruction is pure ARMv6-M Thumb-1."""
    ks = Ks(KS_ARCH_ARM, KS_MODE_THUMB)
    enc, _ = ks.asm(src, addr=va)
    raw = bytes(enc)
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    insns = list(md.disasm(raw, va))
    covered = sum(i.size for i in insns)
    assert covered == len(raw), f"Disassembly failed at VA {va:#x} ({covered}/{len(raw)} bytes)"
    for i in insns:
        if i.size == 4:
            assert i.mnemonic == "bl", f"NON-ARMv6-M 32-bit instruction emitted: {i.address:#x}: {i.mnemonic} {i.op_str}"
    return raw


def build_code_cave(cave_va: int):
    """Assemble the 356-byte pure ARMv6-M Thumb-1 GameSir G7 Pro driver code cave."""
    btn_entries = [
        # (buf_off, in_mask, out_bit) — GameSir G7 Pro Classic BT Report 0x07 -> 8BitDo internal pad bitmask
        (7, 0x01, 12),  # A      -> bit 12 (0x00001000)
        (7, 0x02, 13),  # B      -> bit 13 (0x00002000)
        (7, 0x08, 5),   # X      -> bit 5  (0x00000020)
        (7, 0x10, 4),   # Y      -> bit 4  (0x00000010)
        (7, 0x40, 10),  # LB     -> bit 10 (0x00000400)
        (7, 0x80, 11),  # RB     -> bit 11 (0x00000800)
        (8, 0x01, 14),  # LT dig -> bit 14 (0x00004000)
        (8, 0x02, 15),  # RT dig -> bit 15 (0x00008000)
        (8, 0x04, 3),   # View/- -> bit 3  (0x00000008)
        (8, 0x08, 0),   # Menu/+ -> bit 0  (0x00000001)
        (8, 0x20, 1),   # L3     -> bit 1  (0x00000002)
        (8, 0x40, 2),   # R3     -> bit 2  (0x00000004)
    ]
    hat_entries = [0x0200, 0x0240, 0x0040, 0x0140, 0x0100, 0x0180, 0x0080, 0x0280]

    asm_src = f"""
    .thumb
    .syntax unified

    // ===== 1. classic_name_fallback =====
    // Entry: r5 = const char *name, stack = {{r4, r5, r6, saved_lr}}
    classic_name_fallback:
        mov  r0, r5
        adr  r1, str_gamesir_g7
        movs r2, #10
    bl_classic_strncasecmp:
        bl   .
        cmp  r0, #0
        bne  classic_miss
        movs r0, #0x10
    bl_classic_set_t1:
        bl   .
        movs r0, #0x10
    bl_classic_set_t2:
        bl   .
        movs r0, #0x10
        pop  {{r4, r5, r6, pc}}
    classic_miss:
        movs r0, #0xff
        pop  {{r4, r5, r6, pc}}

    // ===== 2. ble_name_fallback =====
    // Entry: [sp] = const char *name, stack = {{r0, r4, r5, r6, r7, saved_lr}}
    ble_name_fallback:
        ldr  r0, [sp, #0]
        adr  r1, str_gamesir_g7
        movs r2, #10
    bl_ble_strncasecmp:
        bl   .
        cmp  r0, #0
        bne  ble_miss
        movs r0, #0x18
    bl_ble_set_t1:
        bl   .
        movs r0, #0x18
    bl_ble_set_t2:
        bl   .
        movs r0, #0x18
        pop  {{r3, r4, r5, r6, r7, pc}}
    ble_miss:
        movs r0, #0xff
        pop  {{r3, r4, r5, r6, r7, pc}}

    // ===== 3. parse_ble_xbox_or_g7pro(buf, len, out) =====
    parse_ble_xbox_or_g7pro:
        push {{r4, lr}}
        cmp  r1, #3
        blo  call_orig_ble
        ldrb r3, [r0, #0]
        cmp  r3, #0xa1
        bne  call_orig_ble
        ldrb r3, [r0, #1]
        cmp  r3, #0x07
        beq  route_to_g7pro
        cmp  r3, #0x02
        beq  route_to_g7pro
    call_orig_ble:
    bl_orig_xbox_ble:
        bl   .
        pop  {{r4, pc}}
    route_to_g7pro:
        bl   parse_xbox_home_or_g7pro
        pop  {{r4, pc}}

    // ===== 4. parse_xbox_home_or_g7pro(buf, len, out) =====
    // r0 = buf, r1 = len, r2 = out (10 bytes: u32 buttons, u32 sticks, u8 lt, u8 rt)
    parse_xbox_home_or_g7pro:
        push {{r4, r5, r6, r7, lr}}
        mov  r5, r0          // r5 = buf
        mov  r6, r1          // r6 = len
        mov  r4, r2          // r4 = out
        cmp  r6, #3
        blo  ret_zero
        ldrb r0, [r5, #0]
        cmp  r0, #0xa1
        bne  ret_zero
        ldrb r0, [r5, #1]
        cmp  r0, #0x02
        beq  handle_report_02
        cmp  r0, #0x07
        beq  handle_report_07
    ret_zero:
        movs r0, #0
        pop  {{r4, r5, r6, r7, pc}}

    // --- Report ID 0x02: Home button (Xbox 0x01 OR GameSir G7 Pro 0x80) ---
    handle_report_02:
        ldr  r3, lit_saved_pad
        ldr  r0, [r3, #0]    // saved buttons
        movs r7, #1
        lsls r7, r7, #17     // bit 17 = HOME (0x00020000)
        ldrb r1, [r5, #2]    // home byte
        movs r2, #0x81       // 0x01 (Xbox) | 0x80 (GameSir G7 Pro)
        tst  r1, r2
        beq  home_clear
        orrs r0, r7
        b    home_store
    home_clear:
        bics r0, r7
    home_store:
        str  r0, [r4, #0]
        ldr  r0, [r3, #4]
        str  r0, [r4, #4]
        ldrh r0, [r3, #8]
        strh r0, [r4, #8]
        movs r0, #1
        pop  {{r4, r5, r6, r7, pc}}

    // --- Report ID 0x07: GameSir G7 Pro Classic BT Input (len >= 11) ---
    // buf[0]=0xA1, buf[1]=0x07, buf[2]=LX, buf[3]=LY, buf[4]=RX, buf[5]=RY,
    // buf[6]=hat(0..7), buf[7]=b6, buf[8]=b7, buf[9]=RT, buf[10]=LT
    handle_report_07:
        cmp  r6, #11
        blo  ret_zero

        // Preserve HOME bit (bit 17) from saved pad
        ldr  r3, lit_saved_pad
        ldr  r7, [r3, #0]
        movs r0, #1
        lsls r0, r0, #17
        ands r7, r0          // r7 = buttons accumulator (only bit 17 kept)

        // D-Pad hat (buf[6] & 0x0F, 0..7 clockwise from Up)
        ldrb r0, [r5, #6]
        movs r1, #0x0f
        ands r0, r1
        cmp  r0, #7
        bhi  skip_hat
        lsls r0, r0, #1
        adr  r1, hat_table
        ldrh r0, [r1, r0]
        orrs r7, r0
    skip_hat:

        // Table-driven 12-button map (buf[7]=b6, buf[8]=b7)
        adr  r1, btn_table
        movs r2, #12
    btn_loop:
        ldrb r0, [r1, #0]    // buf_off (7 or 8)
        ldrb r0, [r5, r0]    // input byte
        ldrb r3, [r1, #1]    // in_mask
        tst  r0, r3
        beq  btn_next
        ldrb r3, [r1, #2]    // out_bit
        movs r0, #1
        lsls r0, r3
        orrs r7, r0
    btn_next:
        adds r1, r1, #3
        subs r2, r2, #1
        bne  btn_loop

        // Analog triggers: buf[10] = LT -> out[8], buf[9] = RT -> out[9]
        // Digital threshold = 32 (matches OGX-Mini-2026 kTriggerDigitalThreshold)
        ldrb r0, [r5, #10]   // LT analog
        strb r0, [r4, #8]
        cmp  r0, #32
        blo  skip_lt_dig
        movs r1, #1
        lsls r1, r1, #14     // bit 14 = LT/ZL
        orrs r7, r1
    skip_lt_dig:
        ldrb r0, [r5, #9]    // RT analog
        strb r0, [r4, #9]
        cmp  r0, #32
        blo  skip_rt_dig
        movs r1, #1
        lsls r1, r1, #15     // bit 15 = RT/ZR
        orrs r7, r1
    skip_rt_dig:
        str  r7, [r4, #0]    // store final buttons word

        // Sticks: buf[2..5] = LX, LY, RX, RY (0..255 -> << 4 into 0x010247dc)
        ldrb r0, [r5, #2]
        lsls r0, r0, #4
        ldrb r1, [r5, #3]
        lsls r1, r1, #4
        ldrb r2, [r5, #4]
        lsls r2, r2, #4
        ldrb r3, [r5, #5]
        lsls r3, r3, #4
    bl_pack_sticks:
        bl   .
        str  r0, [r4, #4]    // store packed sticks
        movs r0, #1
        pop  {{r4, r5, r6, r7, pc}}

    // ===== Constant Pool & Tables (4-byte aligned) =====
        .align 2
    lit_saved_pad:
        .word {ADDR_SAVED_PAD_RAM}
    str_gamesir_g7:
        .asciz "GameSir-G7"
        .align 2
    hat_table:
        .hword {", ".join(f"0x{x:04x}" for x in hat_entries)}
        .align 2
    btn_table:
        .byte {", ".join(f"{o}, 0x{m:02x}, {b}" for o, m, b in btn_entries)}
        .align 2
    cave_end:
    """

    ks = Ks(KS_ARCH_ARM, KS_MODE_THUMB)
    enc, _ = ks.asm(asm_src, addr=cave_va)
    cave = bytearray(enc)
    while len(cave) % 4 != 0:
        cave.append(0x00)

    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md.skipdata = True
    lit_off = cave.find(struct.pack("<I", ADDR_SAVED_PAD_RAM))
    assert lit_off != -1
    code_part = bytes(cave[:lit_off])
    insns = list(md.disasm(code_part, cave_va))

    # Strict ARMv6-M instruction-set audit on every instruction
    for insn in insns:
        assert insn.mnemonic != ".byte", f"Invalid Thumb instruction at {insn.address:#x}"
        if insn.size == 4:
            assert insn.mnemonic == "bl", f"NON-ARMv6-M 32-bit instruction: {insn.address:#x}: {insn.mnemonic} {insn.op_str}"

    # Patch external BL targets
    placeholder_bls = [i.address for i in insns if i.mnemonic == "bl" and i.op_str == f"#{i.address:#x}"]
    expected_targets = [
        ("bl_classic_strncasecmp", ADDR_STRNCASECMP),
        ("bl_classic_set_t1", ADDR_SET_BT_TYPE1),
        ("bl_classic_set_t2", ADDR_SET_BT_TYPE2),
        ("bl_ble_strncasecmp", ADDR_STRNCASECMP),
        ("bl_ble_set_t1", ADDR_SET_BT_TYPE1),
        ("bl_ble_set_t2", ADDR_SET_BT_TYPE2),
        ("bl_orig_xbox_ble", ADDR_PARSE_XBOX_BLE),
        ("bl_pack_sticks", ADDR_PACK_STICKS),
    ]
    assert len(placeholder_bls) == len(expected_targets), f"Expected {len(expected_targets)} BLs, got {len(placeholder_bls)}"
    for (_, dst), src in zip(expected_targets, placeholder_bls):
        cave[src - cave_va : src - cave_va + 4] = encode_bl(src, dst)

    pops_classic = [i for i in insns if i.mnemonic == "pop" and i.op_str == "{r4, r5, r6, pc}"]
    pops_ble = [i for i in insns if i.mnemonic == "pop" and i.op_str == "{r3, r4, r5, r6, r7, pc}"]
    assert len(pops_classic) == 2 and len(pops_ble) == 2
    va_classic = cave_va
    va_ble = pops_classic[1].address + 2
    va_ble_parser = pops_ble[1].address + 2
    internal_bls = [i for i in insns if i.address > va_ble_parser and i.mnemonic == "bl" and i.address not in placeholder_bls]
    assert len(internal_bls) == 1
    va_g7pro_parser = int(internal_bls[0].op_str.lstrip("#"), 0)

    syms = {
        "classic_name_fallback": va_classic,
        "ble_name_fallback": va_ble,
        "parse_ble_xbox_or_g7pro": va_ble_parser,
        "parse_xbox_home_or_g7pro": va_g7pro_parser,
        "lit_saved_pad": cave_va + lit_off,
        "cave_end": cave_va + len(cave),
    }
    return bytes(cave), syms


def apply_patch(input_dat: str, output_dat: str, output_bin: str = None, show_disasm: bool = False):
    orig_dat = open(input_dat, "rb").read()
    (ver, addr, plen, pid, r0, bld, r1), plain = adapter2_crypt.decrypt_dat(orig_dat)
    csize, stored, calc, ok = adapter2_crypt.verify_inner_crc(plain)
    assert ok and csize == 0x2F2C0 and addr == BASE and ver == 110 and pid == 0x3105 and bld == 0xD5, (
        f"Unexpected stock firmware parameters: ver={ver}, addr={addr:#x}, csize={csize:#x}, pid={pid:#x}, bld={bld:#x}, crc_ok={ok}"
    )

    buf = bytearray(plain[:csize])
    assert buf[SITE_BLE_FALLBACK - BASE : SITE_BLE_FALLBACK - BASE + 4] == bytes.fromhex("ff20f8bd")
    assert buf[SITE_CLASSIC_FALLBACK - BASE : SITE_CLASSIC_FALLBACK - BASE + 4] == bytes.fromhex("ff2070bd")
    assert buf[SITE_XBOX_CLASSIC_HOOK - BASE : SITE_XBOX_CLASSIC_HOOK - BASE + 4] == encode_bl(SITE_XBOX_CLASSIC_HOOK, 0x0103184C)
    assert buf[SITE_XBOX_BLE_HOOK - BASE : SITE_XBOX_BLE_HOOK - BASE + 4] == encode_bl(SITE_XBOX_BLE_HOOK, ADDR_PARSE_XBOX_BLE)
    assert buf[SITE_COD_FILTER - BASE : SITE_COD_FILTER - BASE + 4] == bytes.fromhex("87420bd0")

    cave, syms = build_code_cave(CAVE_VA)
    print(f"Code cave assembled: {len(cave)} bytes at 0x{CAVE_VA:08x}..0x{syms['cave_end']:08x}")
    for k, v in syms.items():
        print(f"  {k:26s} = 0x{v:08x}")

    buf.extend(cave)
    new_csize = len(buf)
    assert new_csize <= 0x2F61C, f"New code_size 0x{new_csize:x} exceeds official v1.09 size 0x2f61c!"

    # Apply all 5 patch sites
    buf[SITE_CLASSIC_FALLBACK - BASE : SITE_CLASSIC_FALLBACK - BASE + 4] = encode_bl(SITE_CLASSIC_FALLBACK, syms["classic_name_fallback"])
    buf[SITE_BLE_FALLBACK - BASE : SITE_BLE_FALLBACK - BASE + 4] = encode_bl(SITE_BLE_FALLBACK, syms["ble_name_fallback"])

    cod_patch = asm_thumb1(
        """
        .thumb
        .syntax unified
        lsrs r0, r7, #8
        movs r1, #0x1f
        ands r0, r1
        cmp  r0, #5
        beq  0x01033100
        b    0x0103302c
        nop
        nop
        nop
        nop
        nop
        nop
        nop
        nop
        """,
        SITE_COD_FILTER,
    )
    assert len(cod_patch) == 28
    buf[SITE_COD_FILTER - BASE : SITE_COD_FILTER - BASE + 28] = cod_patch

    buf[SITE_XBOX_CLASSIC_HOOK - BASE : SITE_XBOX_CLASSIC_HOOK - BASE + 4] = encode_bl(SITE_XBOX_CLASSIC_HOOK, syms["parse_xbox_home_or_g7pro"])
    buf[SITE_XBOX_BLE_HOOK - BASE : SITE_XBOX_BLE_HOOK - BASE + 4] = encode_bl(SITE_XBOX_BLE_HOOK, syms["parse_ble_xbox_or_g7pro"])

    # Bump version to 112 (V1.12) in both inner header (0x30) and .dat header
    mod_ver = 112
    struct.pack_into("<I", buf, 0x30, mod_ver)

    mod_plain = adapter2_crypt.repack_plain_with_crc(bytes(buf), new_csize)
    csize2, _, calc2, ok2 = adapter2_crypt.verify_inner_crc(mod_plain)
    assert ok2 and csize2 == new_csize

    mod_dat = adapter2_crypt.encrypt_dat(mod_plain, mod_ver, addr, pid, bld)
    _, check_plain = adapter2_crypt.decrypt_dat(mod_dat)
    assert check_plain == mod_plain
    assert adapter2_crypt.verify_inner_crc(check_plain)[3]

    os.makedirs(os.path.dirname(os.path.abspath(output_dat)), exist_ok=True)
    with open(output_dat, "wb") as fp:
        fp.write(mod_dat)
    print(f"Wrote {output_dat} ({len(mod_dat)} bytes, CRC32=0x{calc2:08x}, sha256={hashlib.sha256(mod_dat).hexdigest()})")

    if output_bin:
        os.makedirs(os.path.dirname(os.path.abspath(output_bin)), exist_ok=True)
        with open(output_bin, "wb") as fp:
            fp.write(mod_plain)
        print(f"Wrote {output_bin} ({len(mod_plain)} bytes, sha256={hashlib.sha256(mod_plain).hexdigest()})")

    if show_disasm:
        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        print("\n=== DISASSEMBLY OF PATCHED CoD FILTER ===")
        for i in md.disasm(mod_plain[SITE_COD_FILTER - BASE : SITE_COD_FILTER - BASE + 28], SITE_COD_FILTER):
            print(f"  0x{i.address:08x}: {i.bytes.hex():8s} {i.mnemonic:8s} {i.op_str}")
        print("\n=== DISASSEMBLY OF CODE CAVE ===")
        for i in md.disasm(mod_plain[CAVE_VA - BASE : syms["lit_saved_pad"] - BASE], CAVE_VA):
            print(f"  0x{i.address:08x}: {i.bytes.hex():8s} {i.mnemonic:8s} {i.op_str}")

    return mod_plain, mod_dat, syms


def main():
    ap = argparse.ArgumentParser(description="Assemble and build GameSir G7 Pro mod for 8BitDo Adapter 2 v1.10")
    ap.add_argument("--input", required=True, help="Path to stock Adapter2 v1.10 .dat firmware")
    ap.add_argument("--output", required=True, help="Output path for modded .dat firmware")
    ap.add_argument("--bin-out", default=None, help="Optional output path for decrypted modded .bin (for emulator testing)")
    ap.add_argument("--disasm", action="store_true", help="Print Capstone disassembly of patched CoD filter and code cave")
    args = ap.parse_args()
    apply_patch(args.input, args.output, args.bin_out, args.disasm)


if __name__ == "__main__":
    main()
