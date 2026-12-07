#!/usr/bin/env python3
"""Pure-Python ARMv6-M Thumb-1 emulator test suite that executes the ACTUAL patched
machine code in the decrypted Adapter 2 v1.12 GameSir G7 Pro firmware binary
(including stock firmware functions match_classic_name, match_ble_name, strncasecmp,
strcasecmp, set_bt_type1/2, CoD filter, parse_xbox_home_or_g7pro, and parse_ble_xbox_or_g7pro).

Usage:
    python tools/test_mod_emu.py path/to/modded_firmware.bin
"""

import argparse
import struct

BASE = 0x01020000
RAM_BASE = 0x00020000
RAM_SIZE = 0x10000
SENTINEL_LR = 0xFFFFFFFE


class Thumb1Emu:
    def __init__(self, rom: bytes):
        self.rom = rom
        self.ram = bytearray(RAM_SIZE)
        self.r = [0] * 16
        self.N = self.Z = self.C = self.V = 0
        self.hooks = {}  # va -> fn(emu)

    def _slice(self, addr, size):
        if BASE <= addr and addr + size <= BASE + len(self.rom):
            return self.rom, addr - BASE
        if RAM_BASE <= addr and addr + size <= RAM_BASE + RAM_SIZE:
            return self.ram, addr - RAM_BASE
        raise MemoryError(f"Unmapped access at 0x{addr:08x} (size {size})")

    def r8(self, addr):
        m, o = self._slice(addr, 1)
        return m[o]

    def r16(self, addr):
        m, o = self._slice(addr, 2)
        return struct.unpack_from("<H", m, o)[0]

    def r32(self, addr):
        m, o = self._slice(addr, 4)
        return struct.unpack_from("<I", m, o)[0]

    def w8(self, addr, v):
        m, o = self._slice(addr, 1)
        m[o] = v & 0xFF

    def w16(self, addr, v):
        m, o = self._slice(addr, 2)
        struct.pack_into("<H", m, o, v & 0xFFFF)

    def w32(self, addr, v):
        m, o = self._slice(addr, 4)
        struct.pack_into("<I", m, o, v & 0xFFFFFFFF)

    def write_bytes(self, addr, data: bytes):
        for i, b in enumerate(data):
            self.w8(addr + i, b)

    def set_nz(self, v):
        v &= 0xFFFFFFFF
        self.N = (v >> 31) & 1
        self.Z = 1 if v == 0 else 0

    def add_flags(self, a, b):
        res = (a + b) & 0xFFFFFFFF
        self.set_nz(res)
        self.C = 1 if (a + b) > 0xFFFFFFFF else 0
        sa, sb, sr = a >> 31, b >> 31, res >> 31
        self.V = 1 if (sa == sb and sr != sa) else 0
        return res

    def sub_flags(self, a, b):
        res = (a - b) & 0xFFFFFFFF
        self.set_nz(res)
        self.C = 1 if a >= b else 0
        sa, sb, sr = a >> 31, b >> 31, res >> 31
        self.V = 1 if (sa != sb and sr != sa) else 0
        return res

    def cond(self, cc):
        return {
            0x0: self.Z == 1,
            0x1: self.Z == 0,
            0x2: self.C == 1,
            0x3: self.C == 0,
            0x4: self.N == 1,
            0x5: self.N == 0,
            0x6: self.V == 1,
            0x7: self.V == 0,
            0x8: self.C == 1 and self.Z == 0,
            0x9: self.C == 0 or self.Z == 1,
            0xA: self.N == self.V,
            0xB: self.N != self.V,
            0xC: self.Z == 0 and self.N == self.V,
            0xD: self.Z == 1 or self.N != self.V,
        }[cc]

    def step(self):
        pc = self.r[15] & ~1
        if pc in self.hooks:
            self.hooks[pc](self)
            return
        hw = self.r16(pc)
        self.r[15] = pc + 2

        # 32-bit BL
        if (hw & 0xF800) == 0xF000:
            hw2 = self.r16(pc + 2)
            assert (hw2 & 0xD000) == 0xD000, f"Unsupported 32-bit thumb at 0x{pc:08x}: {hw:04x} {hw2:04x}"
            S = (hw >> 10) & 1
            imm10 = hw & 0x3FF
            J1 = (hw2 >> 13) & 1
            J2 = (hw2 >> 11) & 1
            imm11 = hw2 & 0x7FF
            I1 = ~(J1 ^ S) & 1
            I2 = ~(J2 ^ S) & 1
            imm = (S << 24) | (I1 << 23) | (I2 << 22) | (imm10 << 12) | (imm11 << 1)
            if S:
                imm -= 1 << 25
            self.r[14] = (pc + 4) | 1
            self.r[15] = (pc + 4 + imm) & 0xFFFFFFFF
            return

        # NOP
        if hw == 0xBF00:
            return

        # LSLS / LSRS / ASRS imm
        if (hw >> 11) in (0, 1, 2):
            op = hw >> 11
            imm5 = (hw >> 6) & 0x1F
            rm = (hw >> 3) & 7
            rd = hw & 7
            v = self.r[rm]
            if op == 0:
                res = (v << imm5) & 0xFFFFFFFF
            elif op == 1:
                sh = 32 if imm5 == 0 else imm5
                res = 0 if sh == 32 else (v >> sh)
            else:
                sh = 32 if imm5 == 0 else imm5
                sv = v - 0x100000000 if (v & 0x80000000) else v
                res = (sv >> sh) & 0xFFFFFFFF
            self.r[rd] = res
            self.set_nz(res)
            return

        # ADDS/SUBS reg / imm3
        if (hw >> 11) == 3:
            op = (hw >> 9) & 3
            rn_imm = (hw >> 6) & 7
            rm = (hw >> 3) & 7
            rd = hw & 7
            if op == 0:
                self.r[rd] = self.add_flags(self.r[rm], self.r[rn_imm])
            elif op == 1:
                self.r[rd] = self.sub_flags(self.r[rm], self.r[rn_imm])
            elif op == 2:
                self.r[rd] = self.add_flags(self.r[rm], rn_imm)
            else:
                self.r[rd] = self.sub_flags(self.r[rm], rn_imm)
            return

        # MOVS / CMP / ADDS / SUBS imm8
        if (hw >> 13) == 1:
            op = (hw >> 11) & 3
            rd = (hw >> 8) & 7
            imm8 = hw & 0xFF
            if op == 0:
                self.r[rd] = imm8
                self.set_nz(imm8)
            elif op == 1:
                self.sub_flags(self.r[rd], imm8)
            elif op == 2:
                self.r[rd] = self.add_flags(self.r[rd], imm8)
            else:
                self.r[rd] = self.sub_flags(self.r[rd], imm8)
            return

        # ALU reg-reg (010000)
        if (hw >> 10) == 0x10:
            op = (hw >> 6) & 0xF
            rm = (hw >> 3) & 7
            rd = hw & 7
            a, b = self.r[rd], self.r[rm]
            if op == 0x0:
                self.r[rd] = a & b; self.set_nz(self.r[rd])
            elif op == 0x1:
                self.r[rd] = a ^ b; self.set_nz(self.r[rd])
            elif op == 0x2:
                sh = b & 0xFF
                self.r[rd] = 0 if sh >= 32 else ((a << sh) & 0xFFFFFFFF); self.set_nz(self.r[rd])
            elif op == 0x3:
                sh = b & 0xFF
                self.r[rd] = 0 if sh >= 32 else (a >> sh); self.set_nz(self.r[rd])
            elif op == 0x8:
                self.set_nz(a & b)
            elif op == 0xA:
                self.sub_flags(a, b)
            elif op == 0xC:
                self.r[rd] = a | b; self.set_nz(self.r[rd])
            elif op == 0xD:
                self.r[rd] = (a * b) & 0xFFFFFFFF; self.set_nz(self.r[rd])
            elif op == 0xE:
                self.r[rd] = a & (~b & 0xFFFFFFFF); self.set_nz(self.r[rd])
            elif op == 0xF:
                self.r[rd] = (~b) & 0xFFFFFFFF; self.set_nz(self.r[rd])
            else:
                raise NotImplementedError(f"ALU op {op} at 0x{pc:08x}")
            return

        # Special data / BX (010001)
        if (hw >> 10) == 0x11:
            op = (hw >> 8) & 3
            D = (hw >> 7) & 1
            rm = (hw >> 3) & 0xF
            rd = (D << 3) | (hw & 7)
            if op == 2:
                self.r[rd] = self.r[rm]
            elif op == 3 and (hw & 0x80) == 0:
                self.r[15] = self.r[rm] & ~1
            elif op == 1:
                self.sub_flags(self.r[rd], self.r[rm])
            elif op == 0:
                self.r[rd] = (self.r[rd] + self.r[rm]) & 0xFFFFFFFF
            else:
                raise NotImplementedError(f"Hi op {op} at 0x{pc:08x}")
            return

        # LDR literal (01001)
        if (hw >> 11) == 9:
            rt = (hw >> 8) & 7
            imm8 = (hw & 0xFF) << 2
            base = (pc + 4) & ~3
            self.r[rt] = self.r32(base + imm8)
            return

        # Load/store register offset (0101)
        if (hw >> 12) == 5:
            op = (hw >> 9) & 7
            rm = (hw >> 6) & 7
            rn = (hw >> 3) & 7
            rt = hw & 7
            addr = (self.r[rn] + self.r[rm]) & 0xFFFFFFFF
            if op == 0: self.w32(addr, self.r[rt])
            elif op == 1: self.w16(addr, self.r[rt])
            elif op == 2: self.w8(addr, self.r[rt])
            elif op == 4: self.r[rt] = self.r32(addr)
            elif op == 5: self.r[rt] = self.r16(addr)
            elif op == 6: self.r[rt] = self.r8(addr)
            else: raise NotImplementedError(f"LS reg op {op} at 0x{pc:08x}")
            return

        # STR / LDR / STRB / LDRB imm5 (011)
        if (hw >> 13) == 3:
            B = (hw >> 12) & 1
            L = (hw >> 11) & 1
            imm5 = (hw >> 6) & 0x1F
            rn = (hw >> 3) & 7
            rt = hw & 7
            if B == 0:
                addr = (self.r[rn] + imm5 * 4) & 0xFFFFFFFF
                if L: self.r[rt] = self.r32(addr)
                else: self.w32(addr, self.r[rt])
            else:
                addr = (self.r[rn] + imm5) & 0xFFFFFFFF
                if L: self.r[rt] = self.r8(addr)
                else: self.w8(addr, self.r[rt])
            return

        # STRH / LDRH imm5 (1000)
        if (hw >> 12) == 8:
            L = (hw >> 11) & 1
            imm5 = (hw >> 6) & 0x1F
            rn = (hw >> 3) & 7
            rt = hw & 7
            addr = (self.r[rn] + imm5 * 2) & 0xFFFFFFFF
            if L: self.r[rt] = self.r16(addr)
            else: self.w16(addr, self.r[rt])
            return

        # STR / LDR SP-relative (1001)
        if (hw >> 12) == 9:
            L = (hw >> 11) & 1
            rt = (hw >> 8) & 7
            imm8 = (hw & 0xFF) << 2
            addr = (self.r[13] + imm8) & 0xFFFFFFFF
            if L: self.r[rt] = self.r32(addr)
            else: self.w32(addr, self.r[rt])
            return

        # ADR / ADD SP imm8 (1010)
        if (hw >> 12) == 0xA:
            sp_sel = (hw >> 11) & 1
            rd = (hw >> 8) & 7
            imm8 = (hw & 0xFF) << 2
            if sp_sel == 0:
                self.r[rd] = ((pc + 4) & ~3) + imm8
            else:
                self.r[rd] = (self.r[13] + imm8) & 0xFFFFFFFF
            return

        # Misc (1011): PUSH, POP, UXTH, UXTB, ADD/SUB SP
        if (hw >> 12) == 0xB:
            if (hw >> 9) == 0x5A:  # PUSH
                regs = [i for i in range(8) if (hw >> i) & 1]
                if (hw >> 8) & 1: regs.append(14)
                for reg in reversed(regs):
                    self.r[13] -= 4
                    self.w32(self.r[13], self.r[reg])
                return
            if (hw >> 9) == 0x5E:  # POP
                regs = [i for i in range(8) if (hw >> i) & 1]
                for reg in regs:
                    self.r[reg] = self.r32(self.r[13])
                    self.r[13] += 4
                if (hw >> 8) & 1:
                    val = self.r32(self.r[13])
                    self.r[13] += 4
                    self.r[15] = val & ~1
                return
            if (hw >> 6) == 0x2CA:  # UXTH
                rm, rd = (hw >> 3) & 7, hw & 7
                self.r[rd] = self.r[rm] & 0xFFFF
                return
            if (hw >> 6) == 0x2CB:  # UXTB
                rm, rd = (hw >> 3) & 7, hw & 7
                self.r[rd] = self.r[rm] & 0xFF
                return
            if (hw >> 7) == 0x160:  # ADD SP, #imm7*4
                self.r[13] = (self.r[13] + (hw & 0x7F) * 4) & 0xFFFFFFFF
                return
            if (hw >> 7) == 0x161:  # SUB SP, #imm7*4
                self.r[13] = (self.r[13] - (hw & 0x7F) * 4) & 0xFFFFFFFF
                return

        # Conditional B (1101)
        if (hw >> 12) == 0xD:
            cc = (hw >> 8) & 0xF
            imm8 = hw & 0xFF
            if imm8 & 0x80: imm8 -= 256
            if self.cond(cc):
                self.r[15] = (pc + 4 + imm8 * 2) & 0xFFFFFFFF
            return

        # Unconditional B (11100)
        if (hw >> 11) == 0x1C:
            imm11 = hw & 0x7FF
            if imm11 & 0x400: imm11 -= 2048
            self.r[15] = (pc + 4 + imm11 * 2) & 0xFFFFFFFF
            return

        raise NotImplementedError(f"Unhandled Thumb instruction 0x{hw:04x} at 0x{pc:08x}")

    def call(self, va, r0=0, r1=0, r2=0, r3=0, max_steps=50000):
        self.r[0], self.r[1], self.r[2], self.r[3] = r0, r1, r2, r3
        self.r[13] = RAM_BASE + RAM_SIZE - 0x400
        self.r[14] = SENTINEL_LR | 1
        self.r[15] = va & ~1
        steps = 0
        while self.r[15] != SENTINEL_LR:
            self.step()
            steps += 1
            assert steps < max_steps, f"Infinite loop at 0x{self.r[15]:08x}"
        return self.r[0]


def run_tests(bin_path: str):
    rom = open(bin_path, "rb").read()
    emu = Thumb1Emu(rom)

    # Stub 0x010247dc (stick packer)
    stick_calls = []
    def hook_pack_sticks(e):
        lx, ly, rx, ry = e.r[0], e.r[1], e.r[2], e.r[3]
        stick_calls.append((lx, ly, rx, ry))
        e.r[0] = ((ry >> 4) << 24) | ((rx >> 4) << 16) | ((ly >> 4) << 8) | (lx >> 4)
        e.r[15] = e.r[14] & ~1
    emu.hooks[0x010247DC] = hook_pack_sticks

    # Stub original Xbox BLE parser (0x01028010)
    orig_ble_calls = []
    def hook_orig_ble(e):
        orig_ble_calls.append((e.r[0], e.r[1], e.r[2]))
        e.r[0] = 0x99
        e.r[15] = e.r[14] & ~1
    emu.hooks[0x01028010] = hook_orig_ble

    # ===== TEST 1: Classic BT Name Matching (0x01021324) =====
    NAME_BUF = RAM_BASE + 0x2000
    cases_classic = [
        (b"GameSir-G7 Pro\0", 0x10),
        (b"Gamesir-G7 Pro\0", 0x10),
        (b"GameSir-G7 Pro 8K\0", 0x10),
        (b"Xbox Wireless Controller\0", 0x10),
        (b"Pro Controller\0", 0x0F),
        (b"DualSense Wireless Controller\0", 0x17),
        (b"8BitDo Pro 2\0", 0x91),
        (b"Random BT Speaker\0", 0xFF),
        (b"GameSir-T4 Pro\0", 0xFF),
    ]
    for name, expected in cases_classic:
        emu.w8(0x00020AF2, 0)
        emu.w8(0x00020AF3, 0)
        emu.write_bytes(NAME_BUF, name)
        ret = emu.call(0x01021324, NAME_BUF)
        assert ret == expected, f"Classic match {name!r}: got 0x{ret:02x}, expected 0x{expected:02x}"
        if expected != 0xFF:
            assert emu.r8(0x00020AF2) == expected
    print(f"PASS Test 1: Classic BT name matching ({len(cases_classic)}/9 cases exact!)")

    # ===== TEST 2: BLE Name Matching (0x010212d0) =====
    cases_ble = [
        (b"GameSir-G7 Pro\0", 0x18),
        (b"Gamesir-G7 Pro\0", 0x18),
        (b"Xbox Wireless Controller\0", 0x18),
        (b"Stadia\0", 0x1C),
        (b"8BitDo Ultimate 2 Wireless\0", 0x9D),
        (b"iPhone 16\0", 0xFF),
    ]
    for name, expected in cases_ble:
        emu.w8(0x00020AF2, 0)
        emu.write_bytes(NAME_BUF, name)
        ret = emu.call(0x010212D0, NAME_BUF)
        assert ret == expected, f"BLE match {name!r}: got 0x{ret:02x}, expected 0x{expected:02x}"
        if expected != 0xFF:
            assert emu.r8(0x00020AF2) == expected
    print(f"PASS Test 2: BLE name matching ({len(cases_ble)}/6 cases exact!)")

    # ===== TEST 3: Classic BT CoD Filter (0x010330e4) =====
    cod_cases = [
        (0x002508, True),
        (0x000508, True),
        (0x000504, True),
        (0x00250C, True),
        (0x200508, True),
        (0x5A020C, False),
        (0x240404, False),
        (0x0C010C, False),
    ]
    for cod, should_accept in cod_cases:
        emu.r[7] = cod
        emu.r[15] = 0x010330E4
        for _ in range(10):
            emu.step()
            if emu.r[15] in (0x01033100, 0x0103302C):
                break
        accepted = emu.r[15] == 0x01033100
        assert accepted == should_accept, f"CoD 0x{cod:06x}: accepted={accepted}, expected={should_accept}"
    print(f"PASS Test 3: Classic BT CoD filter ({len(cod_cases)}/8 cases exact!)")

    # ===== TEST 4: GameSir G7 Pro Report 0x07 & Home Report 0x02 Parser (0x0104f326) =====
    PKT_BUF = RAM_BASE + 0x2100
    OUT_PAD = RAM_BASE + 0x2200
    SAVED_PAD = 0x00020FDC
    PARSE_FN = 0x0104F326
    emu.write_bytes(SAVED_PAD, bytes(10))

    # 4a. D-pad hat directions
    hat_expected = [0x0200, 0x0240, 0x0040, 0x0140, 0x0100, 0x0180, 0x0080, 0x0280, 0x0000, 0x0000]
    for hat, exp_btn in zip([0, 1, 2, 3, 4, 5, 6, 7, 8, 15], hat_expected):
        pkt = bytes([0xA1, 0x07, 0x80, 0x80, 0x80, 0x80, hat, 0x00, 0x00, 0x00, 0x00, 0x00])
        emu.write_bytes(PKT_BUF, pkt)
        assert emu.call(PARSE_FN, PKT_BUF, len(pkt), OUT_PAD) == 1
        assert emu.r32(OUT_PAD) == exp_btn
        assert emu.r32(OUT_PAD + 4) == 0x80808080
        assert emu.r16(OUT_PAD + 8) == 0x0000
    print("PASS Test 4a: All 8 D-pad hat directions + neutral exact!")

    # 4b. All 12 buttons
    btn_tests = [
        ("A",      0x01, 0x00, 0x00001000),
        ("B",      0x02, 0x00, 0x00002000),
        ("X",      0x08, 0x00, 0x00000020),
        ("Y",      0x10, 0x00, 0x00000010),
        ("LB",     0x40, 0x00, 0x00000400),
        ("RB",     0x80, 0x00, 0x00000800),
        ("LT_dig", 0x00, 0x01, 0x00004000),
        ("RT_dig", 0x00, 0x02, 0x00008000),
        ("View",   0x00, 0x04, 0x00000008),
        ("Menu",   0x00, 0x08, 0x00000001),
        ("L3",     0x00, 0x20, 0x00000002),
        ("R3",     0x00, 0x40, 0x00000004),
    ]
    for name, b6, b7, exp in btn_tests:
        pkt = bytes([0xA1, 0x07, 0x11, 0x22, 0x33, 0x44, 0x0F, b6, b7, 0x00, 0x00])
        emu.write_bytes(PKT_BUF, pkt)
        assert emu.call(PARSE_FN, PKT_BUF, len(pkt), OUT_PAD) == 1
        assert emu.r32(OUT_PAD) == exp, f"Button {name}"
        assert emu.r32(OUT_PAD + 4) == 0x44332211
    print("PASS Test 4b: All 12 buttons + 4 stick axes exact!")

    # 4c. Analog triggers + digital threshold
    pkt = bytes([0xA1, 0x07, 0x80, 0x80, 0x80, 0x80, 0x0F, 0x00, 0x00, 200, 15])
    emu.write_bytes(PKT_BUF, pkt)
    assert emu.call(PARSE_FN, PKT_BUF, len(pkt), OUT_PAD) == 1
    assert emu.r8(OUT_PAD + 8) == 15 and emu.r8(OUT_PAD + 9) == 200
    assert emu.r32(OUT_PAD) == 0x00008000

    pkt = bytes([0xA1, 0x07, 0x80, 0x80, 0x80, 0x80, 0x0F, 0x00, 0x00, 10, 255])
    emu.write_bytes(PKT_BUF, pkt)
    assert emu.call(PARSE_FN, PKT_BUF, len(pkt), OUT_PAD) == 1
    assert emu.r8(OUT_PAD + 8) == 255 and emu.r8(OUT_PAD + 9) == 10
    assert emu.r32(OUT_PAD) == 0x00004000
    print("PASS Test 4c: Analog triggers LT/RT + digital threshold exact!")

    # 4d. Home button Report 0x02 (GameSir 0x80 & Xbox 0x01) + persistence
    emu.w32(SAVED_PAD, 0x00001000)
    emu.w32(SAVED_PAD + 4, 0xAABBCCDD)
    emu.w16(SAVED_PAD + 8, 0x5566)
    emu.write_bytes(PKT_BUF, bytes([0xA1, 0x02, 0x80]))
    assert emu.call(PARSE_FN, PKT_BUF, 3, OUT_PAD) == 1
    assert emu.r32(OUT_PAD) == 0x00021000
    assert emu.r32(OUT_PAD + 4) == 0xAABBCCDD and emu.r16(OUT_PAD + 8) == 0x5566

    emu.w32(SAVED_PAD, emu.r32(OUT_PAD))
    emu.write_bytes(PKT_BUF, bytes([0xA1, 0x07, 0x80, 0x80, 0x80, 0x80, 0x0F, 0x02, 0x00, 0x00, 0x00]))
    assert emu.call(PARSE_FN, PKT_BUF, 11, OUT_PAD) == 1
    assert emu.r32(OUT_PAD) == 0x00022000

    emu.w32(SAVED_PAD, emu.r32(OUT_PAD))
    emu.write_bytes(PKT_BUF, bytes([0xA1, 0x02, 0x00]))
    assert emu.call(PARSE_FN, PKT_BUF, 3, OUT_PAD) == 1
    assert emu.r32(OUT_PAD) == 0x00002000

    emu.write_bytes(PKT_BUF, bytes([0xA1, 0x02, 0x01]))
    assert emu.call(PARSE_FN, PKT_BUF, 3, OUT_PAD) == 1
    assert emu.r32(OUT_PAD) == 0x00022000
    print("PASS Test 4d: Home button (both GameSir 0x80 and Xbox 0x01) + persistence exact!")

    # ===== TEST 5: BLE Hook Routing (0x0104f304) =====
    BLE_HOOK = 0x0104F304
    emu.w32(SAVED_PAD, 0)
    emu.write_bytes(PKT_BUF, bytes([0xA1, 0x07, 0x80, 0x80, 0x80, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00]))
    assert emu.call(BLE_HOOK, PKT_BUF, 11, OUT_PAD) == 1
    assert emu.r32(OUT_PAD) == 0x00001200
    assert len(orig_ble_calls) == 0

    emu.write_bytes(PKT_BUF, bytes([0xA1, 0x01] + [0] * 16))
    assert emu.call(BLE_HOOK, PKT_BUF, 18, OUT_PAD) == 0x99
    assert len(orig_ble_calls) == 1
    print("PASS Test 5: BLE hook routing (Report 0x07 -> G7Pro, Report 0x01 -> original Xbox BLE) exact!")

    print("\nALL 5 EMULATION TEST SUITES PASSED 100.00% ON REAL PATCHED MACHINE CODE!")


def main():
    ap = argparse.ArgumentParser(description="Run ARMv6-M Thumb-1 emulation tests on decrypted modded firmware")
    ap.add_argument("bin_path", help="Path to decrypted modded Adapter 2 .bin firmware")
    args = ap.parse_args()
    run_tests(args.bin_path)


if __name__ == "__main__":
    main()
