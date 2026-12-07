#!/usr/bin/env python3
"""8BitDo USB Wireless Adapter 2 (Type 39, PID 0x3105) firmware decrypt/encrypt tool.

Cipher parameters reverse-engineered from official Adapter 2 firmwares (v1.00 .. v1.10):
  - 28-byte plaintext container header:
      <7I (version, base_addr=0x01020000, payload_len, pid=0x3105, 0, build, 0)
  - 512-byte (128 x u32) blocks
  - Chaining:
      C[i] = dechained[i] ^ rotr32(C[i - 1], 18)   for pos = 1..127 (pos 0 unchained)
  - Keystream:
      counter(block, pos) = (block * 0x02104200 + (block >> 7) + pos * 0x47CF6865) & 0xFFFFFFFF
      e                   = (block + (block >> 8)) & 0xFF
      block_key(block)    = (SEED_TABLE[e] << 16) | SEED_TABLE[e ^ 0xF9]
      ks(block, pos)      = counter(block, pos) ^ rotr32(block_key(block), 17 * pos)
  - Inner integrity:
      IEEE CRC-32 = zlib.crc32(plain[0x40:code_size]) stored little-endian at offset `code_size`
      (where `code_size = u32` at offset `0x38`), followed by 0xFF padding to a 512-byte boundary.
"""

import argparse
import glob
import hashlib
import os
import struct
import zlib

UINT32_MAX = 0xFFFFFFFF
BLOCK_WORDS = 128
BLOCK_BYTES = BLOCK_WORDS * 4
HEADER_SIZE = 28

CHAIN_ROT = 18
MASK_ROT = 17
STEP = 0x47CF6865
A_MUL = 0x02104200
MIRROR_XOR = 0xF9

# 256-entry 16-bit YiChip block seed table (100% mirror-law verified across v1.00 .. v1.10)
SEED_TABLE = (
    0x04D0, 0x4189, 0xF2F7, 0x05E0, 0xF001, 0x3EBD, 0x0028, 0xF2F7,
    0xF001, 0x2046, 0xECD1, 0xFFF8, 0xF2F7, 0x6846, 0x0948, 0x3EB5,
    0x06D1, 0x007B, 0x1FF9, 0x6846, 0x6846, 0x0028, 0xF9F7, 0x211D,
    0xFEB5, 0xA0B2, 0xE01E, 0x401C, 0x0BF9, 0x1431, 0x8168, 0x0E48,
    0x1DD1, 0x1FD9, 0x6988, 0x70B5, 0x4019, 0x1821, 0x6E80, 0x0129,
    0x10B5, 0xF001, 0x1027, 0x69F9, 0xF001, 0x10BD, 0xF2F7, 0x8968,
    0x4870, 0x0870, 0x7320, 0x0028, 0x6846, 0x0122, 0x06F0, 0x6289,
    0x0546, 0xFCF7, 0xBBFC, 0x38B5, 0x0A48, 0x8542, 0xA16E, 0xFCF7,
    0x47E0, 0x2855, 0x4BD1, 0x0978, 0x641C, 0x2955, 0x0179, 0x4179,
    0x01CE, 0x000A, 0x4829, 0x3229, 0x0099, 0x641C, 0x2955, 0x010A,
    0x5028, 0x4E28, 0x6BD1, 0x3AD0, 0x641C, 0x2855, 0x361D, 0x58E0,
    0x11E0, 0x3228, 0x3128, 0x24D0, 0x04DC, 0x4828, 0x73D1, 0x1CD0,
    0xD5FD, 0x1022, 0x02CE, 0x0DE0, 0x1F34, 0xF9F7, 0x2819, 0x05E0,
    0xE5FD, 0x0199, 0x2819, 0x00D9, 0x04FE, 0x4019, 0xC11B, 0x05D2,
    0xF9F7, 0x2819, 0x2BE0, 0xFBFD, 0x87B2, 0xF9F7, 0x01CE, 0xF034,
    0x0078, 0x641C, 0x2955, 0x8178, 0x0822, 0x02CE, 0x361D, 0x2855,
    0x6846, 0xA142, 0xFEF8, 0x6846, 0x0200, 0x0000, 0xF4D1, 0xE6F8,
    0x0200, 0xFEBD, 0xFEBD, 0x0028, 0xEAF8, 0x1431, 0x8168, 0x0446,
    0x0622, 0xA842, 0x0446, 0xF2F7, 0xF2F7, 0x05D0, 0xE9FD, 0x3046,
    0x0646, 0xFEBD, 0xA870, 0x75E7, 0x0DE0, 0xF2F7, 0x6846, 0x0D46,
    0x0126, 0x0028, 0x8142, 0x124D, 0x0146, 0x4843, 0x09E0, 0x0BD9,
    0x0349, 0x0200, 0x0000, 0x38BD, 0x0200, 0x0000, 0xAEF8, 0x1431,
    0x0146, 0x0220, 0x6946, 0x0ED1, 0x00F0, 0x0421, 0x3EFA, 0x6846,
    0x0D48, 0x36FC, 0x0446, 0xFCF7, 0x0078, 0x12D9, 0x4018, 0x80FC,
    0x3068, 0x641C, 0x000E, 0x3429, 0x2955, 0xC178, 0x641C, 0x2955,
    0x2855, 0x0DE0, 0x5AD1, 0x01D0, 0x641C, 0x2955, 0x010C, 0x641C,
    0x66D1, 0x43D0, 0x3EE0, 0x4528, 0x0978, 0x0099, 0x80B2, 0x3088,
    0x3428, 0x78D1, 0x14D0, 0x04DC, 0x4428, 0x0AD0, 0x6CE0, 0x4128,
    0x1034, 0xF9F7, 0x2819, 0x0FE0, 0x0098, 0xCEFD, 0x1F22, 0x02CE,
    0xF82F, 0xF9F7, 0x3A46, 0xF827, 0xF834, 0xF9F7, 0xE019, 0xF820,
    0xF4FD, 0xF022, 0x02CE, 0x0834, 0xF82F, 0x20FE, 0x0190, 0x24E0,
    0x641C, 0x2955, 0x4178, 0x641C, 0xF9F7, 0x2819, 0x32E0, 0x641C,
)


def rotr(x: int, r: int) -> int:
    r &= 31
    x &= UINT32_MAX
    return ((x >> r) | (x << (32 - r))) & UINT32_MAX if r else x


def block_base(block: int) -> int:
    return (block * A_MUL + (block >> 7)) & UINT32_MAX


def block_key(block: int, seed_table=SEED_TABLE) -> int:
    e = (block + (block >> 8)) & 0xFF
    return (seed_table[e] << 16) | seed_table[e ^ MIRROR_XOR]


def keystream_word(block: int, pos: int, seed_table=SEED_TABLE) -> int:
    counter = (block_base(block) + pos * STEP) & UINT32_MAX
    mask = rotr(block_key(block, seed_table), MASK_ROT * pos)
    return counter ^ mask


def decrypt_payload(payload: bytes, seed_table=SEED_TABLE) -> bytes:
    assert len(payload) % 4 == 0
    n = len(payload) // 4
    C = struct.unpack(f"<{n}I", payload)
    P = [0] * n
    for i in range(n):
        b, p = i // BLOCK_WORDS, i % BLOCK_WORDS
        dc = C[i] if p == 0 else C[i] ^ rotr(C[i - 1], CHAIN_ROT)
        P[i] = dc ^ keystream_word(b, p, seed_table)
    return struct.pack(f"<{n}I", *P)


def encrypt_payload(plain: bytes, seed_table=SEED_TABLE) -> bytes:
    assert len(plain) % BLOCK_BYTES == 0
    n = len(plain) // 4
    P = struct.unpack(f"<{n}I", plain)
    C = [0] * n
    for i in range(n):
        b, p = i // BLOCK_WORDS, i % BLOCK_WORDS
        dc = P[i] ^ keystream_word(b, p, seed_table)
        C[i] = dc if p == 0 else dc ^ rotr(C[i - 1], CHAIN_ROT)
    return struct.pack(f"<{n}I", *C)


def verify_inner_crc(plain: bytes):
    csize = struct.unpack("<I", plain[0x38:0x3C])[0]
    stored = struct.unpack("<I", plain[csize : csize + 4])[0]
    calc = zlib.crc32(plain[0x40:csize]) & UINT32_MAX
    return csize, stored, calc, (stored == calc)


def repack_plain_with_crc(body: bytes, new_csize: int) -> bytes:
    """Update code_size at 0x38, write IEEE CRC-32 at new_csize, pad with 0xFF to 512B boundary."""
    buf = bytearray(body[:new_csize])
    struct.pack_into("<I", buf, 0x38, new_csize)
    crc = zlib.crc32(buf[0x40:new_csize]) & UINT32_MAX
    buf.extend(struct.pack("<I", crc))
    rem = len(buf) % BLOCK_BYTES
    if rem:
        buf.extend(b"\xff" * (BLOCK_BYTES - rem))
    return bytes(buf)


def decrypt_dat(dat_bytes: bytes, seed_table=SEED_TABLE):
    hdr = dat_bytes[:HEADER_SIZE]
    ver, addr, plen, pid, r0, bld, r1 = struct.unpack("<7I", hdr)
    assert plen == len(dat_bytes) - HEADER_SIZE, "Payload length mismatch in 28-byte header"
    plain = decrypt_payload(dat_bytes[HEADER_SIZE:], seed_table)
    return (ver, addr, plen, pid, r0, bld, r1), plain


def encrypt_dat(plain: bytes, version: int, addr: int, pid: int, build: int, seed_table=SEED_TABLE) -> bytes:
    assert len(plain) % BLOCK_BYTES == 0
    hdr = struct.pack("<7I", version, addr, len(plain), pid, 0, build, 0)
    return hdr + encrypt_payload(plain, seed_table)


def verify_files(paths):
    for path in paths:
        orig = open(path, "rb").read()
        (ver, addr, plen, pid, r0, bld, r1), plain = decrypt_dat(orig)
        csize, stored, calc, ok = verify_inner_crc(plain)
        assert ok, f"CRC mismatch in {path}: stored={stored:08x} calc={calc:08x}"
        rebuilt = encrypt_dat(plain, ver, addr, pid, bld)
        assert rebuilt == orig, f"Round-trip mismatch on {path}!"
        h = hashlib.sha256(orig).hexdigest()[:16]
        print(f"  PASS {os.path.basename(path)}: ver={ver} pid=0x{pid:04x} bld=0x{bld:02x} csize=0x{csize:05x} crc={calc:08x} sha256={h}...")


def main():
    ap = argparse.ArgumentParser(description="8BitDo Wireless Adapter 2 YiChip firmware crypt tool")
    sub = ap.add_subparsers(dest="cmd", required=True)

    v = sub.add_parser("verify", help="Verify decrypt + CRC-32 + bit-exact re-encrypt on .dat files")
    v.add_argument("files", nargs="+", help=".dat file paths (globs allowed)")

    d = sub.add_parser("decrypt", help="Decrypt a .dat file to raw ARMv6-M binary")
    d.add_argument("infile")
    d.add_argument("outfile")

    e = sub.add_parser("encrypt", help="Encrypt a 512-byte-aligned raw binary back to .dat")
    e.add_argument("infile")
    e.add_argument("outfile")
    e.add_argument("--version", type=int, default=112)
    e.add_argument("--build", type=lambda x: int(x, 0), default=0xD5)

    args = ap.parse_args()
    if args.cmd == "verify":
        expanded = []
        for pattern in args.files:
            matches = sorted(glob.glob(pattern))
            expanded.extend(matches if matches else [pattern])
        verify_files(expanded)
    elif args.cmd == "decrypt":
        (ver, addr, plen, pid, _, bld, _), plain = decrypt_dat(open(args.infile, "rb").read())
        csize, stored, calc, ok = verify_inner_crc(plain)
        with open(args.outfile, "wb") as fp:
            fp.write(plain)
        print(f"Decrypted {args.infile} -> {args.outfile} (ver={ver}, base=0x{addr:08x}, csize=0x{csize:05x}, crc_ok={ok})")
    elif args.cmd == "encrypt":
        plain = open(args.infile, "rb").read()
        out = encrypt_dat(plain, args.version, 0x01020000, 0x3105, args.build)
        with open(args.outfile, "wb") as fp:
            fp.write(out)
        print(f"Encrypted {args.infile} -> {args.outfile} ({len(out)} bytes)")


if __name__ == "__main__":
    main()
