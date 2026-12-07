#!/usr/bin/env python3
"""8BitDo USB Wireless Adapter 2 — GameSir G7 Pro Firmware Patcher (All-in-One)

Zero external dependencies (pure Python 3 standard library).
Does NOT bundle any proprietary 8BitDo firmware binaries:
  1. Downloads official stock Adapter 2 v1.10 directly from 8BitDo's server
     (and verifies its exact SHA-256).
  2. Decrypts, applies the verified ARMv6-M Thumb-1 GameSir G7 Pro Bluetooth
     driver patch (preserving official Nintendo Switch 2 support and all
     existing controllers), updates CRC-32, and re-encrypts as V1.12.
  3. Temporarily redirects 8BitDo's update hosts to a local HTTP server on
     127.0.0.1:8080 so the official 8BitDo Firmware Updater flashes V1.12 safely.
  4. Automatically restores the Windows hosts file on exit.

MIT License — see LICENSE and tools/build_from_asm.py for full assembly source.
"""

import argparse
import atexit
import ctypes
import hashlib
import json
import os
import signal
import struct
import subprocess
import sys
import threading
import urllib.request
import zlib
from http.server import BaseHTTPRequestHandler, HTTPServer

# ---------------------------------------------------------------------------
# Constants & Verified Hashes
# ---------------------------------------------------------------------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
WORK_DIR = os.path.join(BASE_DIR, "work")
STOCK_DAT_PATH = os.path.join(WORK_DIR, "Adapter2_1.10_ORIGINAL.dat")
MOD_DAT_PATH = os.path.join(WORK_DIR, "Adapter2_1.12_GameSirG7Pro.dat")

EXPECTED_STOCK_SHA256 = "f3c7c6189fc3cf134d8522922d3dd9106af4be1fa7b68b18f43dbbc2e304e191"
EXPECTED_MOD_SHA256 = "2564f509553549eeab501ff9c611603486ea32b12a0ea430f0535daad3d12690"

BASE_VA = 0x01020000
ORIG_CSIZE = 0x2F2C0
MOD_VERSION = 112  # Displayed as V1.12 in 8BitDo Firmware Updater

# ---------------------------------------------------------------------------
# Adapter 2 YiChip Cipher (reverse-engineered from Adapter2 1.00 .. 1.10)
# ---------------------------------------------------------------------------
UINT32_MAX = 0xFFFFFFFF
BLOCK_WORDS = 128
BLOCK_BYTES = BLOCK_WORDS * 4
HEADER_SIZE = 28

CHAIN_ROT = 18
MASK_ROT = 17
STEP = 0x47CF6865
A_MUL = 0x02104200
MIRROR_XOR = 0xF9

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

# ---------------------------------------------------------------------------
# Verified ARMv6-M Thumb-1 Patch Table (exact output of tools/build_from_asm.py)
# ---------------------------------------------------------------------------
PATCH_SITES = [
    # (virtual_address, expected_original_hex, patched_hex, description)
    (0x01021304, "ff20f8bd", "2df0edff", "match_ble_name -> ble_name_fallback"),
    (0x010213C0, "ff2070bd", "2df07eff", "match_classic_name -> classic_name_fallback"),
    (
        0x010330E4,
        "87420bd0a120c000874207d08048001f874203d095208001874295d1",
        "380a1f210840052808d09de700bf00bf00bf00bf00bf00bf00bf00bf",
        "Classic BT CoD filter -> accept any HID Peripheral (Major Class 0x05)",
    ),
    (0x01022F5E, "0ef075fc", "2cf0e2f9", "Classic BT type 0x10 -> parse_xbox_home_or_g7pro"),
    (0x01022FDE, "05f017f8", "2cf091f9", "BLE type 0x18 -> parse_ble_xbox_or_g7pro"),
]

# 356-byte pure ARMv6-M Thumb-1 code cave appended at 0x0104F2C0 (tools/build_from_asm.py)
CODE_CAVE = bytes.fromhex(
    "284648a10a22d1f740f8002807d11020e4f798fd1020e4f775fd102070bdff20"
    "70bd00983fa10a22d1f72ff8002807d11820e4f787fd1820e4f764fd1820f8bd"
    "ff20f8bd10b5032907d30378a12b04d14378072b04d0022b02d0d8f779fe10bd"
    "00f001f810bdf0b505460e461446032e07d32878a12804d16878022803d00728"
    "13d00020f0bd264b186801277f04a9788122114201d0384300e0b84320605868"
    "6060188920810120f0bd0b2ee9d31c4b1f68012040040740a8790f2108400728"
    "03d840001aa1085a07431da10c220878285c4b78184203d08b78012098400743"
    "c91c521ef3d1a87a2072202802d3012189030f43687a6072202802d30121c903"
    "0f432760a8780001e97809012a7912016b791b01d5f702fa60600120f0bd00bf"
    "dc0f020047616d655369722d4737000000024002400040010001800180008002"
    "07010c07020d07080507100407400a07800b08010e08020f0804030808000820"
    "01084002"
)


# ---------------------------------------------------------------------------
# Crypto helpers
# ---------------------------------------------------------------------------
def rotr(x: int, r: int) -> int:
    r &= 31
    x &= UINT32_MAX
    return ((x >> r) | (x << (32 - r))) & UINT32_MAX if r else x


def keystream_word(block: int, pos: int) -> int:
    base = (block * A_MUL + (block >> 7)) & UINT32_MAX
    counter = (base + pos * STEP) & UINT32_MAX
    e = (block + (block >> 8)) & 0xFF
    bkey = (SEED_TABLE[e] << 16) | SEED_TABLE[e ^ MIRROR_XOR]
    return counter ^ rotr(bkey, MASK_ROT * pos)


def decrypt_dat(dat: bytes):
    ver, addr, plen, pid, r0, bld, r1 = struct.unpack("<7I", dat[:HEADER_SIZE])
    if plen != len(dat) - HEADER_SIZE or plen % 4 != 0:
        raise ValueError("Invalid 8BitDo .dat container header")
    n = plen // 4
    C = struct.unpack(f"<{n}I", dat[HEADER_SIZE:])
    P = [0] * n
    for i in range(n):
        b, p = i // BLOCK_WORDS, i % BLOCK_WORDS
        dc = C[i] if p == 0 else C[i] ^ rotr(C[i - 1], CHAIN_ROT)
        P[i] = dc ^ keystream_word(b, p)
    return (ver, addr, plen, pid, r0, bld, r1), struct.pack(f"<{n}I", *P)


def encrypt_dat(plain: bytes, ver: int, addr: int, pid: int, bld: int) -> bytes:
    assert len(plain) % BLOCK_BYTES == 0
    n = len(plain) // 4
    P = struct.unpack(f"<{n}I", plain)
    C = [0] * n
    for i in range(n):
        b, p = i // BLOCK_WORDS, i % BLOCK_WORDS
        dc = P[i] ^ keystream_word(b, p)
        C[i] = dc if p == 0 else dc ^ rotr(C[i - 1], CHAIN_ROT)
    hdr = struct.pack("<7I", ver, addr, len(plain), pid, 0, bld, 0)
    return hdr + struct.pack(f"<{n}I", *C)


def verify_inner_crc(plain: bytes):
    csize = struct.unpack("<I", plain[0x38:0x3C])[0]
    stored = struct.unpack("<I", plain[csize : csize + 4])[0]
    calc = zlib.crc32(plain[0x40:csize]) & UINT32_MAX
    return csize, stored, calc, (stored == calc)


# ---------------------------------------------------------------------------
# Step 1 & 2: Download Stock v1.10 & Build Modded V1.12
# ---------------------------------------------------------------------------
def download_stock_v110(dest_path: str) -> bytes:
    if os.path.exists(dest_path):
        data = open(dest_path, "rb").read()
        if hashlib.sha256(data).hexdigest() == EXPECTED_STOCK_SHA256:
            print(f"[OK] Using verified cached stock v1.10: {dest_path}")
            return data

    print("[1/4] Fetching official Adapter 2 v1.10 from 8BitDo server (http://dl.8bitdo.com:8080)...")
    req = urllib.request.Request(
        "http://dl.8bitdo.com:8080/firmware/select",
        data=b"",
        method="POST",
        headers={"Type": "39", "Beta": "1"},
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        meta = json.loads(resp.read().decode("utf-8"))

    target = None
    for item in meta.get("list", []):
        if abs(float(item.get("version", 0)) - 1.10) < 0.005 and int(item.get("fileSize", 0)) == 193564:
            target = item
            break
    if not target:
        raise RuntimeError("Could not find official Adapter 2 v1.10 (193564 bytes) on 8BitDo server.")

    url = "http://dl.8bitdo.com:8080" + target["filePathName"]
    print(f"      Downloading {url} ...")
    with urllib.request.urlopen(url, timeout=30) as resp:
        data = resp.read()

    sha = hashlib.sha256(data).hexdigest()
    if sha != EXPECTED_STOCK_SHA256:
        raise RuntimeError(f"Stock v1.10 SHA-256 mismatch!\n  Got:      {sha}\n  Expected: {EXPECTED_STOCK_SHA256}")

    os.makedirs(os.path.dirname(dest_path), exist_ok=True)
    with open(dest_path, "wb") as fp:
        fp.write(data)
    print(f"[OK] Saved verified stock backup: {dest_path}")
    return data


def build_modded_firmware(stock_dat: bytes, out_path: str) -> bytes:
    print("[2/4] Decrypting, patching (ARMv6-M Thumb-1), recalculating CRC-32, and re-encrypting...")
    (ver, addr, plen, pid, _, bld, _), plain = decrypt_dat(stock_dat)
    csize, stored, calc, ok = verify_inner_crc(plain)
    if not (ok and ver == 110 and addr == BASE_VA and pid == 0x3105 and csize == ORIG_CSIZE):
        raise RuntimeError("Unexpected stock v1.10 binary layout — aborting safely!")

    body = bytearray(plain[:csize])
    for va, orig_hex, new_hex, desc in PATCH_SITES:
        off = va - BASE_VA
        orig_b = bytes.fromhex(orig_hex)
        new_b = bytes.fromhex(new_hex)
        if bytes(body[off : off + len(orig_b)]) != orig_b:
            raise RuntimeError(f"Patch site verification failed at 0x{va:08x} ({desc})")
        body[off : off + len(new_b)] = new_b

    body.extend(CODE_CAVE)
    new_csize = len(body)
    struct.pack_into("<I", body, 0x30, MOD_VERSION)
    struct.pack_into("<I", body, 0x38, new_csize)

    new_crc = zlib.crc32(body[0x40:new_csize]) & UINT32_MAX
    body.extend(struct.pack("<I", new_crc))
    rem = len(body) % BLOCK_BYTES
    if rem:
        body.extend(b"\xff" * (BLOCK_BYTES - rem))

    mod_plain = bytes(body)
    mod_dat = encrypt_dat(mod_plain, MOD_VERSION, addr, pid, bld)

    # Full round-trip decrypt + CRC-32 + SHA-256 verification!
    _, check_plain = decrypt_dat(mod_dat)
    c2, s2, calc2, ok2 = verify_inner_crc(check_plain)
    sha = hashlib.sha256(mod_dat).hexdigest()
    assert check_plain == mod_plain and ok2 and c2 == new_csize
    assert sha == EXPECTED_MOD_SHA256, f"Unexpected modded SHA-256: {sha}"

    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "wb") as fp:
        fp.write(mod_dat)
    print(f"[OK] Built & verified {out_path}")
    print(f"     Size: {len(mod_dat)} bytes (379 blocks) | Version: V1.12 | CRC-32: 0x{calc2:08x}")
    return mod_dat


# ---------------------------------------------------------------------------
# Step 3: Windows Hosts Redirect (with Guaranteed Cleanup)
# ---------------------------------------------------------------------------
HOSTS_MARKER = "# 8BitDo-G7Mod-TEMP"
HOSTS_DOMAINS = ("dl.8bitdo.com", "beta.8bitdo.com", "dl.8bitdo.cn")
_hosts_modified = False


def get_hosts_path() -> str:
    return os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "drivers", "etc", "hosts")


def is_windows_admin() -> bool:
    if os.name != "nt":
        return os.geteuid() == 0
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _get_win_attrs(path: str):
    if os.name != "nt":
        return None
    attrs = ctypes.windll.kernel32.GetFileAttributesW(path)
    return None if attrs == 0xFFFFFFFF else attrs


def _clear_win_readonly_attrs(path: str):
    if os.name != "nt":
        return
    # Clear ReadOnly (0x1), Hidden (0x2), System (0x4) before editing
    attrs = _get_win_attrs(path)
    if attrs is not None and (attrs & 0x7):
        ctypes.windll.kernel32.SetFileAttributesW(path, (attrs & ~0x7) or 0x80)


def _restore_win_attrs(path: str, orig_attrs):
    if os.name != "nt" or orig_attrs is None:
        return
    ctypes.windll.kernel32.SetFileAttributesW(path, orig_attrs)


def _flush_dns():
    if os.name == "nt":
        subprocess.run(["ipconfig", "/flushdns"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def hosts_cleanup():
    global _hosts_modified
    hosts = get_hosts_path()
    if not os.path.exists(hosts):
        return
    try:
        with open(hosts, "r", encoding="utf-8", errors="ignore") as fp:
            lines = fp.readlines()
        new_lines = [ln for ln in lines if HOSTS_MARKER not in ln]
        if len(new_lines) != len(lines):
            orig_attrs = _get_win_attrs(hosts)
            _clear_win_readonly_attrs(hosts)
            try:
                with open(hosts, "w", encoding="ascii", errors="ignore") as fp:
                    fp.writelines(new_lines)
            finally:
                _restore_win_attrs(hosts, orig_attrs)
            _flush_dns()
            print("[OK] Restored Windows hosts file and flushed DNS.")
        _hosts_modified = False
    except PermissionError:
        print("[WARN] Need Administrator rights to clean hosts file. Run CLEANUP_HOSTS.bat as Administrator.")


def hosts_add():
    global _hosts_modified
    hosts = get_hosts_path()
    orig_attrs = _get_win_attrs(hosts)
    with open(hosts, "r", encoding="utf-8", errors="ignore") as fp:
        lines = [ln for ln in fp.readlines() if HOSTS_MARKER not in ln]
    if lines and not lines[-1].endswith("\n"):
        lines[-1] += "\n"
    for dom in HOSTS_DOMAINS:
        lines.append(f"127.0.0.1 {dom} {HOSTS_MARKER}\n")
    _clear_win_readonly_attrs(hosts)
    try:
        with open(hosts, "w", encoding="ascii", errors="ignore") as fp:
            fp.writelines(lines)
    finally:
        _restore_win_attrs(hosts, orig_attrs)
    _flush_dns()
    _hosts_modified = True
    print("[3/4] Temporarily redirected dl.8bitdo.com / beta.8bitdo.com / dl.8bitdo.cn -> 127.0.0.1")


# ---------------------------------------------------------------------------
# Step 4: Local HTTP Server for Official 8BitDo Firmware Updater
# ---------------------------------------------------------------------------
def run_local_server(mod_dat_path: str, stock_dat_path: str):
    served_event = threading.Event()
    files = {
        "/firmwareFile/upload/adapter2-1.12-gamesir-g7pro.dat": {
            "path": mod_dat_path,
            "version": 1.12,
            "date": "2026-12-07",
            "id": 9112,
            "readme_en": (
                "1. [MOD] Added GameSir G7 Pro Bluetooth support "
                "(Report 0x07 + Xbox 0x02FD + Home).\r\n"
                "2. Based on official v1.10 (Nintendo Switch 2 supported)."
            ),
            "readme": "1. [MOD] GameSir G7 Pro BT support (based on v1.10 Switch 2).",
        },
        "/firmwareFile/upload/adapter2-1.10-stock.dat": {
            "path": stock_dat_path,
            "version": 1.100000023841858,
            "date": "2025-07-11",
            "id": 2034,
            "readme_en": "1. [STOCK] Official v1.10 (Original Backup).",
            "readme": "1. [STOCK] Official v1.10.",
        },
    }

    def select_json() -> bytes:
        items = []
        for url_path, meta in files.items():
            if not os.path.exists(meta["path"]):
                continue
            size = os.path.getsize(meta["path"])
            # 8BitDo API 'md5' field is uppercase MD5 of the decimal fileSize string
            md5_size = hashlib.md5(str(size).encode("ascii")).hexdigest().upper()
            items.append(
                {
                    "date": meta["date"],
                    "fileName": "USB Adapter 2",
                    "androidDownload": 0,
                    "iOSDownload": 0,
                    "readme": meta["readme"],
                    "type": 39,
                    "version": meta["version"],
                    "winDownload": 1,
                    "fileSize": size,
                    "filePathName": url_path,
                    "macDownload": 0,
                    "exists": False,
                    "fileURL": "/var/lib/tomcat9/webapps" + url_path,
                    "readme_en": meta["readme_en"],
                    "id": meta["id"],
                    "beta": "",
                    "md5": md5_size,
                }
            )
        return json.dumps({"msgState": 1, "error": "", "list": items}).encode("utf-8")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def _send_json(self, body: bytes):
            self.send_response(200)
            self.send_header("Content-Type", "application/json;charset=UTF-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            n = int(self.headers.get("Content-Length", 0))
            if n:
                self.rfile.read(n)
            dev_type = self.headers.get("Type", "")
            if "/firmware/select" in self.path:
                if dev_type in ("39", ""):
                    print("[Updater] Requested Adapter 2 firmware list -> sent V1.12 [MOD] + V1.10 [STOCK]")
                    self._send_json(select_json())
                else:
                    self._send_json(b'{"msgState":1,"error":"","list":[]}')
            else:
                self._send_json(b'{"msgState":0,"error":"","list":[]}')

        def do_GET(self):
            path_only = self.path.split("?", 1)[0]
            if path_only in files:
                fpath = files[path_only]["path"]
                data = open(fpath, "rb").read()
                print(f"\n>>> [Updater] Downloading {os.path.basename(fpath)} ({len(data)} bytes) <<<")
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                if "gamesir-g7pro" in path_only:
                    served_event.set()
                    print(">>> Modded V1.12 sent! Wait until 'Update Complete' in 8BitDo Firmware Updater,")
                    print(">>> then press ENTER here to restore your hosts file and exit! <<<\n")
                return
            self.send_response(404)
            self.end_headers()

    try:
        httpd = HTTPServer(("127.0.0.1", 8080), Handler)
    except OSError as exc:
        raise RuntimeError(
            f"Could not bind local server to 127.0.0.1:8080 ({exc}). "
            "Close any app using port 8080 and try again."
        ) from exc
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()

    print("\n" + "=" * 68)
    print(" [4/4] LOCAL SERVER READY ON http://127.0.0.1:8080")
    print("=" * 68)
    print(" NOW DO THIS:")
    print("   1. Close 8BitDo Firmware Updater if already open, then REOPEN it.")
    print("   2. Plug in your 8BitDo USB Wireless Adapter 2.")
    print("      (If not detected, unplug -> hold Pair button -> plug back in.)")
    print("   3. Select V1.12 ([MOD] Added GameSir G7 Pro Bluetooth support)")
    print("      and click Update.")
    print("   4. Wait until 'Update Complete' appears in 8BitDo Firmware Updater.")
    print("=" * 68)
    try:
        input("\nPress ENTER after 'Update Complete' (or Ctrl+C anytime) to restore hosts & exit... ")
    except (KeyboardInterrupt, EOFError):
        pass
    finally:
        httpd.shutdown()


def main():
    ap = argparse.ArgumentParser(description="8BitDo USB Wireless Adapter 2 — GameSir G7 Pro Firmware Patcher")
    ap.add_argument("--input", help="Path to local stock Adapter2 v1.10 .dat file (offline mode)")
    ap.add_argument("--build-only", action="store_true", help="Only build the modded .dat without touching hosts/server")
    ap.add_argument("--cleanup", action="store_true", help="Remove any temporary 8BitDo entries from hosts and exit")
    args = ap.parse_args()

    if args.cleanup:
        hosts_cleanup()
        return

    print("=" * 68)
    print("  8BitDo USB Wireless Adapter 2 — GameSir G7 Pro Patcher (V1.12)")
    print("  Nintendo Switch 2 + GameSir G7 Pro Wireless Support")
    print("=" * 68)

    if not args.build_only and os.name == "nt" and not is_windows_admin():
        print("\n[ERROR] Administrator privileges are required to temporarily redirect hosts.")
        print("        Please run RUN_PATCHER.bat (or run PowerShell as Administrator).")
        sys.exit(1)

    # Ensure clean hosts BEFORE downloading stock v1.10 from the real 8BitDo server!
    if not args.build_only and os.name == "nt":
        hosts_cleanup()

    if args.input:
        stock_dat = open(args.input, "rb").read()
        sha = hashlib.sha256(stock_dat).hexdigest()
        if sha != EXPECTED_STOCK_SHA256:
            raise RuntimeError(f"Input file is not official Adapter 2 v1.10!\n  Got: {sha}")
        os.makedirs(WORK_DIR, exist_ok=True)
        with open(STOCK_DAT_PATH, "wb") as fp:
            fp.write(stock_dat)
    else:
        stock_dat = download_stock_v110(STOCK_DAT_PATH)

    build_modded_firmware(stock_dat, MOD_DAT_PATH)

    if args.build_only:
        print("\nDone (--build-only). Modded firmware saved to:", MOD_DAT_PATH)
        return

    atexit.register(hosts_cleanup)
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, lambda *_: sys.exit(0))
        except Exception:
            pass

    try:
        hosts_add()
        run_local_server(MOD_DAT_PATH, STOCK_DAT_PATH)
    finally:
        hosts_cleanup()


if __name__ == "__main__":
    main()
