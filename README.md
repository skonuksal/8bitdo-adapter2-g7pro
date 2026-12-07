# GameSir G7 Pro on Nintendo Switch 2 (via 8BitDo USB Wireless Adapter 2)

> **Hardware-verified custom firmware patch** adding wireless **GameSir G7 Pro** (standard Xbox-licensed edition) Bluetooth support to the **8BitDo USB Wireless Adapter 2** — built on top of official **v1.10** (which includes Nintendo Switch 2 support).

No Raspberry Pi, no PC bridge, no extra dongles, and **no risky G7 Pro cross-flashing**. Just patch your 8BitDo Adapter 2 in ~60 seconds using the official 8BitDo Firmware Updater, pair your G7 Pro over Bluetooth, and play wirelessly on Nintendo Switch 2 (or Switch 1 / PC / macOS).

---

## Features

- **1-Click Windows Patcher (`RUN_PATCHER.bat`)** — zero external dependencies (pure Python 3 standard library).
- **100% Legal & Auditable** — no proprietary 8BitDo firmware binaries are included in this repo. The patcher downloads official stock **v1.10** directly from 8BitDo's server, verifies its exact SHA-256, patches it locally, verifies the patched SHA-256, and serves it to the official **8BitDo Firmware Updater**.
- **Full GameSir G7 Pro Input Support** — all 12 buttons, 8-way D-Pad, dual analog sticks, analog + digital LT/RT triggers, and the Home button (`Report 0x02` bit `0x80`).
- **Preserves Everything Stock** — Nintendo Switch 2 support from official v1.10 and all existing controllers (Xbox, DualSense, DualShock 4, Switch Pro, 8BitDo, etc.) continue working normally.
- **Reversible in 10 Seconds** — the USB bootloader (`PID 0x3208`) is untouched. You can revert to official stock firmware anytime via the 8BitDo Firmware Updater.
- **Full ARMv6-M Source & Emulator Tests** — inspect and reassemble the entire 356-byte Thumb-1 patch from scratch with `tools/build_from_asm.py` and verify it in `tools/test_mod_emu.py`.

---

## Requirements

- **8BitDo USB Wireless Adapter 2** (Black — USB `VID 0x2DC8`, `PID 0x3107` / `0x3105`, Bootloader `0x3208`)
- **GameSir G7 Pro** (Standard Xbox-licensed model)
- **Windows PC** with [Python 3.8+](https://www.python.org/downloads/) *(check "Add python.exe to PATH" during install)*
- Official **[8BitDo Firmware Updater](https://support.8bitdo.com/firmware-updater.html)**

> **Note for Linux / macOS users:** You can generate the patched `.dat` file offline using `--build-only` (see [Advanced / Linux / macOS](#advanced--linux--macos)).

---

## Quick Start (Windows — ~60 Seconds)

1. **Download this repository**
   - Click **Code → Download ZIP** and extract it (or `git clone https://github.com/skonuksal/8bitdo-adapter2-g7pro.git`).
2. **Run `RUN_PATCHER.bat`**
   - Double-click `RUN_PATCHER.bat` and click **Yes** on the Administrator prompt (needed to temporarily redirect `dl.8bitdo.com` / `beta.8bitdo.com` to `127.0.0.1` while flashing).
   - The script automatically downloads official `v1.10`, builds the verified `V1.12` GameSir G7 Pro mod, and starts a local update server on port `8080`.
3. **Flash via Official 8BitDo Firmware Updater**
   - Plug your **8BitDo USB Wireless Adapter 2** into your PC.
   - Open the official **8BitDo Firmware Updater** (`8BitDo Firmware Updater.exe`).
   - Select **USB Adapter 2** → update to **`V1.12`** (shown as `GameSir G7 Pro Mod (based on v1.10 + Switch 2)`).
   - Wait until it says **Update complete**, then close the Firmware Updater.
4. **Exit the Patcher**
   - Go back to the `RUN_PATCHER.bat` window and press **ENTER** (or `Ctrl+C`).
   - Your Windows `hosts` file is **automatically restored**. *(If your PC ever loses power mid-flash, just run `CLEANUP_HOSTS.bat` to restore it.)*

---

## Pairing with Nintendo Switch 2

1. On your **Nintendo Switch 2**, go to:
   **System Settings → Controllers and Accessories → Nintendo Switch Pro Controller Wired Communication → ON**
2. Plug the patched **8BitDo USB Wireless Adapter 2** into the Switch 2 dock (or USB-C port via OTG adapter).
3. Press the **Pair button** on the 8BitDo Adapter 2 (LED blinks rapidly).
4. Switch your **GameSir G7 Pro** to **Bluetooth mode** and hold its **Pair button** until it enters pairing mode.
5. Within a few seconds, the LED turns **solid** — you're connected!

> **Tip:** If your Switch 2 doesn't immediately see inputs, make sure the 8BitDo Adapter 2 is in **Switch mode** (hold **View + LB** for 3 seconds until the LED blinks, or consult 8BitDo's Adapter 2 manual for mode hotkeys).

---

## Restoring Stock Firmware

Want to go back to unmodified official firmware?
1. Make sure `RUN_PATCHER.bat` is **closed** (and run `CLEANUP_HOSTS.bat` if unsure).
2. Open the official **8BitDo Firmware Updater**, click the top-left menu → **Update manually** (or select your Adapter 2), and install official **`V1.10`**.
3. Even if anything ever went wrong during a flash, holding the Adapter 2's **Pair button while plugging it into USB** enters the read-only hardware bootloader (`PID 0x3208`), which is never modified by this patch.

---

## Why Patch the Adapter 2 Instead of Cross-Flashing G7 Pro 8K Firmware?

While community cross-flashing exists between certain G7 Pro variants (e.g., ZZZ / Wuchang editions), FCC internal filings show that the standard Xbox **GameSir G7 Pro** (`2AF9S-G7PRO`, `XC1` silicon) and the Switch-compatible **G7 Pro 8K** (`2AF9S-G7PRO8K`, `XCE` silicon, revised PCB) use **different hardware/bootloaders**. Cross-flashing 8K firmware onto a standard G7 Pro carries a high risk of permanently bricking the controller.

Patching the **8BitDo USB Wireless Adapter 2** keeps your controller 100% stock and completely eliminates controller brick risk.

---

## Technical Details

### 1. Adapter 2 YiChip Firmware Cipher (`tools/adapter2_crypt.py`)
The Adapter 2 (`Type 39`, `PID 0x3105`) uses a 28-byte plaintext header followed by 512-byte encrypted blocks loaded at `0x01020000` (ARMv6-M Cortex-M0):
- **Chaining:** `C[i] = dechained[i] ^ rotr32(C[i-1], 18)` for word `pos = 1..127` (`pos = 0` unchained).
- **Keystream:**
  ```text
  counter(b, pos) = (b * 0x02104200 + (b >> 7) + pos * 0x47CF6865) & 0xFFFFFFFF
  e               = (b + (b >> 8)) & 0xFF
  block_key(b)    = (SEED_TABLE[e] << 16) | SEED_TABLE[e ^ 0xF9]
  ks(b, pos)      = counter(b, pos) ^ rotr32(block_key(b), 17 * pos)
  ```
- **Integrity:** Standard IEEE CRC-32 (`zlib.crc32(plain[0x40:code_size])`) stored little-endian at offset `code_size`, followed by `0xFF` padding to a 512-byte boundary.

### 2. Why Stock Adapter 2 Failed to Pair with GameSir G7 Pro
Reverse-engineering stock `v1.10` (`0x01020000`, `code_size = 0x2F2C0`) revealed three blockers:
1. **Strict Classic BT CoD whitelist (`0x010330E4`):** Only 4 exact Class-of-Device values were accepted during inquiry.
2. **Name matching (`0x01021324` / `0x010212D0`):** `"GameSir-G7 Pro"` was not recognized in either the Classic BT or BLE name matchers.
3. **HID Report format (`0x01022F5E` / `0x01022FDE`):** GameSir G7 Pro sends Classic BT HID **Report ID `0x07`** (11+ bytes: `LX, LY, RX, RY, Hat, Buttons[2], RT, LT`) and **Report ID `0x02`** with Home bit `0x80` (whereas Xbox uses `0x01`).

### 3. Five Surgical Patch Sites + 356-Byte ARMv6-M Code Cave (`0x0104F2C0`)
| Address | Change |
|---|---|
| `0x010213C0` | Hook `match_classic_name` miss → `strncasecmp(name, "GameSir-G7", 10)` → route to type `0x10` |
| `0x01021304` | Hook `match_ble_name` miss → `strncasecmp(name, "GameSir-G7", 10)` → route to type `0x18` |
| `0x010330E4` | Relax Classic BT CoD filter to accept any HID Peripheral (`(CoD >> 8) & 0x1F == 5`) |
| `0x01022F5E` | Hook Classic BT type `0x10` HID input → parse Report `0x07` & Report `0x02` (`0x01 \| 0x80`) while keeping Xbox `0x02FD`/`0x02E0` intact |
| `0x01022FDE` | Hook BLE type `0x18` HID input → route Report `0x07`/`0x02` to our parser, pass everything else to original `0x01028010` |

### Verified SHA-256 Checksums
- **Stock `Adapter2 v1.10` (`.dat`):** `f3c7c6189fc3cf134d8522922d3dd9106af4be1fa7b68b18f43dbbc2e304e191`
- **Patched `Adapter2 v1.12 GameSir G7 Pro` (`.dat`):** `2564f509553549eeab501ff9c611603486ea32b12a0ea430f0535daad3d12690`

---

## Advanced / Linux / macOS / Building from Assembly

### Build `.dat` Only (No Hosts Redirect, Zero Dependencies)
```bash
python3 g7pro_adapter2_patcher.py --build-only
# Or using an already-downloaded stock Adapter2_1.10.dat:
python3 g7pro_adapter2_patcher.py --build-only --input path/to/Adapter2_1.10.dat
```
This outputs `work/Adapter2_1.12_GameSirG7Pro.dat` (verified SHA-256) which you can flash manually or via `fwupd` tooling.

### Rebuild Directly from ARMv6-M Assembly & Run Emulator Tests
To independently audit and verify that the embedded patch bytes in `g7pro_adapter2_patcher.py` are 100% reproducible from the readable assembly source:
```bash
pip install keystone-engine capstone
python3 tools/build_from_asm.py \
    --input work/Adapter2_1.10_ORIGINAL.dat \
    --output work/asm_rebuilt.dat \
    --bin-out work/asm_rebuilt.bin \
    --disasm

# Run pure-Python ARMv6-M Thumb-1 emulator tests on the real patched machine code:
python3 tools/test_mod_emu.py work/asm_rebuilt.bin
```
`work/asm_rebuilt.dat` will match `work/Adapter2_1.12_GameSirG7Pro.dat` **byte-for-byte** (`SHA-256: 2564f509553549eeab501ff9c611603486ea32b12a0ea430f0535daad3d12690`).

---

## Credits & References

- **[MegaCadeDev/OGX-Mini-2026](https://github.com/MegaCadeDev/OGX-Mini-2026)** — GameSir G7 Pro Classic Bluetooth Report `0x07` / `0x02` protocol documentation.
- **[aeromodes/8cryptdo](https://git.littlebell.top/aeromodes/8cryptdo)** — Prior research into YiChip/8BitDo firmware container formats.
- **[fwupd/8bitdo-firmware](https://github.com/fwupd/8bitdo-firmware)** — 8BitDo firmware API reference.
- **[Asion001/SirClient](https://github.com/Asion001/SirClient)** — GameSir protocol research.

---

## Disclaimer

This project is an independent, non-commercial interoperability modification. It is **not** affiliated with or endorsed by 8BitDo, GameSir, Nintendo, or Microsoft. No proprietary firmware binaries are distributed in this repository. Use at your own risk.
