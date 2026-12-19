# Nikon New-Generation Firmware Research Notes (Z5II focus)

Independent reverse-engineering notes on the firmware architecture of Nikon's
new-generation mirrorless cameras (Z5II / Z6III / Zf / ZR / Z50II — the
EXPEED 7 "new container" family).

**This repository contains no key material and no firmware data**
(bring-your-own-firmware); every tool operates only on official firmware
files supplied by the user. Digest values quoted in the docs are raw bytes
readable by anyone from official `.bin` headers.

## 1. Findings at a glance

| Topic | Result | Details |
|---|---|---|
| Container format | 608-byte header (RSA envelope + salted SHA-1 + LCG tail) + AES-256-CTR body; 48-byte AES material shared across the family | [container-format](docs/container-format.md) |
| Decryption | Full unpack of five models (Z5II ×3 versions / Z6III ×2 / Zf ×2), all component CRCs pass | same |
| Hidden features | AutoCapture / NP_VEH / NP_ANM / BatteryCheck / PreReleaseBurst / PortraitImpression shipped from the factory but never exposed in menus; shutter-sound pipeline fully present, missing only menu wiring | gating analysis (separate doc) |
| Outer SHA-1 salt | **salt = CBC-MAC(T1 slice ‖ A ‖ B)** — 16-round hard-baked-key block cipher + LCG; all constants live inside the eg image and are identical across models | [salt-derivation](docs/salt-derivation.md) |
| Charset brute force | **Mathematically infeasible**: the salt is cipher output (8 uniform bytes), not a string — any charset sweep has hit probability ≤ (82/256)⁸ | [suffix-hunt](docs/suffix-hunt.md) |
| Suffix status | Seed for Z5II/ZR/Z50II lives in the mainboard LOADER at `0x4000250C` (service-mode reads denied, absent from update packages); Z6III/Zf use a default seed in eg `.rodata` (byte-exact rebuild verified by Ran-ying) | same |
| Ecosystem position | Nobody has solved new-gen repacking publicly; this repo contributes the derivation-algorithm RE and the proof of which roads are dead | [landscape](docs/landscape.md) |

## 2. Repository layout

```
docs/
  container-format.md   container structure, decryption essentials, component directory
  salt-derivation.md    full RE of the outer SHA-1 salt derivation (core result)
  suffix-hunt.md        complete attack chronicle for the 8-byte suffix (all negatives included)
  landscape.md          community ecosystem: who has what, what's missing
tools/                  original tooling (all written for this project, MIT)
  suffix_brute_v5.cu    CUDA suffix scanner (rolling-window corruption fix + staged charsets)
  suffix_brute_hip.cpp  AMD HIP port (7.5 GH/s measured on gfx1030)
  scan_tool.c           C midstate-accelerated scanner: any file × 8-byte windows vs digest
  scan_dumps.py         numpy-vectorized equivalent (for hunting in memory dumps)
  derive_salt.py        Python reimplementation of the salt derivation (block cipher/CBC/LCG)
  sweep_seed.c          full sweep over 2^32 srand seeds × B candidates × rand offsets
  sweep_formula.c       batch checker for 14 simple XOR formula variants
  verify_v5_logic.py    two-way self-verification harness for the derivation logic
  ptpprops.py           PTP device-property scanner (same USB path as service mode)
```

## 3. Reproduction path (bring your own firmware)

```bash
# 1. Unpack (zr_decrypt.py from zr-opengate; supply your own 48-byte key file)
python -I tools/zr_decrypt.py decrypt --key <your-48B-key-file> \
    --out payloads/z5ii-120 --approve-decrypt Z5_2_0120.bin

# 2. Verify no cached salt inside the plaintext images (expected miss — rules out caching)
gcc -O3 -o scan_tool tools/scan_tool.c
./scan_tool payloads/z5ii-120/inner-plain.bin \
    $(python -c "print(open('Z5_2_0120.bin','rb').read()[0x240:0x254].hex())") \
    payloads/z5ii-120/eg2270_0120i0.bi

# 3. Extract derivation constants and reproduce the algorithm
#    (anchor-based location method in docs/salt-derivation.md)
python -I tools/derive_salt.py
```

## 4. Safety & compliance

- Key material (family AES, RSA private key, etc.) is **never included**, and
  storage locations are not recorded either
- Digest constants appearing in tool sources (`sweep_seed.c` etc.) are **raw bytes
  from official firmware headers at `0x240`** — readable by anyone from publicly
  downloaded `.bin` files, the same class of information as WonderLantern's
  published SHA256SUMS; they are not derived secrets
- No Nikon firmware, plaintext components, or memory dumps are distributed
- Tools are offline-analysis only; flashing carries brick risk and this
  repository provides no flashing guidance

## 5. Acknowledgements

This research stands on the shoulders of:

- **[zr-opengate](https://github.com/alperkaganavci/zr-opengate)** (zr-lab) — the service-mode
  USB toolchain (0x94FD/0x94FF, chunked F032 reads), inner-container codec and
  memory-gating static analysis are the foundation of this work; our disclosure
  boundary follows their published set
- **[WonderLantern](https://github.com/WonderLantern)** — the legacy-gen modding ecosystem
  (Fenestra runtime + `.wlm` SDK, custom shutter sounds/grids), the QEMU emulator
  family (Z8/Z7/Z5/Z6III/ZR), SAPP rescue and nikon-fw-key-tool; their practice of
  "structural facts public, credential material private" is this repo's reference
  standard
- [Ran-ying/Z63](https://github.com/Ran-ying/Z63) — the new-gen container decrypt/repack
  walkthrough, and the key intelligence on per-model seed sources
  (rodata default vs LOADER `0x4000250C`)
- Everyone who has publicly researched Nikon firmware before us

Thanks to them for the compute.

- FlintyLemming for DeepSeek compute support.
- exusiai-arc for GLM compute support.

## License

- Code: MIT
- Documentation: CC BY 4.0
