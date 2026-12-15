# New-generation container format (verified on five models)

Applies to: Z5II / Z6III / Zf / ZR / Z50II (the EXPEED 7 "new container";
Z8/Z9 remain on the legacy XOR format and are out of scope here). Essentials
consolidated from the [Ran-ying/Z63 doc](https://github.com/Ran-ying/Z63)
(public) and [zr-opengate PITFALLS](https://github.com/alperkaganavci/zr-opengate)
(public), re-verified against eight official packages across five models.

## 1. Outer header (608 bytes)

| Offset | Contents |
|---|---|
| `0x000–0x01F` | fixed file header (byte-identical across the five models) |
| `0x020–0x11F` | RSA-2048 candidate slot A (PKCS#1 v1.5 Type 2, wrapping the 48-byte AES material) |
| `0x120–0x21F` | RSA candidate slot B |
| `0x220–0x23F` | byte-reversed mirror of the file header (first byte `0xB3`) |
| `0x240–0x253` | **salted SHA-1**: `SHA1(inner plaintext ‖ 8-byte salt)` — salt covered in [salt-derivation](salt-derivation.md) |
| `0x254–0x25F` | LCG tail (12 B): `state = digest[0]`, `state = (214013*state + 2531011) & 0xFFFFFFFF`, take `(state>>16)&0xFF` for 12 bytes |
| `0x260–0x27F` | plaintext prefix: 32 ASCII spaces |
| `0x280…` | AES-256-CTR ciphertext (directory + components + trailer) |

**The AES-CTR counter trap**: counter zero corresponds to file offset
`0x260`, but `[0x260,0x280)` is plaintext spaces that still consumes the
first two counter blocks — when decrypting `[0x280…]` the initial counter is
**IV + 2**. Starting from IV+0 at `0x280` misaligns the entire package.

## 2. Inner directory (decrypted from `0x280`)

Directory header 16 B (big-endian): `u16 reserved=0 ‖ u16 component count N ‖
u32 directory total length (48+32N) ‖ u32×2 reserved`. Each component record
is 32 B: `16 B filename ‖ u32 start offset (relative to 0x260) ‖ u32 length
(incl. 2 B CRC) ‖ u64 reserved`.

Component example (Z6III C2.00): `ex2010_0200a0.bi` / `_tpj01_0210.bin` /
`eg2010_0200i1.bi` / `vr2010_010000.bi` / `li2010_0200i1.bi` (eg = main RTOS
image, li = Linux, ex = sub-MCU, vr = version resources; `_tpj01` is
byte-identical across the two models checked).

## 3. Checksums and alignment

- Component trailer 2 B: big-endian CRC16/XMODEM (`binascii.crc_hqx(data, 0)`
  — init 0, **not** Z9's `0xcd18`)
- Whole-package CRC16: first 2 B of the 16-byte file trailer, covering the
  full inner plaintext `[0x260, trailer-16)`
- **ZR 2.00 only**: 16-byte-alignment zero padding between components and
  before the trailer (other models pack contiguously)
- The eg component carries model/version identifier strings internally
  (e.g. `EG2010_…\0Z6_3_???.BIN\0`), enabling filename-independent detection

## 4. The key surface (no values)

- RSA slot A holds a per-model RSA-2048 wrapping, but the unwrapped
  **48-byte AES Key+IV is shared across the family** — one set decrypts all
  five models (verified: Z5II ×3 versions, Z6III ×2, Zf ×2, all passing
  component and whole-package CRCs)
- The repacking flow (modify component → recompute component CRCs → re-lay
  the directory → recompute package CRC → recompute salted SHA-1 →
  re-encrypt with CTR → reassemble keeping the original header except
  `0x240`) is fully understood at the container level; the single missing
  piece is the 8-byte salt — see [salt-derivation](salt-derivation.md) and
  [suffix-hunt](suffix-hunt.md)
