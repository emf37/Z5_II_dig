# Community landscape (as of 2026-12)

Who holds what in the public sphere, where the gaps are, and where this
repository fits.

## 1. Who has what

| Project | Holds | Openness |
|---|---|---|
| [WonderLantern](https://github.com/WonderLantern) (team) | Legacy-gen (Z5/Z6/Z7/Z30) source-level modding ecosystem: Fenestra modular runtime + `.wlm` SDK, custom shutter sounds/grids; QEMU emulator family (Z8/Z7/Z5/Z6III/ZR, runs real firmware to RAW/JPEG); SAPP rescue; nikon-fw-key-tool (legacy XOR-table recovery + Z8/Z9 repacking); new-gen (ZR) decryption | High (but "legal reasons" keeps uploads selective; QEMU requires bring-your-own firmware and a LOADER dump) |
| [Ran-ying/Z63](https://github.com/Ran-ying/Z63) (docs) | Full new-gen container decrypt/repack walkthrough; **the per-model seed-source split** (Z6III/Zf = rodata default, ZR/Z5II/Z50II = LOADER `0x4000250C`); byte-exact stock rebuild verified for Z6III/Zf | Docs only |
| [zr-opengate](https://github.com/alperkaganavci/zr-opengate) | Service-mode USB toolchain (0x94FD/0x94FF, chunked F032 reads), inner-container codec, ZR memory/gating static analysis, QEMU readiness | High |
| This repo (Z5II-lab) | Decryption proven across five models; **full RE of the outer-salt derivation** (CBC-MAC + LCG + hard-baked-key block cipher, with all constant anchors and function VAs); **the mathematical proof that charset brute force is infeasible**, plus the complete set of negative experiments; GPU/CPU scanning toolchain | This repo |

## 2. The public gap (= the last missing piece of new-gen repacking)

The 8-byte seed for Z5II / ZR / Z50II exists only in the mainboard LOADER
(`0x4000250C`) and on Nikon's build side. Service-mode reads are denied by the
firmware's own gating (Rules 3/4 reject the `0x40000000–0x47FFFFFF` flash
window), it is absent from update packages, and it never resides in memory.
Every shortcut ruled out so far is documented in [suffix-hunt](suffix-hunt.md).

A third theoretical path: the camera's own Linux userspace TPM stack
(libtaw/libmtpm2, which contains a number of NV-access auth passwords — values
not published here) could read NV directly given camera-side code execution;
nobody currently possesses public code execution on a new-gen camera.

## 3. Where this repo contributes

1. Turns "where the salt comes from" from a one-line remark in Ran-ying's doc
   into an executable algorithm with function-level addresses (including the
   proof that the constants are identical across models)
2. Proves charset brute force dead via the derivation structure — people in
   the community are still scheduling compute on the "printable string"
   assumption; this proof stops that loss directly
3. The derivation pipeline still lacks a ground-truth calibration sample for
   Z6III (seed → salt → digest); anyone holding one can close the loop by
   running `tools/derive_salt.py` — issues welcome

## 4. Further reading

- The Magic Lantern (Canon) history: the community's pivot to emulation after
  the signing regime tightened — a precedent for this path
- ZR 2.00 official firmware (RED color science / Open Gate video features) and
  the community's "bring Open Gate to the Z6III" discussions — a reference
  point for Nikon's official feature-drip cadence
