# Community landscape (as of 2026-12)

Who holds what in the public sphere, where the gaps are, and where this
repository fits.

## 1. Who has what

| Project | Holds | Openness |
|---|---|---|
| [WonderLantern](https://github.com/WonderLantern) (team) | Legacy-gen (Z5/Z6/Z7/Z30) source-level modding ecosystem: Fenestra modular runtime + `.wlm` SDK, custom shutter sounds/grids; QEMU emulator family (Z8/Z7/Z5/Z6III/ZR, runs real firmware to RAW/JPEG); SAPP rescue; nikon-fw-key-tool (legacy XOR-table recovery + Z8/Z9 repacking); new-gen (ZR) decryption | High (but "legal reasons" keeps uploads selective; QEMU requires bring-your-own firmware and a LOADER dump) |
| [Ran-ying/Z63](https://github.com/Ran-ying/Z63) (docs) | Full new-gen container decrypt/repack walkthrough; **the per-model seed-source split** (Z6III/Zf = rodata default, ZR/Z5II/Z50II = LOADER `0x4000250C`); byte-exact stock rebuild verified for Z6III/Zf | Docs only |
| [zr-opengate](https://github.com/alperkaganavci/zr-opengate) | Service-mode USB toolchain (0x94FD/0x94FF, chunked F032 reads), inner-container codec, ZR memory/gating static analysis, QEMU readiness | High |
| [RdWing/z63patch](https://github.com/RdWing/z63patch) | Open-source firmware patcher for Z6III C2.01: RAW pre-capture, open gate 3:2 6K/4K (RAW + H.265), ProRes profiles, Log3G10/S-Log3, improved AF; emulator-verified only (z63-qemu) | High (source, AGPL) |
| This repo (Z5_II_dig) | Container format verification across five models; decryption reproducibility; PTP/service-mode tooling | This repo |

## 2. The public gap

The salted SHA-1 at header `0x240` is the last verification layer the
community has not publicly documented for the new-generation container.
WonderLantern's nikon-fw-key-tool explicitly states the new scheme is
unsupported; Ran-ying documented the seed locations but not the derivation.

## 3. Further reading

- The Magic Lantern (Canon) history: the community's pivot to emulation after
  the signing regime tightened — a precedent for this path
- ZR 2.00 official firmware (RED color science / Open Gate video features) and
  the community's "bring Open Gate to the Z6III" discussions — a reference
  point for Nikon's official feature-drip cadence
