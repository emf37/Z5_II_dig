# Nikon New-Generation Firmware Research Notes (Z5II focus)

Independent reverse-engineering notes on the firmware architecture of Nikon's
new-generation mirrorless cameras (Z5II / Z6III / Zf / ZR / Z50II — the
EXPEED 7 "new container" family).

**This repository contains no key material and no firmware data**
(bring-your-own-firmware); every tool operates only on official firmware
files supplied by the user.

## What is done

| Topic | Result | Details |
|---|---|---|
| Container format | 608-byte header (RSA envelope + salted SHA-1) + AES-256-CTR body; 48-byte AES material shared across the family; `0x254–0x25F` dead bytes; envelope-reuse and CTR keystream-reuse verified | [container-format](docs/container-format.md) |
| Decryption | Full unpack of five models (Z5II ×3 versions / Z6III ×2 / Zf ×2), all component CRCs pass | same |
| Community landscape | Ecosystem map incl. z63patch, WonderLantern, Ran-ying, zr-opengate | [landscape](docs/landscape.md) |
| PTP / service mode | Device-property scanner over the same USB path | `tools/ptpprops.py` |

> **Note**: earlier revisions of this repository contained a salt-derivation
> theory and GPU brute-force tooling that were removed after verification
> showed the theory was incorrect. The current tree reflects only
> container-level findings that have been independently confirmed.

## Repository layout

```
docs/
  container-format.md   container structure, decryption essentials, key surface
  landscape.md          community ecosystem: who has what, where the gaps are
tools/
  ptpprops.py           PTP device-property scanner
```

## Reproduction path (bring your own firmware)

```bash
# 1. Unpack (zr_decrypt.py from zr-opengate; supply your own 48-byte key file)
python -I tools/zr_decrypt.py decrypt --key <your-48B-key-file> \
    --out payloads/z5ii-120 --approve-decrypt Z5_2_0120.bin

# 2. Verify the container parse
python tools/ptpprops.py --product-id 0x0456
```

## Safety & compliance

- Key material is **never included**
- No Nikon firmware, plaintext components, or memory dumps are distributed
- Tools are offline-analysis only; flashing carries brick risk and this
  repository provides no flashing guidance

## Acknowledgements

- **[zr-opengate](https://github.com/alperkaganavci/zr-opengate)** — the service-mode
  USB toolchain and inner-container codec
- **[Ran-ying/Z63](https://github.com/Ran-ying/Z63)** — the new-gen container decrypt
  walkthrough
- **[WonderLantern](https://github.com/WonderLantern)** — the legacy-gen modding ecosystem
  and QEMU emulator family

Thanks to them for the compute.

- FlintyLemming for DeepSeek compute support.
- exusiai-arc for GLM compute support.

## License

- Code: MIT
- Documentation: CC BY 4.0
