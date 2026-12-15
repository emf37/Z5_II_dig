# The outer SHA-1 salt derivation (full reverse engineering)

Recovered 2026-12-13/14 from static analysis of the FirmwareChkLib module in
Z5II 1.20 (`eg2270_0120i0.bi`) and Z6III 2.01 (`eg2010_0201i0.bi`). Verified
with both IDA and capstone; runtime VAs convert as `.bi file offset +
0x40160000`.

## 1. Overall structure

```
digest[0x240..0x253] = SHA1( inner_plaintext || salt[8] )

salt = CBC-MAC( X ),  X = seed[8] || A[8] || B[8]   (24 bytes, 3 blocks)
  seed = T1[k*8 .. k*8+8]        # one of the 8 aligned slices of T1
  A    = BE32(r1) || BE32(r2)    # first two LCG outputs
  B    = camera value (see §5)
  k    = r3 & 7                  # third LCG output selects the slice
```

## 2. Constant location (universal anchor across models)

```
search inside eg for:  01 23 45 67 89 AB CD EF "..\SRC\FirmwareChkLib.c\0"
  +0     8-byte magic
  +8     path string
  +len+1 u32 = 0x80 (table length / 4, i.e. two 256-byte tables)
  +len+5 T1[256] || T2[256]
  +len+5+0xBB8  block-cipher material (18 u32 round keys + 4×256 u32 T-tables,
                4168 bytes total)
```

All of the above constants are **byte-identical between Z5II and Z6III**
(family-shared compile-time constants).

## 3. Block cipher (sub_501C244; Z5II VA 0x41165244 / Z6III 0x41198xxx)

16 rounds; non-standard AES, but classic T-table shape:

```c
void block(uint32_t *hi, uint32_t *lo) {
    uint32_t v3 = *lo, v5 = *hi, v7;
    for (int i = 0; i < 16; i++) {
        v7 = KW[i] ^ v5;
        v5 = (((TT1[(v7>>16)&0xFF] + TT0[(v7>>24)&0xFF])      // note table order
               ^ TT2[(v7>>8)&0xFF]) + TT3[v7&0xFF]) ^ v3;
        v3 = v7;
    }
    *hi = KW[17] ^ v7;
    *lo = KW[16] ^ v5;
}
```

## 4. CBC chain (sub_501C698)

```
v5 = 0x05057AC8, v6 = 0x01020304            # IV (mind the word placement)
for each 8-byte block (big-endian u32 pair v16, v15):
    v15 ^= v5; v16 ^= v6
    block(&v16, &v15)
    v5 = v15; v6 = v16
salt = BE32(v16) || BE32(v15)                # final block output
```

## 5. LCG and the B value (Z5II VA reference)

```
rand:  state = state*1103515245 + 12345 (mod 2^64), returns state & 0x7FFFFFFF
srand: state = (u64)W0        # 32-bit seed, zero-extended
```

The srand seed comes from a thread-derived value (`*(TPIDR_EL1+64)` chain,
sub_4BE86F0), injected at boot through `sub_501B930(ctx, seed)`.

**Where B comes from (per-model split, first published by Ran-ying):**

| Model | B source |
|---|---|
| Z6III (1.02–2.01) / Zf (3.01) | default value in eg `.rodata` (Ran-ying achieved byte-exact stock rebuilds with it) |
| Z5II (1.20) / ZR (2.00) / Z50II (1.11) | 8 bytes read from the mainboard LOADER mapping at `0x4000250C` (relayed through a TPM exchange; runtime data) |

On the Z5II side B flows through the TPM state machine (`sub_45B7C84` @ Z5II
VA 0x40701F0C family), staged at `0xA04796960`; that address is runtime heap —
the image's static data segment carries no initial value for it.

## 6. The two shapes of the verification path

- **LCG variant** (sub_501B974): the slice index comes from rand() — the Z5II path
- **Static variant** (Z6III VA 0x41197970): the slice index is read from
  `ctx[0]`, with A/B/expected supplied by the caller; a retry variant (inside
  the function at 0x41197A3C) **iterates all 8 slices automatically** until the
  derived value matches the expectation — the slice index itself is not a
  security boundary

## 7. Reproduction

`tools/derive_salt.py` reimplements the block cipher/CBC/LCG in Python;
`tools/sweep_seed.c` is the 4-thread C version (2^32 seed × B-candidate sweep).

**Calibration status**: this reimplementation has not yet been validated
against a known answer. The Z6III triple (default seed → salt → digest) is the
natural calibration sample; any holder can close the loop by running
`derive_salt.py`.
