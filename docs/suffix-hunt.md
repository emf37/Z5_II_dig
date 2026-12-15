# Chronology of the hunt for the 8-byte salt (all experiments actually run, negatives included)

Target: the 8-byte salt in `digest[0x240] = SHA1(inner ‖ salt[8])` (Z5II 1.20
as primary; digests are raw bytes from official package headers). Every row
below was really executed and has logs behind it.

## 0. Conclusion first

**The salt is the output of a derivation (see
[salt-derivation](salt-derivation.md)) — 8 uniformly distributed pseudorandom
bytes, not a human-written string.** All charset brute force is therefore
mathematically infeasible: the probability of an 82-symbol charset covering a
fixed salt is `(82/256)^8 ≈ 1.1×10⁻⁴`. Compute spent early on under the
"printable string" assumption is sunk cost; recorded here so others don't
repeat it.

## 1. Attack timeline

| # | Attack | Scope | Result |
|---|---|---|---|
| 1 | Direct salt scan in memory dumps | shm 16MB×3 + Linux 212MB + eg/li/inner image self-scans (`scan_dumps.py` / `scan_tool.c`, midstate-accelerated, ~5 GB of windows) | ✗ no hits — the salt never resides in normal-world memory |
| 2 | GPU charset · hex22 | 22⁸ = 5.5e10, 2 seconds | ✗ |
| 3 | GPU charset · alnum62 | 62⁸ = 2.2e14, 1.9 h (4090 measured 33.6 GH/s, ≈ US$0.50 of rented time) | ✗ |
| 4 | GPU charset · restricted82 | scanned to 9.74% (budget breakpoint, resumable) | aborted — §0 later proved this road must come up empty |
| 5 | identity hypothesis (salt = a rodata constant) | full-image window scans on Z6III/Zf | ✗ |
| 6 | simple XOR formula families | 14 formulas × all eg windows | ✗ |
| 7 | full srand-seed sweep | 2^32 seeds × 10 B candidates × 3 rand offsets (OptiPlex 4 cores, 7.3 M/s × 5 h) | ✗ — B is not a simple value |

## 2. Post-mortems

- **Dump scans**: the salt lives inside a closed TPM/RTOS loop; neither
  normal-world Linux nor shm ever hold it. The TEE region
  (0x40000000–0x41000000) returns error 0x201D on service-mode reads; the RTOS
  global block (0xA4D80000, the FirmwareChkLib staging area) lies outside the
  service-mode aperture and hangs the USB stack when read
- **Charsets**: §0's uniformity proof; the observed hex22/alnum62 misses match
  the theory
- **Seed sweep**: the derivation input B (camera value) is runtime data from a
  TPM exchange and is not one of {T1 slices, 00…01, all-zero} — the 2^32 sweep
  negativity confirmed that

## 3. Compute bill (measured, for planning)

| Platform | Rate | Notes |
|---|---|---|
| RTX 4090 (rented) | 33.6 GH/s | v5 kernel: rolling-window fix + FAST prefix sharing; the INT32 pipe measured at its design ceiling |
| RX 6800 XT | 7.5 GH/s | HIP port; RDNA2 half-rate INT32, already maxed |
| GTX 1080 Ti | ~4 GH/s (est.) | benchwarmer |
| OptiPlex 4 cores | 7.3 M salts/s | `sweep_seed` (3 cipher blocks + SHA1 each) |
| pure numpy, 1 core | ~10 MB windows/min | `scan_dumps.py` |

## 4. Remaining viable paths

| Path | Assessment |
|---|---|
| The rodata default seed route for Z6III/Zf | Byte-exact rebuild verified by Ran-ying; the corresponding value for Z5II/ZR/Z50II sits in the mainboard LOADER at `0x4000250C` (outside update packages, denied to service-mode reads) |
| Physical LOADER dump | 1.375 MB direct read = seed in hand; requires opening the camera and clipping onto the NOR (outside this repo's scope) |
| 2^64 salt space | ~2000 years on a 4090; physically infeasible |

## 5. Engineering lessons (for anyone doing similar GPU brute force)

1. **The rolling-window message schedule destroys `w[0..15]`**: every candidate
   must restore the full pristine template (`suffix_brute_v5.cu`'s `k_w[16]`
   approach); self-tests must cover the multi-candidate case — a single-
   candidate self-test once blessed a 21-hour silently-wrong scan
2. GPUs have no hardware 64-bit division: candidate generation must be
   odometer-based (8 divisions amortized per 64 candidates)
3. Candidate generation costs ≈ the hash itself: byte-level block rebuilds are
   the hidden giant — patch only the affected words
4. Ada has 64 INT32 lanes/SM/clk: a 4090's ~34 GH/s (≈770 integer
   instructions/candidate) is the design ceiling — don't trust optimistic
   FP32-peak conversions
