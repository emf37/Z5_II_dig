"""scan_dumps.py — hunt the 8-byte salt/suffix inside arbitrary files (memory dumps,
firmware images, anything). Vectorized final-block SHA1 over every 8-byte window.

For every byte offset i in each file, tests whether
    SHA1(inner || file[i:i+8]) == digest
The inner plaintext is absorbed once (pure-Python SHA1 — for a ~110 MB inner this
takes a while; tools/scan_tool.c is the fast C path), then each window costs
exactly ONE final-block compression, vectorized 1M windows at a time with numpy.

Usage: python -I scan_dumps.py <inner.bin> <digest_40hex> <file1> [file2.bin ...]
       (digest is read straight out of the official firmware header at 0x240)
"""
import sys, struct, hashlib
import numpy as np

M = np.uint32(0xFFFFFFFF)
M32 = 0xFFFFFFFF

def _rotl(x, n):
    return ((x << n) | (x >> (32 - n))) & M32

def absorb_full(body, full):
    h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
    w = [0] * 80
    for off in range(0, full, 64):
        w[:16] = struct.unpack_from(">16I", body, off)
        for i in range(16, 80):
            w[i] = _rotl(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1)
        a, b, c, d, e = h
        for t in range(80):
            if t < 20:   f = (b & c) | ((~b & M32) & d); k = 0x5A827999
            elif t < 40: f = b ^ c ^ d;                  k = 0x6ED9EBA1
            elif t < 60: f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC
            else:        f = b ^ c ^ d;                  k = 0xCA62C1D6
            tmp = (_rotl(a, 5) + f + e + k + w[t]) & M32
            e = d; d = c; c = _rotl(b, 30); b = a; a = tmp
        h = [(x + y) & M32 for x, y in zip(h, (a, b, c, d, e))]
    return h

def rotl(x, n):
    n = np.uint32(n)
    return (np.left_shift(x, n) | np.right_shift(x, np.uint32(32 - int(n))))

def compress_batch(w, a, b, c, d, e):
    """80-round vectorized compress, mutating w (rolling window), returning finals"""
    for t in range(80):
        if t >= 16:
            w[:, t & 15] = rotl(
                w[:, (t-3) & 15] ^ w[:, (t-8) & 15] ^ w[:, (t-14) & 15] ^ w[:, (t-16) & 15], 1)
        if t < 20:
            f = (b & c) | ((~b & M) & d); k = np.uint32(0x5A827999)
        elif t < 40:
            f = b ^ c ^ d;                k = np.uint32(0x6ED9EBA1)
        elif t < 60:
            f = (b & c) | (b & d) | (c & d); k = np.uint32(0x8F1BBCDC)
        else:
            f = b ^ c ^ d;                k = np.uint32(0xCA62C1D6)
        tmp = rotl(a, 5) + f + e + k + w[:, t & 15]     # uint32 wraps
        e = d; d = c; c = rotl(b, 30); b = a; a = tmp
    return a, b, c, d, e

def main():
    if len(sys.argv) < 4:
        print(__doc__); sys.exit(1)
    body_path, ds, files = sys.argv[1], sys.argv[2], sys.argv[3:]
    body = open(body_path, "rb").read()
    fsize = len(body)
    rem = fsize % 64
    if rem > 47:
        print("inner remainder > 47 (two-block padding unsupported)"); sys.exit(1)
    full = fsize // 64 * 64
    print(f"absorbing midstate over {full//64} blocks (pure python, be patient)...")
    bh = absorb_full(body, full)
    print("midstate:", "".join(f"{x:08x}" for x in bh), f"(rem={rem})")

    if len(ds) != 40:
        print("digest must be 40 hex chars"); sys.exit(1)
    tg = [np.uint32(int(ds[i*8:(i+1)*8], 16)) for i in range(5)]

    # final-block template: [remainder][8B suffix][0x80][pad][bitlen]
    tpl = bytearray(64)
    tpl[:rem] = body[full:]
    tpl[rem + 8] = 0x80
    tpl[56:64] = ((fsize + 8) * 8).to_bytes(8, "big")
    tw = np.array(struct.unpack(">16I", bytes(tpl)), dtype=np.uint32)

    # suffix patch geometry: suffix bytes sit at [rem, rem+8) inside the block
    n0 = rem >> 2                    # first touched word
    off = rem & 3                     # byte offset within that word
    sh = np.uint32(8 * off)
    khi = np.uint32((0xFFFFFFFF << (32 - 8*off)) & M32) if off else np.uint32(0)
    klo = np.uint32(0xFFFFFFFF >> (8*off)) if off else M
    m2base = np.uint32(int(tw[n0+2]) & (0xFFFFFFFF >> (8*off))) if off else np.uint32(0)

    def patch(w, A, B):
        """write suffix words (A,B big-endian u32 pair) into template copy w"""
        if off == 0:
            w[:, n0] = A; w[:, n0+1] = B
        else:
            w[:, n0]   = (tw[n0] & khi) | (A >> sh)
            w[:, n0+1] = (A << np.uint32(32 - 8*off)) | (B >> sh)
            w[:, n0+2] = (B << np.uint32(32 - 8*off)) | m2base

    # self-test: window "12345678" must equal hashlib (validates geometry for any rem)
    want = struct.unpack(">5I", hashlib.sha1(body + b"12345678").digest())
    w = tw.reshape(1, 16).copy()
    X = np.frombuffer(b"12345678", dtype=np.uint8).reshape(1, 8).astype(np.uint32)
    A = (X[:,0]<<24)|(X[:,1]<<16)|(X[:,2]<<8)|X[:,3]
    B = (X[:,4]<<24)|(X[:,5]<<16)|(X[:,6]<<8)|X[:,7]
    patch(w, A, B)
    st = compress_batch(w, *[np.array([x], dtype=np.uint32) for x in bh])
    got = tuple((bh[i] + int(st[i][0])) & M32 for i in range(5))
    assert got == want, f"selftest FAIL {got} vs {want}"
    print("selftest: PASS (vectorized final-block == hashlib)")

    BATCH = 1 << 20
    for fn in files:
        data = np.fromfile(fn, dtype=np.uint8)
        print(f"scanning {fn}: {len(data)} bytes, {max(0, len(data)-7)} windows")
        win = np.lib.stride_tricks.sliding_window_view(data, 8)
        for s in range(0, len(win), BATCH):
            X = win[s:s+BATCH].astype(np.uint32)
            A = (X[:,0]<<24)|(X[:,1]<<16)|(X[:,2]<<8)|X[:,3]
            B = (X[:,4]<<24)|(X[:,5]<<16)|(X[:,6]<<8)|X[:,7]
            w = np.tile(tw, (len(A), 1))
            patch(w, A, B)
            a0 = np.full(len(A), int(bh[0]), np.uint32); b0 = np.full(len(A), int(bh[1]), np.uint32)
            c0 = np.full(len(A), int(bh[2]), np.uint32); d0 = np.full(len(A), int(bh[3]), np.uint32)
            e0 = np.full(len(A), int(bh[4]), np.uint32)
            a,b,c,d,e = compress_batch(w, a0,b0,c0,d0,e0)
            hit = ((a0+a == tg[0]) & (b0+b == tg[1]) & (c0+c == tg[2]) &
                   (d0+d == tg[3]) & (e0+e == tg[4]))
            for j in np.nonzero(hit)[0]:
                o = s + int(j)
                print(f"\n*** FOUND: {data[o:o+8].tobytes().hex()} at {fn}+0x{o:x} ***")
                ok = hashlib.sha1(body + data[o:o+8].tobytes()).digest().hex() == ds
                print("host verify:", "MATCH" if ok else "MISMATCH")
                return 0
            if (s // BATCH) % 8 == 0:
                print(f"  ..0x{s:x}", flush=True)
        print(f"done: no hit in {fn}")
    print("\nno match in any file")
    return 2

if __name__ == "__main__":
    sys.exit(main())
