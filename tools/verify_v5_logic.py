"""Verify v5 kernel logic: per-candidate restore from pristine k_w[16].

Models the exact GPU flow including rolling-window trashing of w[]:
  per thread: k_w = template + prefix patch (+ baked W16-18 for FAST)
              sv   = working state after rounds 0-10 (FAST)
  per candidate j: w = copy(k_w); patch slot n1; rounds 11-79 (WUPD trashes w)
Checks that candidate "12345678" (j=8 of the spin) matches hashlib, and that
the v4 bug (no restore) fails at j=8 — proving root cause and fix.
"""
import hashlib, struct, os
M = 0xFFFFFFFF
def rotl(x, n): return ((x << n) | (x >> (32 - n))) & M

def rounds_mut(w, state, first, last, skip_wupd=False):
    a, bb, c, d, e = state
    K = [0x5A827999]*20 + [0x6ED9EBA1]*20 + [0x8F1BBCDC]*20 + [0xCA62C1D6]*20
    for t in range(first, last):
        if t < 20:   f = (bb & c) | ((~bb) & d)
        elif t < 40: f = bb ^ c ^ d
        elif t < 60: f = (bb & c) | (bb & d) | (c & d)
        else:        f = bb ^ c ^ d
        if 16 <= t <= 18 and skip_wupd: pass
        elif t >= 16:
            w[t & 15] = rotl(w[(t-3) & 15] ^ w[(t-8) & 15] ^ w[(t-14) & 15] ^ w[(t-16) & 15], 1)
        tmp = (rotl(a, 5) + f + e + K[t] + w[t & 15]) & M
        e = d; d = c; c = rotl(bb, 30); bb = a; a = tmp
    return (a, bb, c, d, e)

def absorb_full(w0, state):
    w = list(w0) + [0]*64
    for i in range(16, 80): w[i] = rotl(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1)
    a, bb, c, d, e = state
    K = [0x5A827999]*20 + [0x6ED9EBA1]*20 + [0x8F1BBCDC]*20 + [0xCA62C1D6]*20
    for t in range(80):
        if t < 20:   f = (bb & c) | ((~bb) & d)
        elif t < 40: f = bb ^ c ^ d
        elif t < 60: f = (bb & c) | (bb & d) | (c & d)
        else:        f = bb ^ c ^ d
        tmp = (rotl(a, 5) + f + e + K[t] + w[t]) & M
        e = d; d = c; c = rotl(bb, 30); bb = a; a = tmp
    return tuple((state[i] + v) & M for i, v in enumerate((a, bb, c, d, e)))

IV = (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0)
CS = "0123456789abcdefABCDEF"          # hex22, cs=22
body = os.urandom(64*2 + 37)           # same shape as real body: rem=37
fsize = len(body); full = 128; rem_len = 37

h = IV
for i in range(0, full, 64):
    h = absorb_full(struct.unpack('>16I', body[i:i+64]), h)

sb = b'12345678'                        # target candidate, j = pos('8') = 8
true_h = hashlib.sha1(body + sb).digest()

tpl = bytearray(64)
tpl[:rem_len] = body[full:]
tpl[rem_len + 8] = 0x80
tpl[56:64] = ((fsize + 8) * 8).to_bytes(8, 'big')
tw = list(struct.unpack('>16I', bytes(tpl)))

n1, r = 11, 1
sh = 8 * r
khi = (M << (32 - sh)) & M
klo = M >> sh
shpc = 32 - sh
b = list(sb)
A     = (b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]
Bbase = (b[4] << 24) | (b[5] << 16) | (b[6] << 8)

# per-thread setup: k_w = template + prefix patch
k_w = list(tw)
k_w[9]  = (tw[9] & khi) | (A >> sh)
k_w[10] = ((A << (32 - sh)) & M) | (Bbase >> sh)

# FAST: state after rounds 0-10 (scratch copy, trash irrelevant)
sv = rounds_mut(list(k_w), h, 0, 11)

# bake W[16..18] into slots 0..2 of k_w
x0 = rotl(k_w[13] ^ k_w[8] ^ k_w[2] ^ k_w[0], 1)
x1 = rotl(k_w[14] ^ k_w[9] ^ k_w[3] ^ k_w[1], 1)
x2 = rotl(k_w[15] ^ k_w[10] ^ k_w[4] ^ k_w[2], 1)
k_w[0], k_w[1], k_w[2] = x0, x1, x2

def spin(restore):
    """runs j=0..8, returns digest at j=8"""
    w = None
    for j in range(9):
        if restore:
            w = list(k_w)                # v5: fresh copy every candidate
        elif w is None:
            w = list(k_w)                # v4 bug: copy only once, then trashed
        b7 = ord(CS[j])
        w[11] = (((Bbase | b7) << shpc) & M) | (tw[11] & klo)
        st = rounds_mut(w, sv, 11, 80, skip_wupd=True)
    return struct.pack('>5I', *((h[i] + v) & M for i, v in enumerate(st)))

d5 = spin(restore=True)
d4 = spin(restore=False)
print('true     :', true_h.hex())
print('v5       :', d5.hex(), 'MATCH' if d5 == true_h else 'FAIL')
print('v4(no-res):', d4.hex(), 'MATCH' if d4 == true_h else 'FAIL (bug reproduced)')
assert d5 == true_h, "v5 still broken!"
assert d4 != true_h, "v4 bug not reproduced?!"
print('ROOT CAUSE CONFIRMED: rolling window trashes w[]; per-candidate restore fixes it')
