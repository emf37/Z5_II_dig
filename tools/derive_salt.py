"""derive_salt.py — reimplement FirmwareChkLib's salt derivation, verified against Z6III.

Algorithm recovered from eg (sub_501C698 / sub_501C244 / sub_501B974):
  LCG64: state = state*1103515245 + 12345 (mod 2^64), out = state & 0x7FFFFFFF
  o1,o2 -> A = BE32(o1)||BE32(o2);  o3 -> k = o3 & 7;  seed = T1[k*8..+8]
  X = seed || A || B  (B = per-camera 8 bytes; loader/TPM for Z5II, rodata default for Z6III)
  salt = CBC-MAC over X with custom 16-round block cipher (baked key + 4x256 T-tables)
       IV words: first-block v16 ^= 0x01020304, v15 ^= 0x05057AC8
Digest: SHA1(inner || salt) == header[0x240:0x254]
"""
import hashlib, struct, sys

M64 = (1 << 64) - 1
M32 = 0xFFFFFFFF

class Derive:
    def __init__(self, eg_path, desc_off):
        d = open(eg_path, 'rb').read()
        t1_off = desc_off + 17 + 4          # after "..\SRC\FirmwareChkLib.c\0" + u32 0x80
        blob = d[t1_off : t1_off + 512]
        self.T1 = blob[:256]
        self.T2 = blob[256:]
        aes_off = t1_off + 0xBB8            # 0x448A2AB4 - 0x448A19FC
        t = d[aes_off : aes_off + 72 + 4096]
        self.kw = struct.unpack('<18I', t[:72])          # round keys 0..17
        self.T0 = struct.unpack('<256I', t[72:72+1024])
        self.T1t = struct.unpack('<256I', t[72+1024:72+2048])
        self.T2t = struct.unpack('<256I', t[72+2048:72+3072])
        self.T3t = struct.unpack('<256I', t[72+3072:72+4096])
        # LCG state0: locate the same data-seg pattern
        pat = bytes.fromhex('689bae020a000000')
        i = d.find(pat)
        self.lcg0 = struct.unpack('<Q', d[i:i+8])[0] if i >= 0 else None
        print(f'{eg_path}: T1@{t1_off:#x} aes@{aes_off:#x} lcg0={self.lcg0:#x}' if self.lcg0
              else f'{eg_path}: T1@{t1_off:#x} aes@{aes_off:#x} LCG PATTERN NOT FOUND')

    def block(self, hi, lo):
        v3, v5 = lo, hi
        v7 = 0
        for i in range(16):
            v7 = (self.kw[i] ^ v5) & M32
            v5 = ((((self.T0[(v7 >> 16) & 0xFF] + self.T1t[(v7 >> 24) & 0xFF]) & M32
                     ^ self.T2t[(v7 >> 8) & 0xFF]) + self.T3t[v7 & 0xFF]) & M32) ^ v3
            v3 = v7
        return (self.kw[17] ^ v7) & M32, (self.kw[16] ^ v5) & M32   # (new_hi, new_lo)

    def cbc24(self, data24):
        v5, v6 = 0x05057AC8, 0x01020304
        v16 = v15 = 0
        for i in range(0, 24, 8):
            v16 = struct.unpack_from('>I', data24, i)[0]
            v15 = struct.unpack_from('>I', data24, i + 4)[0]
            v15 ^= v5
            v16 ^= v6
            v16, v15 = self.block(v16, v15)
            v5, v6 = v15, v16
        return struct.pack('>II', v16, v15)

    def salt(self, B):
        st = self.lcg0
        def rand(nonlocal_st=[]):
            nonlocal st
            st = (st * 1103515245 + 12345) & M64
            return st & 0x7FFFFFFF
        o1, o2, o3 = rand(), rand(), rand()
        A = struct.pack('>II', o1, o2)
        k = o3 & 7
        seed = self.T1[k*8:(k+1)*8]
        return self.cbc24(seed + A + B), k, seed, A

def test(model, eg, desc, inner, digest):
    dv = Derive(eg, desc)
    body = open(inner, 'rb').read()
    cands = {f'T1[{j}]': dv.T1[j*8:(j+1)*8] for j in range(8)}
    cands['const_00..01'] = bytes.fromhex('0000000000000001')
    cands['zeros'] = b'\x00'*8
    cands['spaces'] = b'\x20'*8
    cands['T2[0]'] = dv.T2[:8]
    for name, B in cands.items():
        salt, k, seed, A = dv.salt(B)
        h = hashlib.sha1(body + salt).digest().hex()
        hit = h == digest
        print(f'{model} B={name:14s} k={k} salt={salt.hex()} -> {"*** HIT ***" if hit else h[:16]}')
        if hit:
            print(f'  seed={seed.hex()} A={A.hex()} B={B.hex()}')
            return salt
    return None

if __name__ == '__main__':
    # Z6III 2.01: descriptor at file 0x49C2BB7, inner, digest
    test('Z6III', 'zr-opengate/payloads/z63-0201/eg2010_0201i0.bi', 0x49C2BB7,
         'zr-opengate/payloads/z63-0201/inner-plain.bin',
         'a7b9d35177d4672a034f492b17f39945dc313cfb')
    # Zf 3.01
    test('Zf', 'zr-opengate/payloads/zf-0301/eg2110_030100.bi', None,
         'zr-opengate/payloads/zf-0301/inner-plain.bin',
         '264896ca3f8ac7cc72cd5baa2e91a3eb5db31c70')
