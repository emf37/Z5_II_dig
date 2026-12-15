/* sweep_seed.c — brute the FirmwareChkLib salt derivation over (srand_seed, slice, B).
 *
 * salt = CBC-MAC( T1[k*8..+8] || BE32(r1)||BE32(r2) || B )
 *   r1,r2,r3 = first three (or offset) LCG64 outputs after srand(s): state=s (u32)
 *   k = r3 & 7; block cipher = 16-round baked-key T-table cipher (from eg rodata)
 * hit when SHA1(inner || salt) == digest.
 *
 * Build: gcc -O3 -pthread -o sweep_seed sweep_seed.c const_z5ii.h const_z63.h (included below)
 * Run:   ./sweep_seed <model> <stage>      stage: 0 = seeds 0..65535, 1 = full 2^32
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <pthread.h>

#include "const_z5ii.h"
#include "const_z63.h"

#define ROTL(x,n) (((x)<<(n))|((x)>>(32-(n))))

/* ---------- SHA1 (midstate style) ---------- */
static void sha1_block(uint32_t h[5], const uint8_t blk[64]) {
    uint32_t w[80];
    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)blk[i*4]<<24)|((uint32_t)blk[i*4+1]<<16)|((uint32_t)blk[i*4+2]<<8)|blk[i*4+3];
    for (int i = 16; i < 80; i++)
        w[i] = ROTL(w[i-3]^w[i-8]^w[i-14]^w[i-16], 1);
    uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4];
    for (int t = 0; t < 80; t++) {
        uint32_t f,k;
        if (t<20){f=(b&c)|((~b)&d);k=0x5A827999u;}
        else if(t<40){f=b^c^d;k=0x6ED9EBA1u;}
        else if(t<60){f=(b&c)|(b&d)|(c&d);k=0x8F1BBCDCu;}
        else {f=b^c^d;k=0xCA62C1D6u;}
        uint32_t tmp=ROTL(a,5)+f+e+k+w[t];
        e=d;d=c;c=ROTL(b,30);b=a;a=tmp;
    }
    h[0]+=a;h[1]+=b;h[2]+=c;h[3]+=d;h[4]+=e;
}

/* ---------- per-model context ---------- */
typedef struct {
    const unsigned char *T1;
    const unsigned int *KW, *TT0, *TT1, *TT2, *TT3;
    uint32_t base_h[5];          /* midstate of inner */
    uint8_t  tpl[64];            /* final-block template (rem+8+pad+len) */
    int rem;
    uint32_t target[5];
} ctx_t;

static ctx_t C;

static inline void block_enc(const ctx_t *c, uint32_t *hi, uint32_t *lo) {
    uint32_t v3 = *lo, v5 = *hi, v7 = 0;
    for (int i = 0; i < 16; i++) {
        v7 = c->KW[i] ^ v5;
        v5 = ((((c->TT1[(v7 >> 16) & 0xFF] + c->TT0[(v7 >> 24) & 0xFF]) & 0xFFFFFFFFu)
               ^ c->TT2[(v7 >> 8) & 0xFF])
              + c->TT3[v7 & 0xFF]) ^ v3;
        v3 = v7;
    }
    *hi = c->KW[17] ^ v7;
    *lo = c->KW[16] ^ v5;
}

/* full derivation: returns salt (8 bytes) */
static inline void derive(uint64_t state, int roff, const uint8_t B[8], uint8_t salt[8]) {
    uint64_t st = state;
    int use = 0, r[8];
    for (int n = 0; n < roff + 3; n++) {
        st = st * 1103515245ULL + 12345ULL;
        if (n >= roff) r[use++] = (int)(st & 0x7FFFFFFF);
    }
    uint32_t o1 = (uint32_t)r[0], o2 = (uint32_t)r[1];
    int k = r[2] & 7;

    uint32_t v5 = 0x05057AC8, v6 = 0x01020304, v16, v15;
    uint32_t s0, s1;
    s0 = ((uint32_t)C.T1[k*8]<<24)|((uint32_t)C.T1[k*8+1]<<16)|((uint32_t)C.T1[k*8+2]<<8)|C.T1[k*8+3];
    s1 = ((uint32_t)C.T1[k*8+4]<<24)|((uint32_t)C.T1[k*8+5]<<16)|((uint32_t)C.T1[k*8+6]<<8)|C.T1[k*8+7];
    /* X = seed || A || B : blk1 = seed */
    v15 ^= v5; v16 ^= v6; block_enc(&C, &v16, &v15); v5 = v15; v6 = v16;
    /* blk2 = A = BE32(o1) || BE32(o2) */
    v16 = o1; v15 = o2;
    v15 ^= v5; v16 ^= v6; block_enc(&C, &v16, &v15); v5 = v15; v6 = v16;
    /* blk3 = B */
    v16 = ((uint32_t)B[0]<<24)|((uint32_t)B[1]<<16)|((uint32_t)B[2]<<8)|B[3];
    v15 = ((uint32_t)B[4]<<24)|((uint32_t)B[5]<<16)|((uint32_t)B[6]<<8)|B[7];
    v15 ^= v5; v16 ^= v6; block_enc(&C, &v16, &v15);
    salt[0] = v16 >> 24; salt[1] = v16 >> 16; salt[2] = v16 >> 8; salt[3] = v16;
    salt[4] = v15 >> 24; salt[5] = v15 >> 16; salt[6] = v15 >> 8; salt[7] = v15;
}

static int check(const uint8_t salt[8]) {
    uint8_t blk[64];
    memcpy(blk, C.tpl, 64);
    memcpy(blk + C.rem, salt, 8);
    uint32_t h[5];
    memcpy(h, C.base_h, sizeof h);
    sha1_block(h, blk);
    return h[0]==C.target[0] && h[1]==C.target[1] && h[2]==C.target[2] &&
           h[3]==C.target[3] && h[4]==C.target[4];
}

/* ---------- threads ---------- */
static uint64_t g_seed_lo, g_seed_hi;
static volatile int g_found = 0;
static uint8_t g_B[8];
static int g_roff;
static uint64_t g_hits_checked = 0;

typedef struct { int tid; int nthreads; } targ_t;

static void *worker(void *p) {
    targ_t *t = (targ_t *)p;
    uint8_t salt[8];
    for (uint64_t s = g_seed_lo + t->tid; s < g_seed_hi; s += t->nthreads) {
        if (g_found) break;
        derive(s, g_roff, g_B, salt);
        g_hits_checked++;
        if (check(salt)) {
            printf("\n*** FOUND: srand=%llu roff=%d B=%02x%02x%02x%02x%02x%02x%02x%02x salt=%02x%02x%02x%02x%02x%02x%02x%02x ***\n",
                   (unsigned long long)s, g_roff,
                   g_B[0],g_B[1],g_B[2],g_B[3],g_B[4],g_B[5],g_B[6],g_B[7],
                   salt[0],salt[1],salt[2],salt[3],salt[4],salt[5],salt[6],salt[7]);
            g_found = 1;
            return NULL;
        }
    }
    return NULL;
}

static void load_inner(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) { perror("inner"); exit(1); }
    fseek(f, 0, SEEK_END); long fs = ftell(f); fseek(f, 0, SEEK_SET);
    uint8_t *buf = malloc(fs);
    if (fread(buf, 1, fs, f) != (size_t)fs) exit(1);
    fclose(f);
    long full = fs / 64 * 64;
    C.rem = (int)(fs - full);
    if (C.rem > 47) { fprintf(stderr, "rem %d too big\n", C.rem); exit(1); }
    uint32_t h[5] = {0x67452301u,0xEFCDAB89u,0x98BADCFEu,0x10325476u,0xC3D2E1F0u};
    for (long i = 0; i < full; i += 64) sha1_block(h, buf + i);
    memcpy(C.base_h, h, sizeof h);
    memset(C.tpl, 0, 64);
    memcpy(C.tpl, buf + full, C.rem);
    C.tpl[C.rem + 8] = 0x80;
    uint64_t bits = (uint64_t)(fs + 8) * 8;
    for (int i = 0; i < 8; i++) C.tpl[56+i] = (uint8_t)(bits >> (56 - i*8));
    free(buf);
    fprintf(stderr, "inner %ld bytes rem %d midstate %08x%08x%08x%08x%08x\n",
            fs, C.rem, h[0],h[1],h[2],h[3],h[4]);
}

int main(int argc, char **argv) {
    if (argc < 3) { fprintf(stderr, "usage: %s <z5ii|z63> <stage 0|1>\n", argv[0]); return 1; }
    int z63 = !strcmp(argv[1], "z63");
    int stage = atoi(argv[2]);

    if (z63) {
        C.T1 = T1_z63; C.KW = KW_z63; C.TT0 = TT0_z63; C.TT1 = TT1_z63; C.TT2 = TT2_z63; C.TT3 = TT3_z63;
        load_inner("inner_z63_real.bin");
        const char *ds = "a7b9d35177d4672a034f492b17f39945dc313cfb";
        for (int i = 0; i < 5; i++) { char t[9]; memcpy(t, ds+i*8, 8); t[8]=0; C.target[i] = strtoul(t,NULL,16); }
    } else {
        C.T1 = T1_z5ii; C.KW = KW_z5ii; C.TT0 = TT0_z5ii; C.TT1 = TT1_z5ii; C.TT2 = TT2_z5ii; C.TT3 = TT3_z5ii;
        load_inner("body_0120.bin");
        const char *ds = "8ff4e69e780b81335c9c0929afebd36838003ad5";
        for (int i = 0; i < 5; i++) { char t[9]; memcpy(t, ds+i*8, 8); t[8]=0; C.target[i] = strtoul(t,NULL,16); }
    }

    /* B candidates: 8 T1 slices + 0000000000000001 + zeros */
    uint8_t Bs[10][8];
    for (int j = 0; j < 8; j++) memcpy(Bs[j], C.T1 + j*8, 8);
    memset(Bs[8], 0, 7); Bs[8][7] = 1;
    memset(Bs[9], 0, 8);

    int nthreads = 4;
    g_seed_lo = 0;
    g_seed_hi = stage == 0 ? 65536 : 0x100000000ULL;

    for (int bi = 0; bi < 10 && !g_found; bi++) {
        memcpy(g_B, Bs[bi], 8);
        for (int roff = 0; roff <= 2 && !g_found; roff++) {
            g_roff = roff;
            struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
            double t0 = ts.tv_sec + ts.tv_nsec/1e9;
            pthread_t th[16]; targ_t ta[16];
            for (int i = 0; i < nthreads; i++) { ta[i] = (targ_t){i, nthreads}; pthread_create(&th[i], NULL, worker, &ta[i]); }
            for (int i = 0; i < nthreads; i++) pthread_join(th[i], NULL);
            clock_gettime(CLOCK_MONOTONIC, &ts);
            double el = ts.tv_sec + ts.tv_nsec/1e9 - t0;
            fprintf(stderr, "B#%d roff=%d: %llu seeds in %.1fs (%.2f M/s) %s\n",
                    bi, roff, (unsigned long long)g_hits_checked, el, g_hits_checked/el/1e6,
                    g_found ? "HIT" : "miss");
            g_hits_checked = 0;
        }
    }
    return g_found ? 0 : 2;
}
