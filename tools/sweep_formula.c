/* sweep_formula.c — test simple salt-derivation formula variants against a digest.
 *
 * Ran-ying's description: "two 256B tables + 8-byte seed, incrementing-step XOR".
 * For each formula F and each 8-byte window W of the eg image:
 *     salt = F(W, T1, T2);  hit if SHA1(inner || salt) == digest
 *
 * Build: gcc -O3 -pthread -o sweep_formula sweep_formula.c const_z63.h const_z5ii.h
 * Run:   ./sweep_formula <z63|z5ii> <eg.bi>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <pthread.h>

#include "const_z5ii.h"
#include "const_z63.h"

#define ROTL(x,n) (((x)<<(n))|((x)>>(32-(n))))
#define NFORM 14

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

static const unsigned char *T1g, *T2g;
static uint32_t g_base[5];
static uint8_t  g_tpl[64];
static int      g_rem;
static uint32_t g_target[5];
static uint8_t *g_eg;
static long     g_eglen;
static volatile int g_found = 0;

static void formula(int f, const uint8_t s[8], uint8_t out[8]) {
    switch (f) {
    case 0: for (int i=0;i<8;i++) out[i] = s[i] ^ T1g[i] ^ T2g[i]; break;
    case 1: for (int i=0;i<8;i++) out[i] = s[i] ^ T1g[i+8] ^ T2g[i]; break;
    case 2: for (int i=0;i<8;i++) out[i] = T1g[s[i]] ^ T2g[i]; break;
    case 3: for (int i=0;i<8;i++) out[i] = T1g[s[i]] ^ T2g[s[(i+1)&7]]; break;
    case 4: for (int i=0;i<8;i++) out[i] = s[i] ^ T1g[(i*7)&255] ^ T2g[(i*3)&255]; break;
    case 5: for (int i=0;i<8;i++) out[i] = s[i] ^ T1g[(i*3)&255] ^ T2g[(i*7)&255]; break;
    case 6: for (int i=0;i<8;i++) out[i] = T1g[s[i]] ^ T2g[T1g[s[(i+1)&7]]]; break;
    case 7: for (int i=0;i<8;i++) out[i] = s[i] ^ T1g[i] ^ T2g[(i+8)&255]; break;
    case 8: for (int i=0;i<8;i++) out[i] = s[i] ^ T1g[(s[0]+i)&255] ^ T2g[i]; break;
    case 9: for (int i=0;i<8;i++) out[i] = s[i] ^ T1g[(i+1)&255] ^ T2g[(i+s[7])&255]; break;
    case 10: for (int i=0;i<8;i++) out[i] = T2g[s[i]] ^ T1g[i]; break;
    case 11: for (int i=0;i<8;i++) out[i] = s[i] ^ T1g[(i*16)&255] ^ T2g[(i*16+8)&255]; break;
    case 12: for (int i=0;i<8;i++) out[i] = s[i] ^ T1g[(i*13)&255] ^ T2g[(i*29)&255]; break;
    case 13: for (int i=0;i<8;i++) out[i] = s[i] ^ T1g[(i*11)&255] ^ T2g[(i*23)&255]; break;
    }
}

static int check(const uint8_t salt[8]) {
    uint8_t blk[64];
    memcpy(blk, g_tpl, 64);
    memcpy(blk + g_rem, salt, 8);
    uint32_t h[5];
    memcpy(h, g_base, sizeof h);
    sha1_block(h, blk);
    return h[0]==g_target[0] && h[1]==g_target[1] && h[2]==g_target[2] &&
           h[3]==g_target[3] && h[4]==g_target[4];
}

static int g_f;
static void *worker(void *p) {
    long tid = (long)p;
    uint8_t salt[8];
    long n = g_eglen - 7;
    for (long i = tid; i < n; i += 4) {
        formula(g_f, g_eg + i, salt);
        if (check(salt)) {
            printf("\n*** FOUND formula=%d seed@0x%lx: %02x%02x%02x%02x%02x%02x%02x%02x salt=%02x%02x%02x%02x%02x%02x%02x%02x ***\n",
                   g_f, i,
                   g_eg[i],g_eg[i+1],g_eg[i+2],g_eg[i+3],g_eg[i+4],g_eg[i+5],g_eg[i+6],g_eg[i+7],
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
    g_rem = (int)(fs - full);
    uint32_t h[5] = {0x67452301u,0xEFCDAB89u,0x98BADCFEu,0x10325476u,0xC3D2E1F0u};
    for (long i = 0; i < full; i += 64) sha1_block(h, buf + i);
    memcpy(g_base, h, sizeof h);
    memset(g_tpl, 0, 64);
    memcpy(g_tpl, buf + full, g_rem);
    g_tpl[g_rem + 8] = 0x80;
    uint64_t bits = (uint64_t)(fs + 8) * 8;
    for (int i = 0; i < 8; i++) g_tpl[56+i] = (uint8_t)(bits >> (56 - i*8));
    free(buf);
}

int main(int argc, char **argv) {
    if (argc < 4) { fprintf(stderr, "usage: %s <z63|z5ii> <eg.bi> <inner.bin>\n", argv[0]); return 1; }
    int z63 = !strcmp(argv[1], "z63");
    if (z63) { T1g = T1_z63; T2g = T1_z63 + 256; }
    else     { T1g = T1_z5ii; T2g = T1_z5ii + 256; }

    load_inner(argv[3]);
    const char *ds = z63 ? "a7b9d35177d4672a034f492b17f39945dc313cfb"
                         : "8ff4e69e780b81335c9c0929afebd36838003ad5";
    for (int i = 0; i < 5; i++) { char t[9]; memcpy(t, ds+i*8, 8); t[8]=0; g_target[i] = strtoul(t,NULL,16); }

    FILE *f = fopen(argv[2], "rb");
    if (!f) { perror("eg"); return 1; }
    fseek(f, 0, SEEK_END); g_eglen = ftell(f); fseek(f, 0, SEEK_SET);
    g_eg = malloc(g_eglen);
    if (fread(g_eg, 1, g_eglen, f) != (size_t)g_eglen) return 1;
    fclose(f);

    for (g_f = 0; g_f < NFORM && !g_found; g_f++) {
        pthread_t th[4];
        for (long i = 0; i < 4; i++) pthread_create(&th[i], NULL, worker, (void*)i);
        for (int i = 0; i < 4; i++) pthread_join(th[i], NULL);
        fprintf(stderr, "formula %d: %s\n", g_f, g_found ? "HIT" : "miss");
    }
    return g_found ? 0 : 2;
}
