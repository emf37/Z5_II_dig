/* scan_tool.c — midstate-accelerated 8-byte suffix scan over arbitrary files.
 *
 * For every byte offset i in each dump file, tests:
 *     SHA1(inner || dump[i:i+8]) == digest
 * The inner body is absorbed once (midstate), each window costs one final
 * block. Single final block required: inner_len % 64 <= 47.
 *
 * Build: gcc -O3 -o scan_tool scan_tool.c
 * Run:   ./scan_tool <inner.bin> <digest_40hex> <dump1> [dump2 ...]
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define ROTL(x,n) (((x)<<(n))|((x)>>(32-(n))))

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

static uint32_t g_h[5];       /* midstate after inner's full blocks */
static uint32_t g_target[5];
static uint8_t  g_tpl[64];    /* final-block template */
static int      g_n1;         /* word index holding the last suffix byte */
static int      g_r;          /* alignment of suffix start */

/* patch suffix bytes into the template, run one block, compare */
static int check_window(const uint8_t sfx[8]) {
    uint8_t blk[64];
    memcpy(blk, g_tpl, 64);
    int p = 0 + 0;                  /* suffix starts at byte g_r */
    for (int i = 0; i < 8; i++) blk[g_r + i] = sfx[i];
    (void)p; (void)g_n1;
    uint32_t h[5];
    memcpy(h, g_h, sizeof h);
    sha1_block(h, blk);
    return h[0]==g_target[0] && h[1]==g_target[1] && h[2]==g_target[2] &&
           h[3]==g_target[3] && h[4]==g_target[4];
}

int main(int argc, char **argv) {
    if (argc < 4) { fprintf(stderr, "usage: %s inner.bin digest40 dump...\n", argv[0]); return 1; }

    FILE *f = fopen(argv[1], "rb");
    if (!f) { perror("inner"); return 1; }
    fseek(f, 0, SEEK_END); long fs = ftell(f); fseek(f, 0, SEEK_SET);
    uint8_t *inner = malloc(fs);
    if (fread(inner, 1, fs, f) != (size_t)fs) { fprintf(stderr, "read inner\n"); return 1; }
    fclose(f);

    long full = fs / 64 * 64;
    int rem = (int)(fs - full);
    if (rem > 47) { fprintf(stderr, "inner rem %d > 47 (two-block padding not supported)\n", rem); return 1; }

    uint32_t h[5] = {0x67452301u,0xEFCDAB89u,0x98BADCFEu,0x10325476u,0xC3D2E1F0u};
    for (long i = 0; i < full; i += 64) sha1_block(h, inner + i);
    memcpy(g_h, h, sizeof h);

    const char *ds = argv[2];
    if (strlen(ds) != 40) { fprintf(stderr, "digest must be 40 hex\n"); return 1; }
    for (int i = 0; i < 5; i++) {
        char t[9]; memcpy(t, ds + i*8, 8); t[8] = 0;
        g_target[i] = (uint32_t)strtoul(t, NULL, 16);
    }

    memset(g_tpl, 0, 64);
    memcpy(g_tpl, inner + full, rem);
    g_tpl[rem + 8] = 0x80;
    uint64_t bits = (uint64_t)(fs + 8) * 8;
    for (int i = 0; i < 8; i++) g_tpl[56+i] = (uint8_t)(bits >> (56 - i*8));
    g_r = rem;
    g_n1 = (rem + 7) >> 2;

    fprintf(stderr, "inner %ld bytes (rem %d), midstate %08x%08x%08x%08x%08x, target %s\n",
            fs, rem, h[0],h[1],h[2],h[3],h[4], ds);

    /* self-test: SHA1(inner || "12345678") via the split path vs direct */
    {
        uint8_t *t2 = malloc(fs + 8);
        memcpy(t2, inner, fs); memcpy(t2 + fs, "12345678", 8);
        uint32_t hh[5] = {0x67452301u,0xEFCDAB89u,0x98BADCFEu,0x10325476u,0xC3D2E1F0u};
        long fl = (fs+8) / 64 * 64; int rr = (int)((fs+8) - fl);
        uint8_t b2[128] = {0};
        for (long i = 0; i < fl; i += 64) sha1_block(hh, t2 + i);
        memcpy(b2, t2 + fl, rr); b2[rr] = 0x80;
        uint64_t bb = (uint64_t)(fs+8) * 8;
        if (rr >= 56) { for (int i=0;i<8;i++) b2[64+56+i]=(uint8_t)(bb>>(56-i*8));
                        sha1_block(hh,b2); sha1_block(hh,b2+64); }
        else { for (int i=0;i<8;i++) b2[56+i]=(uint8_t)(bb>>(56-i*8)); sha1_block(hh,b2); }
        uint8_t *sfx = (uint8_t*)"12345678";
        uint8_t blk[64]; memcpy(blk, g_tpl, 64);
        for (int i = 0; i < 8; i++) blk[g_r+i] = sfx[i];
        uint32_t h3[5]; memcpy(h3, g_h, sizeof h3); sha1_block(h3, blk);
        int ok = h3[0]==hh[0]&&h3[1]==hh[1]&&h3[2]==hh[2]&&h3[3]==hh[3]&&h3[4]==hh[4];
        fprintf(stderr, "selftest: %s\n", ok ? "PASS" : "FAIL");
        if (!ok) { free(t2); return 1; }
        free(t2);
    }

    for (int a = 3; a < argc; a++) {
        FILE *g = fopen(argv[a], "rb");
        if (!g) { perror(argv[a]); continue; }
        fseek(g, 0, SEEK_END); long gs = ftell(g); fseek(g, 0, SEEK_SET);
        uint8_t *dump = malloc(gs);
        if (fread(dump, 1, gs, g) != (size_t)gs) { fprintf(stderr, "read dump\n"); return 1; }
        fclose(g);
        fprintf(stderr, "scanning %s (%ld bytes)\n", argv[a], gs);
        for (long i = 0; i + 8 <= gs; i++) {
            if (check_window(dump + i)) {
                printf("*** FOUND %02x%02x%02x%02x%02x%02x%02x%02x at %s+0x%lx ***\n",
                       dump[i],dump[i+1],dump[i+2],dump[i+3],dump[i+4],dump[i+5],dump[i+6],dump[i+7],
                       argv[a], i);
                fflush(stdout);
                return 0;
            }
            if ((i & 0xFFFFFF) == 0) { fprintf(stderr, "  ..0x%lx\n", i); }
        }
        fprintf(stderr, "done, no hit in %s\n", argv[a]);
        free(dump);
    }
    printf("no match\n");
    return 2;
}
