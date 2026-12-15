/*
 * suffix_brute_v5.cu — suffix brute-force (correctness-critical fix + v4 opts)
 *
 * ROOT-CAUSE FIX over v3/v4: the rolling-window message schedule OVERWRITES
 * w[0..15] from round 19 on, so from each thread's SECOND candidate the
 * message words were garbage. v3/v4 computed wrong digests for 63/64 of the
 * space. v5 keeps a pristine per-thread copy k_w[16] and restores w[] from it
 * (plus the one varying slot) at the top of every candidate.
 *
 * Carried over from v4:
 *   - one thread = one full spin of the LAST suffix digit (cs candidates),
 *     zero divisions, zero odometer (b7 = s_cs[j])
 *   - FAST path (n1 == 11, i.e. remainder 37..40): rounds 0-10 hoisted per
 *     thread; W[16..18] precomputed and baked into k_w[0..2]
 *   - staged search: hex22 -> alnum62 -> restricted82
 *   - optional -DUSE_IMAD moves the round's add chain to the FP32 pipe
 *
 * All array writes are compile-time-indexed (predicated on uniform n1/r) so
 * w[]/k_w[] stay in registers.
 *
 * Compile: nvcc -arch=native -O3 suffix_brute_v5.cu -o v5
 *      try: nvcc -arch=native -O3 -DUSE_IMAD suffix_brute_v5.cu -o v5i
 * Run:     ./v5 staged body_0120.bin <digest> [start_idx]
 */

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <chrono>
#include <cuda_runtime.h>

#define ROTL(x,n) (((x)<<(n))|((x)>>(32-(n))))
#define MAX_REMAINDER 55

// ============================================================
// Host SHA1
// ============================================================
static void sha1_block_host(uint32_t h[5], const uint8_t blk[64]) {
    uint32_t w[80];
    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)blk[i*4]<<24)|((uint32_t)blk[i*4+1]<<16)|((uint32_t)blk[i*4+2]<<8)|blk[i*4+3];
    for (int i = 16; i < 80; i++)
        w[i] = ROTL(w[i-3]^w[i-8]^w[i-14]^w[i-16], 1);
    uint32_t a=h[0], b=h[1], c=h[2], d=h[3], e=h[4];
    for (int t = 0; t < 80; t++) {
        uint32_t f, k;
        if (t < 20)  { f=(b&c)|((~b)&d); k=0x5A827999u; }
        else if (t<40){ f=b^c^d;         k=0x6ED9EBA1u; }
        else if (t<60){ f=(b&c)|(b&d)|(c&d); k=0x8F1BBCDCu; }
        else          { f=b^c^d;         k=0xCA62C1D6u; }
        uint32_t tmp = ROTL(a,5) + f + e + k + w[t];
        e=d; d=c; c=ROTL(b,30); b=a; a=tmp;
    }
    h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e;
}

static void sha1_full(const uint8_t *data, size_t len, uint32_t out[5]) {
    uint32_t h[5] = {0x67452301u,0xEFCDAB89u,0x98BADCFEu,0x10325476u,0xC3D2E1F0u};
    size_t full = len / 64 * 64;
    for (size_t i = 0; i < full; i += 64) sha1_block_host(h, data + i);
    size_t rem = len - full;
    uint8_t blk[128] = {0};
    memcpy(blk, data + full, rem);
    blk[rem] = 0x80;
    uint64_t bits = (uint64_t)len * 8;
    if (rem >= 56) {
        for (int i = 0; i < 8; i++) blk[64+56+i] = (uint8_t)(bits >> (56-i*8));
        sha1_block_host(h, blk);
        sha1_block_host(h, blk + 64);
    } else {
        for (int i = 0; i < 8; i++) blk[56+i] = (uint8_t)(bits >> (56-i*8));
        sha1_block_host(h, blk);
    }
    out[0]=h[0]; out[1]=h[1]; out[2]=h[2]; out[3]=h[3]; out[4]=h[4];
}

// ============================================================
// GPU
// ============================================================

__constant__ uint32_t c_base_h[5];
__constant__ uint32_t c_tpl_words[16];
__constant__ uint8_t  c_charset[256];

__device__ uint64_t d_found;
__device__ int      d_found_flag;

#ifdef USE_IMAD
__device__ __forceinline__ uint32_t IADD(uint32_t x, uint32_t y) {
    uint32_t r;
    asm("mad.lo.s32 %0, %1, 1, %2;" : "=r"(r) : "r"(x), "r"(y));
    return r;
}
#else
__device__ __forceinline__ uint32_t IADD(uint32_t x, uint32_t y) { return x + y; }
#endif

#define STEP(fx, k, wt) { \
    uint32_t t_ = IADD(IADD(ROTL(a,5), (fx)), IADD(IADD(e,(k)),(wt))); \
    e=d; d=c; c=ROTL(b,30); b=a; a=t_; }
#define G0(t) STEP((b&c)|((~b)&d), 0x5A827999u, w[(t)&15])
#define G1(t) STEP(b^c^d,           0x6ED9EBA1u, w[(t)&15])
#define G2(t) STEP((b&c)|(b&d)|(c&d), 0x8F1BBCDCu, w[(t)&15])
#define G3(t) STEP(b^c^d,           0xCA62C1D6u, w[(t)&15])
#define WUPD(t) w[(t)&15] = ROTL(w[(t-3)&15] ^ w[(t-8)&15] ^ w[(t-14)&15] ^ w[(t-16)&15], 1)
#define WS(g,t) { WUPD(t); g(t); }
#define WS4(g,a,b,c,d) WS(g,a) WS(g,b) WS(g,c) WS(g,d)

template<bool FAST>
__global__ void __launch_bounds__(256) brute_kernel(
    uint64_t start, uint64_t end, int cs, int n1, int r,
    uint32_t t0, uint32_t t1, uint32_t t2, uint32_t t3, uint32_t t4)
{
    __shared__ uint8_t s_cs[256];
    for (int i = threadIdx.x; i < cs; i += blockDim.x) s_cs[i] = c_charset[i];
    __syncthreads();
    if (d_found_flag) return;

    uint64_t my_base = start + ((uint64_t)blockIdx.x * blockDim.x + threadIdx.x) * (unsigned)cs;
    if (my_base >= end) return;
    int n_here = (end - my_base < (uint64_t)cs) ? (int)(end - my_base) : cs;

    uint32_t bh0=c_base_h[0], bh1=c_base_h[1], bh2=c_base_h[2], bh3=c_base_h[3], bh4=c_base_h[4];

    // ---- k_w[16]: pristine template + prefix patch, restored into w each candidate
    uint32_t k_w[16];
    #pragma unroll
    for (int i = 0; i < 16; i++) k_w[i] = c_tpl_words[i];

    // prefix = first 7 suffix bytes (constant for this thread's whole spin)
    uint64_t pfx = my_base / (unsigned)cs;
    int dg[7];
    #pragma unroll
    for (int i = 6; i >= 0; i--) { dg[i] = (int)(pfx % (unsigned)cs); pfx /= (unsigned)cs; }
    uint32_t b0=s_cs[dg[0]], b1=s_cs[dg[1]], b2=s_cs[dg[2]], b3=s_cs[dg[3]];
    uint32_t b4=s_cs[dg[4]], b5=s_cs[dg[5]], b6=s_cs[dg[6]];
    uint32_t A     = (b0<<24)|(b1<<16)|(b2<<8)|b3;
    uint32_t Bbase = (b4<<24)|(b5<<16)|(b6<<8);

    uint32_t shpc = 0, const2 = 0;
    {
        // predicated constant-index writes only — k_w stays in registers
        uint32_t sh  = (uint32_t)(8*r);
        uint32_t khi = (r == 0) ? 0 : (0xFFFFFFFFu << (32-sh));
        #pragma unroll
        for (int i = 0; i < 16; i++) {
            uint32_t v = k_w[i];
            if (r != 0) {
                if (i == n1-2) v = (c_tpl_words[n1-2] & khi) | (A >> sh);
                if (i == n1-1) v = (A << (32-sh)) | (Bbase >> sh);
            } else {
                if (i == n1-1) v = A;
            }
            k_w[i] = v;
        }
        if (r != 0) {
            shpc  = 32 - sh;
            const2 = c_tpl_words[n1] & (0xFFFFFFFFu >> sh);
        }
    }

    uint32_t w[16];
    uint32_t sv0=0, sv1=0, sv2=0, sv3=0, sv4=0;
    if (FAST) {
        // rounds 0-10 once per thread (w gets trashed here — restored per candidate below)
        #pragma unroll
        for (int i = 0; i < 16; i++) w[i] = k_w[i];
        uint32_t a=bh0, b=bh1, c=bh2, d=bh3, e=bh4;
        G0(0)  G0(1)  G0(2)  G0(3)  G0(4)  G0(5)
        G0(6)  G0(7)  G0(8)  G0(9)  G0(10)
        sv0=a; sv1=b; sv2=c; sv3=d; sv4=e;
        // bake W[16..18] (independent of slot n1) into k_w[0..2]
        uint32_t x0 = ROTL(k_w[13]^k_w[8]^k_w[2]^k_w[0], 1);
        uint32_t x1 = ROTL(k_w[14]^k_w[9]^k_w[3]^k_w[1], 1);
        uint32_t x2 = ROTL(k_w[15]^k_w[10]^k_w[4]^k_w[2], 1);
        k_w[0]=x0; k_w[1]=x1; k_w[2]=x2;
    }

    for (int j = 0; j < n_here; j++) {
        uint32_t b7 = s_cs[j];
        uint32_t lastpatch = (r == 0) ? (Bbase | b7)
                                         : (((Bbase | b7) << shpc) | const2);

        // THE FIX: full restore from pristine k_w every candidate
        // (rolling-window WUPDs destroyed w[] during the previous candidate)
        #pragma unroll
        for (int i = 0; i < 16; i++) {
            uint32_t v = k_w[i];
            if (i == n1) v = lastpatch;
            w[i] = v;
        }

        uint32_t a, b, c, d, e;
        if (FAST) {
            a=sv0; b=sv1; c=sv2; d=sv3; e=sv4;
            G0(11) G0(12) G0(13) G0(14) G0(15)
            G0(16) G0(17) G0(18)              // W[16..18] baked in slots 0..2
            WS(G0,19)
            WS4(G1,20,21,22,23) WS4(G1,24,25,26,27) WS4(G1,28,29,30,31) WS4(G1,32,33,34,35)
            WS4(G1,36,37,38,39)
            WS4(G2,40,41,42,43) WS4(G2,44,45,46,47) WS4(G2,48,49,50,51) WS4(G2,52,53,54,55)
            WS4(G2,56,57,58,59)
            WS4(G3,60,61,62,63) WS4(G3,64,65,66,67) WS4(G3,68,69,70,71) WS4(G3,72,73,74,75)
            WS4(G3,76,77,78,79)
        } else {
            a=bh0; b=bh1; c=bh2; d=bh3; e=bh4;
            G0(0)  G0(1)  G0(2)  G0(3)  G0(4)  G0(5)  G0(6)  G0(7)
            G0(8)  G0(9)  G0(10) G0(11) G0(12) G0(13) G0(14) G0(15)
            WS4(G0,16,17,18,19)
            WS4(G1,20,21,22,23) WS4(G1,24,25,26,27) WS4(G1,28,29,30,31) WS4(G1,32,33,34,35)
            WS4(G1,36,37,38,39)
            WS4(G2,40,41,42,43) WS4(G2,44,45,46,47) WS4(G2,48,49,50,51) WS4(G2,52,53,54,55)
            WS4(G2,56,57,58,59)
            WS4(G3,60,61,62,63) WS4(G3,64,65,66,67) WS4(G3,68,69,70,71) WS4(G3,72,73,74,75)
            WS4(G3,76,77,78,79)
        }

        if (bh0+a == t0 && bh1+b == t1 && bh2+c == t2 && bh3+d == t3 && bh4+e == t4) {
            d_found = ((uint64_t)A << 32) | Bbase | b7;
            atomicExch(&d_found_flag, 1);
            return;
        }
    }
}

// ============================================================
// Host
// ============================================================

static int g_sm_count = 1;
static uint8_t *g_body; static size_t g_fsize, g_full_len, g_rem_len;
static uint32_t g_base_h[5], g_tpl_words[16];
static int g_n1, g_r, g_fast;
static uint64_t g_suffix; static int g_have_suffix;

static int run_stage(const char *name, const uint8_t *charset, int cs,
                     const uint32_t target[5], uint64_t start_off) {
    uint64_t space = 1;
    for (int i = 0; i < 8; i++) space *= (uint64_t)cs;
    uint64_t processed = start_off / (uint64_t)cs * (uint64_t)cs;
    printf("\n=== stage %s (cs=%d, space=%.3e, from %llu) ===\n",
           name, cs, (double)space, (unsigned long long)processed);

    cudaMemcpyToSymbol(c_charset, charset, cs);

    // self-test: "12345678" — match lands mid-spin (j=pos('8')), which
    // exercises the per-candidate restore (this is what caught the v3/v4 bug)
    {
        uint64_t idx = 0; int ok = 1;
        for (int i = 0; i < 8; i++) {
            const void *p = memchr(charset, "12345678"[i], cs);
            if (!p) { ok = 0; break; }
            idx = idx * (uint64_t)cs + (uint64_t)((const uint8_t*)p - charset);
        }
        if (!ok) { printf("Selftest: charset lacks digits, skip\n"); }
        else {
            uint8_t *td = (uint8_t*)malloc(g_fsize + 8);
            memcpy(td, g_body, g_fsize); memcpy(td + g_fsize, "12345678", 8);
            uint32_t th[5]; sha1_full(td, g_fsize + 8, th); free(td);
            int zero = 0; uint64_t tstart = idx - idx % (uint64_t)cs;
            cudaMemcpyToSymbol(d_found_flag, &zero, 4);
            if (g_fast) brute_kernel<true><<<1,1>>>(tstart, idx+1, cs, g_n1, g_r,
                                                   th[0],th[1],th[2],th[3],th[4]);
            else        brute_kernel<false><<<1,1>>>(tstart, idx+1, cs, g_n1, g_r,
                                                   th[0],th[1],th[2],th[3],th[4]);
            if (cudaDeviceSynchronize() != cudaSuccess) {
                fprintf(stderr, "Selftest kernel error: %s\n", cudaGetErrorString(cudaGetLastError()));
                return 1;
            }
            int flag; uint64_t found;
            cudaMemcpyFromSymbol(&flag, d_found_flag, 4);
            cudaMemcpyFromSymbol(&found, d_found, 8);
            if (!(flag && found == 0x3132333435363738ull)) {
                fprintf(stderr, "Selftest FAIL (%s path) flag=%d found=%016llx\n",
                        g_fast?"FAST":"general", flag, (unsigned long long)found);
                return 1;
            }
            printf("Selftest: PASS (%s path, multi-candidate spin)\n", g_fast?"FAST":"general");
        }
        int zero = 0; cudaMemcpyToSymbol(d_found_flag, &zero, 4);
    }

    int threads = 256, blocks_per_sm = 8;
    int blocks_per_wave = g_sm_count * blocks_per_sm;
    uint64_t per_wave = (uint64_t)blocks_per_wave * threads * cs;

    auto t0 = std::chrono::steady_clock::now();
    int wave = 0;
    while (processed < space) {
        uint64_t chunk_end = (processed + per_wave < space) ? processed + per_wave : space;
        uint64_t need_threads = (chunk_end - processed + cs - 1) / cs;
        int grid = (int)((need_threads + threads - 1) / threads);
        if (grid < 1) grid = 1;
        if (grid > blocks_per_wave) grid = blocks_per_wave;

        if (g_fast) brute_kernel<true><<<grid, threads>>>(processed, chunk_end, cs, g_n1, g_r,
                                                          target[0],target[1],target[2],target[3],target[4]);
        else        brute_kernel<false><<<grid, threads>>>(processed, chunk_end, cs, g_n1, g_r,
                                                          target[0],target[1],target[2],target[3],target[4]);
        cudaError_t err = cudaGetLastError();
        if (err != cudaSuccess) { fprintf(stderr, "Kernel: %s\n", cudaGetErrorString(err)); return 1; }
        cudaDeviceSynchronize();

        int flag; uint64_t cand;
        cudaMemcpyFromSymbol(&flag, d_found_flag, 4);
        if (flag) {
            cudaMemcpyFromSymbol(&cand, d_found, 8);
            g_suffix = cand; g_have_suffix = 1;
            double el = std::chrono::duration<double>(
                std::chrono::steady_clock::now() - t0).count();
            printf("*** stage %s: FOUND at %.1fs (%.1f GH/s in stage)\n",
                   name, el, processed/el/1e9);
            return 0;
        }
        processed = chunk_end; wave++;
        if (wave % 10 == 0 || processed >= space) {
            double el = std::chrono::duration<double>(
                std::chrono::steady_clock::now() - t0).count();
            double rate = processed / (el > 0 ? el : 1e-9);
            double eta  = (space - processed) / (rate > 0 ? rate : 1);
            printf("[%5.2f%%] %.1f GH/s | ETA %dh%02dm | resume %llu\n",
                   100.0*processed/space, rate/1e9, (int)(eta/3600), ((int)(eta/60))%60,
                   (unsigned long long)processed);
            fflush(stdout);
        }
    }
    printf("stage %s: exhausted (%.3e)\n", name, (double)space);
    return 2;
}

int main(int argc, char *argv[]) {
    if (argc < 4) {
        fprintf(stderr, "Usage: %s <staged|restricted|printable|hex7f|alnum|hex22|custom=CHARS> <body.bin> <digest> [start]\n", argv[0]);
        return 1;
    }
    const char *mode = argv[1];

    FILE *f = fopen(argv[2], "rb");
    if (!f) { perror("open"); return 1; }
    fseek(f, 0, SEEK_END); g_fsize = ftell(f); fseek(f, 0, SEEK_SET);
    g_body = (uint8_t*)malloc(g_fsize);
    if (fread(g_body, 1, g_fsize, f) != g_fsize) { fprintf(stderr, "read error\n"); return 1; }
    fclose(f);

    char ds[64] = {0}; strncpy(ds, argv[3], 63);
    int dl = strlen(ds);
    while (dl > 0 && (ds[dl-1]=='\n'||ds[dl-1]=='\r'||ds[dl-1]==' ')) ds[--dl]=0;
    if (dl != 40) { fprintf(stderr, "digest 40 hex chars\n"); return 1; }
    uint32_t target[5];
    for (int i = 0; i < 5; i++) {
        char t[9]; strncpy(t, ds+i*8, 8); t[8]=0;
        target[i] = (uint32_t)strtoul(t, NULL, 16);
    }

    g_full_len = g_fsize / 64 * 64;
    g_rem_len  = g_fsize - g_full_len;
    if (g_rem_len > MAX_REMAINDER || g_rem_len + 9 > 56) {
        fprintf(stderr, "remainder %zu unsupported\n", g_rem_len); return 1;
    }
    printf("Hashing %zu full blocks...\n", g_full_len/64);
    uint32_t h[5] = {0x67452301u,0xEFCDAB89u,0x98BADCFEu,0x10325476u,0xC3D2E1F0u};
    for (size_t i = 0; i < g_full_len; i += 64) sha1_block_host(h, g_body + i);
    memcpy(g_base_h, h, 20);
    printf("SHA1 state: %08x %08x %08x %08x %08x (rem=%zu)\n",
           h[0],h[1],h[2],h[3],h[4], g_rem_len);

    uint8_t tpl[64]; memset(tpl, 0, 64);
    memcpy(tpl, g_body + g_full_len, g_rem_len);
    tpl[g_rem_len + 8] = 0x80;
    uint64_t bits = (uint64_t)(g_fsize + 8) * 8;
    for (int i = 0; i < 8; i++) tpl[56+i] = (uint8_t)(bits >> (56-i*8));
    for (int i = 0; i < 16; i++)
        g_tpl_words[i] = ((uint32_t)tpl[i*4]<<24)|((uint32_t)tpl[i*4+1]<<16)|((uint32_t)tpl[i*4+2]<<8)|tpl[i*4+3];

    g_n1 = (int)((g_rem_len + 7) >> 2);
    g_r  = (int)(g_rem_len & 3);
    g_fast = (g_n1 == 11);
    printf("last-byte word n1=%d r=%d path=%s\n", g_n1, g_r, g_fast?"FAST":"general");

    cudaError_t err = cudaSetDevice(0);
    if (err != cudaSuccess) { fprintf(stderr, "No GPU\n"); return 1; }
    cudaDeviceProp prop; cudaGetDeviceProperties(&prop, 0);
    g_sm_count = prop.multiProcessorCount;
    printf("GPU: %s (%d SMs)\n", prop.name, g_sm_count);

    cudaMemcpyToSymbol(c_base_h,    g_base_h,    20);
    cudaMemcpyToSymbol(c_tpl_words, g_tpl_words, 64);

    uint64_t start_off = (argc > 4) ? strtoull(argv[4], NULL, 0) : 0;

    static const char *S_RESTRICTED = "!#%&()*+-.0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz|~";
    static const char *S_ALNUM      = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    static const char *S_HEX22      = "0123456789abcdefABCDEF";
    uint8_t cs_buf[256]; int cs_len;
    int rc = 2;

    if (!strcmp(mode, "staged")) {
        rc = run_stage("hex22", (const uint8_t*)S_HEX22, 22, target, 0);
        if (rc == 2) rc = run_stage("alnum62", (const uint8_t*)S_ALNUM, 62, target, 0);
        if (rc == 2) rc = run_stage("restricted82", (const uint8_t*)S_RESTRICTED, 82, target, start_off);
    } else if (!strncmp(mode, "custom=", 7)) {
        cs_len = strlen(mode + 7);
        if (cs_len < 2 || cs_len > 128) { fprintf(stderr, "charset 2..128\n"); return 1; }
        memcpy(cs_buf, mode + 7, cs_len);
        rc = run_stage(mode, cs_buf, cs_len, target, start_off);
    } else {
        const char *s = NULL;
        if      (!strcmp(mode,"restricted")) s = S_RESTRICTED;
        else if (!strcmp(mode,"alnum"))      s = S_ALNUM;
        else if (!strcmp(mode,"hex22"))      s = S_HEX22;
        else if (!strcmp(mode,"printable"))  { for (int i=0x20;i<=0x7E;i++) cs_buf[i-0x20]=i; cs_len=95; }
        else if (!strcmp(mode,"hex7f"))      { for (int i=0;i<=0x7F;i++)    cs_buf[i]=i;      cs_len=128; }
        else { fprintf(stderr, "mode?\n"); return 1; }
        if (s) { cs_len = strlen(s); memcpy(cs_buf, s, cs_len); }
        rc = run_stage(mode, cs_buf, cs_len, target, start_off);
    }

    if (g_have_suffix) {
        uint8_t sfx[8];
        for (int i = 0; i < 8; i++) sfx[i] = (uint8_t)(g_suffix >> (56-i*8));
        uint8_t *vd = (uint8_t*)malloc(g_fsize + 8);
        memcpy(vd, g_body, g_fsize); memcpy(vd + g_fsize, sfx, 8);
        uint32_t vh[5]; sha1_full(vd, g_fsize + 8, vh); free(vd);
        int match = vh[0]==target[0]&&vh[1]==target[1]&&vh[2]==target[2]&&vh[3]==target[3]&&vh[4]==target[4];
        printf("\n*** FOUND SUFFIX ***\nHex: %02x%02x%02x%02x%02x%02x%02x%02x\n",
               sfx[0],sfx[1],sfx[2],sfx[3],sfx[4],sfx[5],sfx[6],sfx[7]);
        printf("ASCII: ");
        for (int i = 0; i < 8; i++) printf("%c", (sfx[i]>=0x20&&sfx[i]<0x7f)?sfx[i]:'.');
        printf("\nHost verify: %s\n", match?"MATCH":"MISMATCH");
        free(g_body);
        return match ? 0 : 1;
    }
    printf("\nNo match across requested stages.\n");
    free(g_body);
    return rc == 1 ? 1 : 2;
}
