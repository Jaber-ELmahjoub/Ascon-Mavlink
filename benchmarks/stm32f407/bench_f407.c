/*
 * bench_f407.c -- real-hardware cycle counts on an STM32F407VG (Cortex-M4F)
 * running at 168 MHz, measured with the DWT cycle counter.
 *
 * Board : STM32F407G-DISC1 (MB997), 8 MHz HSE crystal, on-board ST-LINK/V2-1.
 * Clock : HSE 8 MHz -> PLL (M=8, N=336, P=2) -> SYSCLK 168 MHz,
 *         flash 5 wait states, ART accelerator on (prefetch + I/D cache).
 * Code runs from flash, data and stack in SRAM, no interrupts enabled.
 *
 * Every operation is timed individually (one DWT read before and after each
 * call); N runs are taken after WARMUP untimed runs, and mean, sample SD, min,
 * median and max are reported in cycles. The fixed cost of reading the
 * counter is measured and subtracted.
 *
 * Results are printed through ARM semihosting (OpenOCD "arm semihosting
 * enable"); printing happens only between measurements, never inside them.
 * Lines starting with "CSV," are collected by run_f407.sh.
 */
#include <stdint.h>
#include <string.h>
#include "mbedtls/gcm.h"
#include "mbedtls/chachapoly.h"
#include "monocypher.h"
#include "monocypher-ed25519.h"

#ifndef BENCH_ASCON_IMPL
#define BENCH_ASCON_IMPL "unknown"
#endif

/* ---- Ascon (official ascon-c, SUPERCOP API) ---------------------------- */
int crypto_aead_encrypt(unsigned char *c, unsigned long long *clen,
                        const unsigned char *m, unsigned long long mlen,
                        const unsigned char *ad, unsigned long long adlen,
                        const unsigned char *nsec, const unsigned char *npub,
                        const unsigned char *k);
int crypto_aead_decrypt(unsigned char *m, unsigned long long *mlen,
                        unsigned char *nsec, const unsigned char *c,
                        unsigned long long clen, const unsigned char *ad,
                        unsigned long long adlen, const unsigned char *npub,
                        const unsigned char *k);
int crypto_hash(unsigned char *out, const unsigned char *in,
                unsigned long long inlen);          /* Ascon-XOF128 */

/* ---- registers --------------------------------------------------------- */
#define REG(a) (*(volatile uint32_t *)(a))
#define RCC_CR       REG(0x40023800)
#define RCC_PLLCFGR  REG(0x40023804)
#define RCC_CFGR     REG(0x40023808)
#define RCC_APB1ENR  REG(0x40023840)
#define PWR_CR       REG(0x40007000)
#define FLASH_ACR    REG(0x40023C00)
#define DEMCR        REG(0xE000EDFC)
#define DWT_CTRL     REG(0xE0001000)
#define DWT_CYCCNT   REG(0xE0001004)

/* ---- semihosting output ------------------------------------------------ */
static void sh_puts(const char *s) {
    register int r0 __asm__("r0") = 0x04;              /* SYS_WRITE0 */
    register const char *r1 __asm__("r1") = s;
    __asm__ volatile ("bkpt #0xAB" : "+r"(r0) : "r"(r1) : "memory");
}
static char line[200];
static int  lp;
static void ls(const char *s) { while (*s && lp < (int)sizeof line - 2) line[lp++] = *s++; }
static void lu(uint32_t v) {
    char d[12]; int n = 0;
    if (!v) d[n++] = '0';
    while (v) { d[n++] = (char)('0' + v % 10u); v /= 10u; }
    while (n) line[lp++] = d[--n];
}
static void lf2(double x) {                       /* fixed, 2 decimals */
    if (x < 0) { ls("-"); x = -x; }
    uint32_t c = (uint32_t)(x * 100.0 + 0.5);
    lu(c / 100u); ls(".");
    if (c % 100u < 10u) ls("0");
    lu(c % 100u);
}
static void lend(void) { line[lp++] = '\n'; line[lp] = 0; sh_puts(line); lp = 0; }

/* ---- clock: 168 MHz from the 8 MHz HSE crystal --------------------------- */
static uint32_t sysclk_hz;
static int      hse_ok;

static void clock_168mhz(void) {
#ifdef QEMU_TEST
    sysclk_hz = 168000000u; return;
#endif
    RCC_CR |= 1u << 16;                                   /* HSEON  */
    for (uint32_t t = 0; t < 2000000u; t++)
        if (RCC_CR & (1u << 17)) { hse_ok = 1; break; }   /* HSERDY */

    RCC_APB1ENR |= 1u << 28;                              /* PWREN  */
    PWR_CR |= 1u << 14;                                   /* VOS: scale 1 */

    /* 5 wait states at 168 MHz / 3.3 V; prefetch, I-cache, D-cache on */
    FLASH_ACR = (1u << 10) | (1u << 9) | (1u << 8) | 5u;
    while ((FLASH_ACR & 7u) != 5u) {}

    /* AHB /1, APB1 /4 (42 MHz), APB2 /2 (84 MHz) */
    RCC_CFGR = (RCC_CFGR & ~0xFCF0u) | (5u << 10) | (4u << 13);

    uint32_t m = hse_ok ? 8u : 16u;                       /* VCO input 1 MHz */
    RCC_PLLCFGR = m | (336u << 6) | (0u << 16)            /* P = 2 */
                | ((hse_ok ? 1u : 0u) << 22) | (7u << 24);/* src, Q = 7 */
    RCC_CR |= 1u << 24;                                   /* PLLON  */
    while (!(RCC_CR & (1u << 25))) {}                     /* PLLRDY */

    RCC_CFGR = (RCC_CFGR & ~3u) | 2u;                     /* SW = PLL */
    while (((RCC_CFGR >> 2) & 3u) != 2u) {}

    /* read back the configuration actually in force */
    uint32_t p = RCC_PLLCFGR;
    uint32_t in = (p & (1u << 22)) ? 8000000u : 16000000u;
    uint32_t pm = p & 0x3Fu, pn = (p >> 6) & 0x1FFu, pp = (((p >> 16) & 3u) + 1u) * 2u;
    sysclk_hz = in / pm * pn / pp;
}

/* ---- DWT cycle counter --------------------------------------------------- */
static void dwt_init(void) {
    DEMCR |= 1u << 24;          /* TRCENA */
    DWT_CYCCNT = 0;
    DWT_CTRL |= 1u;             /* CYCCNTENA */
}
static inline uint32_t cyc(void) {
    uint32_t v;
    __asm__ volatile ("" ::: "memory");
    v = DWT_CYCCNT;
    __asm__ volatile ("" ::: "memory");
    return v;
}

/* ---- statistics ---------------------------------------------------------- */
#define N_AEAD   1000
#define N_HS     1000
#define N_PAIR   100
#define WARMUP   10
static uint32_t smp[N_AEAD > N_HS ? N_AEAD : N_HS];
static uint32_t ovh;                          /* cost of an empty measurement */
static uint32_t failures;

static void sort(uint32_t *a, int n) {
    for (int i = 1; i < n; i++) {
        uint32_t v = a[i]; int j = i - 1;
        while (j >= 0 && a[j] > v) { a[j + 1] = a[j]; j--; }
        a[j + 1] = v;
    }
}

static void report(const char *grp, const char *alg, const char *op,
                   uint32_t payload, int n) {
    double sum = 0, sq = 0;
    for (int i = 0; i < n; i++) sum += smp[i];
    double mean = sum / n;
    for (int i = 0; i < n; i++) { double d = smp[i] - mean; sq += d * d; }
    double var = n > 1 ? sq / (n - 1) : 0, sd = 0;
    if (var > 0) {                            /* Newton square root */
        sd = var;
        for (int k = 0; k < 60; k++) sd = 0.5 * (sd + var / sd);
    }
    sort(smp, n);
    uint32_t med = (n & 1) ? smp[n / 2] : (smp[n / 2 - 1] + smp[n / 2] + 1) / 2;
    ls("CSV,"); ls(grp); ls(","); ls(alg); ls(","); ls(op); ls(",");
    lu(payload); ls(","); lu((uint32_t)n); ls(",");
    lf2(mean); ls(","); lf2(sd); ls(","); lu(smp[0]); ls(","); lu(med); ls(",");
    lu(smp[n - 1]); ls(","); lf2(mean / (sysclk_hz / 1e6)); lend();
}

/* time BODY n times (after WARMUP untimed runs) into smp[] */
#define TIME(n, BODY) do {                                           \
    for (int _w = 0; _w < WARMUP; _w++) { BODY; }                    \
    for (int _i = 0; _i < (n); _i++) {                               \
        uint32_t _a = cyc();                                         \
        BODY;                                                        \
        uint32_t _b = cyc();                                         \
        smp[_i] = (_b - _a) - ovh;                                   \
    }                                                                \
} while (0)

/* ---- buffers ------------------------------------------------------------- */
#define MAV_HDR 10              /* MAVLink v2 header, authenticated as AD */
#define TAGLEN  16
static uint8_t key[32], npub[16], ad[MAV_HDR];
static uint8_t pt[256], ct[256 + TAGLEN], rt[256], tag[TAGLEN];
static mbedtls_gcm_context gcm;
static mbedtls_chachapoly_context cpc;

/* MAVLink v2 payload sizes: HEARTBEAT 9, 12, SYS_STATUS 31 (trunc. 22),
   ATTITUDE 28, 33, GLOBAL_POSITION_INT 28, GPS_RAW_INT 30/52, 64, 128, 255 */
static const uint32_t sizes[] = {9, 12, 22, 28, 33, 52, 64, 128, 255};

static void bench_aead(void) {
    unsigned long long clen = 0, mlen = 0;
    for (unsigned s = 0; s < sizeof sizes / sizeof sizes[0]; s++) {
        uint32_t p = sizes[s];

        /* Ascon-AEAD128: 128-bit nonce, output = ct || tag */
        TIME(N_AEAD, (npub[0]++, crypto_aead_encrypt(ct, &clen, pt, p, ad, MAV_HDR, 0, npub, key)));
        report("aead", "Ascon-AEAD128", "encrypt", p, N_AEAD);
        TIME(N_AEAD, if (crypto_aead_decrypt(rt, &mlen, 0, ct, clen, ad, MAV_HDR, npub, key)) failures++);
        report("aead", "Ascon-AEAD128", "decrypt", p, N_AEAD);

        /* ChaCha20-Poly1305 (RFC 8439): 96-bit nonce */
        TIME(N_AEAD, (npub[0]++, mbedtls_chachapoly_encrypt_and_tag(&cpc, p, npub, ad, MAV_HDR, pt, ct, tag)));
        report("aead", "ChaCha20-Poly1305", "encrypt", p, N_AEAD);
        TIME(N_AEAD, if (mbedtls_chachapoly_auth_decrypt(&cpc, p, npub, ad, MAV_HDR, tag, ct, rt)) failures++);
        report("aead", "ChaCha20-Poly1305", "decrypt", p, N_AEAD);

        /* AES-128-GCM (software, Mbed TLS tables): 96-bit nonce */
        TIME(N_AEAD, (npub[0]++, mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT, p, npub, 12, ad, MAV_HDR, pt, ct, TAGLEN, tag)));
        report("aead", "AES-128-GCM", "encrypt", p, N_AEAD);
        TIME(N_AEAD, if (mbedtls_gcm_auth_decrypt(&gcm, p, npub, 12, ad, MAV_HDR, tag, TAGLEN, ct, rt)) failures++);
        report("aead", "AES-128-GCM", "decrypt", p, N_AEAD);

        if (memcmp(rt, pt, p)) failures++;
    }

    /* one-off key installation */
    TIME(N_AEAD, mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key, 128));
    report("setkey", "AES-128-GCM", "setkey", 0, N_AEAD);
    TIME(N_AEAD, mbedtls_chachapoly_setkey(&cpc, key));
    report("setkey", "ChaCha20-Poly1305", "setkey", 0, N_AEAD);
}

/* ---- handshake, per side (three-message protocol, handshake.c) ---------- */
static uint8_t id_sk[64], id_pk[32], seed[32];
static uint8_t eph_sk[32], eph_pk[32], peer_pk[32], shared[32];
static uint8_t sig[64], tbs[102], kdf_in[128], xof_out[64];

static void bench_handshake(void) {
    memset(eph_sk, 0x22, sizeof eph_sk);
    memset(tbs, 0x55, sizeof tbs);           /* "AMHS-x" || TH = 6 + 96 B */

    /* long-term identity key pair: pairing only, not per mission */
    TIME(N_PAIR, (memset(seed, 0x44, 32), crypto_ed25519_key_pair(id_sk, id_pk, seed)));
    report("handshake", "Ed25519", "identity_keypair(pairing)", 0, N_PAIR);

    crypto_x25519_public_key(peer_pk, (const uint8_t *)"0123456789abcdef0123456789abcdef");

    TIME(N_HS, crypto_x25519_public_key(eph_pk, eph_sk));
    report("handshake", "X25519", "ephemeral_public_key", 0, N_HS);

    TIME(N_HS, crypto_x25519(shared, eph_sk, peer_pk));
    report("handshake", "X25519", "shared_secret", 0, N_HS);

    memcpy(kdf_in, shared, 32); memset(kdf_in + 32, 0x66, 96);   /* ss || TH */
    TIME(N_HS, crypto_hash(xof_out, kdf_in, sizeof kdf_in));
    report("handshake", "Ascon-XOF128", "key_derivation", 128, N_HS);

    TIME(N_HS, crypto_ed25519_sign(sig, id_sk, tbs, sizeof tbs));
    report("handshake", "Ed25519", "sign_transcript", 102, N_HS);

    TIME(N_HS, if (crypto_ed25519_check(sig, id_pk, tbs, sizeof tbs)) failures++);
    report("handshake", "Ed25519", "verify_peer", 102, N_HS);

    /* the whole per-side computation, timed as one block */
    TIME(N_HS, (
        crypto_x25519_public_key(eph_pk, eph_sk),
        crypto_x25519(shared, eph_sk, peer_pk),
        memcpy(kdf_in, shared, 32),
        crypto_hash(xof_out, kdf_in, sizeof kdf_in),
        crypto_ed25519_sign(sig, id_sk, tbs, sizeof tbs),
        failures += (crypto_ed25519_check(sig, id_pk, tbs, sizeof tbs) != 0),
        crypto_wipe(shared, 32)));
    report("handshake", "total", "per_side", 0, N_HS);
}

__attribute__((noinline, naked)) static void nop_block(void) {
    __asm__ volatile (".rept 1000\n\tnop\n\t.endr\n\tbx lr");
}

int main(void) {
    clock_168mhz();
    dwt_init();

    /* overhead of an empty measurement (minimum of 100) */
    ovh = 0xFFFFFFFFu;
    for (int i = 0; i < 100; i++) {
        uint32_t a = cyc(), b = cyc();
        if (b - a < ovh) ovh = b - a;
    }

    memset(key, 0x11, sizeof key);
    memset(ad, 0xFD, sizeof ad);
    memset(pt, 0x5A, sizeof pt);
    mbedtls_gcm_init(&gcm);
    mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key, 128);
    mbedtls_chachapoly_init(&cpc);
    mbedtls_chachapoly_setkey(&cpc, key);

    ls("INFO,board,STM32F407G-DISC1 (STM32F407VG Cortex-M4F)"); lend();
    ls("INFO,sysclk_hz,"); lu(sysclk_hz); lend();
    ls("INFO,clock_source,"); ls(hse_ok ? "HSE 8 MHz crystal + PLL" : "HSI 16 MHz + PLL (HSE failed)"); lend();
    ls("INFO,flash_acr,LATENCY="); lu(FLASH_ACR & 7u); ls(" PRFTEN=1 ICEN=1 DCEN=1"); lend();
    ls("INFO,dwt_read_overhead_cycles,"); lu(ovh); lend();
    ls("INFO,ascon_variant,"); ls(BENCH_ASCON_IMPL); lend();
    ls("INFO,compiler,gcc " __VERSION__ " " BUILD_OPT); lend();
    {   /* sanity check of the counter: 1000 NOPs, warm cache */
        nop_block();
        uint32_t a = cyc(); nop_block(); uint32_t b = cyc();
        ls("INFO,cycles_for_1000_nops,"); lu(b - a - ovh); lend();
    }
    ls("CSV,group,algorithm,operation,payload_bytes,n,mean_cycles,sd_cycles,"
       "min,median,max,mean_us"); lend();

    bench_aead();
    bench_handshake();

    ls("INFO,verification_failures,"); lu(failures); lend();
    ls("##END##"); lend();
    for (;;) __asm__ volatile ("wfi");
}
