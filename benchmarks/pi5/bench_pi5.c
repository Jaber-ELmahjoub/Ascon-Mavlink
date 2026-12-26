/*
 * bench_pi5.c -- AEAD and handshake cost on a companion-computer-class CPU
 * (Raspberry Pi 5, Cortex-A76, ARMv8.2-A with AES/PMULL instructions).
 *
 * Answers: how does Ascon-AEAD128 (software, no ISA support) compare with
 * AES-128-GCM when the CPU HAS hardware AES?  Implementations measured:
 *
 *   Ascon-AEAD128       ascon-c opt64 (the build used by ascon-proxy)
 *   AES-128-GCM         OpenSSL libcrypto  -> ARMv8 AES + PMULL instructions
 *   ChaCha20-Poly1305   OpenSSL libcrypto  -> NEON assembly
 *   AES-128-GCM         Mbed TLS 3.6.2, portable C (same build as the STM32)
 *   ChaCha20-Poly1305   Mbed TLS 3.6.2, portable C (same build as the STM32)
 *
 * Run once normally and once with OPENSSL_armcap=0 (run_pi5.sh does both) to
 * see OpenSSL without its ARMv8 crypto/NEON code paths.
 *
 * Method: MAVLink v2 geometry (10-byte header as associated data), payload
 * sizes 9..255 B; encrypt and decrypt measured separately; process pinned to
 * one core; each point = R batches of B calls timed with CLOCK_MONOTONIC_RAW;
 * reported per call: mean, SD, median and min over the R batches (ns), and
 * mean in cycles at the core frequency read from cpufreq.
 * Output: CSV on stdout (lines start with "CSV,"), INFO lines on stdout.
 */
#define _GNU_SOURCE
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <math.h>
#include <time.h>
#include <sys/auxv.h>
#include <openssl/evp.h>
#include <openssl/opensslv.h>
#include "mbedtls/gcm.h"
#include "mbedtls/chachapoly.h"
#include "monocypher.h"
#include "monocypher-ed25519.h"
#if defined(__aarch64__)
#include <asm/hwcap.h>
#endif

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
int crypto_hash(unsigned char *out, const unsigned char *in, unsigned long long inlen);

#define MAV_HDR 10
#define TAG 16
#ifndef BATCH
#define BATCH 2000
#endif
#ifndef REPS
#define REPS 101
#endif

static double ghz = 0;
static long failures = 0;
static const char *label = "default";

static double now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC_RAW, &t);
    return t.tv_sec * 1e9 + t.tv_nsec;
}
static double read_freq_ghz(int cpu) {
    char p[128]; long khz = 0;
    snprintf(p, sizeof p, "/sys/devices/system/cpu/cpu%d/cpufreq/scaling_cur_freq", cpu);
    FILE *f = fopen(p, "r");
    if (f) { if (fscanf(f, "%ld", &khz) != 1) khz = 0; fclose(f); }
    return khz / 1e6;
}
static int cmpd(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}
static void report(const char *grp, const char *alg, const char *impl, const char *op,
                   int p, double *v, int n) {
    double s = 0, q = 0;
    for (int i = 0; i < n; i++) s += v[i];
    double m = s / n;
    for (int i = 0; i < n; i++) q += (v[i] - m) * (v[i] - m);
    double sd = n > 1 ? sqrt(q / (n - 1)) : 0;
    qsort(v, n, sizeof *v, cmpd);
    printf("CSV,%s,%s,%s,%s,%s,%d,%d,%d,%.2f,%.2f,%.2f,%.2f,%.0f\n", label, grp, alg, impl, op,
           p, n, BATCH, m, sd, v[n / 2], v[0], m * ghz);
    fflush(stdout);
}

/* time BODY: R batches of B calls, per-call ns into v[] */
#define TIMEIT(B, R, BODY) do {                                   \
    for (int _w = 0; _w < B; _w++) { BODY; }                      \
    for (int _r = 0; _r < (R); _r++) {                            \
        double _t0 = now_ns();                                    \
        for (int _i = 0; _i < (B); _i++) { BODY; }                \
        v[_r] = (now_ns() - _t0) / (B);                           \
    }                                                             \
} while (0)

static uint8_t key[32], nonce[16], ad[MAV_HDR], pt[256], ct[256 + TAG], rt[256], tag[TAG];
static double v[REPS > 51 ? REPS : 51];

/* ---- OpenSSL helpers (one context per direction, key set once) ---- */
static EVP_CIPHER_CTX *ectx, *dctx;
static const EVP_CIPHER *ossl_cipher;
static void ossl_setup(const EVP_CIPHER *c) {
    ossl_cipher = c;
    ectx = EVP_CIPHER_CTX_new(); dctx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ectx, c, NULL, NULL, NULL);
    EVP_CIPHER_CTX_ctrl(ectx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL);
    EVP_EncryptInit_ex(ectx, NULL, NULL, key, NULL);
    EVP_DecryptInit_ex(dctx, c, NULL, NULL, NULL);
    EVP_CIPHER_CTX_ctrl(dctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL);
    EVP_DecryptInit_ex(dctx, NULL, NULL, key, NULL);
}
static void ossl_enc(int p) {
    int l;
    EVP_EncryptInit_ex(ectx, NULL, NULL, NULL, nonce);
    EVP_EncryptUpdate(ectx, NULL, &l, ad, MAV_HDR);
    EVP_EncryptUpdate(ectx, ct, &l, pt, p);
    EVP_EncryptFinal_ex(ectx, ct + l, &l);
    EVP_CIPHER_CTX_ctrl(ectx, EVP_CTRL_AEAD_GET_TAG, TAG, tag);
}
static void ossl_dec(int p) {
    int l;
    EVP_DecryptInit_ex(dctx, NULL, NULL, NULL, nonce);
    EVP_DecryptUpdate(dctx, NULL, &l, ad, MAV_HDR);
    EVP_DecryptUpdate(dctx, rt, &l, ct, p);
    EVP_CIPHER_CTX_ctrl(dctx, EVP_CTRL_AEAD_SET_TAG, TAG, tag);
    if (EVP_DecryptFinal_ex(dctx, rt + l, &l) != 1) failures++;
}

static const int sizes[] = {9, 12, 22, 28, 33, 52, 64, 128, 255};
#define NS (int)(sizeof sizes / sizeof sizes[0])

int main(void) {
    const char *e = getenv("BENCH_LABEL"); if (e) label = e;
    int cpu = getenv("BENCH_CPU") ? atoi(getenv("BENCH_CPU")) : 2;
    cpu_set_t set; CPU_ZERO(&set); CPU_SET(cpu, &set);
    if (sched_setaffinity(0, sizeof set, &set) != 0) perror("sched_setaffinity");

    memset(key, 0x11, sizeof key); memset(ad, 0xFD, sizeof ad); memset(pt, 0x5A, sizeof pt);
    unsigned long long clen, mlen;

    /* spin the core up before reading its frequency */
    for (volatile long i = 0; i < 300000000L; i++) {}
    ghz = read_freq_ghz(cpu);

    printf("INFO,label,%s\nINFO,cpu,%d\nINFO,core_ghz_start,%.3f\n", label, cpu, ghz);
    printf("INFO,openssl,%s\n", OpenSSL_version(OPENSSL_VERSION));
    printf("INFO,openssl_armcap,%s\n", getenv("OPENSSL_armcap") ? getenv("OPENSSL_armcap") : "(default)");
#if defined(__aarch64__)
    unsigned long hw = getauxval(AT_HWCAP);
    printf("INFO,hwcap_aes,%d\nINFO,hwcap_pmull,%d\nINFO,hwcap_asimd,%d\n",
           !!(hw & HWCAP_AES), !!(hw & HWCAP_PMULL), !!(hw & HWCAP_ASIMD));
#endif
    printf("INFO,compiler,gcc %s\n", __VERSION__);
    printf("CSV,label,group,algorithm,implementation,operation,payload_bytes,batches,"
           "calls_per_batch,mean_ns,sd_ns,median_ns,min_ns,mean_cycles\n");

    for (int s = 0; s < NS; s++) {
        int p = sizes[s];
        /* Ascon-AEAD128 (128-bit nonce, ct||tag) */
        TIMEIT(BATCH, REPS, (nonce[0]++, crypto_aead_encrypt(ct, &clen, pt, p, ad, MAV_HDR, NULL, nonce, key)));
        report("aead", "Ascon-AEAD128", "ascon-c opt64", "encrypt", p, v, REPS);
        TIMEIT(BATCH, REPS, failures += crypto_aead_decrypt(rt, &mlen, NULL, ct, clen, ad, MAV_HDR, nonce, key) != 0);
        report("aead", "Ascon-AEAD128", "ascon-c opt64", "decrypt", p, v, REPS);

        /* OpenSSL AES-128-GCM (hardware AES/PMULL unless OPENSSL_armcap=0) */
        ossl_setup(EVP_aes_128_gcm());
        TIMEIT(BATCH, REPS, (nonce[0]++, ossl_enc(p)));
        report("aead", "AES-128-GCM", "OpenSSL", "encrypt", p, v, REPS);
        TIMEIT(BATCH, REPS, ossl_dec(p));
        report("aead", "AES-128-GCM", "OpenSSL", "decrypt", p, v, REPS);
        EVP_CIPHER_CTX_free(ectx); EVP_CIPHER_CTX_free(dctx);

        /* OpenSSL ChaCha20-Poly1305 (NEON) */
        ossl_setup(EVP_chacha20_poly1305());
        TIMEIT(BATCH, REPS, (nonce[0]++, ossl_enc(p)));
        report("aead", "ChaCha20-Poly1305", "OpenSSL", "encrypt", p, v, REPS);
        TIMEIT(BATCH, REPS, ossl_dec(p));
        report("aead", "ChaCha20-Poly1305", "OpenSSL", "decrypt", p, v, REPS);
        EVP_CIPHER_CTX_free(ectx); EVP_CIPHER_CTX_free(dctx);

        /* Mbed TLS portable C (same library build as the STM32 benchmark) */
        mbedtls_gcm_context g; mbedtls_gcm_init(&g);
        mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, key, 128);
        TIMEIT(BATCH, REPS, (nonce[0]++, mbedtls_gcm_crypt_and_tag(&g, MBEDTLS_GCM_ENCRYPT, p, nonce, 12, ad, MAV_HDR, pt, ct, TAG, tag)));
        report("aead", "AES-128-GCM", "Mbed TLS (portable C)", "encrypt", p, v, REPS);
        TIMEIT(BATCH, REPS, failures += mbedtls_gcm_auth_decrypt(&g, p, nonce, 12, ad, MAV_HDR, tag, TAG, ct, rt) != 0);
        report("aead", "AES-128-GCM", "Mbed TLS (portable C)", "decrypt", p, v, REPS);
        mbedtls_gcm_free(&g);

        mbedtls_chachapoly_context c; mbedtls_chachapoly_init(&c);
        mbedtls_chachapoly_setkey(&c, key);
        TIMEIT(BATCH, REPS, (nonce[0]++, mbedtls_chachapoly_encrypt_and_tag(&c, p, nonce, ad, MAV_HDR, pt, ct, tag)));
        report("aead", "ChaCha20-Poly1305", "Mbed TLS (portable C)", "encrypt", p, v, REPS);
        TIMEIT(BATCH, REPS, failures += mbedtls_chachapoly_auth_decrypt(&c, p, nonce, ad, MAV_HDR, tag, ct, rt) != 0);
        report("aead", "ChaCha20-Poly1305", "Mbed TLS (portable C)", "decrypt", p, v, REPS);
        mbedtls_chachapoly_free(&c);
        if (memcmp(rt, pt, p)) failures++;
    }

    /* handshake, per side (same steps as the STM32 benchmark) */
    static uint8_t id_sk[64], id_pk[32], seed[32], esk[32], epk[32], ppk[32], ss[32], sig[64];
    static uint8_t tbs[102], kin[128], kout[64];
    memset(esk, 0x22, 32); memset(tbs, 0x55, sizeof tbs); memset(kin + 32, 0x66, 96);
    memset(seed, 0x44, 32); crypto_ed25519_key_pair(id_sk, id_pk, seed);
    crypto_x25519_public_key(ppk, (const uint8_t *)"0123456789abcdef0123456789abcdef");
    TIMEIT(20, 51, (crypto_x25519_public_key(epk, esk), crypto_x25519(ss, esk, ppk),
                    memcpy(kin, ss, 32), crypto_hash(kout, kin, sizeof kin),
                    crypto_ed25519_sign(sig, id_sk, tbs, sizeof tbs),
                    failures += crypto_ed25519_check(sig, id_pk, tbs, sizeof tbs) != 0,
                    crypto_wipe(ss, 32)));
    report("handshake", "total", "Monocypher + Ascon-XOF128", "per_side", 0, v, 51);

    printf("INFO,core_ghz_end,%.3f\n", read_freq_ghz(cpu));
    printf("INFO,verification_failures,%ld\n", failures);
    return failures != 0;
}
