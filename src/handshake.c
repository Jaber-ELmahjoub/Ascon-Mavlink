#define _POSIX_C_SOURCE 200809L
/*
 * handshake.c -- authenticated per-mission session-key establishment.
 *
 * Three messages (SIGMA-style). Each side signs the complete transcript,
 * which contains the peer's fresh random value, under a role label:
 *
 *   M1 ground  -> vehicle : nonce_G (16) || eph_pk_G (32)
 *   M2 vehicle -> ground  : nonce_V (16) || eph_pk_V (32) || Sign_V("AMHS-V" || TH)
 *   M3 ground  -> vehicle : Sign_G("AMHS-G" || TH)
 *
 *   TH = nonce_G || eph_pk_G || nonce_V || eph_pk_V
 *
 * Because sig_G covers nonce_V, chosen afresh by the vehicle in this run, a
 * recorded M1/M3 pair from an earlier run cannot be replayed to open a new
 * vehicle session (injective agreement, query Q5 of the ProVerif model).
 * Each side still computes exactly one signature and one verification.
 *
 * Both sides then compute the X25519 shared secret and derive 40 bytes with
 * Ascon-XOF128 over (shared secret || full transcript):
 *
 *   bytes  0..15  uplink key    (ground station -> vehicle)
 *   bytes 16..31  downlink key  (vehicle -> ground station)
 *   bytes 32..39  session identifier
 *
 * Separate directional keys mean the two endpoints never operate under the
 * same key, so their independently restarting counters cannot collide. The
 * ephemeral private key and the raw shared secret are wiped immediately after
 * derivation, giving forward secrecy. The proxy runs this exchange once,
 * before the data path starts, and then closes the handshake socket: a
 * handshake message arriving during an active session is never processed.
 */
#include <string.h>
#include <stdio.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <poll.h>
#include <time.h>

#include "ascon_mavlink.h"
#include "monocypher.h"
#include "monocypher-ed25519.h"

int crypto_hash(unsigned char *out, const unsigned char *in,
                unsigned long long inlen);          /* Ascon-XOF128 */

#define HS_NONCE   16
#define HS_PK      32
#define HS_SIG     64
#define HS_LABEL    6
#define HS_M1LEN   (HS_NONCE + HS_PK)
#define HS_M2LEN   (HS_NONCE + HS_PK + HS_SIG)
#define HS_M3LEN   (HS_SIG)
#define HS_THLEN   (2 * (HS_NONCE + HS_PK))

static const uint8_t LABEL_G[HS_LABEL] = { 'A','M','H','S','-','G' };
static const uint8_t LABEL_V[HS_LABEL] = { 'A','M','H','S','-','V' };

/* signed content: role label || transcript */
static void labelled(uint8_t out[HS_LABEL + HS_THLEN], const uint8_t label[HS_LABEL],
                     const uint8_t th[HS_THLEN]) {
    memcpy(out, label, HS_LABEL);
    memcpy(out + HS_LABEL, th, HS_THLEN);
}

static int random_bytes(uint8_t *buf, size_t n) {
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f) return -1;
    size_t got = fread(buf, 1, n, f);
    fclose(f);
    return got == n ? 0 : -1;
}

int am_identity_keypair(uint8_t sk[64], uint8_t pk[32]) {
    uint8_t seed[32];
    if (random_bytes(seed, sizeof seed) != 0) return -1;
    crypto_ed25519_key_pair(sk, pk, seed);   /* wipes seed */
    return 0;
}

static int send_all(int sock, const uint8_t *buf, size_t n) {
    /* A connected UDP socket reports ECONNREFUSED once if the peer was not yet
       listening; the caller retransmits, so a single failure is not fatal. */
    return send(sock, buf, n, 0) == (ssize_t)n ? 0 : -1;
}

static long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

/* Waits up to timeout_ms for a datagram of exactly n bytes. A connected UDP
   socket raises POLLERR when the peer is not yet bound (ICMP unreachable);
   the pending error is consumed and the wait continues, since the peer is
   simply not up yet. Timing is measured against the monotonic clock so that
   an immediately-returning poll cannot exhaust the budget by spinning. */
static int recv_timeout(int sock, uint8_t *buf, size_t n, int timeout_ms) {
    long deadline = now_ms() + timeout_ms;
    for (;;) {
        long remaining = deadline - now_ms();
        if (remaining <= 0) return -1;
        struct pollfd p = { .fd = sock, .events = POLLIN };
        int r = poll(&p, 1, (int)remaining);
        if (r <= 0) return -1;
        ssize_t got = recv(sock, buf, n, 0);
        if (got == (ssize_t)n) return 0;
        if (got < 0 && (errno == ECONNREFUSED || errno == EAGAIN ||
                        errno == EINTR)) {
            struct timespec pause = { 0, 20 * 1000 * 1000 };
            nanosleep(&pause, NULL);        /* peer not up yet: back off */
            continue;
        }
        return -1;
    }
}

/* The handshake runs over UDP before either endpoint is known to be up, so the
   first message is retransmitted until the peer answers or the budget expires.
   Retransmission is safe: the message is idempotent and carries the sender's
   freshness value, which the peer binds into the transcript. */
#define HS_RETRY_MS 250
static int send_until_reply(int sock, const uint8_t *msg, size_t mlen,
                            uint8_t *reply, size_t rlen, int timeout_ms) {
    long deadline = now_ms() + timeout_ms;
    while (now_ms() < deadline) {
        send_all(sock, msg, mlen);
        if (recv_timeout(sock, reply, rlen, HS_RETRY_MS) == 0) return 0;
    }
    return -1;
}

static int wait_for_first(int sock, uint8_t *buf, size_t n, int timeout_ms) {
    long deadline = now_ms() + timeout_ms;
    while (now_ms() < deadline) {
        if (recv_timeout(sock, buf, n, HS_RETRY_MS) == 0) return 0;
    }
    return -1;
}

int am_handshake_run(int sock, am_role_t role,
                     const uint8_t identity_sk[64],
                     const uint8_t peer_identity_pk[32],
                     am_session_t *out, int timeout_ms)
{
    uint8_t eph_sk[32], eph_pk[32], my_nonce[HS_NONCE];
    uint8_t m1[HS_M1LEN], m2[HS_M2LEN], m3[HS_M3LEN];
    uint8_t th[HS_THLEN], signed_msg[HS_LABEL + HS_THLEN];
    uint8_t shared[32], material[40];
    const uint8_t *peer_eph;
    int rc = -1;

    if (random_bytes(eph_sk, sizeof eph_sk) != 0) return -1;
    if (random_bytes(my_nonce, sizeof my_nonce) != 0) return -1;
    crypto_x25519_public_key(eph_pk, eph_sk);

    if (role == AM_ROLE_GROUND) {
        /* M1: fresh nonce and ephemeral key; authenticated later by M3 */
        memcpy(m1, my_nonce, HS_NONCE);
        memcpy(m1 + HS_NONCE, eph_pk, HS_PK);
        if (send_until_reply(sock, m1, HS_M1LEN, m2, HS_M2LEN,
                             timeout_ms) != 0) goto done;
        memcpy(th, m1, HS_M1LEN);
        memcpy(th + HS_M1LEN, m2, HS_NONCE + HS_PK);
        labelled(signed_msg, LABEL_V, th);
        if (crypto_ed25519_check(m2 + HS_NONCE + HS_PK, peer_identity_pk,
                                 signed_msg, sizeof signed_msg) != 0)
            goto done;                                   /* forged or tampered */
        /* M3: the ground signature covers the vehicle's fresh nonce */
        labelled(signed_msg, LABEL_G, th);
        crypto_ed25519_sign(m3, identity_sk, signed_msg, sizeof signed_msg);
        /* M3 may be lost; repeat it briefly. Key confirmation follows anyway
           with the first protected frame in each direction. */
        for (int i = 0; i < 4; i++) {
            send_all(sock, m3, HS_M3LEN);
            struct timespec gap = { 0, 50 * 1000 * 1000 };   /* 50 ms */
            nanosleep(&gap, NULL);
        }
        peer_eph = m2 + HS_NONCE;
    } else {
        if (wait_for_first(sock, m1, HS_M1LEN, timeout_ms) != 0) goto done;
        memcpy(th, m1, HS_M1LEN);
        memcpy(th + HS_M1LEN, my_nonce, HS_NONCE);
        memcpy(th + HS_M1LEN + HS_NONCE, eph_pk, HS_PK);
        memcpy(m2, my_nonce, HS_NONCE);
        memcpy(m2 + HS_NONCE, eph_pk, HS_PK);
        labelled(signed_msg, LABEL_V, th);
        crypto_ed25519_sign(m2 + HS_NONCE + HS_PK, identity_sk,
                            signed_msg, sizeof signed_msg);
        /* resend M2 until a 64-byte M3 arrives; retransmitted copies of M1
           have a different length and are ignored */
        if (send_until_reply(sock, m2, HS_M2LEN, m3, HS_M3LEN,
                             timeout_ms) != 0) goto done;
        labelled(signed_msg, LABEL_G, th);
        if (crypto_ed25519_check(m3, peer_identity_pk,
                                 signed_msg, sizeof signed_msg) != 0)
            goto done;                       /* replayed, forged or tampered */
        peer_eph = m1 + HS_NONCE;
    }

    crypto_x25519(shared, eph_sk, peer_eph);

    /* derive 40 bytes: uplink key || downlink key || session identifier */
    {
        uint8_t input[32 + HS_THLEN];
        uint8_t xof[64];
        memcpy(input, shared, 32);
        memcpy(input + 32, th, HS_THLEN);
        crypto_hash(xof, input, sizeof input);
        memcpy(material, xof, sizeof material);
        crypto_wipe(input, sizeof input);
        crypto_wipe(xof, sizeof xof);
    }

    memcpy(out->k_uplink,   material,      AM_KEYLEN);
    memcpy(out->k_downlink, material + 16, AM_KEYLEN);
    memcpy(out->session_id, material + 32, 8);
    rc = 0;

done:
    /* forward secrecy: neither the ephemeral key nor the raw secret survives */
    crypto_wipe(eph_sk, sizeof eph_sk);
    crypto_wipe(shared, sizeof shared);
    crypto_wipe(material, sizeof material);
    return rc;
}

/* Selects the pair of keys this endpoint uses: encrypt with its own direction,
   verify with the peer's. Getting this backwards fails closed. */
void am_session_keys(const am_session_t *s, am_role_t role,
                     const uint8_t **send_key, const uint8_t **recv_key) {
    if (role == AM_ROLE_GROUND) {
        *send_key = s->k_uplink;
        *recv_key = s->k_downlink;
    } else {
        *send_key = s->k_downlink;
        *recv_key = s->k_uplink;
    }
}
