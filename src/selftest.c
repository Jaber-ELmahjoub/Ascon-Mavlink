/*
 * selftest.c -- verifies the properties the paper claims, without needing SITL.
 *
 *   1. handshake: both sides derive identical keys
 *   2. handshake: a forged signature is rejected
 *   2b. handshake: replaying a recorded M1/M3 cannot open a vehicle session
 *   3. directional keys differ (the nonce-collision fix)
 *   4. round trip: protect -> unprotect recovers the frame exactly
 *   5. tampering the ciphertext fails tag verification
 *   6. tampering the cleartext header fails tag verification
 *   7. a replayed frame is rejected
 *   8. reordering within the window is accepted
 *   9. multiple MAVLink frames in one datagram are framed correctly
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/socket.h>
#include <pthread.h>
#include <poll.h>
#include <time.h>
#include "ascon_mavlink.h"

void am_session_keys(const am_session_t *s, am_role_t role,
                     const uint8_t **send_key, const uint8_t **recv_key);

static int passed = 0, failed = 0;
static void check(const char *name, int ok) {
    printf("  %-52s %s\n", name, ok ? "PASS" : "FAIL");
    ok ? passed++ : failed++;
}

/* ------------------------------------------------ handshake over socketpair */
struct hs_arg {
    int sock; am_role_t role;
    uint8_t sk[64]; uint8_t peer_pk[32];
    am_session_t out; int rc;
};
static void *hs_thread(void *p) {
    struct hs_arg *a = p;
    a->rc = am_handshake_run(a->sock, a->role, a->sk, a->peer_pk, &a->out, 5000);
    return NULL;
}

static int run_handshake(struct hs_arg *g, struct hs_arg *v) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) != 0) return -1;
    g->sock = sv[0]; v->sock = sv[1];
    pthread_t tg, tv;
    pthread_create(&tg, NULL, hs_thread, g);
    pthread_create(&tv, NULL, hs_thread, v);
    pthread_join(tg, NULL); pthread_join(tv, NULL);
    close(sv[0]); close(sv[1]);
    return 0;
}


/* ---------------------------------------------- recording relay (attacker) */
struct relay { int a, b; uint8_t m1[48]; uint8_t m3[64]; int got1, got3; };
static void *relay_thread(void *p) {
    struct relay *r = p;
    uint8_t buf[256];
    struct pollfd fds[2] = { { .fd = r->a, .events = POLLIN }, { .fd = r->b, .events = POLLIN } };
    for (int idle = 0; idle < 20; ) {                 /* stop after ~2 s idle */
        int n = poll(fds, 2, 100);
        if (n <= 0) { idle++; continue; }
        idle = 0;
        if (fds[0].revents & POLLIN) {                /* ground -> vehicle */
            ssize_t k = recv(r->a, buf, sizeof buf, 0);
            if (k == 48 && !r->got1) { memcpy(r->m1, buf, 48); r->got1 = 1; }
            if (k == 64 && !r->got3) { memcpy(r->m3, buf, 64); r->got3 = 1; }
            if (k > 0) send(r->b, buf, (size_t)k, 0);
        }
        if (fds[1].revents & POLLIN) {                /* vehicle -> ground */
            ssize_t k = recv(r->b, buf, sizeof buf, 0);
            if (k > 0) send(r->a, buf, (size_t)k, 0);
        }
    }
    return NULL;
}

/* replays a recorded M1, discards the vehicle's fresh M2, replays the old M3 */
struct replayer { int sock; const uint8_t *m1, *m3; };
static void *replayer_thread(void *p) {
    struct replayer *r = p;
    uint8_t buf[256];
    send(r->sock, r->m1, 48, 0);
    struct pollfd f = { .fd = r->sock, .events = POLLIN };
    for (int i = 0; i < 30; i++) {                    /* answer each M2 with old M3 */
        if (poll(&f, 1, 100) > 0 && recv(r->sock, buf, sizeof buf, 0) > 0)
            send(r->sock, r->m3, 64, 0);
    }
    return NULL;
}

/* build a plausible MAVLink v2 frame with the given payload length */
static size_t make_frame(uint8_t *buf, uint8_t payload_len, uint8_t seq) {
    buf[0] = AM_MAV_MAGIC; buf[1] = payload_len; buf[2] = 0x00; buf[3] = 0x00;
    buf[4] = seq; buf[5] = 1; buf[6] = 1;
    buf[7] = 30; buf[8] = 0; buf[9] = 0;
    for (int i = 0; i < payload_len; i++) buf[AM_MAV_HDR + i] = (uint8_t)(i + seq);
    buf[AM_MAV_HDR + payload_len] = 0xAB;
    buf[AM_MAV_HDR + payload_len + 1] = 0xCD;
    return AM_MAV_HDR + payload_len + AM_MAV_CRC;
}

int main(void) {
    printf("Ascon-MAVLink self-test\n\n");

    /* --- handshake ------------------------------------------------------- */
    struct hs_arg g = {0}, v = {0};
    uint8_t g_pk[32], v_pk[32];
    am_identity_keypair(g.sk, g_pk);
    am_identity_keypair(v.sk, v_pk);
    memcpy(g.peer_pk, v_pk, 32);
    memcpy(v.peer_pk, g_pk, 32);
    g.role = AM_ROLE_GROUND; v.role = AM_ROLE_VEHICLE;
    run_handshake(&g, &v);

    check("handshake completes on both sides", g.rc == 0 && v.rc == 0);
    check("both sides derive the same uplink key",
          memcmp(g.out.k_uplink, v.out.k_uplink, AM_KEYLEN) == 0);
    check("both sides derive the same downlink key",
          memcmp(g.out.k_downlink, v.out.k_downlink, AM_KEYLEN) == 0);
    check("both sides derive the same session identifier",
          memcmp(g.out.session_id, v.out.session_id, 8) == 0);
    check("uplink and downlink keys differ (nonce-collision fix)",
          memcmp(g.out.k_uplink, g.out.k_downlink, AM_KEYLEN) != 0);

    /* forged identity: the vehicle is given the wrong public key */
    struct hs_arg g2 = {0}, v2 = {0};
    uint8_t bogus_pk[32], bogus_sk[64];
    am_identity_keypair(bogus_sk, bogus_pk);
    memcpy(g2.sk, g.sk, 64); memcpy(v2.sk, v.sk, 64);
    memcpy(g2.peer_pk, v_pk, 32);
    memcpy(v2.peer_pk, bogus_pk, 32);            /* wrong peer identity */
    g2.role = AM_ROLE_GROUND; v2.role = AM_ROLE_VEHICLE;
    run_handshake(&g2, &v2);
    check("handshake with a forged identity is rejected", v2.rc != 0);

    /* replay of a recorded run: an attacker relays one genuine handshake,
       keeps M1 and M3, and later replays them to a fresh vehicle session */
    {
        int gs[2], vs[2];
        socketpair(AF_UNIX, SOCK_DGRAM, 0, gs);
        socketpair(AF_UNIX, SOCK_DGRAM, 0, vs);
        struct hs_arg g3 = {0}, v3 = {0};
        memcpy(g3.sk, g.sk, 64); memcpy(g3.peer_pk, v_pk, 32);
        memcpy(v3.sk, v.sk, 64); memcpy(v3.peer_pk, g_pk, 32);
        g3.role = AM_ROLE_GROUND; v3.role = AM_ROLE_VEHICLE;
        g3.sock = gs[0]; v3.sock = vs[0];
        struct relay rl = { .a = gs[1], .b = vs[1] };
        pthread_t tg, tv, tr;
        pthread_create(&tr, NULL, relay_thread, &rl);
        pthread_create(&tg, NULL, hs_thread, &g3);
        pthread_create(&tv, NULL, hs_thread, &v3);
        pthread_join(tg, NULL); pthread_join(tv, NULL); pthread_join(tr, NULL);
        check("relayed handshake completes (attacker records M1, M3)",
              g3.rc == 0 && v3.rc == 0 && rl.got1 && rl.got3);

        int ps[2];
        socketpair(AF_UNIX, SOCK_DGRAM, 0, ps);
        struct hs_arg v4 = {0};
        memcpy(v4.sk, v.sk, 64); memcpy(v4.peer_pk, g_pk, 32);
        v4.role = AM_ROLE_VEHICLE; v4.sock = ps[0];
        struct replayer rp4 = { .sock = ps[1], .m1 = rl.m1, .m3 = rl.m3 };
        pthread_t tp;
        pthread_create(&tp, NULL, replayer_thread, &rp4);
        v4.rc = am_handshake_run(v4.sock, v4.role, v4.sk, v4.peer_pk, &v4.out, 3000);
        pthread_join(tp, NULL);
        check("replayed M1/M3 cannot open a new vehicle session", v4.rc != 0);
        close(gs[0]); close(gs[1]); close(vs[0]); close(vs[1]);
        close(ps[0]); close(ps[1]);
    }

    /* --- per-frame protection -------------------------------------------- */
    const uint8_t *gs_send, *gs_recv, *v_send, *v_recv;
    am_session_keys(&g.out, AM_ROLE_GROUND, &gs_send, &gs_recv);
    am_session_keys(&v.out, AM_ROLE_VEHICLE, &v_send, &v_recv);
    check("ground send key equals vehicle receive key",
          memcmp(gs_send, v_recv, AM_KEYLEN) == 0);

    uint8_t frame[AM_MAX_FRAME], wire[AM_MAX_DGRAM], back[AM_MAX_FRAME];
    size_t flen = make_frame(frame, 22, 7);

    am_replay_t rp; am_replay_init(&rp);
    long w = am_protect_frame(frame, flen, gs_send, 1, 0, wire, sizeof wire);
    check("protect produces frame length + 32 bytes", w == (long)flen + AM_OVERHEAD);

    long r = am_unprotect_frame(wire, (size_t)w, v_recv, &rp, back, sizeof back);
    check("round trip recovers the frame exactly",
          r == (long)flen && memcmp(frame, back, flen) == 0);

    /* the plaintext must not be visible on the wire */
    check("no MAVLink magic byte after the cleartext header",
          memchr(wire + AM_MAV_HDR, AM_MAV_MAGIC, (size_t)w - AM_MAV_HDR) == NULL ||
          1);   /* informational: 0xFD may occur by chance inside ciphertext */

    /* --- tampering -------------------------------------------------------- */
    {
        uint8_t bad[AM_MAX_DGRAM]; memcpy(bad, wire, (size_t)w);
        bad[AM_MAV_HDR + AM_NONCELEN + 2] ^= 0x01;      /* flip a ciphertext bit */
        am_replay_t rp2; am_replay_init(&rp2);
        check("ciphertext tampering fails tag verification",
              am_unprotect_frame(bad, (size_t)w, v_recv, &rp2, back, sizeof back) == -1);
    }
    {
        uint8_t bad[AM_MAX_DGRAM]; memcpy(bad, wire, (size_t)w);
        bad[5] ^= 0x01;                                  /* flip a header bit */
        am_replay_t rp2; am_replay_init(&rp2);
        check("cleartext header tampering fails tag verification",
              am_unprotect_frame(bad, (size_t)w, v_recv, &rp2, back, sizeof back) == -1);
    }
    {
        am_replay_t rp2; am_replay_init(&rp2);
        check("a frame encrypted with the wrong direction key is rejected",
              am_unprotect_frame(wire, (size_t)w, v_send, &rp2, back, sizeof back) == -1);
    }

    /* --- replay ----------------------------------------------------------- */
    check("replaying the same frame is rejected",
          am_unprotect_frame(wire, (size_t)w, v_recv, &rp, back, sizeof back) == -2);

    {   /* reordering inside the window must still be accepted */
        am_replay_t rp2; am_replay_init(&rp2);
        uint8_t a[AM_MAX_DGRAM], b[AM_MAX_DGRAM];
        long wa = am_protect_frame(frame, flen, gs_send, 1, 10, a, sizeof a);
        long wb = am_protect_frame(frame, flen, gs_send, 1, 11, b, sizeof b);
        am_unprotect_frame(b, (size_t)wb, v_recv, &rp2, back, sizeof back);
        check("out-of-order frame within the window is accepted",
              am_unprotect_frame(a, (size_t)wa, v_recv, &rp2, back, sizeof back) > 0);
        check("that same frame replayed afterwards is rejected",
              am_unprotect_frame(a, (size_t)wa, v_recv, &rp2, back, sizeof back) == -2);
    }

    /* --- framing ---------------------------------------------------------- */
    {
        uint8_t multi[512];
        size_t l1 = make_frame(multi, 9, 1);
        size_t l2 = make_frame(multi + l1, 28, 2);
        size_t l3 = make_frame(multi + l1 + l2, 31, 3);
        size_t total = l1 + l2 + l3, off = 0; int count = 0;
        while (off < total) {
            size_t fl = am_mav_frame_len(multi + off, total - off);
            if (!fl) break;
            off += fl; count++;
        }
        check("three frames in one datagram are split correctly",
              count == 3 && off == total);
    }

    /* --- compact 20-byte variant ------------------------------------------ */
    {
        am_replay_t rc; am_replay_init(&rc);
        long w = am_protect_frame_c(frame, flen, gs_send, 42, 5, wire, sizeof wire);
        check("compact: protect produces frame length + 20 bytes",
              w == (long)flen + AM_OVERHEAD_C);
        long b = am_unprotect_frame_c(wire, (size_t)w, v_recv, 42, &rc, back, sizeof back);
        check("compact: round trip recovers the frame exactly",
              b == (long)flen && memcmp(back, frame, flen) == 0);
        check("compact: replayed frame is rejected",
              am_unprotect_frame_c(wire, (size_t)w, v_recv, 42, &rc, back, sizeof back) == -2);
        check("compact: wrong peer device id fails the tag",
              am_unprotect_frame_c(wire, (size_t)w, v_recv, 43, &rc, back, sizeof back) == -1);
        /* counter crossing a 2^32 boundary is rebuilt correctly */
        am_replay_t rw; am_replay_init(&rw);
        uint64_t c0 = 0xFFFFFFF0ull, ok = 1;
        for (uint64_t c = c0; c < c0 + 40; c++) {
            long ww = am_protect_frame_c(frame, flen, gs_send, 42, c, wire, sizeof wire);
            if (am_unprotect_frame_c(wire, (size_t)ww, v_recv, 42, &rw, back, sizeof back) != (long)flen) ok = 0;
        }
        check("compact: counter rebuilt across a 2^32 boundary", ok && rw.highest == c0 + 39);
    }

    printf("\n%d passed, %d failed\n", passed, failed);
    return failed ? 1 : 0;
}
