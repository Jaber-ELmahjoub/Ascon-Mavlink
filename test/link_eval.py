#!/usr/bin/env python3
"""
link_eval.py -- per-frame overhead under a bandwidth-limited telemetry link.

Runs the real ascon-proxy pair over real UDP sockets and inserts a user-space
serial-link emulator on the untrusted segment (vehicle -> ground, the telemetry
direction that carries most of the traffic):

  generator --> VSG --(protected)--> [ link emulator ] --> GSG --> sink
                                     57,600 baud UART, 8N1
                                     FIFO, finite buffer, drop-tail,
                                     fixed latency + jitter, random loss

Variants: plain (no gateways, baseline), full (32-byte overhead), compact
(20-byte overhead, --compact-nonce). Every frame carries a sequence number and a
send timestamp in its payload, so the sink measures per-frame one-way latency,
jitter (RFC 3550 interarrival jitter), loss and goodput.

    python3 link_eval.py --sweep > results_link.csv
    python3 link_eval.py --variant full --payload 22 --rate 100 --duration 10
"""
import argparse, heapq, os, random, socket, struct, subprocess, sys, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
PROXY = os.path.abspath(os.path.join(HERE, "..", "src", "ascon-proxy"))

# ports (all on 127.0.0.1)
GEN_TO_VSG, VSG_TO_AP = 15558, 15559            # vehicle side plaintext
VSG_CIPHER, EMU_IN = 15557, 15570               # VSG sends protected frames to EMU_IN
EMU_OUT_TO, GSG_CIPHER = 15556, 15556           # emulator delivers to GSG cipher port
GSG_PLAIN, SINK = 15555, 15550                  # GSG forwards plaintext to SINK
HS_G, HS_V = 15600, 15601
PLAIN_SINK = 15551                              # baseline: emulator -> sink directly


class Link(threading.Thread):
    """Serial-link emulator: serialisation at `baud` with 10 bits per byte,
    FIFO queue of `buf` bytes (drop-tail), fixed `delay` plus uniform `jitter`
    (never reordering frames), independent loss with probability `loss`."""

    def __init__(self, listen, dest, baud=57600, buf=2048, delay=0.010,
                 jitter=0.002, loss=0.0, seed=1):
        super().__init__(daemon=True)
        self.rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.rx.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.rx.bind(("127.0.0.1", listen))
        self.rx.settimeout(0.2)
        self.tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.dest = ("127.0.0.1", dest)
        self.Bps = baud / 10.0
        self.buf, self.delay, self.jitter, self.loss = buf, delay, jitter, loss
        self.rng = random.Random(seed)
        self.busy_until = 0.0           # when the UART finishes the last byte
        self.last_deliver = 0.0
        self.q = []                     # (deliver_time, seq, bytes)
        self.qbytes = []                # (finish_time, size) still in the buffer
        self.lock = threading.Condition()
        self.stop = False
        self.n_in = self.n_drop_buf = self.n_drop_loss = self.bytes_in = 0
        self.seq = 0
        self.out_thread = threading.Thread(target=self._out, daemon=True)
        self.out_thread.start()

    def close(self):
        self.stop = True
        with self.lock:
            self.lock.notify_all()
        self.join(2); self.out_thread.join(2)
        self.rx.close(); self.tx.close()

    def run(self):
        while not self.stop:
            try:
                data, _ = self.rx.recvfrom(4096)
            except socket.timeout:
                continue
            now = time.monotonic()
            with self.lock:
                self.n_in += 1
                self.bytes_in += len(data)
                self.qbytes = [(f, s) for f, s in self.qbytes if f > now]
                if sum(s for _, s in self.qbytes) + len(data) > self.buf:
                    self.n_drop_buf += 1
                    continue
                start = max(now, self.busy_until)
                finish = start + len(data) / self.Bps
                self.busy_until = finish
                self.qbytes.append((finish, len(data)))
                if self.rng.random() < self.loss:
                    self.n_drop_loss += 1
                    continue
                t = finish + self.delay + self.rng.uniform(0, self.jitter)
                t = max(t, self.last_deliver)          # a serial link keeps order
                self.last_deliver = t
                heapq.heappush(self.q, (t, self.seq, data)); self.seq += 1
                self.lock.notify()

    def _out(self):
        while not self.stop:
            with self.lock:
                while not self.q and not self.stop:
                    self.lock.wait(0.2)
                if self.stop:
                    return
                t, _, data = self.q[0]
                wait = t - time.monotonic()
                if wait > 0:
                    self.lock.wait(min(wait, 0.05))
                    continue
                heapq.heappop(self.q)
            self.tx.sendto(data, self.dest)


def mav_frame(seq, payload_len, t_send):
    stamp = struct.pack("<Id", seq, t_send)                 # 12 bytes
    body = stamp + bytes((i + seq) & 0xFF for i in range(payload_len - len(stamp)))
    hdr = struct.pack("<BBBBBBBBBB", 0xFD, payload_len, 0, 0, seq & 0xFF, 1, 1, 30, 0, 0)
    return hdr + body + b"\xAB\xCD"


def start_proxy(role, plain_listen, plain_peer, cipher_listen, cipher_peer,
                ident, peer_ident, hs_listen, hs_peer, dev, peer_dev, compact):
    cmd = [PROXY, "--role", role,
           "--plain-listen", str(plain_listen), "--cipher-listen", str(cipher_listen),
           "--identity", ident, "--peer-identity", peer_ident,
           "--hs-listen", str(hs_listen), "--hs-peer", hs_peer, "--id", str(dev)]
    if plain_peer: cmd += ["--plain-peer", plain_peer]
    if cipher_peer: cmd += ["--cipher-peer", cipher_peer]
    if compact: cmd += ["--compact-nonce", "--peer-id", str(peer_dev)]
    return subprocess.Popen(cmd, cwd=HERE, stdout=subprocess.DEVNULL,
                            stderr=subprocess.PIPE, text=True)


def run_point(variant, payload, rate, duration, link_kw):
    procs = []
    if variant == "plain":
        link = Link(EMU_IN, PLAIN_SINK, **link_kw); link.start()
        gen_dest, sink_port = ("127.0.0.1", EMU_IN), PLAIN_SINK
    else:
        compact = variant == "compact"
        # GSG: protected frames arrive on GSG_CIPHER, plaintext goes to SINK
        gsg = start_proxy("ground", GSG_PLAIN, f"127.0.0.1:{SINK}", GSG_CIPHER,
                          f"127.0.0.1:{VSG_CIPHER}", "ground.key", "vehicle.pub",
                          HS_G, f"127.0.0.1:{HS_V}", 1, 2, compact)
        # VSG: plaintext from the generator, protected frames to the emulator
        vsg = start_proxy("vehicle", GEN_TO_VSG, f"127.0.0.1:{VSG_TO_AP}", VSG_CIPHER,
                          f"127.0.0.1:{EMU_IN}", "vehicle.key", "ground.pub",
                          HS_V, f"127.0.0.1:{HS_G}", 2, 1, compact)
        procs = [gsg, vsg]
        time.sleep(1.5)                                   # handshake
        link = Link(EMU_IN, GSG_CIPHER, **link_kw); link.start()
        gen_dest, sink_port = ("127.0.0.1", GEN_TO_VSG), SINK

    sink = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sink.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sink.bind(("127.0.0.1", sink_port)); sink.settimeout(0.2)
    got = {}
    stop = threading.Event()

    def rx():
        while not stop.is_set():
            try:
                data, _ = sink.recvfrom(4096)
            except socket.timeout:
                continue
            t = time.monotonic()
            seq, ts = struct.unpack_from("<Id", data, 10)
            got[seq] = (t - ts, len(data))
    th = threading.Thread(target=rx, daemon=True); th.start()

    gen = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    n = int(rate * duration)
    t0 = time.monotonic() + 0.2
    for seq in range(n):
        target = t0 + seq / rate
        while True:
            d = target - time.monotonic()
            if d <= 0: break
            time.sleep(min(d, 0.002))
        gen.sendto(mav_frame(seq, payload, time.monotonic()), gen_dest)
    time.sleep(3.0)                                        # drain the queue
    stop.set(); th.join(); link.close()
    for p in procs:
        p.terminate()
        try: p.wait(timeout=3)
        except subprocess.TimeoutExpired: p.kill()
    sink.close(); gen.close()

    lat = [got[s][0] for s in sorted(got)]
    lat_ms = sorted(x * 1000 for x in lat)
    def pct(p): return lat_ms[min(len(lat_ms) - 1, int(p / 100 * len(lat_ms)))] if lat_ms else float("nan")
    j = 0.0                                                 # RFC 3550 jitter
    for a, b in zip(lat, lat[1:]):
        j += (abs(b - a) - j) / 16.0
    frame_plain = 10 + payload + 2
    wire = frame_plain + {"plain": 0, "full": 32, "compact": 20}[variant]
    return dict(variant=variant, payload=payload, rate=rate, sent=n, delivered=len(got),
                loss_pct=100.0 * (n - len(got)) / n,
                buf_drops=link.n_drop_buf, rand_drops=link.n_drop_loss,
                wire_bytes=wire, offered_util_pct=100.0 * wire * rate / (link.Bps),
                goodput_Bps=len(got) * payload / duration,
                lat_mean_ms=sum(lat_ms) / len(lat_ms) if lat_ms else float("nan"),
                lat_p50_ms=pct(50), lat_p95_ms=pct(95), lat_p99_ms=pct(99),
                jitter_ms=j * 1000)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--variant", default="full", choices=["plain", "full", "compact"])
    ap.add_argument("--payload", type=int, default=22)
    ap.add_argument("--rate", type=float, default=50)
    ap.add_argument("--duration", type=float, default=10)
    ap.add_argument("--baud", type=int, default=57600)
    ap.add_argument("--buf", type=int, default=2048)
    ap.add_argument("--delay", type=float, default=0.010)
    ap.add_argument("--jitter", type=float, default=0.002)
    ap.add_argument("--loss", type=float, default=0.0)
    ap.add_argument("--sweep", action="store_true")
    ap.add_argument("--payloads", default="22,33,64,128")
    ap.add_argument("--rates", default="25,50,100,150")
    a = ap.parse_args()
    if not os.path.isfile(PROXY): sys.exit("build src/ first")
    for k in ("ground", "vehicle"):
        if not os.path.isfile(os.path.join(HERE, k + ".key")):
            subprocess.run([os.path.join(HERE, "..", "src", "ascon-keygen"), k], cwd=HERE,
                           stdout=subprocess.DEVNULL, check=True)
    link_kw = dict(baud=a.baud, buf=a.buf, delay=a.delay, jitter=a.jitter, loss=a.loss)
    keys = ["variant", "payload", "rate", "sent", "delivered", "loss_pct", "buf_drops",
            "rand_drops", "wire_bytes", "offered_util_pct", "goodput_Bps",
            "lat_mean_ms", "lat_p50_ms", "lat_p95_ms", "lat_p99_ms", "jitter_ms"]
    print(",".join(keys), flush=True)
    points = ([(v, int(p), float(r)) for p in a.payloads.split(",") for r in a.rates.split(",")
               for v in ("plain", "full", "compact")] if a.sweep
              else [(a.variant, a.payload, a.rate)])
    for v, p, r in points:
        res = run_point(v, p, r, a.duration, link_kw)
        print(",".join(f"{res[k]:.2f}" if isinstance(res[k], float) else str(res[k])
                       for k in keys), flush=True)


if __name__ == "__main__":
    main()
