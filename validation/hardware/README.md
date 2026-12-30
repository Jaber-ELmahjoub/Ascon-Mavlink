# Hardware validation (Section V-B and V-C of the paper)

Testbed: ArduCopter SITL (V4.8.0-dev) and the vehicle-side gateway (VSG) on a Raspberry Pi 5 (10.85.63.22);
ground-side gateway (GSG) and MAVProxy 1.8.75 on a separate Kali Linux machine (10.85.63.31); Wi-Fi between them.

| Folder | Content | Key results |
|---|---|---|
| `session_32B/` | 32-byte frame format, session 562bb035: `vsg_run.log`, `gsg_run.log`, `run.pcap` (captured on the GSG host) | 18,175 telemetry and 201 command frames sent and received, counters gap-free, no tag failure or replay; 18,376 protected datagrams, ciphertext entropy 7.9996 bit/byte |
| `session_20B/` | 20-byte compact format: `vsg_20.log`, `gsg_20.log` | 25,085 telemetry and 251 command frames sent and received |
| `baseline/` | `baseline_run.pcap`: SITL ⇄ MAVProxy without gateways, then `signing setup testkey123` | 14,572 unsigned frames before setup; one SETUP_SIGNING frame carrying SHA-256("testkey123") in cleartext; 4,665 signed frames after |

The key in `baseline_run.pcap` is a throw-away test passphrase. Logs contain no key material.

Reproduce the counts:
```bash
cd session_32B
grep -c ' out ' vsg_run.log; grep -c ' in ' vsg_run.log
grep -c ' out ' gsg_run.log; grep -c ' in ' gsg_run.log
grep -i -E "fail|replay|reject|invalid" vsg_run.log gsg_run.log   # prints nothing
```
Fig. 10: `python3 ../../figures/fig_payload_distribution.py session_32B/vsg_run.log fig10.png`
