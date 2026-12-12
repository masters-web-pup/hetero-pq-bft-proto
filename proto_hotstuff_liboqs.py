#!/usr/bin/env python3
"""
Lightweight Multi-Node HETERO-PQ-BFT HotStuff Prototype over liboqs 0.17.0 + Linux ip netns / tc netem.
Validates:
  (1) Fault-free ResK3 commits (strictly dormant lazy reserve: 0 reserve signatures),
  (2) Blame-attested fallback under f killed fast validators (TC_fb + lazy reserve trigger),
  (3) Live Round-40 Elastic K=4 atomic 3-chain quarantine with four algebraically independent families
      (MAYO-3, ML-DSA-65, SDitH, SLH-DSA-192f) and separate pre-/post-quarantine QC reporting.
"""
import argparse
import csv
import ctypes
import json
import os
import socket
import struct
import subprocess
import sys
import threading
import time
import numpy as np

# ==============================================================================
# 1. Zero-Dependency ctypes Wrapper for liboqs 0.17.0 (liboqs.so)
# ==============================================================================
class OQS_SIG_STRUCT(ctypes.Structure):
    _fields_ = [
        ("method_name", ctypes.c_char_p),
        ("alg_version", ctypes.c_char_p),
        ("claimed_nist_level", ctypes.c_uint8),
        ("euf_cma", ctypes.c_bool),
        ("suf_cma", ctypes.c_bool),
        ("sig_with_ctx_support", ctypes.c_bool),
        ("length_public_key", ctypes.c_size_t),
        ("length_secret_key", ctypes.c_size_t),
        ("length_signature", ctypes.c_size_t),
    ]


class LibOQS:
    def __init__(self, lib_path="/usr/local/lib/liboqs.so"):
        self.lib = ctypes.CDLL(lib_path)
        self.lib.OQS_SIG_alg_count.restype = ctypes.c_int
        self.lib.OQS_SIG_alg_identifier.argtypes = [ctypes.c_size_t]
        self.lib.OQS_SIG_alg_identifier.restype = ctypes.c_char_p
        self.lib.OQS_SIG_alg_is_enabled.argtypes = [ctypes.c_char_p]
        self.lib.OQS_SIG_alg_is_enabled.restype = ctypes.c_int
        self.lib.OQS_SIG_new.argtypes = [ctypes.c_char_p]
        self.lib.OQS_SIG_new.restype = ctypes.POINTER(OQS_SIG_STRUCT)
        self.lib.OQS_SIG_free.argtypes = [ctypes.POINTER(OQS_SIG_STRUCT)]
        self.lib.OQS_SIG_keypair.argtypes = [
            ctypes.POINTER(OQS_SIG_STRUCT),
            ctypes.c_char_p,
            ctypes.c_char_p,
        ]
        self.lib.OQS_SIG_sign.argtypes = [
            ctypes.POINTER(OQS_SIG_STRUCT),
            ctypes.c_char_p,
            ctypes.POINTER(ctypes.c_size_t),
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
        ]
        self.lib.OQS_SIG_verify.argtypes = [
            ctypes.POINTER(OQS_SIG_STRUCT),
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
        ]
        self.enabled = [
            self.lib.OQS_SIG_alg_identifier(i).decode()
            for i in range(self.lib.OQS_SIG_alg_count())
            if self.lib.OQS_SIG_alg_is_enabled(self.lib.OQS_SIG_alg_identifier(i))
        ]

    def resolve(self, candidates):
        for cand in candidates:
            for alg in self.enabled:
                if alg.lower() == cand.lower():
                    return alg
        for cand in candidates:
            for alg in self.enabled:
                if cand.lower() in alg.lower():
                    return alg
        raise RuntimeError(
            f"None of {candidates} enabled in liboqs. Enabled count={len(self.enabled)}; "
            f"matching subset={[a for a in self.enabled if any(k in a.lower() for k in ('sdith','mayo','ml-dsa','slh'))]}"
        )

    def new_sig(self, alg_name):
        ptr = self.lib.OQS_SIG_new(alg_name.encode())
        if not ptr:
            raise RuntimeError(f"OQS_SIG_new failed for {alg_name}")
        return ptr

    def alg_sizes(self, alg_name):
        ptr = self.new_sig(alg_name)
        pk_len = int(ptr.contents.length_public_key)
        sig_len = int(ptr.contents.length_signature)
        self.lib.OQS_SIG_free(ptr)
        return pk_len, sig_len

    def keypair(self, ptr):
        pk = ctypes.create_string_buffer(ptr.contents.length_public_key)
        sk = ctypes.create_string_buffer(ptr.contents.length_secret_key)
        assert self.lib.OQS_SIG_keypair(ptr, pk, sk) == 0
        return pk.raw, sk.raw

    def sign(self, ptr, msg: bytes, sk: bytes) -> bytes:
        sig = ctypes.create_string_buffer(ptr.contents.length_signature)
        sig_len = ctypes.c_size_t(0)
        assert self.lib.OQS_SIG_sign(ptr, sig, ctypes.byref(sig_len), msg, len(msg), sk) == 0
        return sig.raw[: sig_len.value]

    def verify(self, ptr, msg: bytes, sig: bytes, pk: bytes) -> bool:
        return self.lib.OQS_SIG_verify(ptr, msg, len(msg), sig, len(sig), pk) == 0


# ==============================================================================
# 2. Framed TCP Helpers
# ==============================================================================
def send_msg(sock, obj: dict):
    data = json.dumps(obj, separators=(",", ":")).encode()
    sock.sendall(struct.pack("!I", len(data)) + data)


def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("EOF")
        buf.extend(chunk)
    return bytes(buf)


def recv_msg(sock) -> dict:
    hdr = recv_exact(sock, 4)
    (n,) = struct.unpack("!I", hdr)
    return json.loads(recv_exact(sock, n).decode())


# ==============================================================================
# 3. Validator Process (Runs Inside Isolated Network Namespace)
# ==============================================================================
def run_validator(args):
    oqs = LibOQS(args.liboqs)
    sig_ptr = oqs.new_sig(args.alg)
    pk, sk = oqs.keypair(sig_ptr)

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    srv.bind((args.bind_ip, args.port))
    srv.listen(4)

    conn, _ = srv.accept()
    conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    send_msg(
        conn,
        {
            "type": "PK",
            "vid": args.vid,
            "cohort": args.cohort,
            "alg": args.alg,
            "pk": pk.hex(),
        },
    )

    sigs_sent = 0
    while True:
        try:
            msg = recv_msg(conn)
        except ConnectionError:
            break
        mtype = msg["type"]
        if mtype == "STOP":
            send_msg(conn, {"type": "STATS", "vid": args.vid, "sigs_sent": sigs_sent})
            break
        elif mtype == "PROPOSE":
            if args.is_reserve and not msg.get("force_reserve", False):
                continue
            payload = f"VOTE|{msg['v']}|{msg['phi']}|{msg['e']}|{msg['d']}".encode()
            sig = oqs.sign(sig_ptr, payload, sk)
            sigs_sent += 1
            send_msg(
                conn,
                {
                    "type": "VOTE",
                    "vid": args.vid,
                    "cohort": args.cohort,
                    "v": msg["v"],
                    "phi": msg["phi"],
                    "e": msg["e"],
                    "d": msg["d"],
                    "sig": sig.hex(),
                },
            )
        elif mtype == "BLAME_REQ":
            payload = f"FB|{msg['v']}|{msg['phi']}|{msg['e']}|{msg['high_qc']}".encode()
            sig = oqs.sign(sig_ptr, payload, sk)
            sigs_sent += 1
            send_msg(
                conn,
                {
                    "type": "BLAME",
                    "vid": args.vid,
                    "cohort": args.cohort,
                    "v": msg["v"],
                    "phi": msg["phi"],
                    "e": msg["e"],
                    "high_qc": msg["high_qc"],
                    "sig": sig.hex(),
                },
            )
        elif mtype == "FALLBACK_TRIGGER":
            if not msg.get("high_qc"):
                continue
            payload = f"VOTE|{msg['v']}|{msg['phi']}|{msg['e']}|{msg['d']}".encode()
            sig = oqs.sign(sig_ptr, payload, sk)
            sigs_sent += 1
            send_msg(
                conn,
                {
                    "type": "VOTE",
                    "vid": args.vid,
                    "cohort": args.cohort,
                    "v": msg["v"],
                    "phi": msg["phi"],
                    "e": msg["e"],
                    "d": msg["d"],
                    "sig": sig.hex(),
                },
            )

    conn.close()
    srv.close()
    oqs.lib.OQS_SIG_free(sig_ptr)


# ==============================================================================
# 4. Linux ip netns + tc netem Topology Manager (80 ms RTT, 0.5% Loss, 100 Mbps)
# ==============================================================================
def sh(cmd, check=True):
    subprocess.run(cmd, shell=True, check=check, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def cleanup_netns(n_nodes):
    for i in range(n_nodes):
        sh(f"ip netns del ns_v{i}", check=False)
        sh(f"ip link del vh_{i}", check=False)
    sh("ip link del br_bft", check=False)


def setup_netns(n_nodes, rtt_ms=80, loss_pct=0.5, rate_mbit=100):
    cleanup_netns(n_nodes)
    owd = rtt_ms / 2.0
    sh("ip link add br_bft type bridge && ip link set br_bft up")
    sh("ip addr add 10.77.0.1/24 dev br_bft")
    for i in range(n_nodes):
        ns = f"ns_v{i}"
        v_host, v_ns = f"vh_{i}", f"vn_{i}"
        ip = f"10.77.0.{10 + i}/24"
        sh(f"ip netns add {ns}")
        sh(f"ip link add {v_host} type veth peer name {v_ns}")
        sh(f"ip link set {v_host} master br_bft && ip link set {v_host} up")
        sh(f"ip link set {v_ns} netns {ns}")
        sh(f"ip netns exec {ns} ip link set lo up")
        sh(f"ip netns exec {ns} ip addr add {ip} dev {v_ns}")
        sh(f"ip netns exec {ns} ip link set {v_ns} up")
        netem = f"netem delay {owd:.1f}ms 2.0ms loss {loss_pct}% rate {rate_mbit}mbit"
        sh(f"tc qdisc add dev {v_host} root {netem}")
        sh(f"ip netns exec {ns} tc qdisc add dev {v_ns} root {netem}")


# ==============================================================================
# 5. Leader Orchestrator: Runs All 3 Live Scenarios
# ==============================================================================
def run_scenario(
    oqs,
    lib_path,
    name,
    cohorts,
    q_init,
    fast_cohorts,
    f_val,
    rounds=20,
    kill_fast=0,
    delta_fb_ms=290.0,
    quarantine_round=None,
    quarantine_cohort=None,
    q_post=None,
    mode_a_shortfall=False,
):
    N = sum(cnt for _, cnt in cohorts)
    setup_netns(N)
    procs, conns, pks, sig_ptrs, meta = [], {}, {}, {}, {}

    try:
        vid = 0
        for ci, (alg, cnt) in enumerate(cohorts):
            sig_ptrs[ci] = oqs.new_sig(alg)
            for _ in range(cnt):
                ip = f"10.77.0.{10 + vid}"
                port = 19000 + vid
                is_res = ci not in fast_cohorts
                meta[vid] = {
                    "ip": ip,
                    "port": port,
                    "cohort": ci,
                    "alg": alg,
                    "is_reserve": is_res,
                }
                cmd = [
                    "ip",
                    "netns",
                    "exec",
                    f"ns_v{vid}",
                    sys.executable,
                    os.path.abspath(__file__),
                    "--validator",
                    "--liboqs",
                    lib_path,
                    "--vid",
                    str(vid),
                    "--cohort",
                    str(ci),
                    "--alg",
                    alg,
                    "--bind-ip",
                    ip,
                    "--port",
                    str(port),
                ]
                if is_res:
                    cmd.append("--is-reserve")
                procs.append(subprocess.Popen(cmd))
                vid += 1

        time.sleep(1.5)
        for v in range(N):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            s.connect((meta[v]["ip"], meta[v]["port"]))
            reg = recv_msg(s)
            pks[v] = bytes.fromhex(reg["pk"])
            conns[v] = s

        killed = set(range(kill_fast))
        active_cohorts = set(range(len(cohorts)))
        cur_fast = set(fast_cohorts)
        q_cur = q_init
        epoch = 0
        high_qc_id = "genesis_qc"
        round_lats, qc_pre_bytes, qc_post_bytes = [], [], []
        quarantine_downtime_ms = 0.0

        def send_and_collect(target_vids, msg_obj, expect_type, timeout_s=10.0):
            results, lock = [], threading.Lock()

            def worker(v):
                if v in killed:
                    return
                try:
                    send_msg(conns[v], msg_obj)
                    conns[v].settimeout(timeout_s)
                    resp = recv_msg(conns[v])
                    if resp.get("type") == expect_type:
                        with lock:
                            results.append(resp)
                except Exception:
                    pass

            threads = [threading.Thread(target=worker, args=(v,)) for v in target_vids]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            return results

        for rd in range(1, rounds + 1):
            t_rd0 = time.perf_counter()
            d = f"blk_{epoch}_{rd}"
            fast_vids = [v for v in range(N) if meta[v]["cohort"] in cur_fast]
            res_vids = [
                v
                for v in range(N)
                if meta[v]["cohort"] in active_cohorts and meta[v]["cohort"] not in cur_fast
            ]
            n_fast = len(fast_vids)
            q_blame = min(q_cur, n_fast) - f_val

            for phi in (1, 2, 3):
                t_phi0 = time.perf_counter()
                force_res = mode_a_shortfall and (n_fast < q_cur)
                targets = fast_vids + (res_vids if force_res else [])
                votes = send_and_collect(
                    targets,
                    {
                        "type": "PROPOSE",
                        "v": rd,
                        "phi": phi,
                        "e": epoch,
                        "d": d,
                        "high_qc": high_qc_id,
                        "force_reserve": force_res,
                    },
                    "VOTE",
                )

                valid_votes, seen = [], set()
                for u in votes:
                    uv = u["vid"]
                    if u["d"] != d or uv in seen:
                        continue
                    payload = f"VOTE|{rd}|{phi}|{epoch}|{d}".encode()
                    if oqs.verify(sig_ptrs[u["cohort"]], payload, bytes.fromhex(u["sig"]), pks[uv]):
                        seen.add(uv)
                        valid_votes.append(u)

                tc_bytes = 0
                if len(valid_votes) < q_cur:
                    elapsed_ms = (time.perf_counter() - t_phi0) * 1000.0
                    rem = max(0.0, (delta_fb_ms - elapsed_ms) / 1000.0)
                    if rem > 0:
                        time.sleep(rem)
                    blames = send_and_collect(
                        fast_vids,
                        {
                            "type": "BLAME_REQ",
                            "v": rd,
                            "phi": phi,
                            "e": epoch,
                            "high_qc": high_qc_id,
                        },
                        "BLAME",
                    )
                    valid_blames, seen_fb = [], set()
                    for b in blames:
                        bv = b["vid"]
                        if bv in seen_fb:
                            continue
                        bp = f"FB|{rd}|{phi}|{epoch}|{high_qc_id}".encode()
                        if oqs.verify(sig_ptrs[b["cohort"]], bp, bytes.fromhex(b["sig"]), pks[bv]):
                            seen_fb.add(bv)
                            valid_blames.append(b)
                    assert len(valid_blames) >= q_blame, (
                        f"Blame quorum failed in {name} rd={rd} phi={phi}: "
                        f"{len(valid_blames)} < {q_blame}"
                    )
                    tc_bytes = sum(len(bytes.fromhex(b["sig"])) + 8 for b in valid_blames[:q_blame])

                    rvotes = send_and_collect(
                        res_vids,
                        {
                            "type": "FALLBACK_TRIGGER",
                            "v": rd,
                            "phi": phi,
                            "e": epoch,
                            "d": d,
                            "high_qc": high_qc_id,
                        },
                        "VOTE",
                    )
                    for u in rvotes:
                        uv = u["vid"]
                        if u["d"] != d or uv in seen:
                            continue
                        payload = f"VOTE|{rd}|{phi}|{epoch}|{d}".encode()
                        if oqs.verify(sig_ptrs[u["cohort"]], payload, bytes.fromhex(u["sig"]), pks[uv]):
                            seen.add(uv)
                            valid_votes.append(u)

                assert len(valid_votes) >= q_cur, (
                    f"QC failed in {name} rd={rd} phi={phi}: {len(valid_votes)} < {q_cur}"
                )
                qc_b = 128 + sum(len(bytes.fromhex(u["sig"])) + 8 for u in valid_votes[:q_cur]) + tc_bytes
                if epoch == 0:
                    qc_pre_bytes.append(qc_b)
                else:
                    qc_post_bytes.append(qc_b)
                high_qc_id = f"qc_{epoch}_{rd}_{phi}"

            round_lats.append((time.perf_counter() - t_rd0) * 1000.0)

            if quarantine_round is not None and rd == quarantine_round:
                tq0 = time.perf_counter()
                active_cohorts.discard(quarantine_cohort)
                cur_fast.discard(quarantine_cohort)
                q_cur = q_post
                epoch += 1
                quarantine_downtime_ms = (time.perf_counter() - tq0) * 1000.0

        reserve_sigs_sent = 0
        for v in range(N):
            try:
                send_msg(conns[v], {"type": "STOP"})
                st = recv_msg(conns[v])
                if meta[v]["is_reserve"]:
                    reserve_sigs_sent += st["sigs_sent"]
            except Exception:
                pass
            conns[v].close()

        arr = np.array(round_lats, dtype=float)
        pre_med_b = float(np.median(qc_pre_bytes)) if qc_pre_bytes else 0.0
        post_med_b = float(np.median(qc_post_bytes)) if qc_post_bytes else 0.0
        return {
            "scenario": name,
            "rounds": rounds,
            "n_nodes": N,
            "q_init": q_init,
            "q_final": q_cur,
            "qc_pre_kib_med": round(pre_med_b / 1024.0, 2),
            "qc_pre_bytes_med": int(round(pre_med_b)),
            "qc_post_kib_med": round(post_med_b / 1024.0, 2) if qc_post_bytes else "",
            "qc_post_bytes_med": int(round(post_med_b)) if qc_post_bytes else "",
            "round_med_ms": round(float(np.median(arr)), 2),
            "round_iqr_ms": round(float(np.percentile(arr, 75) - np.percentile(arr, 25)), 2),
            "round_p95_ms": round(float(np.percentile(arr, 95)), 2),
            "reserve_sigs_sent": reserve_sigs_sent,
            "quarantine_downtime_ms": round(quarantine_downtime_ms, 3),
        }
    finally:
        for p in procs:
            p.terminate()
        for ptr in sig_ptrs.values():
            oqs.lib.OQS_SIG_free(ptr)
        cleanup_netns(N)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--validator", action="store_true")
    ap.add_argument("--liboqs", default="/usr/local/lib/liboqs.so")
    ap.add_argument("--vid", type=int, default=0)
    ap.add_argument("--cohort", type=int, default=0)
    ap.add_argument("--alg", default="ML-DSA-65")
    ap.add_argument("--bind-ip", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=19000)
    ap.add_argument("--is-reserve", action="store_true")
    ap.add_argument("--out", default="proto_validation.csv")
    args = ap.parse_args()

    if args.validator:
        run_validator(args)
        return

    oqs = LibOQS(args.liboqs)
    mayo = oqs.resolve(["MAYO-3"])
    mldsa = oqs.resolve(["ML-DSA-65"])
    slhf = oqs.resolve(["SLH_DSA_PURE_SHA2_192F", "SLH-DSA-SHA2-192f", "SPHINCS+-SHA2-192f-simple"])
    c3 = oqs.resolve([
        "SDitH3-L3-gf2-fast",
        "SDitH-L3-gf2-fast",
        "SDitH3_L3_gf2_fast",
        "SDitH3-L3-gf2-short",
        "SDitH3-L3",
        "SDitH-L3",
        "SDitH",
    ])
    print(f"Resolved liboqs 0.17.0 algorithms: V1={mayo}, V2={mldsa}, V3/C3={c3}, Reserve={slhf}")
    for lbl, alg in [("V1", mayo), ("V2", mldsa), ("V3/C3", c3), ("Reserve", slhf)]:
        pk_b, sig_b = oqs.alg_sizes(alg)
        print(f"  {lbl:7s} ({alg}): PK={pk_b} B, Sig_max={sig_b} B")

    rows = []

    r1 = run_scenario(
        oqs,
        args.liboqs,
        "ResK3_Normal_f2",
        [(mayo, 5), (mldsa, 5), (slhf, 2)],
        q_init=10,
        fast_cohorts={0, 1},
        f_val=2,
        rounds=15,
        kill_fast=0,
    )
    assert r1["reserve_sigs_sent"] == 0, "Dormant reserve signed during fault-free run!"
    rows.append(r1)
    print("Scenario 1 PASS:", r1)

    r2 = run_scenario(
        oqs,
        args.liboqs,
        "ResK3_Fallback_f2",
        [(mayo, 5), (mldsa, 5), (slhf, 2)],
        q_init=10,
        fast_cohorts={0, 1},
        f_val=2,
        rounds=15,
        kill_fast=2,
        delta_fb_ms=290.0,
    )
    assert r2["reserve_sigs_sent"] > 0, "Lazy reserve did not participate in fallback!"
    rows.append(r2)
    print("Scenario 2 PASS:", r2)

    r3 = run_scenario(
        oqs,
        args.liboqs,
        "ElasticK4_Quarantine_Rd40",
        [(mayo, 4), (mldsa, 4), (c3, 4), (slhf, 4)],
        q_init=12,
        fast_cohorts={0, 1, 2},
        f_val=2,
        rounds=50,
        quarantine_round=40,
        quarantine_cohort=1,
        q_post=8,
    )
    rows.append(r3)
    print("Scenario 3 PASS:", r3)

    with open(args.out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print(f"Saved {args.out}")


if __name__ == "__main__":
    main()
