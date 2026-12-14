#!/usr/bin/env python3
"""Summarize run_snapshot_bench.sh results.

Usage: analyze.py [RESULTS_DIR]   (default: ./results/perf)


For every run (s<size>-<workload>-<mode>-<iter>.{meta,json,mem}) computes:
  pause_ms      main-thread stall (fork for rdb/fork, freeze for uffd/bpf)
  total_s       trigger -> snapshot durable on disk
  base_ops      throughput before the snapshot (ops/s)
  min_ops       worst 100 ms throughput during the snapshot
  p99_base      median 100 ms p99 latency before the snapshot (ms)
  p99_worst     worst 100 ms p99 during the snapshot (ms)
  p999_worst    worst 100 ms p99.9 during the snapshot (ms)
  max_lat       max single-request latency during the snapshot (ms)
  slo_frac      fraction of 100 ms intervals during the snapshot whose p99
                exceeds max(1 ms, 5 x baseline p99)
  extra_anon_mb peak anonymous memory above baseline (COW copies, staging)
  extra_cpu_s   CPU-seconds above the baseline rate during the snapshot
Writes per-run CSV and a mean/stddev summary (markdown) to the results dir.
"""
import csv, glob, json, os, statistics as st, sys

RES = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "results", "perf")


def parse_meta(path):
    m = {}
    for line in open(path):
        p = line.rstrip("\n").replace("\t", " ").split(None, 1)
        if len(p) == 2:
            m[p[0]] = p[1].strip()
    return m


def series(path):
    j = json.load(open(path))
    tot = j["ALL STATS"]["Totals"]
    start = j["ALL STATS"]["Runtime"]["Start time"] / 1000.0
    pts = []
    for k, v in tot["Time-Serie"].items():
        pts.append((float(k), v["Count"], v.get("p99.00", 0.0),
                    v.get("p99.90", 0.0), v["Max Latency"]))
    pts.sort()
    return start, pts


def mem_samples(path):
    out = []
    for line in open(path):
        p = line.split()
        if not p:
            continue
        d = {"t": float(p[0])}
        for kv in p[1:]:
            k, _, v = kv.partition("=")
            try:
                d[k] = float(v)
            except ValueError:
                pass
        out.append(d)
    return out


def f(m, k, default=0.0):
    try:
        return float(m.get(k, default))
    except ValueError:
        return default


def analyze(meta_path):
    base = meta_path[:-5]
    m = parse_meta(meta_path)
    # file name is s<size>-<workload>-<mode>-<iter>
    mode = os.path.basename(base).split("-")[2]
    t_snap, t_done = f(m, "t_snapshot"), f(m, "t_done")
    start, pts = series(base + ".json")
    ts, td = t_snap - start, t_done - start
    interval = 0.1
    pre = [p for p in pts if ts - 8 <= p[0] < ts - 0.5]
    win = [p for p in pts if ts <= p[0] <= td + interval]
    if not pre or not win:
        return None
    base_ops = st.mean(p[1] for p in pre) / interval
    p99_base = st.median(p[2] for p in pre)
    thr = max(1.0, 5 * p99_base)
    r = {
        "size": int(m["size_gib"]), "workload": m["workload"],
        "mode": mode, "iter": int(m["iter"]),
        "base_ops": base_ops,
        "min_ops": min(p[1] for p in win) / interval,
        "mean_ops": st.mean(p[1] for p in win) / interval,
        "p99_base": p99_base,
        "p99_worst": max(p[2] for p in win),
        "p999_worst": max(p[3] for p in win),
        "max_lat": max(p[4] for p in win),
        "slo_frac": sum(p[2] > thr for p in win) / len(win),
    }
    # steady state while the scanner runs: skip the first second (freeze)
    scan = [p for p in win if p[0] >= ts + 1.0]
    if scan:
        r["p99_scan"] = st.median(p[2] for p in scan)
        r["p99_scan_worst"] = max(p[2] for p in scan)
        r["ops_scan"] = st.mean(p[1] for p in scan) / interval
    if mode == "rdb":
        r["pause_ms"] = f(m, "latest_fork_usec") / 1e3
        r["total_s"] = t_done - t_snap
    elif mode == "fork":
        r["pause_ms"] = f(m, "fork_us") / 1e3
        r["total_s"] = f(m, "total_us") / 1e6
    else:  # uffd, bpf, bpf1
        r["pause_ms"] = f(m, "freeze_us") / 1e3
        r["total_s"] = f(m, "total_us") / 1e6
    r["cmd_ms"] = f(m, "cmd_us") / 1e3
    r["start_cmd_ms"] = f(m, "start_cmd_us") / 1e3   # PRE: START stall
    for k in ("rec_wp", "rec_remove", "rec_unmap", "rec_dup", "drops",
              "uffd_faults", "max_backlog", "wp_pages", "scanned_pages",
              "image_len", "file_bytes", "wp_us", "register_us", "maps_us",
              "pre_us", "pre_wp_us", "pre_rounds", "pre_dirty_pages",
              "fz_dirty_pages", "fz_pieces", "fz_full_pages", "fz_fallbacks",
              "reprotect_us", "flip_us", "wait_us", "late_dirty"):
        r[k] = f(m, k)

    ms = mem_samples(base + ".mem")
    mpre = [s for s in ms if t_snap - 5 <= s["t"] < t_snap]
    mwin = [s for s in ms if t_snap <= s["t"] <= t_done + 0.5]
    if mpre and mwin:
        a0 = st.median(s.get("anon", 0) for s in mpre)
        r["extra_anon_mb"] = (max(s.get("anon", 0) for s in mwin) - a0) / 2**20
        c_rate = ((mpre[-1]["cpu_us"] - mpre[0]["cpu_us"]) /
                  max(1e-3, mpre[-1]["t"] - mpre[0]["t"]))
        dur = mwin[-1]["t"] - mwin[0]["t"]
        r["extra_cpu_s"] = ((mwin[-1]["cpu_us"] - mwin[0]["cpu_us"]) -
                            c_rate * dur) / 1e6
    return r


def main():
    rows = [r for r in (analyze(p) for p in sorted(glob.glob(f"{RES}/*.meta")))
            if r]
    if not rows:
        print("no runs")
        return
    keys = list(rows[0].keys())
    with open(f"{RES}/runs.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=keys, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)

    for r in rows:
        r["backlog_mb"] = r.get("max_backlog", 0) / 2**20   # bytes
    cols = [("pause_ms", "%.2f"), ("start_cmd_ms", "%.2f"),
            ("total_s", "%.1f"), ("base_ops", "%.0f"),
            ("ops_scan", "%.0f"), ("p99_base", "%.3f"), ("p99_scan", "%.3f"),
            ("p99_scan_worst", "%.2f"), ("max_lat", "%.1f"),
            ("extra_anon_mb", "%.0f"), ("backlog_mb", "%.0f"),
            ("extra_cpu_s", "%.1f"), ("rec_wp", "%.0f"),
            ("rec_remove", "%.0f"), ("drops", "%.0f")]
    order = {"rdb": 0, "fork": 1, "uffd": 2, "bpf": 3, "bpf1": 4,
             "uffdpre8": 5, "bpfpre8": 6, "uffdpre": 7, "bpfpre": 8}
    groups = {}
    for r in rows:
        groups.setdefault((r["size"], r["workload"], r["mode"]), []).append(r)
    lines = ["| size | workload | mode | n | " +
             " | ".join(c for c, _ in cols) + " |",
             "|" + "---|" * (4 + len(cols))]
    for (size, wl, mode) in sorted(groups, key=lambda g: (g[0], g[1],
                                                          order.get(g[2], 9))):
        g = groups[(size, wl, mode)]
        cells = []
        for c, fmt in cols:
            vals = [x.get(c, 0.0) for x in g]
            mu = st.mean(vals)
            sd = st.stdev(vals) if len(vals) > 1 else 0.0
            cells.append((fmt % mu) + ("" if len(vals) < 2 or sd == 0 else
                                       " ±" + (fmt % sd)))
        lines.append(f"| {size} | {wl} | {mode} | {len(g)} | " +
                     " | ".join(cells) + " |")
    out = "\n".join(lines)
    open(f"{RES}/summary.md", "w").write(out + "\n")
    print(out)


if __name__ == "__main__":
    main()
