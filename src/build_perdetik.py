#!/usr/bin/env python3
"""
build_perdetik.py — dataset fitur PER DETIK (t = 1, 2, ..., 240 s sejak root mulai).

Langkah 1 menuju prediksi per detik. Setiap run di runs.csv diputar ulang lewat engine
inkremental (incremental.py): CSV dibaca per potongan, setiap event diproses sekali, dan
fitur pohon proses diambil tiap detik. Fitur identik dengan build_dataset_v4.graphlet_features()
pada t yang sama (dicek dengan --verify), tapi jauh lebih cepat dan hemat RAM.

Penyimpanan hemat: n-gram hanya bertambah seiring waktu, jadi per detik yang disimpan hanya
PERUBAHANNYA (delta). Baris fitur detik ke-t = jumlah delta detik 1..t.

Output (--out, default dataset_perdetik\\):
  cache\\<run_id>.pkl.gz   hasil per run (dipakai ulang kalau CSV/root_match tidak berubah)
  runs_perdetik.csv        ringkasan per run (label, family, t0, jumlah proses, status)
  vocab.json               semua n-gram yang muncul (indeks kolom)

Pemakaian:
  py build_perdetik.py --runs runs.csv
  py build_perdetik.py --runs runs.csv --rebuild             # hitung ulang semua
  py build_perdetik.py --runs runs.csv --rebuild mal_031     # hitung ulang run tertentu
  py build_perdetik.py --runs runs.csv --verify ben_011      # cek identik dgn build_dataset_v4
  py build_perdetik.py --runs runs.csv --buang-skrip --out dataset_perdetik_noskrip
                       # ablation: tanpa event baca/buka file .ps1 sampel itu sendiri

Untuk dipakai skrip lain (train_perdetik.py):
  from build_perdetik import load_index, iter_rows
"""
import argparse, gzip, json, os, pickle, sys, time
import numpy as np
import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import build_dataset_v4 as bd
import incremental
from incremental import LiveEngine

CACHE_VERSION = 2   # 2: --buang-skrip juga membuang event file tanpa nama
TS_FMT = "%Y-%m-%d %H:%M:%S.%f"
FLAG_KEYS = list(bd.FLAGS)
STRUCT_KEYS = ["n_events", "n_threads", "n_procs", "n_proc_noargs", "n_net_connect",
               "n_dir_unique"]


# ------------------------------------------------------------------ satu run
def compute_run(row, horizon, step, chunksize, lag, buang_skrip=False):
    """putar ulang CSV satu run; kembalikan dict hasil per detik (delta n-gram)."""
    match = str(row["root_match"]).strip()
    secs = [round(step * k, 6) for k in range(1, int(round(horizon / step)) + 1)]
    deltas, flags, struct, prev = [], [], [], {}
    info = {}

    def on_root(puid, inf):
        info.update(inf, root=puid)

    def on_snap(root, tree, tc):
        ng, fl, st = tree.snapshot()
        d = {}
        for k, v in ng.items():                     # n-gram hanya bertambah -> simpan selisih
            dv = v - prev.get(k, 0)
            if dv:
                d[k] = dv
        prev.clear(); prev.update(ng)
        deltas.append(d)
        flags.append([fl[k] for k in FLAG_KEYS])
        struct.append([st[k] for k in STRUCT_KEYS])
        info["t0"] = tree.t0

    eng = LiveEngine(None, on_root=on_root, on_snapshot=on_snap, step=step,
                     horizon=horizon, fixed_root=match, skip_script_file=buang_skrip)
    ts0, n_rows = None, 0
    reader = pd.read_csv(row["csv_path"], dtype=str, keep_default_na=False,
                         on_bad_lines="warn", chunksize=chunksize)
    for c in reader:
        ts = pd.to_datetime(c["timestamp"], format=TS_FMT, errors="coerce")
        ok = ts.notna()
        c, ts = c[ok], ts[ok]
        if c.empty:
            continue
        if ts0 is None:
            ts0 = ts.min()
        c = c.assign(t=(ts - ts0).dt.total_seconds())
        n_rows += len(c)
        eng.push(c.to_dict("records"))
        eng.advance(float(c["t"].max()) - lag)
        if eng.done:                                  # checkpoint terakhir sudah lewat
            break
    reader.close()
    eng.advance(float("inf"))

    if "root" not in info:
        return dict(ok=False, reason=f"root tak ditemukan untuk '{match}'", rows_read=n_rows)
    tree = eng.trees[info["root"]]
    return dict(ok=True, secs=secs[:len(deltas)], deltas=deltas,
                flags=np.array(flags, np.float32), struct=np.array(struct, np.float32),
                root=info["root"], root_name=info.get("name", ""), cmd=info.get("cmd", ""),
                t0=info.get("t0"), n_members=len(tree.members), rows_read=n_rows,
                skipped=tree.skipped, skipped_noname=tree.skipped_noname)


def cache_key(row, horizon, step, buang_skrip=False, token=1, ps=0):
    p = os.path.abspath(row["csv_path"])
    st = os.stat(p)
    key = dict(v=CACHE_VERSION, csv=p, size=st.st_size, mtime=int(st.st_mtime),
               root=str(row["root_match"]).strip().lower(), horizon=horizon, step=step,
               ngram=list(bd.NGRAM_RANGE), buang_skrip=bool(buang_skrip), token=int(token))
    if ps:                                         # hanya bila dipakai -> cache lama tetap valid
        key.update(ps=int(ps), script_kat=[k for k, _ in incremental.SCRIPT_KAT] if ps >= 2 else [])
    return key


# ------------------------------------------------------------------ dipakai skrip lain
def load_index(out_dir):
    """ringkasan run + vocab."""
    idx = pd.read_csv(os.path.join(out_dir, "runs_perdetik.csv"), dtype={"family": str})
    with open(os.path.join(out_dir, "vocab.json"), encoding="utf-8") as fh:
        vocab = json.load(fh)
    return idx, vocab


def load_run(out_dir, run_id):
    with gzip.open(os.path.join(out_dir, "cache", f"{run_id}.pkl.gz"), "rb") as fh:
        return pickle.load(fh)["res"]


def iter_rows(res, vocab, dtype=np.float32):
    """hasilkan (t, idx_ngram, count_ngram, flags, struct) per detik — kumulatif dari delta."""
    cur = {}
    for t, d, fl, st in zip(res["secs"], res["deltas"], res["flags"], res["struct"]):
        for k, v in d.items():
            i = vocab.get(k)
            if i is not None:
                cur[i] = cur.get(i, 0) + v
        if cur:
            ids = np.fromiter(cur.keys(), np.int64, len(cur))
            vals = np.fromiter(cur.values(), dtype, len(cur))
        else:
            ids, vals = np.zeros(0, np.int64), np.zeros(0, dtype)
        yield t, ids, vals, fl, st


# ------------------------------------------------------------------ verifikasi
def verify(out_dir, row, checkpoints):
    """bandingkan dengan build_dataset_v4.graphlet_features pada beberapa detik."""
    res = load_run(out_dir, row["run_id"])
    df = bd.load_capture(row["csv_path"])
    procs = bd.process_table(df)
    m = str(row["root_match"]).strip()
    root = bd.find_root(df, procs, m)
    pu = bd.descendants(procs, root)
    t0 = procs[root]["tstart"]
    user = bd._user_from(df)
    cum, ok = {}, 0
    want = set(checkpoints)
    for t, d, fl, st in zip(res["secs"], res["deltas"], res["flags"], res["struct"]):
        for k, v in d.items():
            cum[k] = cum.get(k, 0) + v
        ti = int(round(t))
        if ti not in want:
            continue
        ng, fl2, st2 = bd.graphlet_features(df, pu, m, user, t0 + t)
        same = (cum == ng and list(fl) == [fl2[k] for k in FLAG_KEYS]
                and [int(x) for x in st] == [int(st2[k]) for k in STRUCT_KEYS])
        ok += same
        if not same:
            print(f"  ! t={ti}s BEDA")
    print(f"  verifikasi {row['run_id']}: identik {ok}/{len(want)} detik")


# ------------------------------------------------------------------ main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", required=True)
    ap.add_argument("--out", default="dataset_perdetik")
    ap.add_argument("--horizon", type=float, default=float(max(bd.CHECKPOINTS)),
                    help="detik terakhir (default checkpoint terakhir build_dataset_v4)")
    ap.add_argument("--step", type=float, default=1.0)
    ap.add_argument("--chunksize", type=int, default=500_000)
    ap.add_argument("--lag", type=float, default=60.0,
                    help="jendela pengurutan event (detik); besar = aman untuk file")
    ap.add_argument("--token", type=int, choices=[1, 2, 3, 4, 5, 6], default=1,
                    help="skema token: 1 = asli, 2 = diperkaya (kategori DLL, proses anak, "
                         "area registry, tipe file)")
    ap.add_argument("--ps", type=int, choices=[0, 1, 2], default=0,
                    help="baris PS.ScriptBlock (4104): 0 = ikut skema token, 1 = abaikan, "
                         "2 = abaikan + fitur Script:<kategori> (lihat incremental.SCRIPT_KAT)")
    ap.add_argument("--buang-skrip", action="store_true",
                    help="ablation: abaikan event File.* pada file .ps1 sampel itu sendiri "
                         "(pakai --out berbeda, mis. dataset_perdetik_noskrip)")
    ap.add_argument("--rebuild", nargs="*", metavar="RUN_ID")
    ap.add_argument("--verify", nargs="*", metavar="RUN_ID",
                    help="cek fitur identik dgn build_dataset_v4 (lambat; baca CSV penuh)")
    a = ap.parse_args()
    incremental.set_skema(a.token)
    incremental.set_ps(a.ps)
    if a.token > 1:
        print(f"Skema token {a.token} (diperkaya)")
    if a.ps:
        print(f"PS.ScriptBlock: {'diabaikan' if a.ps == 1 else 'diabaikan + fitur Script:*'}")

    runs = pd.read_csv(a.runs, dtype=str, keep_default_na=False)
    cache_dir = os.path.join(a.out, "cache")
    os.makedirs(cache_dir, exist_ok=True)
    rebuild_all = a.rebuild is not None and len(a.rebuild) == 0
    rebuild_ids = set(a.rebuild or [])

    summary, vocab = [], {}
    t_all = time.time()
    for _, row in runs.iterrows():
        rid = row["run_id"]
        base = dict(run_id=rid, label=row["label"], family=row.get("family", ""),
                    root_match=row["root_match"], csv_path=row["csv_path"])
        if not os.path.exists(row["csv_path"]):
            print(f"[{rid}] ! CSV tidak ditemukan: {row['csv_path']} (dilewati)")
            summary.append(dict(base, status="csv_hilang"))
            continue
        f = os.path.join(cache_dir, f"{rid}.pkl.gz")
        key = cache_key(row, a.horizon, a.step, a.buang_skrip, a.token, a.ps)
        res = None
        if not (rebuild_all or rid in rebuild_ids) and os.path.exists(f):
            try:
                with gzip.open(f, "rb") as fh:
                    saved = pickle.load(fh)
                if saved.get("key") == key:
                    res = saved["res"]
                    print(f"[{rid}] dari cache")
            except Exception as e:
                print(f"[{rid}] cache rusak ({e}), hitung ulang")
        if res is None:
            t1 = time.time()
            size = os.path.getsize(row["csv_path"]) / 2**20
            print(f"[{rid}] {row['label']} <- {os.path.basename(row['csv_path'])} ({size:.0f} MB) ...",
                  flush=True)
            res = compute_run(row, a.horizon, a.step, a.chunksize, a.lag, a.buang_skrip)
            with gzip.open(f, "wb") as fh:
                pickle.dump(dict(key=key, res=res), fh, protocol=pickle.HIGHEST_PROTOCOL)
            if res["ok"]:
                print(f"    {res['n_members']} proses di pohon, {len(res['secs'])} detik, "
                      f"{res['rows_read']:,} baris dibaca, {time.time() - t1:.0f} s"
                      + (f", {res.get('skipped', 0):,} event file skrip + {res.get('skipped_noname', 0):,} event file tanpa nama dibuang"
                         if a.buang_skrip else ""))
        if not res["ok"]:
            print(f"    ! {res['reason']} -> run dilewati (perbaiki root_match di runs.csv)")
            summary.append(dict(base, status="root_tidak_ditemukan"))
            continue
        for d in res["deltas"]:
            for k in d:
                vocab.setdefault(k, len(vocab))
        last = res["struct"][-1]
        summary.append(dict(base, status="ok", root=res["root"], root_name=res["root_name"],
                            n_detik=len(res["secs"]), n_proses=int(last[2]),
                            n_events_akhir=int(last[0]),
                            n_event_skrip_dibuang=int(res.get("skipped", 0)),
                            n_event_tanpa_nama_dibuang=int(res.get("skipped_noname", 0)),
                            cmd=res["cmd"][:200]))

    pd.DataFrame(summary).to_csv(os.path.join(a.out, "runs_perdetik.csv"), index=False)
    with open(os.path.join(a.out, "vocab.json"), "w", encoding="utf-8") as fh:
        json.dump(vocab, fh)
    with open(os.path.join(a.out, "meta.json"), "w", encoding="utf-8") as fh:
        meta = dict(horizon=a.horizon, step=a.step, buang_skrip=bool(a.buang_skrip), token=a.token)
        if a.ps:
            meta["ps"] = a.ps
        json.dump(meta, fh)
    s = pd.DataFrame(summary)
    ok = s[s.status == "ok"]
    print(f"\nselesai dalam {time.time() - t_all:.0f} s: {len(ok)}/{len(s)} run ok "
          f"(malicious {int((ok.label == 'malicious').sum())}, benign {int((ok.label == 'benign').sum())}), "
          f"vocab {len(vocab):,} n-gram -> {a.out}\\")
    bad = s[s.status != "ok"]
    if len(bad):
        print("run bermasalah:")
        for _, r in bad.iterrows():
            print(f"   {r.run_id}: {r.status} ({r.root_match})")

    if a.verify:
        for rid in a.verify:
            r = runs[runs.run_id == rid]
            if len(r):
                verify(a.out, r.iloc[0], sorted({t for t in (1, 2, 5, 10, 30, 60, 120, 240)
                                                  if t <= a.horizon} | {int(a.horizon)}))


if __name__ == "__main__":
    main()
