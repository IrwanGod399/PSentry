#!/usr/bin/env python3
"""
build_dataset.py (v4) — ubah CSV etw_capture menjadi dataset graphlet berlabel.

Perubahan v4 (dari v3):
  [A1] Proses diidentifikasi dengan puid = "<pid>#<generasi>", bukan pid saja.
       Generasi naik setiap ProcessStart untuk pid itu, jadi PID yang dipakai ulang
       Windows tidak lagi tergabung. Parent/creator di-resolve ke generasi yang hidup
       saat anak dibuat, sehingga proses lama (rundown) tak bisa jadi "anak" sampel.
  [A2] Event diurutkan menurut timestamp (stable) sebelum tokenisasi, karena CSV
       ditulis dari dua ring ETW secara bergantian (urutan antar-sesi tak dijamin).

Satu CSV capture -> beberapa graphlet (satu pohon proses + thread-thread + objek
yang disentuh). Satu graphlet = satu sampel untuk model, seperti di Graphite.

Alur: bersihkan -> bentuk pohon proses -> label -> tokenisasi -> checkpoint waktu.

Pemakaian:
    py build_dataset.py --runs runs.csv --out dataset/
    python build_dataset.py --csv run_001/etw_events.csv --sha <sha256> --label malicious \
                            --run-id run_001 --family unknown --out dataset/

runs.csv (satu baris per capture):
    run_id,csv_path,label,family,root_match,network,notes
    run_001,D:\\...\\etw_events.csv,malicious,unknown,2d088ebd573a1e56...,on,
    ben_001,D:\\...\\etw_events.csv,benign,ps_admin,ben_admin.ps1,on,Run with PowerShell

  root_match = teks yang dicari (tanpa beda huruf besar/kecil) di command line untuk
  menemukan proses root: hash sampel untuk malware, nama skrip/aplikasi untuk benign.
  Graphlet = root + semua turunannya, label dari runs.csv. Berlaku sama untuk semua label.
  (Kolom lama "sha256" masih diterima sebagai root_match.)

Output di --out:
    graphlets.parquet   1 baris per graphlet (label per (run, root-pid))
    events.parquet      token per thread, sudah dinormalisasi
    features_t{N}.npz    matriks fitur n-gram + flag + struktur per checkpoint
    vocab.json          kosakata token n-gram
"""
import argparse, gzip, json, os, pickle, re, sys
import numpy as np
import pandas as pd

# ---- cache per run: naikkan angka ini kalau cara hitung token/fitur diubah,
#      supaya cache lama otomatis dihitung ulang ----
CACHE_VERSION = 4   # v4: puid (PID reuse) + event diurutkan per timestamp

# ---- checkpoint waktu (detik sejak root mulai) untuk deteksi dini (RQ1) ----
CHECKPOINTS = [1, 2, 5, 10, 20, 30, 60, 120, 240]
NGRAM_RANGE = (3, 6)          # n-gram token per thread; 3-6 terbaik di Tahap 1
FLAGS = ["REMOTE_THREAD", "UNBACKED_EXEC", "RWX", "PROTECT_CHANGED",
         "LOADLIBRARY_START", "PARENT_MISMATCH"]

# proses yang tidak pernah jadi root graphlet malicious dan sering jadi FP flag
KERNEL_PIDS = {"0", "4"}
FP_FLAG_PROCS = {"memcompression", "etwcapture.exe"}   # buang flag dari sini
LAUNCHER_NAMES = {"explorer.exe"}   # induk yang meluncurkan sampel, bukan bagian sampel


# ============================================================ normalisasi
def _norm_path(p, sha, user):
    if not p:
        return ""
    s = p
    if sha:
        s = s.replace(sha, "<SAMPLE>").replace(sha[:16], "<SAMPLE>")
    if user:
        s = re.sub(re.escape(user), "<USER>", s, flags=re.I)
    s = re.sub(r"\\Users\\[^\\]+", r"\\Users\\<USER>", s, flags=re.I)
    s = re.sub(r"Rar\$[A-Za-z0-9.]+", "Rar$<TMP>", s)
    s = re.sub(r"__PSScriptPolicyTest_[A-Za-z0-9.]+", "__PSScriptPolicyTest_<TMP>", s)
    s = re.sub(r"\{[0-9A-Fa-f-]{36}\}", "{<GUID>}", s)
    s = re.sub(r"[0-9a-f]{32,64}", "<HASH>", s, flags=re.I)
    return s


def _user_from(df):
    m = df["command_line"].str.extract(r"C:\\Users\\([^\\]+)\\", expand=False).dropna()
    m = m[~m.str.lower().isin(["public", "default", "default user", "all users"])]
    return m.iloc[0] if len(m) else ""


# ============================================================ kategori objek -> token
BROWSER_DIRS = ("user data", "\\profiles", "\\mozilla\\", "opera software", "\\chromium\\")
WALLET = ("wallet", "exodus", "electrum", "ethereum", "\\coin", "ledger", "\\keystore")
MSG = ("telegram", "discord", "signal", "whatsapp", "\\tdata")
CREDSTORE = ("login data", "cookies", "web data", "\\logins.json", "key4.db", "signons")


_AUTORUN_RE = re.compile(r"\\currentversion\\(policies\\explorer\\)?(run|runonce|runservices|runservicesonce)(\\|$)")


def _net_cat(daddr, dport):
    """tujuan jaringan -> kategori kasar: lingkup (lokal/privat/publik) + kelas port."""
    d = (daddr or "").lower()
    if not d:
        return "?"
    if d.startswith(("127.", "::1")):
        scope = "loopback"
    elif (d.startswith(("10.", "192.168.", "169.254.", "fe80:", "fc", "fd"))
          or re.match(r"^172\.(1[6-9]|2\d|3[01])\.", d)):
        scope = "private"
    else:
        scope = "public"
    try:
        port = int(dport)
    except (TypeError, ValueError):
        port = -1
    pc = {443: "443", 80: "80", 53: "53"}.get(port, "hi" if port >= 1024 else ("lo" if port >= 0 else "?"))
    return f"{scope}_{pc}"


def _obj_token(ev, name):
    """event + kategori objek -> token ringkas, tanpa path spesifik (anti-leak)."""
    p = (name or "").lower()
    kind = ev.split(".", 1)[0]           # File / Reg / Net / Image / dll
    op = ev.split(".", 1)[1] if "." in ev else ev

    if ev.startswith("File."):
        for keys, tag in [(CREDSTORE, "cred_store"), (WALLET, "wallet"), (MSG, "messenger"),
                          (BROWSER_DIRS, "browser"), (("\\appdata\\roaming",), "appdata"),
                          (("\\appdata\\local",), "appdata"),
                          (("\\windows\\", "\\syswow64\\", "\\system32\\"), "system"),
                          (("\\temp\\",), "temp"),
                          (("\\desktop", "\\documents", "\\downloads"), "userdoc")]:
            if any(k in p for k in keys):
                return f"File.{op}:{tag}"
        return f"File.{op}:other" if p else f"File.{op}"
    if ev.startswith("Reg."):
        if _AUTORUN_RE.search(p):                 # hanya key Run/RunOnce yang sebenarnya
            return f"Reg.{op}:autorun"
        for k, tag in [("machineguid", "crypto_id"), ("cryptography", "crypto"),
                       ("systemcertificates", "cert"),
                       ("policies", "policy"), ("networklist", "net_profile")]:
            if k in p:
                return f"Reg.{op}:{tag}"
        return f"Reg.{op}"
    if ev.startswith("Net."):
        daddr, _, dport = (name or "").partition("|")
        return f"Net.{op}:{_net_cat(daddr, dport)}"
    return ev


# ============================================================ satu capture
def load_capture(path):
    df = pd.read_csv(path, dtype=str, keep_default_na=False, on_bad_lines="warn")
    # detik float sejak awal file (stabil walau lewat tengah malam tak dibahas di sini)
    ts = pd.to_datetime(df["timestamp"], format="%Y-%m-%d %H:%M:%S.%f", errors="coerce")
    df["t"] = (ts - ts.min()).dt.total_seconds()
    bad = int(df["t"].isna().sum())
    if bad:
        print(f"    ! {bad} baris timestamp tak terbaca, dibuang")
        df = df[df["t"].notna()]
    # [A2] urutkan global per waktu; 'stable' menjaga urutan asli untuk timestamp sama
    df = df.sort_values("t", kind="stable").reset_index(drop=True)
    df["pid"] = df["pid"].astype(str)
    assign_puid(df)
    return df


# ============================================================ [A1] identitas proses unik
def assign_puid(df):
    """puid = "<pid>#<gen>". gen 0 = proses yang sudah ada sebelum capture (atau tak terlihat
    start-nya); gen k = ProcessStart ke-k untuk pid itu. df harus sudah terurut waktu."""
    gen = df["event"].eq("ProcessStart").astype(int).groupby(df["pid"]).cumsum()
    df["puid"] = df["pid"] + "#" + gen.astype(str)


def _start_index(df):
    """pid -> list (t_start, puid) dari ProcessStart, terurut waktu."""
    idx = {}
    st = df[df.event == "ProcessStart"]
    for pid, t, pu in zip(st.pid, st.t, st.puid):
        idx.setdefault(pid, []).append((t, pu))
    return idx


def _resolve(idx, pid, t):
    """generasi pid yang hidup pada waktu t (start terakhir <= t); tanpa start -> gen 0."""
    if not pid:
        return ""
    best = f"{pid}#0"
    for ts, pu in idx.get(pid, ()):
        if ts <= t:
            best = pu
        else:
            break
    return best


def process_table(df):
    """1 baris per puid: nama, parent/creator (puid), waktu mulai, jenis event awal."""
    idx = _start_index(df)
    procs = {}
    starts = df[df.event.isin(["ProcessStart", "ProcessRundown"])]
    for r in starts.itertuples(index=False):
        pu = r.puid
        # satu puid = satu generasi; ambil baris pertama (Start atau Rundown)
        if pu in procs:
            continue
        creator_pid = r.creator_pid or r.ppid
        procs[pu] = dict(puid=pu, pid=r.pid,
                         # [A1] parent = generasi ppid yang hidup saat proses ini dibuat
                         parent=_resolve(idx, r.ppid, r.t),
                         creator=_resolve(idx, creator_pid, r.t),
                         name=(r.process_name or "").lower(), image=r.image,
                         cmd=r.command_line, tstart=r.t, ev=r.event)
    # proses yang hanya muncul lewat event lain (tak ada start/rundown): pakai info seadanya
    g = df.groupby("puid")
    for pu, nm, pid, t0 in zip(g.process_name.first().index, g.process_name.first().values,
                               g.pid.first().values, g.t.min().values):
        if pu not in procs:
            procs[pu] = dict(puid=pu, pid=pid, parent="", creator="", name=(nm or "").lower(),
                             image="", cmd="", tstart=t0, ev="")
    return procs


def descendants(procs, root):
    """root + semua turunan (lewat parent ATAU creator). Hanya proses yang dibuat SELAMA
    capture (ProcessStart) dan tidak lebih awal dari induknya yang bisa menjadi anak."""
    children = {}
    for pu, p in procs.items():
        if p["ev"] != "ProcessStart":
            continue
        for par in {p["parent"], p["creator"]}:
            if par and par != pu:
                children.setdefault(par, []).append(pu)
    out, stack = {root}, [root]
    while stack:
        cur = stack.pop()
        for ch in children.get(cur, ()):
            if ch not in out and procs[ch]["tstart"] >= procs[cur]["tstart"]:
                out.add(ch); stack.append(ch)
    return out


def find_root(df, procs, match):
    """root = proses yang command line-nya memuat `match` (tanpa beda huruf besar/kecil).
    Kalau lebih dari satu: utamakan yang dibuat SELAMA capture (ProcessStart) daripada
    yang sudah ada sebelumnya (Rundown), lalu yang paling awal."""
    m = (match or "").strip().lower()
    if not m:
        return None
    cands = [(p["ev"] != "ProcessStart", p["tstart"], pu)
             for pu, p in procs.items() if m in (p["cmd"] or "").lower()]
    return min(cands)[2] if cands else None


# ============================================================ tokenisasi per thread
def thread_sequences(df, puids, sha, user, tcut=None):
    """urutan token per (puid, tid), sesuai urutan waktu df, dibatasi t<=tcut jika ada."""
    sub = df[df.puid.isin(puids)]
    if tcut is not None:
        sub = sub[sub.t <= tcut]
    seqs = {}
    for r in sub.itertuples(index=False):
        ev = r.event
        if ev in ("ProcessStart", "ProcessStop", "ProcessRundown", "ThreadStop"):
            continue
        if ev in ("ThreadStart", "ThreadRundown"):
            tok = "ThreadStart"
            fl = getattr(r, "flags", "")
            if fl and r.process_name.lower() not in FP_FLAG_PROCS:
                for f in fl.split(";"):
                    if f:
                        tok += f"|{f}"
        else:
            if ev.startswith("Net."):
                name = f"{r.net_daddr}|{r.net_dport}"      # dipakai _obj_token -> kategori tujuan
            else:
                name = r.file_name or r.key_name
            tok = _obj_token(ev, name)
        seqs.setdefault((r.puid, r.tid), []).append(tok)
    return seqs


def _no_args(cmd):
    """True kalau command line hanya berisi path exe (dengan/tanpa tanda kutip), tanpa argumen."""
    c = (cmd or "").strip()
    if not c:
        return False                       # tak ada info command line: jangan dihitung
    if c.startswith('"'):
        end = c.find('"', 1)
        rest = c[end + 1:] if end > 0 else ""
    else:
        parts = c.split(None, 1)
        rest = parts[1] if len(parts) > 1 else ""
    return rest.strip() == ""


def ngrams(tokens, lo, hi):
    out = []
    for n in range(lo, hi + 1):
        out += ["_".join(tokens[i:i + n]) for i in range(len(tokens) - n + 1)]
    return out


def graphlet_features(df, puids, sha, user, tcut):
    """fitur satu graphlet pada checkpoint tcut: n-gram + flag + struktur."""
    seqs = thread_sequences(df, puids, sha, user, tcut)
    ngram_counts = {}
    for toks in seqs.values():
        for g in ngrams(toks, *NGRAM_RANGE):
            ngram_counts[g] = ngram_counts.get(g, 0) + 1

    sub = df[df.puid.isin(puids) & (df.t <= tcut)]
    flag_counts = {f: 0 for f in FLAGS}
    for fl, nm in zip(sub["flags"], sub["process_name"]):
        if fl and nm.lower() not in FP_FLAG_PROCS:
            for f in fl.split(";"):
                if f in flag_counts:
                    flag_counts[f] += 1
    struct = dict(
        n_events=len(sub),
        n_threads=sub[sub.event == "ThreadStart"][["puid", "tid"]].drop_duplicates().shape[0],
        n_procs=sub.puid.nunique(),
        # proses di graphlet yang dijalankan tanpa argumen (hanya path exe), sampai checkpoint ini
        n_proc_noargs=int(sub[sub.event.isin(["ProcessStart", "ProcessRundown"])]
                          .drop_duplicates("puid").command_line.map(_no_args).sum()),
        n_net_connect=(sub.event == "Net.TCP.Connectionattempted").sum()
                      + (sub.event == "Net.TCP.Reconnectattempted").sum(),
        n_dir_unique=sub[sub.event.str.startswith("File.")].file_name
                     .map(lambda s: s.rsplit("\\", 1)[0] if s else "").nunique(),
    )
    return ngram_counts, flag_counts, struct


# ============================================================ pipeline satu run
def root_match_of(row):
    return str(row.get("root_match", "") or row.get("sha256", "") or "").strip()


def build_run(row, user_override=None):
    """1 run -> 1 graphlet: root (dicari lewat root_match) + semua turunannya.
    Cara ini sama untuk malicious dan benign, supaya kedua kelas sebanding.
    Proses latar Windows (services, svchost, winlogon, dll.) tidak ikut."""
    df = load_capture(row["csv_path"])
    match = root_match_of(row)
    user = user_override or _user_from(df)
    procs = process_table(df)

    if not match:
        print(f"  ! {row['run_id']}: kolom root_match kosong, run dilewati")
        return [], df, procs, user
    root = find_root(df, procs, match)
    if root is None:
        print(f"  ! {row['run_id']}: root tak ditemukan (tak ada command line yang memuat '{match}')")
        return [], df, procs, user
    puids = descendants(procs, root)
    return [dict(run_id=row["run_id"], root=root, puids=sorted(puids),
                 pids=sorted({procs[p]["pid"] for p in puids}),
                 label=row["label"], family=row.get("family", ""),
                 root_name=procs[root]["name"], t0=procs[root]["tstart"])], df, procs, user


# ============================================================ cache per run
def cache_key(row):
    """Identitas hasil olahan satu run. Kalau salah satunya berubah, run dihitung ulang.
    label/family TIDAK termasuk: keduanya ditempel ulang dari runs.csv setiap kali."""
    path = os.path.abspath(row["csv_path"])
    st = os.stat(path)
    return dict(version=CACHE_VERSION, csv=path, size=st.st_size, mtime=int(st.st_mtime),
                root_match=root_match_of(row).lower(), checkpoints=CHECKPOINTS,
                ngram=list(NGRAM_RANGE))


def compute_run(row):
    """Bagian mahal: baca CSV, bentuk graphlet, token, fitur per checkpoint."""
    gs, df, procs, user = build_run(row)
    res = dict(graphlets=[], events=[], feats={tc: [] for tc in CHECKPOINTS})
    for g in gs:
        gid = f"{g['run_id']}:{g['root']}"
        g["graphlet_id"] = gid
        res["graphlets"].append(g)
        seqs = thread_sequences(df, set(g["puids"]), root_match_of(row), user)
        for (pu, tid), toks in seqs.items():
            res["events"].append(dict(graphlet_id=gid, puid=pu, pid=pu.split("#")[0], tid=tid,
                                      n=len(toks), tokens=" ".join(toks)))
        for tc in CHECKPOINTS:
            ng, fl, st = graphlet_features(df, set(g["puids"]), root_match_of(row),
                                           user, g["t0"] + tc)
            res["feats"][tc].append(dict(graphlet_id=gid, ngram=ng, flags=fl,
                                         struct={k: float(v) for k, v in st.items()}))
    return res


def load_or_compute(row, cache_dir, force):
    rid = row["run_id"]
    f = os.path.join(cache_dir, f"{rid}.pkl.gz")
    key = cache_key(row)
    if not force and os.path.exists(f):
        try:
            with gzip.open(f, "rb") as fh:
                saved = pickle.load(fh)
            if saved.get("key") == key:
                print(f"[{rid}] dari cache ({len(saved['res']['graphlets'])} graphlet)")
                return saved["res"]
            print(f"[{rid}] cache usang (CSV/root_match/versi berubah), hitung ulang")
        except Exception as e:
            print(f"[{rid}] cache rusak ({e}), hitung ulang")
    print(f"[{rid}] {row['label']} <- {row['csv_path']}")
    res = compute_run(row)
    with gzip.open(f, "wb") as fh:
        pickle.dump(dict(key=key, res=res), fh, protocol=pickle.HIGHEST_PROTOCOL)
    for g in res["graphlets"]:
        print(f"    graphlet {g['graphlet_id']}: {len(g['puids'])} proses")
    return res


# ============================================================ main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", help="runs.csv metadata")
    ap.add_argument("--csv"); ap.add_argument("--sha", "--root-match", dest="sha", default="")
    ap.add_argument("--label", default="malicious"); ap.add_argument("--run-id", default="run")
    ap.add_argument("--family", default="unknown")
    ap.add_argument("--out", default="dataset")
    ap.add_argument("--rebuild", nargs="*", metavar="RUN_ID",
                    help="abaikan cache: tanpa argumen = semua run, atau sebut run_id tertentu")
    args = ap.parse_args()

    if args.runs:
        runs = pd.read_csv(args.runs, dtype=str, keep_default_na=False)
    else:
        runs = pd.DataFrame([dict(run_id=args.run_id, csv_path=args.csv, label=args.label,
                                  family=args.family, root_match=args.sha)])
    os.makedirs(args.out, exist_ok=True)
    cache_dir = os.path.join(args.out, "cache")
    os.makedirs(cache_dir, exist_ok=True)
    rebuild_all = args.rebuild is not None and len(args.rebuild) == 0
    rebuild_ids = set(args.rebuild or [])

    all_g, all_ev, feat_rows = [], [], {t: [] for t in CHECKPOINTS}
    for _, row in runs.iterrows():
        rid = row["run_id"]
        if not os.path.exists(row["csv_path"]):
            print(f"[{rid}] ! CSV tidak ditemukan: {row['csv_path']} (dilewati)")
            continue
        force = rebuild_all or rid in rebuild_ids
        res = load_or_compute(row, cache_dir, force)
        # label & family selalu diambil dari runs.csv terbaru
        lab, fam = row["label"], row.get("family", "")
        for g in res["graphlets"]:
            g = dict(g, label=lab, family=fam)
            all_g.append({k: (json.dumps(v) if k in ("pids", "puids") else v) for k, v in g.items()})
        all_ev.extend(res["events"])
        for tc in CHECKPOINTS:
            for r in res["feats"].get(tc, []):
                feat_rows[tc].append(dict(r, label=lab, family=fam))

    # vocab dibangun ulang dari semua run (murah; tak perlu di-cache)
    vocab = {}
    for tc in CHECKPOINTS:
        for r in feat_rows[tc]:
            for k in r["ngram"]:
                vocab.setdefault(k, len(vocab))

    # tulis
    pd.DataFrame(all_g).to_parquet(os.path.join(args.out, "graphlets.parquet"))
    pd.DataFrame(all_ev).to_parquet(os.path.join(args.out, "events.parquet"))
    json.dump(vocab, open(os.path.join(args.out, "vocab.json"), "w"))
    for tc in CHECKPOINTS:
        rows = feat_rows[tc]
        if not rows:
            continue
        X = np.zeros((len(rows), len(vocab)), dtype=np.float32)
        F = np.zeros((len(rows), len(FLAGS)), dtype=np.float32)
        S, y, fam, gid = [], [], [], []
        struct_keys = list(rows[0]["struct"].keys())
        for i, r in enumerate(rows):
            for k, c in r["ngram"].items():
                X[i, vocab[k]] = c
            for j, f in enumerate(FLAGS):
                F[i, j] = r["flags"][f]
            S.append([r["struct"][k] for k in struct_keys])
            y.append(1 if r["label"] == "malicious" else 0)
            fam.append(r["family"]); gid.append(r["graphlet_id"])
        np.savez_compressed(os.path.join(args.out, f"features_t{tc}.npz"),
                            X=X, flags=F, struct=np.array(S, np.float32),
                            y=np.array(y), family=np.array(fam), graphlet_id=np.array(gid),
                            struct_keys=np.array(struct_keys), flag_keys=np.array(FLAGS))
    print(f"\nselesai: {len(all_g)} graphlet, vocab {len(vocab)} n-gram -> {args.out}/")


if __name__ == "__main__":
    main()
