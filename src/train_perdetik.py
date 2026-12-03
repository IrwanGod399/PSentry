#!/usr/bin/env python3
"""
train_perdetik.py — SATU model untuk semua detik (langkah 2 prediksi per detik).

Masukan : folder hasil build_perdetik.py (default dataset_perdetik\\).
Keluaran: folder hasil_perdetik\\ + model_perdetik\\ (dipakai monitor di langkah 3).

Ide:
  - Setiap run dipotong di banyak detik (t = 1..horizon). Setiap potongan = satu baris data
    latih dengan fitur kumulatif sampai detik itu + t sendiri. Satu model belajar mengenali
    pola di detik berapa pun.
  - Latih memakai jadwal detik (rapat di awal, jarang di akhir) supaya ringan; EVALUASI
    memakai SEMUA detik.
  - CV StratifiedGroupKFold per family/grup: semua potongan satu run (dan satu family)
    selalu di fold yang sama. Kolom n-gram dipilih dari data latih saja per fold.

Yang dilaporkan (rata-rata ± std beberapa seed):
  1. metrik per detik  : ROC-AUC, PR-AUC, TPR@FPR=0, FPR@ambang — model utama
  2. baseline "bodoh"  : model yang hanya memakai jumlah event/thread/proses/koneksi/dir + t.
                         Kalau hampir sama bagusnya dengan model utama -> model memakai jalan pintas.
  3. AUC "aktif"       : per detik, hanya run yang MASIH AKTIF (ada event baru dalam 5 s
                         terakhir). Menghilangkan keuntungan dari "benign sudah selesai".
  4. aturan keputusan  : alert kalau p >= ambang selama k detik berturut-turut.
                         Tingkat deteksi, time-to-detect (median), dan alarm palsu benign.

Pemakaian:
  py train_perdetik.py
  py train_perdetik.py --data dataset_perdetik --folds 5 --seeds 3
  py train_perdetik.py --fitur prop          # n-gram sebagai proporsi (lebih tahan durasi)
  py train_perdetik.py --tanpa-struct        # ablation: tanpa fitur struktur
"""
import argparse, json, os, shutil, sys, time, warnings
import numpy as np
import pandas as pd
import scipy.sparse as sp
import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import roc_auc_score, average_precision_score, roc_curve
from sklearn.model_selection import StratifiedGroupKFold

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from build_perdetik import load_index, load_run, iter_rows, STRUCT_KEYS, FLAG_KEYS

BASE_STRUCT = ["n_events", "n_threads", "n_procs", "n_net_connect", "n_dir_unique"]


# ------------------------------------------------------------------ fitur
def train_schedule(h):
    s = list(range(1, min(10, h) + 1)) + list(range(12, min(30, h) + 1, 2)) \
        + list(range(35, h + 1, 5))
    if h not in s:
        s.append(h)
    return sorted(set(s))


def extra_names(no_struct, jendela=0):
    names = [f"FLAG:{k}" for k in FLAG_KEYS]
    if not no_struct:
        names += [f"STRUCT:{k}" for k in STRUCT_KEYS]
    # mode jendela: tanpa fitur t, supaya model bisa dipakai di detik berapa pun (> horizon latih)
    return names if jendela else names + ["t"]


def row_features(ids, vals, fl, st, t, mode, no_struct, with_t=True):
    """(ids n-gram, nilai n-gram, vektor ekstra) untuk satu detik."""
    if mode == "prop":
        tot = vals.sum()
        v = vals / tot if tot > 0 else vals
    elif mode == "binary":
        v = np.ones_like(vals)
    else:                                        # log
        v = np.log1p(vals)
    extra = list(fl)
    if not no_struct:
        extra += list(np.log1p(np.maximum(st, 0)))
    if with_t:
        extra.append(t)
    return ids, v.astype(np.float32), np.array(extra, np.float32)


def iter_rows_window(res, vocab, W, dtype=np.float32):
    """seperti iter_rows, tapi n-gram/flag/struct = aktivitas dalam W detik terakhir
    (kumulatif(t) - kumulatif(t-W)). Identik dengan PerDetikScorer mode jendela di monitor."""
    from collections import deque
    win, hist = {}, deque()
    cum_fl, cum_st = [], []
    for t, d, fl, st in zip(res["secs"], res["deltas"], res["flags"], res["struct"]):
        dd = {}
        for k, v in d.items():
            i = vocab.get(k)
            if i is not None:
                dd[i] = dd.get(i, 0) + v
                win[i] = win.get(i, 0) + v
        hist.append(dd)
        if len(hist) > W:
            for i, v in hist.popleft().items():
                r = win[i] - v
                if r: win[i] = r
                else: del win[i]
        cum_fl.append(np.asarray(fl, np.float64)); cum_st.append(np.asarray(st, np.float64))
        j = len(cum_fl) - 1
        fl_w = cum_fl[j] - (cum_fl[j - W] if j - W >= 0 else 0)
        st_w = cum_st[j] - (cum_st[j - W] if j - W >= 0 else 0)
        if win:
            ids = np.fromiter(win.keys(), np.int64, len(win))
            vals = np.fromiter(win.values(), dtype, len(win))
        else:
            ids, vals = np.zeros(0, np.int64), np.zeros(0, dtype)
        yield t, ids, vals, fl_w, st_w, st


def skip_awal(res, S):
    """ablation: buang semua aktivitas S detik pertama (fase start-up PowerShell).
    n-gram dihitung mulai detik S+1; flag & struct = kumulatif(t) - kumulatif(S)."""
    if not S:
        return res
    secs = list(res["secs"])
    j = max([i for i, t in enumerate(secs) if t <= S], default=-1)
    fl0 = np.asarray(res["flags"][j], np.float64) if j >= 0 else 0
    st0 = np.asarray(res["struct"][j], np.float64) if j >= 0 else 0
    r = dict(res)
    r["deltas"] = [({} if t <= S else d) for t, d in zip(secs, res["deltas"])]
    r["flags"] = [(np.asarray(f, np.float64) - fl0) if t > S else np.zeros_like(np.asarray(f, np.float64))
                  for t, f in zip(secs, res["flags"])]
    r["struct"] = [(np.asarray(x, np.float64) - st0) if t > S else np.zeros_like(np.asarray(x, np.float64))
                   for t, x in zip(secs, res["struct"])]
    return r


def run_matrix(res, vocab, n_vocab, mode, no_struct, secs=None, jendela=0):
    """CSR [baris per detik] x [n_vocab + ekstra]; plus array t dan struct mentah (kumulatif)."""
    data, ind, ptr, ts, raw = [], [], [0], [], []
    want = set(secs) if secs is not None else None
    if jendela:
        rows = iter_rows_window(res, vocab, jendela)
    else:
        rows = ((t, i, v, f, s_, s_) for t, i, v, f, s_ in iter_rows(res, vocab))
    for t, ids, vals, fl, st, st_cum in rows:
        ti = int(round(t))
        if want is not None and ti not in want:
            continue
        i2, v2, ex = row_features(ids, vals, fl, st, t, mode, no_struct, with_t=not jendela)
        ind.append(i2); data.append(v2)
        ind.append(np.arange(n_vocab, n_vocab + len(ex))); data.append(ex)
        ptr.append(ptr[-1] + len(i2) + len(ex))
        ts.append(ti); raw.append(st_cum)
    n_extra = len(extra_names(no_struct, jendela))
    X = sp.csr_matrix((np.concatenate(data) if data else np.zeros(0, np.float32),
                       np.concatenate(ind) if ind else np.zeros(0, np.int64), ptr),
                      shape=(len(ts), n_vocab + n_extra), dtype=np.float32)
    return X, np.array(ts), np.array(raw, np.float32)


def baseline_matrix(raw, ts):
    """fitur 'bodoh': jumlah event/thread/proses/koneksi/dir (log) + t."""
    cols = [STRUCT_KEYS.index(k) for k in BASE_STRUCT]
    return np.column_stack([np.log1p(np.maximum(raw[:, cols], 0)), ts]).astype(np.float32)


def make_groups(labels, families):
    fam = np.array([str(f).strip().lower() or "(kosong)" for f in families])
    both = sorted(str(f) for f in set(fam[labels == 1]) & set(fam[labels == 0]))
    if both:
        print(f"! PERINGATAN: family di benign DAN malicious: {both} -> dipisah per kelas")
        fam = np.array([f"{f}|{'mal' if l else 'ben'}" if f in both else f
                        for f, l in zip(fam, labels)])
    return fam


def rf(seed, n=300):
    return RandomForestClassifier(n_estimators=n, class_weight="balanced", n_jobs=-1,
                                  min_samples_leaf=2, random_state=seed)


# ------------------------------------------------------------------ metrik
def tpr_at_fpr0(y, p):
    fpr, tpr, _ = roc_curve(y, p)
    ok = fpr <= 0.0
    return float(tpr[ok].max()) if ok.any() else 0.0


def per_second_metrics(P, y, thr, active=None):
    """P: (n_run, H) OOF. kembalikan list dict per detik."""
    out = []
    for j in range(P.shape[1]):
        p = P[:, j]
        m = ~np.isnan(p)
        if active is not None:
            m &= active[:, j]
        yy, pp = y[m], p[m]
        r = dict(t=j + 1, n=int(m.sum()))
        if len(set(yy)) < 2:
            r.update(roc_auc=np.nan, pr_auc=np.nan, tpr_fpr0=np.nan, fpr_thr=np.nan)
        else:
            neg = yy == 0
            r.update(roc_auc=roc_auc_score(yy, pp), pr_auc=average_precision_score(yy, pp),
                     tpr_fpr0=tpr_at_fpr0(yy, pp), fpr_thr=float((pp[neg] >= thr).mean()))
        out.append(r)
    return out


def first_alert(p_row, thr, k):
    """detik (1-based) pertama saat p >= thr selama k detik berturut-turut; None kalau tidak."""
    run = 0
    for j, p in enumerate(p_row):
        run = run + 1 if (not np.isnan(p) and p >= thr) else 0
        if run >= k:
            return j + 1
    return None


def decision_table(P, y, thrs, ks):
    rows = []
    for thr in thrs:
        for k in ks:
            al = [first_alert(P[i], thr, k) for i in range(len(y))]
            mal = [a for a, l in zip(al, y) if l == 1]
            ben = [a for a, l in zip(al, y) if l == 0]
            det = [a for a in mal if a is not None]
            rows.append(dict(ambang=thr, k=k,
                             deteksi_malicious=len(det) / max(len(mal), 1),
                             ttd_median_s=float(np.median(det)) if det else np.nan,
                             ttd_p90_s=float(np.percentile(det, 90)) if det else np.nan,
                             alarm_palsu_benign=sum(a is not None for a in ben) / max(len(ben), 1)))
    return rows


# ------------------------------------------------------------------ main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="dataset_perdetik")
    ap.add_argument("--out", default="hasil_perdetik")
    ap.add_argument("--model-dir", default="model_perdetik")
    ap.add_argument("--folds", type=int, default=5)
    ap.add_argument("--seeds", type=int, default=3)
    ap.add_argument("--trees", type=int, default=300)
    ap.add_argument("--fitur", choices=["log", "prop", "binary"], default="log",
                    help="bentuk n-gram: log1p(jumlah) | proporsi | ada/tidak")
    ap.add_argument("--tanpa-struct", action="store_true", help="ablation: buang fitur STRUCT")
    ap.add_argument("--buang-ekstra", default="",
                    help="ablation: kolom ekstra yang tidak dipakai model, dipisah koma: flag,struct,t "
                         "(matriks tetap sama; hanya seleksi kolom). Kosong = semua dipakai (default lama)")
    ap.add_argument("--ambang", type=float, default=0.5, help="ambang untuk FPR per detik")
    ap.add_argument("--no-save", action="store_true")
    ap.add_argument("--jendela", type=int, default=0,
                    help="fitur = aktivitas N detik terakhir (jendela geser), tanpa fitur t; "
                         "0 = kumulatif sejak awal (default lama)")
    ap.add_argument("--lewati-awal", type=int, default=0,
                    help="ablation: abaikan aktivitas N detik pertama (fase start-up)")
    ap.add_argument("--grup", default="",
                    help="CSV run_id,grup: ganti kolom family dengan grup ini untuk pembagian CV "
                         "(mis. famili berbeda yang perilakunya identik digabung)")
    a = ap.parse_args()
    warnings.filterwarnings("ignore")
    t_all = time.time()
    os.makedirs(a.out, exist_ok=True)

    idx, vocab = load_index(a.data)
    meta_p = os.path.join(a.data, "meta.json")
    meta = json.load(open(meta_p, encoding="utf-8")) if os.path.exists(meta_p) else {}
    buang_skrip = bool(meta.get("buang_skrip", False))
    if int(meta.get("token", 1)) > 1:
        print(f"Dataset memakai skema token {meta.get('token')} (diperkaya)")
    if buang_skrip:
        print("Dataset ablation: event file .ps1 sampel sendiri DIBUANG (--buang-skrip)")
    idx = idx[idx.status == "ok"].reset_index(drop=True)
    if a.grup:
        gm = pd.read_csv(a.grup, dtype=str).set_index("run_id")["grup"]
        ganti = idx.run_id.map(gm)
        n_ganti = int((ganti.notna() & (ganti != idx.family)).sum())
        idx["family"] = ganti.fillna(idx.family)
        print(f"Grup CV dari {a.grup}: {n_ganti} run diganti grupnya")
    n_vocab = len(vocab)
    y = (idx.label == "malicious").astype(int).values
    groups = make_groups(y, idx.family.fillna("").values)
    H = int(idx.n_detik.min())
    if idx.n_detik.nunique() > 1:
        print(f"! n_detik berbeda antar run; dipakai yang terpendek: {H}")
    grp = {c: sorted(set(groups[y == c])) for c in (0, 1)}
    print(f"Run: {len(y)} (malicious {y.sum()}, benign {(y == 0).sum()}), horizon {H} s")
    print(f"Grup: malicious {len(grp[1])}, benign {len(grp[0])}")
    k = min(a.folds, len(grp[0]), len(grp[1]))
    if k < 2:
        sys.exit("Butuh >= 2 grup per kelas untuk CV.")
    sched = train_schedule(H)
    if a.lewati_awal:
        print(f"ABLATION: aktivitas {a.lewati_awal} detik pertama DIABAIKAN (fitur mulai detik {a.lewati_awal + 1})")
    if a.jendela:
        print(f"Mode JENDELA GESER: fitur = aktivitas {a.jendela} detik terakhir (tanpa fitur t)")
    print(f"Fitur n-gram: {a.fitur}{', tanpa STRUCT' if a.tanpa_struct else ''}; "
          f"latih pada {len(sched)} detik/run, evaluasi pada {H} detik; CV {k} fold x {a.seeds} seed")

    # ---- muat semua run sekali: baris jadwal (latih) + semua detik (evaluasi)
    print("Menyusun matriks ...", flush=True)
    tr_X, tr_run, tr_raw, tr_t = [], [], [], []
    ev = {}                        # run -> (X semua detik, raw struct, t)
    final_ids = []                 # id n-gram di detik terakhir (untuk seleksi kolom)
    for i, rid in enumerate(idx.run_id):
        res = skip_awal(load_run(a.data, rid), a.lewati_awal)
        Xa, ta, ra = run_matrix(res, vocab, n_vocab, a.fitur, a.tanpa_struct, jendela=a.jendela)
        Xa, ta, ra = Xa[:H], ta[:H], ra[:H]
        ev[i] = (Xa, ra, ta)
        sel = np.isin(ta, sched)
        tr_X.append(Xa[sel]); tr_raw.append(ra[sel]); tr_t.append(ta[sel])
        tr_run.append(np.full(sel.sum(), i))
        if a.jendela:            # jendela: n-gram bisa hilang dari detik terakhir -> pakai semua detik
            final_ids.append(set(Xa.indices[Xa.indices < n_vocab]))
        else:
            final_ids.append(set(Xa[-1].indices[Xa[-1].indices < n_vocab]))
    Xtr = sp.vstack(tr_X).tocsr()
    run_tr = np.concatenate(tr_run)
    raw_tr, t_tr = np.vstack(tr_raw), np.concatenate(tr_t)
    ytr = y[run_tr]
    n_extra = Xtr.shape[1] - n_vocab
    print(f"  {Xtr.shape[0]:,} baris latih, {Xtr.nnz:,} nilai tak-nol")
    buang = {b.strip().lower() for b in a.buang_ekstra.split(",") if b.strip()}
    if buang - {"flag", "struct", "t"}:
        sys.exit(f"--buang-ekstra tidak dikenal: {buang - {'flag', 'struct', 't'}}")
    ex_all = extra_names(a.tanpa_struct, a.jendela)
    assert len(ex_all) == n_extra, (len(ex_all), n_extra)
    jenis = lambda nm: "flag" if nm.startswith("FLAG:") else ("struct" if nm.startswith("STRUCT:") else "t")
    ex_cols = np.array([n_vocab + j for j, nm in enumerate(ex_all) if jenis(nm) not in buang], np.int64)
    if buang:
        print(f"ABLATION: kolom ekstra dibuang: {', '.join(sorted(buang))} "
              f"(sisa {len(ex_cols)} dari {n_extra} kolom ekstra)")

    # keaktifan per run per detik: ada event baru dalam 5 detik terakhir
    active = np.zeros((len(y), H), bool)
    for i, (_, ra, _) in ev.items():
        ne = ra[:, STRUCT_KEYS.index("n_events")]
        for j in range(H):
            active[i, j] = ne[j] > ne[max(0, j - 5)] or j < 5

    P_all = np.full((a.seeds, len(y), H), np.nan)
    B_all = np.full((a.seeds, len(y), H), np.nan)
    for s in range(a.seeds):
        sgk = StratifiedGroupKFold(n_splits=k, shuffle=True, random_state=s)
        for f, (tr_runs, te_runs) in enumerate(sgk.split(np.zeros(len(y)), y, groups)):
            if len(set(y[tr_runs])) < 2:
                print(f"  ! seed {s} fold {f}: data latih satu kelas, dilewati")
                continue
            # kolom n-gram: muncul di >= 2 run latih (detik terakhir); ekstra selalu
            cnt = {}
            for i in tr_runs:
                for c in final_ids[i]:
                    cnt[c] = cnt.get(c, 0) + 1
            ng = np.array(sorted(c for c, v in cnt.items() if v >= 2), np.int64)
            cols = np.concatenate([ng, ex_cols])
            m = np.isin(run_tr, tr_runs)
            model = rf(s, a.trees).fit(Xtr[m][:, cols], ytr[m])
            base = rf(s, 200).fit(baseline_matrix(raw_tr[m], t_tr[m]), ytr[m])
            for i in te_runs:
                Xa, ra, ta = ev[i]
                P_all[s, i, :len(ta)] = model.predict_proba(Xa[:, cols])[:, 1]
                B_all[s, i, :len(ta)] = base.predict_proba(baseline_matrix(ra, ta))[:, 1]
            print(f"  seed {s} fold {f}: {len(ng):,} kolom n-gram, "
                  f"{m.sum():,} baris latih", flush=True)

    if a.lewati_awal:              # detik <= S: belum ada fitur -> tidak dinilai
                                   # (juga di aturan keputusan & per_run)
        P_all[:, :, :a.lewati_awal] = np.nan
        B_all[:, :, :a.lewati_awal] = np.nan

    # ---- metrik per detik (mean ± std antar seed)
    def agg(tag, P, act=None):
        per = [pd.DataFrame(per_second_metrics(P[s], y, a.ambang, act)) for s in range(a.seeds)]
        d = pd.concat(per).groupby("t")
        out = d[["roc_auc", "pr_auc", "tpr_fpr0", "fpr_thr"]].agg(["mean", "std"])
        out.columns = [f"{tag}_{m}_{st}" for m, st in out.columns]
        out[f"{tag}_n"] = d["n"].mean()
        return out
    met = pd.concat([agg("model", P_all), agg("baseline", B_all),
                     agg("aktif", P_all, active)], axis=1).reset_index()
    met.to_csv(os.path.join(a.out, "metrik_per_detik.csv"), index=False)

    show = [t for t in (1, 2, 3, 5, 10, 20, 30, 60, 90, H) if t <= H]
    print(f"\n{'t':>5} {'AUC model':>13} {'AUC baseline':>13} {'AUC aktif':>13} "
          f"{'(n aktif)':>9} {'TPR@FPR0':>12} {'FPR@' + str(a.ambang):>12}")
    for t in sorted(set(show)):
        r = met[met.t == t].iloc[0]
        f = lambda c: "   n/a" if np.isnan(r[c + "_mean"]) else f"{r[c + '_mean']:.3f}±{r[c + '_std']:.3f}"
        print(f"{t:>4}s {f('model_roc_auc'):>13} {f('baseline_roc_auc'):>13} "
              f"{f('aktif_roc_auc'):>13} {r['aktif_n']:>9.0f} {f('model_tpr_fpr0'):>12} "
              f"{f('model_fpr_thr'):>12}")

    # ---- aturan keputusan (rata-rata prediksi antar seed)
    P = np.nanmean(P_all, axis=0)
    dec = pd.DataFrame(decision_table(P, y, [0.5, 0.6, 0.7, 0.8, 0.9], [1, 2, 3, 5]))
    dec.to_csv(os.path.join(a.out, "aturan_keputusan.csv"), index=False)
    print("\nAturan keputusan (alert = p >= ambang selama k detik berturut-turut):")
    print(dec.to_string(index=False, float_format=lambda v: f"{v:.2f}"))

    # ---- per run & per family
    rows = []
    for i, rid in enumerate(idx.run_id):
        al = first_alert(P[i], 0.5, 2)
        rows.append(dict(run_id=rid, label=idx.label[i], family=groups[i],
                         p_t1=P[i, 0], p_t5=P[i, min(4, H - 1)], p_t30=P[i, min(29, H - 1)],
                         p_akhir=P[i, -1], p_maks=np.nanmax(P[i]),
                         alert_t_s_ambang05_k2=al,
                         detik_aktif=int(active[i].sum())))
    per_run = pd.DataFrame(rows)
    per_run.to_csv(os.path.join(a.out, "per_run.csv"), index=False)
    pd.DataFrame(P, index=idx.run_id, columns=[f"t{j + 1}" for j in range(H)]) \
        .to_csv(os.path.join(a.out, "prediksi_oof_per_detik.csv"))
    print("\nMalicious yang lolos / benign yang memicu alarm (ambang 0.5, k=2):")
    miss = per_run[(per_run.label == "malicious") & per_run.alert_t_s_ambang05_k2.isna()]
    fa = per_run[(per_run.label == "benign") & per_run.alert_t_s_ambang05_k2.notna()]
    for _, r in miss.iterrows():
        print(f"   LOLOS  {r.run_id} ({r.family}) p maks {r.p_maks:.2f}")
    for _, r in fa.iterrows():
        print(f"   ALARM  {r.run_id} ({r.family}) pada t={int(r.alert_t_s_ambang05_k2)}s, "
              f"p maks {r.p_maks:.2f}")
    if miss.empty and fa.empty:
        print("   (tidak ada)")

    # ---- model akhir: semua run
    if not a.no_save:
        cnt = {}
        for ids in final_ids:
            for c in ids:
                cnt[c] = cnt.get(c, 0) + 1
        ng = np.array(sorted(c for c, v in cnt.items() if v >= 2), np.int64)
        cols = np.concatenate([ng, ex_cols])
        final = rf(0, a.trees).fit(Xtr[:, cols], ytr)
        os.makedirs(a.model_dir, exist_ok=True)
        shutil.copy(os.path.join(a.data, "vocab.json"), os.path.join(a.model_dir, "vocab.json"))
        joblib.dump(dict(model=final, cols=cols, n_vocab=n_vocab, fitur=a.fitur,
                         tanpa_struct=a.tanpa_struct, extra=extra_names(a.tanpa_struct, a.jendela),
                         jendela=a.jendela, lewati_awal=a.lewati_awal, skema_token=int(meta.get("token", 1)),
                         horizon=H, ambang=0.5, k=2, n_train_runs=len(y),
                         buang_skrip=buang_skrip, ps=int(meta.get("ps", 0)),
                         script_kat=meta.get("script_kat"), buang_ekstra=sorted(buang)),
                    os.path.join(a.model_dir, "model_perdetik.joblib"), compress=3)
        imp = final.feature_importances_
        names = {v: k2 for k2, v in vocab.items()}
        ex = extra_names(a.tanpa_struct, a.jendela)
        top = np.argsort(imp)[::-1][:20]
        print("\nFitur terpenting (model akhir, semua data):")
        for j in top:
            c = cols[j]
            nm = names.get(int(c), "?") if c < n_vocab else ex[c - n_vocab]
            print(f"   {imp[j]:.3f}  {nm[:110]}")
        print(f"\nModel disimpan di {a.model_dir}\\model_perdetik.joblib")
    print(f"Hasil di {a.out}\\ (metrik_per_detik.csv, aturan_keputusan.csv, per_run.csv, "
          f"prediksi_oof_per_detik.csv); {time.time() - t_all:.0f} s")


if __name__ == "__main__":
    main()
