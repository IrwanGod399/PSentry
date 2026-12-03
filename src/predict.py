#!/usr/bin/env python3
"""
predict.py — menilai satu capture ETW baru dengan model dari train_model_v2.py.

Alur sama persis dengan build_dataset_v4.py (bersihkan -> pohon proses dari root ->
token -> fitur per checkpoint), lalu tiap checkpoint dinilai oleh model_t<N>.joblib.

Pemakaian (jalankan dari folder dataset\\):
  py predict.py --csv "D:\\...\\Clean\\ben_012\\12-Test-HostConnectivity.csv" --root-match 12-Test-HostConnectivity.ps1
  py predict.py --csv capture.csv --root-match <sha256>.ps1 --model-dir dataset\\model --threshold 0.5

--root-match : teks yang ada di command line proses root (nama skrip .ps1 / sha256),
               sama seperti kolom root_match di runs.csv.
"""
import argparse, glob, json, os, re, sys, warnings
import numpy as np
import joblib
import sklearn.ensemble  # noqa: F401 — dibutuhkan saat membuka model (& agar ikut ter-bundle PyInstaller)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import build_dataset_v4 as bd                       # fungsi pembentuk fitur yang sama


def load_models(model_dir):
    models = {}
    for f in glob.glob(os.path.join(model_dir, "model_t*.joblib")):
        t = int(re.search(r"model_t(\d+)\.joblib$", f).group(1))
        models[t] = joblib.load(f)
    if not models:
        sys.exit(f"Model tidak ditemukan di {model_dir}. Jalankan train_model_v2.py dulu.")
    with open(os.path.join(model_dir, "vocab.json"), encoding="utf-8") as fh:
        vocab = json.load(fh)
    return dict(sorted(models.items())), vocab


def to_vector(ng, fl, st, vocab, pack):
    """susun fitur persis seperti matrix() di train_model_v2.py."""
    X = np.zeros(pack["n_ngram"], np.float32)
    unknown = 0
    for k, c in ng.items():
        i = vocab.get(k)
        if i is None:
            unknown += c                                # n-gram yang tak pernah dilihat saat latih
        else:
            X[i] = c
    F = np.array([fl.get(k, 0) for k in pack["flag_keys"]], np.float32)
    S = np.array([st.get(k, 0) for k in pack["struct_keys"]], np.float32)
    v = np.concatenate([np.log1p(X), F, np.log1p(np.maximum(S, 0))])
    return v[pack["cols"]], unknown


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", required=True, help="CSV hasil ETWCapture")
    ap.add_argument("--root-match", required=True, help="teks di command line proses root")
    ap.add_argument("--model-dir", default=os.path.join("dataset", "model"))
    ap.add_argument("--threshold", type=float, default=0.5)
    a = ap.parse_args()
    warnings.filterwarnings("ignore", category=UserWarning)

    models, vocab = load_models(a.model_dir)
    if not os.path.exists(a.csv):
        sys.exit(f"CSV tidak ditemukan: {a.csv}")

    print(f"Membaca {a.csv} ...")
    row = dict(run_id="baru", csv_path=a.csv, root_match=a.root_match,
               label="unknown", family="")
    gs, df, procs, user = bd.build_run(row)
    if not gs:
        sys.exit("Root tidak ditemukan; periksa --root-match (harus ada di command line proses).")
    g = gs[0]
    print(f"Root: {g['root_name']} (puid {g['root']}), {len(g['puids'])} proses di pohonnya\n")

    first_alert = None
    print(f"{'t':>6}  {'p(malicious)':>12}  keputusan   n-gram baru")
    for t, pack in models.items():
        ng, fl, st = bd.graphlet_features(df, set(g["puids"]), a.root_match, user, g["t0"] + t)
        st = {k: float(v) for k, v in st.items()}
        v, unknown = to_vector(ng, fl, st, vocab, pack)
        p = float(pack["model"].predict_proba(v.reshape(1, -1))[0, 1])
        mal = p >= a.threshold
        if mal and first_alert is None:
            first_alert = t
        total = sum(ng.values()) or 1
        print(f"{t:>5}s  {p:>12.3f}  {'MALICIOUS' if mal else 'benign   '}  "
              f"{unknown / total:6.1%}")

    print()
    if first_alert is None:
        print(f"Hasil: BENIGN (tidak pernah melewati ambang {a.threshold})")
    else:
        print(f"Hasil: MALICIOUS — pertama melewati ambang {a.threshold} pada t={first_alert}s")
    print("Kolom 'n-gram baru' = porsi n-gram yang tidak ada di data latih. Kalau besar,\n"
          "perilaku capture ini jauh dari data latih dan prediksinya kurang bisa dipercaya.")


if __name__ == "__main__":
    main()
