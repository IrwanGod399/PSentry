#!/usr/bin/env python3
"""
monitor_realtime.py — deteksi REALTIME dari CSV yang sedang ditulis ETWCapture.

Versi 3 (prediksi per detik):
  - Mode PERDETIK (default kalau model_perdetik\\model_perdetik.joblib ada): satu model dari
    train_perdetik.py menilai pohon proses SETIAP DETIK (t = 1 .. horizon).
    ALERT kalau p >= ambang selama k detik berturut-turut (ambang & k: dari model, atau
    --ambang / --k).
  - Mode CHECKPOINT (lama): model_t1..model_t240 dari train_model_v2.py, dinilai di
    checkpoint saja (atau --every-second dengan model checkpoint terdekat).
  - Fitur dihitung inkremental (incremental.py): tiap event diproses sekali; identik dengan
    build_dataset_v4 / build_perdetik.

Pemakaian (PowerShell sebagai Administrator):
  Jendela 1:  C:\\ETWOut\\ETWCapture.exe C:\\ETWOut\\live\\etw_events.csv 0
  Jendela 2:  monitor_realtime.exe --csv C:\\ETWOut\\live\\etw_events.csv

Mode PIPE (tanpa menulis ke disk; butuh ETWCapture v4):
  Jendela 1:  ETWCapture.exe --pipe            (tambah --csv file.csv kalau perlu arsip)
  Jendela 2:  monitor_realtime.exe --pipe
  opsi:  --ambang 0.7 --k 2   --kill   --ringkas   --mode checkpoint --model-dir dataset\\model
"""
import argparse, io, os, queue, subprocess, sys, threading, time, warnings
from datetime import datetime
import numpy as np
import pandas as pd
import joblib
import sklearn.ensemble  # noqa: F401 — agar model bisa dibuka (& ikut ter-bundle PyInstaller)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import predict as pr                               # mode checkpoint: load_models() & to_vector()
import incremental
from incremental import LiveEngine, PS_NAMES

# batas data per putaran baca (supaya lonjakan event tidak menghabiskan RAM)
MAX_BATCH = 8 << 20
from build_perdetik import FLAG_KEYS, STRUCT_KEYS


# ------------------------------------------------------------------ baca CSV yang terus bertambah
class LiveCsv:
    def __init__(self, path):
        self.path, self.pos, self.rest, self.header = path, 0, b"", None

    def read_new(self):
        """DataFrame baris-baris LENGKAP yang baru ditulis (None kalau belum ada)."""
        try:
            with open(self.path, "rb") as fh:
                fh.seek(self.pos)
                data = fh.read(MAX_BATCH)
        except (FileNotFoundError, PermissionError):
            return None
        self.pos += len(data)
        data = self.rest + data
        cut = data.rfind(b"\n")
        if cut < 0:
            self.rest = data
            return None
        self.rest, chunk = data[cut + 1:], data[:cut + 1]
        if self.header is None:
            nl = chunk.find(b"\n")
            self.header, chunk = chunk[:nl + 1], chunk[nl + 1:]
        if not chunk.strip():
            return None
        return pd.read_csv(io.BytesIO(self.header + chunk), dtype=str, keep_default_na=False,
                           on_bad_lines="skip", encoding_errors="replace")


class PipeReader:
    """baca baris CSV dari named pipe ETWCapture v4 (\\\\.\\pipe\\etwcapture).

    Thread latar membaca pipe (blocking) dan menaruh potongan byte ke antrean; read_new()
    mengambil semua yang ada dan mengembalikan DataFrame baris lengkap, sama seperti LiveCsv.
    Kalau ETWCapture belum jalan / berhenti, thread mencoba menyambung ulang tiap detik."""

    def __init__(self, name, say):
        self.path = name if name.startswith("\\\\") else "\\\\.\\pipe\\" + name
        self.say = say
        self.q = queue.Queue()
        self.rest, self.header = b"", None
        self.connected = False
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        warned = False
        while True:
            try:
                fh = open(self.path, "rb", buffering=0)
            except OSError:
                if not warned:
                    self.say(f"Menunggu ETWCapture membuka pipe {self.path} ...")
                    warned = True
                time.sleep(1.0)
                continue
            self.q.put(("connect", None))
            try:
                while True:
                    data = fh.read(1 << 20)
                    if not data:
                        break
                    self.q.put(("data", data))
            except OSError:
                pass
            finally:
                fh.close()
            self.q.put(("disconnect", None))
            warned = False
            time.sleep(1.0)

    def read_new(self, timeout=0.5):
        chunks = []
        try:
            item = self.q.get(timeout=timeout)
            size = 0
            while True:
                kind, data = item
                if kind == "connect":
                    self.say(f"Tersambung ke ETWCapture lewat pipe {self.path}")
                    self.rest, self.header = b"", None
                elif kind == "disconnect":
                    self.say("Pipe terputus (ETWCapture berhenti?) — menunggu sambungan baru")
                else:
                    chunks.append(data)
                    size += len(data)
                    if size >= MAX_BATCH:      # sisanya diambil putaran berikutnya
                        break
                item = self.q.get_nowait()
        except queue.Empty:
            pass
        if not chunks:
            return None
        data = self.rest + b"".join(chunks)
        cut = data.rfind(b"\n")
        if cut < 0:
            self.rest = data
            return None
        self.rest, chunk = data[cut + 1:], data[:cut + 1]
        if self.header is None:
            nl = chunk.find(b"\n")
            self.header, chunk = chunk[:nl + 1], chunk[nl + 1:]
        if not chunk.strip():
            return None
        return pd.read_csv(io.BytesIO(self.header + chunk), dtype=str, keep_default_na=False,
                           on_bad_lines="skip", encoding_errors="replace")


# ------------------------------------------------------------------ penilai
class PerDetikScorer:
    """model_perdetik.joblib: satu model untuk semua detik (fitur sama dgn train_perdetik)."""

    def __init__(self, model_dir):
        import json
        pack = joblib.load(os.path.join(model_dir, "model_perdetik.joblib"))
        with open(os.path.join(model_dir, "vocab.json"), encoding="utf-8") as fh:
            vocab = json.load(fh)
        self.pack, self.model = pack, pack["model"]
        self.model.n_jobs = 1                          # 1 baris: tanpa overhead thread
        self.horizon = int(pack["horizon"])
        self.durasi = self.horizon                     # --durasi: pantau lebih lama dari horizon latih
        self.mode, self.no_struct = pack["fitur"], pack["tanpa_struct"]
        cols, n_vocab = pack["cols"], pack["n_vocab"]
        pos = {int(c): i for i, c in enumerate(cols)}
        # n-gram -> posisi kolom model; juga tandai n-gram yang ada di vocab latih
        self.key_pos = {k: pos.get(int(i), -1) for k, i in vocab.items()}
        n_extra = len(pack["extra"])
        # model --buang-ekstra (mis. v20 n-gram saja): sebagian/semua kolom ekstra tidak ada di cols
        self.extra_sel = np.array([j for j in range(n_extra) if n_vocab + j in pos], np.int64)
        self.extra_pos = np.array([pos[n_vocab + j] for j in self.extra_sel], np.int64)
        self.n_cols = len(cols)
        self.ambang, self.k = pack.get("ambang", 0.5), pack.get("k", 2)
        self.buang_skrip = bool(pack.get("buang_skrip", False))
        self.skema_token = int(pack.get("skema_token", 1))
        incremental.set_skema(self.skema_token)        # token harus sama dengan saat build
        incremental.set_ps(int(pack.get("ps", 0)))     # penanganan 4104 harus sama dengan saat build
        # model dilatih dengan --lewati-awal S: aktivitas S detik pertama diabaikan
        self.lewati = int(pack.get("lewati_awal", 0))
        self.awal = {}                                 # root -> snapshot di detik S
        # mode jendela geser (train_perdetik --jendela W): fitur = kumulatif(t) - kumulatif(t-W),
        # tanpa fitur t -> model bisa dipakai di detik berapa pun
        self.jendela = int(pack.get("jendela", 0))
        self.riwayat = {}                              # root -> deque snapshot kumulatif W+1 detik terakhir
        if self.jendela:
            self.durasi = 10 ** 9                      # tanpa fitur t: tidak terikat horizon latih
        if self.jendela and self.lewati:
            raise SystemExit("Model --jendela dengan --lewati-awal belum didukung monitor.")

    def describe(self):
        return (f"model per detik ({('kumulatif tanpa t' if self.jendela >= 10 ** 5 else 'jendela ' + str(self.jendela) + ' s') if self.jendela else 'horizon ' + str(self.horizon) + ' s'}, fitur {self.mode}"
                f"{', tanpa STRUCT' if self.no_struct else ''}"
                f"{', tanpa event file skrip' if self.buang_skrip else ''}"
                f"{', skema token ' + str(self.skema_token) if self.skema_token > 1 else ''}"
                f"{', abaikan ' + str(self.lewati) + ' detik awal' if self.lewati else ''}, "
                f"{self.pack['n_train_runs']} run latih)")

    def catat(self, tree):
        """mode jendela: simpan snapshot kumulatif detik ini; kembalikan aktivitas W detik terakhir."""
        from collections import deque
        ng, fl, st = tree.snapshot()
        if self.jendela >= 10 ** 5:                    # "jendela" lebih panjang dari run mana pun =
            return ng, fl, st                          # kumulatif tanpa t: tidak perlu simpan riwayat
        h = self.riwayat.setdefault(tree.root, deque(maxlen=self.jendela + 1))
        h.append((dict(ng), dict(fl), dict(st)))
        if len(h) <= self.jendela:                     # belum W detik: jendela = sejak awal
            return ng, fl, st
        ng0, fl0, st0 = h[0]                           # snapshot di detik t-W
        ng = {k: c - ng0.get(k, 0) for k, c in ng.items() if c - ng0.get(k, 0) > 0}
        fl = {k: fl[k] - fl0.get(k, 0) for k in fl}
        st = {k: st[k] - st0.get(k, 0) for k in st}
        return ng, fl, st

    def score(self, tree, tc):
        if tc > self.durasi:
            return None
        if self.jendela:
            ng, fl, st = self.catat(tree)
        else:
            ng, fl, st = tree.snapshot()
        if self.lewati:
            if tc <= self.lewati:                      # fase start-up: simpan, belum dinilai
                if tc == self.lewati:
                    self.awal[tree.root] = (dict(ng), dict(fl), dict(st))
                return None
            ng0, fl0, st0 = self.awal.get(tree.root, ({}, {}, {}))
            ng = {k: c - ng0.get(k, 0) for k, c in ng.items() if c - ng0.get(k, 0) > 0}
            fl = {k: fl[k] - fl0.get(k, 0) for k in fl}
            st = {k: st[k] - st0.get(k, 0) for k in st}
        v = np.zeros(self.n_cols, np.float32)
        tot, hits = 0.0, []
        for k, c in ng.items():
            p = self.key_pos.get(k)
            if p is None:                              # n-gram tak pernah ada saat latih
                continue
            tot += c
            if p >= 0:
                hits.append((p, c))
        for p, c in hits:
            if self.mode == "prop":
                v[p] = c / tot if tot > 0 else 0.0
            elif self.mode == "binary":
                v[p] = 1.0
            else:
                v[p] = np.log1p(c)
        extra = [fl[k] for k in FLAG_KEYS]
        if not self.no_struct:
            extra += [np.log1p(max(float(st[k]), 0.0)) for k in STRUCT_KEYS]
        if not self.jendela:
            # fitur t dibatasi ke horizon latih: model tidak pernah melihat t > horizon
            extra.append(float(min(tc, self.horizon)))
        if len(self.extra_sel):
            v[self.extra_pos] = np.asarray(extra, np.float32)[self.extra_sel]
        return float(self.model.predict_proba(v.reshape(1, -1))[0, 1]), ""


class GabunganScorer:
    """model utama (kumulatif, detik 1..horizon) lalu model jendela geser sesudahnya.
    Model jendela mencatat snapshot sejak detik 1 supaya jendelanya penuh saat mengambil alih."""

    def __init__(self, utama, lanjut, durasi):
        if not lanjut.jendela:
            raise SystemExit("--model-lanjut harus model --jendela.")
        if (utama.skema_token, utama.buang_skrip) != (lanjut.skema_token, lanjut.buang_skrip):
            raise SystemExit("--model-lanjut harus memakai skema token & opsi skrip yang sama.")
        self.utama, self.lanjut = utama, lanjut
        self.horizon = utama.horizon
        self.durasi = durasi or 10 ** 9                # tanpa --durasi: tanpa batas
        self.ambang, self.k = utama.ambang, utama.k
        self.buang_skrip = utama.buang_skrip

    def describe(self):
        return (f"gabungan: {self.utama.describe()} untuk t <= {self.horizon} s, lalu "
                f"{self.lanjut.describe()}")

    def score(self, tree, tc):
        if tc > self.durasi:
            return None
        if tc <= self.horizon:
            self.lanjut.catat(tree)                    # isi riwayat jendela
            return self.utama.score(tree, tc)
        r = self.lanjut.score(tree, tc)
        return None if r is None else (r[0], f"jendela{self.lanjut.jendela}")


class CheckpointScorer:
    """model lama: model_t<N>.joblib per checkpoint."""

    def __init__(self, model_dir, every_second):
        self.models, self.vocab = pr.load_models(model_dir)
        self.cps = sorted(self.models)
        self.horizon = self.durasi = max(self.cps)
        self.every_second = every_second
        self.ambang, self.k = 0.5, 1
        self.buang_skrip = False

    def describe(self):
        return (f"model checkpoint {self.cps} s"
                f"{' (tiap detik, model terdekat)' if self.every_second else ''}")

    def score(self, tree, tc):
        mt = tc if tc in self.models else None
        if mt is None and self.every_second:
            lower = [c for c in self.cps if c <= tc]
            mt = lower[-1] if lower else None
        if mt is None:
            return None
        ng, fl, st = tree.snapshot()
        pack = self.models[mt]
        v, _ = pr.to_vector(ng, fl, {k: float(x) for k, x in st.items()}, self.vocab, pack)
        p = float(pack["model"].predict_proba(v.reshape(1, -1))[0, 1])
        return p, "" if mt == tc else f"model_t{mt}"


# ------------------------------------------------------------------ monitor
class Monitor:
    def __init__(self, a, scorer):
        self.a, self.sc = a, scorer
        self.ambang = a.ambang if a.ambang is not None else scorer.ambang
        self.k = a.k if a.k is not None else scorer.k
        # aturan flag: kalau flag ini muncul di pohon skrip, p = max(p model, --flag-p)
        self.flag_rule = [x.strip().upper() for x in (a.flag_rule or "").split(",") if x.strip()]
        bad = [x for x in self.flag_rule if x not in FLAG_KEYS]
        if bad:
            raise SystemExit(f"--flag-rule tidak dikenal: {bad}. Pilihan: {FLAG_KEYS}")
        self.ts0 = self.tmax = None
        self.hold = None         # event non-kandidat beberapa detik terakhir (bisa jadi milik proses baru)
        self.cand = set()        # pid yang MUNGKIN anggota pohon skrip (superset, tidak pernah dikurangi)
        self.state = {}
        self.engine = LiveEngine(a.root_regex, on_root=self.on_root,
                                 on_snapshot=self.on_snapshot, step=1.0,
                                 horizon=float(scorer.durasi),
                                 skip_script_file=scorer.buang_skrip)
        # log CSV hanya dibuat kalau --log diberikan (default: tidak menulis apa pun ke disk)
        self.log = open(a.log, "a", encoding="utf-8") if a.log else None
        if self.log is not None and self.log.tell() == 0:
            self.log.write("waktu,puid,pid,skrip,t_s,p_malicious,di_atas_ambang,beruntun,"
                           "keputusan,n_proses,hitung_ms,catatan,command_line\n")

    def feed(self, new):
        ts = pd.to_datetime(new["timestamp"], format="%Y-%m-%d %H:%M:%S.%f", errors="coerce")
        ok = ts.notna()
        if not ok.any():
            return
        new, ts = new[ok], ts[ok]
        if self.ts0 is None:
            self.ts0 = ts.min()
        # waktu & watermark dari SEMUA event (bukan hanya yang disimpan), supaya penilaian
        # per detik tetap jalan walaupun pohon skrip sedang sepi
        tmax = float((ts.max() - self.ts0).total_seconds())
        self.tmax = tmax if self.tmax is None else max(self.tmax, tmax)
        # Saring dini: ETWCapture mengirim SEMUA event sistem. Yang perlu disimpan hanya
        #  - semua event Process* (untuk generasi puid & deteksi root/anak), dan
        #  - event dari pid kandidat (root PowerShell .ps1 dan turunannya).
        # Kandidat memakai aturan yang sama dengan LiveEngine tapi berbasis pid (superset),
        # jadi fitur tetap identik, sementara memori & waktu tidak ikut membengkak.
        ev = new["event"]
        st = new[ev == "ProcessStart"]
        if len(st):
            rr = self.engine.root_re
            for pid, ppid, cpid, name, cmd in zip(st["pid"], st["ppid"], st["creator_pid"],
                                                  st["process_name"], st["command_line"]):
                if (ppid in self.cand or cpid in self.cand or
                        ((name or "").lower() in PS_NAMES and rr is not None and rr.search(cmd or ""))):
                    self.cand.add(pid)
        # Event File/Registry/Network sebuah proses bisa tiba SEBELUM baris ProcessStart-nya
        # (sesi kernel & manifest ETW berbeda latensi). Karena itu event non-kandidat ditahan
        # beberapa detik; kalau pid-nya kemudian menjadi kandidat, event itu tetap ikut diproses.
        new = new.assign(t=(ts - self.ts0).dt.total_seconds())
        if self.hold is not None and len(self.hold):
            new = pd.concat([self.hold, new], ignore_index=True)
        keep = new["event"].str.startswith("Process") | new["pid"].isin(self.cand)
        rest = new[~keep]
        self.hold = rest[rest["t"] >= self.tmax - (self.a.lag + 1.0)]
        new = new[keep]
        if len(new):
            self.engine.push(new.to_dict("records"))
        self.engine.advance(self.tmax - self.a.lag)

    def on_root(self, root, info):
        self.state[root] = dict(alert_at=None, p_max=0.0, streak=0, killed=False, info=info,
                                ps=[])
        self.say(f"PANTAU  pid {info['pid']:>6}  {info['script']}")

    def on_snapshot(self, root, tree, tc):
        tc = int(round(tc))
        t0 = time.perf_counter()
        r = self.sc.score(tree, tc)
        if r is not None:
            p, note = r
            if self.flag_rule:
                fl = tree.snapshot()[1]
                hit = [f for f in self.flag_rule if fl.get(f, 0) > 0]
                if hit and p < self.a.flag_p:
                    note = (note + " " if note else "") + f"aturan {'+'.join(hit)} (model {p:.2f})"
                    p = self.a.flag_p
            if self.a.aturan_masquerade and getattr(tree, "masq", 0) > 0 and p < self.a.flag_p:
                note = (note + " " if note else "") + f"aturan MASQUERADE (model {p:.2f})"
                p = self.a.flag_p
            self.decide(root, tree, tc, p, note, (time.perf_counter() - t0) * 1000)
        if tc >= self.sc.durasi:
            self.finish(root)

    def decide(self, root, tree, tc, p, note, ms):
        s, info = self.state[root], tree.info
        s["p_max"] = max(s["p_max"], p)
        s["ps"].append(p)
        above = p >= self.ambang
        s["streak"] = s["streak"] + 1 if above else 0
        alert_now = s["alert_at"] is None and s["streak"] >= self.k
        status = "ALERT" if (alert_now or s["alert_at"] is not None) else \
                 ("curiga" if above else "benign")
        n_procs = len(tree.procs)
        if not self.a.ringkas or above or alert_now or tc in (1, 5, 10, 30, 60) \
                or tc % 30 == 0:
            bar = "#" * int(round(p * 20))
            self.say(f"        pid {info['pid']:>6}  {info['script'][:34]:34s} t={tc:>3}s  "
                     f"p={p:.2f} {bar:<20s} {status:<7s} ({n_procs} proses, {ms:.0f} ms)"
                     f"{' ' + note if note else ''}")
        if self.log is not None:
            self.log.write(f"{datetime.now():%Y-%m-%d %H:%M:%S.%f},{root},{info['pid']},"
                           f"{info['script']},{tc},{p:.4f},{int(above)},{s['streak']},{status},"
                           f"{n_procs},{ms:.1f},{note},"
                           f"\"{info['cmd'][:300].replace(chr(34), chr(39))}\"\n")
            self.log.flush()
        if alert_now:
            s["alert_at"] = tc
            self.alert(s, info, tc, p)

    def alert(self, s, info, tc, p):
        self.say("!" * 72)
        self.say(f"ALERT   {info['script']}  (pid {info['pid']})  p={p:.2f} pada t={tc}s "
                 f"({self.k} detik berturut-turut >= {self.ambang})")
        self.say(f"        {info['cmd'][:150]}")
        if os.name == "nt":
            try:
                import winsound
                winsound.MessageBeep(winsound.MB_ICONHAND)
            except Exception:
                pass
        if self.a.kill and not s["killed"]:
            res = subprocess.run(["taskkill", "/PID", str(info["pid"]), "/T", "/F"],
                                 capture_output=True, text=True)
            s["killed"] = True
            self.say(f"        --kill: {(res.stdout or res.stderr).strip()[:150]}")
        self.say("!" * 72)

    def finish(self, root):
        s = self.state[root]
        info = s["info"]
        hasil = (f"MALICIOUS (alert t={s['alert_at']}s)" if s["alert_at"] is not None
                 else "BENIGN")
        ps = s["ps"]
        self.say(f"SELESAI pid {info['pid']:>6}  {info['script']}: {hasil}, "
                 f"p maks {s['p_max']:.2f}, p rata-rata {np.mean(ps) if ps else 0:.2f}")

    @staticmethod
    def say(msg):
        print(f"[{datetime.now():%H:%M:%S}] {msg}", flush=True)


def main():
    here = os.path.dirname(os.path.abspath(sys.argv[0]))
    ap = argparse.ArgumentParser()
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--csv", help="CSV yang sedang ditulis ETWCapture")
    src.add_argument("--pipe", nargs="?", const="etwcapture",
                     help="baca langsung dari named pipe ETWCapture v4 (default: etwcapture)")
    ap.add_argument("--mode", choices=["perdetik", "checkpoint"], default=None,
                    help="default: perdetik kalau model_perdetik ada, selain itu checkpoint")
    ap.add_argument("--model-perdetik", default="model_perdetik",
                    help="folder model_perdetik.joblib + vocab.json")
    ap.add_argument("--model-dir", default=os.path.join("dataset", "model"),
                    help="folder model checkpoint lama")
    ap.add_argument("--ambang", "--threshold", dest="ambang", type=float, default=None,
                    help="ambang p (default dari model; 0.5)")
    ap.add_argument("--k", type=int, default=None,
                    help="detik berturut-turut di atas ambang untuk ALERT (default dari model)")
    ap.add_argument("--flag-rule", default="REMOTE_THREAD,UNBACKED_EXEC",
                    help="aturan injeksi (bawaan): flag yang langsung menaikkan p, dipisah koma "
                         "(default REMOTE_THREAD,UNBACKED_EXEC; matikan dengan --tanpa-aturan)")
    ap.add_argument("--flag-p", type=float, default=0.9,
                    help="nilai p minimum kalau flag --flag-rule muncul (default 0.9)")
    ap.add_argument("--tanpa-aturan", action="store_true",
                    help="matikan aturan bawaan (injeksi + masquerade) -> model saja. Aturan masquerade: "
                         "proses anak bernama sistem (conhost, svchost, RuntimeBroker, ...) di luar "
                         "C:\\Windows langsung menaikkan p ke --flag-p")
    ap.add_argument("--resmi", action="store_true",
                    help="setelan resmi: model_v10b_kum (kumulatif tanpa t, tanpa batas waktu) + aturan "
                         "injeksi (REMOTE_THREAD,UNBACKED_EXEC) + aturan masquerade; ambang 0.8, k=2")
    ap.add_argument("--every-second", action="store_true", help="mode checkpoint: tiap detik")
    ap.add_argument("--root-regex", default=r"\.ps1\b",
                    help="regex command line PowerShell yang dipantau (default: menjalankan .ps1)")
    ap.add_argument("--ringkas", action="store_true",
                    help="cetak hanya detik penting & saat p di atas ambang (log tetap lengkap)")
    ap.add_argument("--kill", action="store_true", help="hentikan pohon proses saat ALERT")
    ap.add_argument("--interval", type=float, default=0.5, help="jeda baca CSV (detik)")
    ap.add_argument("--lag", type=float, default=None,
                    help="tunggu event terlambat sebelum diproses (detik; default 2)")
    ap.add_argument("--model-lanjut", default=None,
                    help="model --jendela untuk detik > horizon model utama (gabungan); "
                         "tanpa --durasi pemantauan tidak dibatasi waktu")
    ap.add_argument("--durasi", type=int, default=None,
                    help="lama pemantauan per pohon (detik); default = horizon model. Di atas horizon "
                         "fitur kumulatif tetap dihitung, fitur t dibatasi ke horizon")
    ap.add_argument("--log", default=None,
                    help="simpan log per detik ke CSV ini (default: tidak ada log)")
    a = ap.parse_args()
    if a.lag is None:
        a.lag = 2.0     # sama dgn uji: hasil identik dgn offline; --lag 1 lebih cepat (pipe + flush-ms)
    if a.resmi:
        # opsi yang diisi pengguna tetap dihormati; hanya yang kosong diisi nilai resmi
        if a.model_perdetik == "model_perdetik":
            a.model_perdetik = "model_v10b_kum"
        if a.ambang is None:
            a.ambang = 0.8
        if a.k is None:
            a.k = 2
    # aturan injeksi + masquerade adalah bagian bawaan detektor (2026-10-20); --tanpa-aturan = model saja
    a.aturan_masquerade = not a.tanpa_aturan
    if a.tanpa_aturan:
        a.flag_rule = ""
    warnings.filterwarnings("ignore")

    mp = a.model_perdetik
    if not os.path.isabs(mp) and not os.path.exists(mp) and os.path.exists(os.path.join(here, mp)):
        mp = os.path.join(here, mp)
    mode = a.mode or ("perdetik" if os.path.exists(os.path.join(mp, "model_perdetik.joblib"))
                      else "checkpoint")
    scorer = PerDetikScorer(mp) if mode == "perdetik" else CheckpointScorer(a.model_dir, a.every_second)
    if a.model_lanjut and mode == "perdetik":
        ml = a.model_lanjut
        if not os.path.isabs(ml) and not os.path.exists(ml) and os.path.exists(os.path.join(here, ml)):
            ml = os.path.join(here, ml)
        lanjut = PerDetikScorer(ml)
        lanjut.durasi = 10 ** 9
        scorer = GabunganScorer(scorer, lanjut, a.durasi)
    elif a.durasi:
        scorer.durasi = a.durasi
    mon = Monitor(a, scorer)
    live = PipeReader(a.pipe, Monitor.say) if a.pipe else LiveCsv(a.csv)
    mon.say(f"Model: {scorer.describe()}")
    if scorer.durasi != scorer.horizon:
        mon.say(f"Durasi pantau {scorer.durasi if scorer.durasi < 10 ** 9 else 'tanpa batas'} s "
                f"(horizon latih {scorer.horizon} s)")
    mon.say(f"ALERT kalau p >= {mon.ambang} selama {mon.k} detik berturut-turut"
            f"{'; --kill aktif' if a.kill else ''}")
    if a.resmi:
        mon.say("Setelan RESMI: kumulatif tanpa t + aturan injeksi + aturan masquerade")
    if mon.flag_rule:
        mon.say(f"Aturan flag: {', '.join(mon.flag_rule)} di pohon skrip -> p minimal {a.flag_p}")
    if a.aturan_masquerade:
        mon.say(f"Aturan masquerade: nama sistem di luar C:\\Windows di pohon skrip -> p minimal {a.flag_p}")
    mon.say(f"Sumber: {'pipe ' + live.path if a.pipe else a.csv}  (lag {a.lag} s; Ctrl+C untuk berhenti)")
    try:
        while True:
            new = live.read_new()
            if new is not None and len(new):
                mon.feed(new)
            if not a.pipe:
                time.sleep(a.interval)
    except KeyboardInterrupt:
        mon.say("Berhenti.")
        for root, s in mon.state.items():
            if root not in mon.engine.done:
                mon.say(f"        pid {s['info']['pid']:>6}  {s['info']['script']}: belum selesai, "
                        f"alert {'t=' + str(s['alert_at']) + 's' if s['alert_at'] else '-'}, "
                        f"p maks {s['p_max']:.2f}")
        if a.log:
            mon.say(f"Log: {os.path.abspath(a.log)}")


if __name__ == "__main__":
    main()
