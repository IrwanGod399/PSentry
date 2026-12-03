#!/usr/bin/env python3
"""
incremental.py — hitung fitur graphlet SECARA INKREMENTAL (langkah 1 prediksi per detik).

Hasilnya identik dengan build_dataset_v4.graphlet_features() pada t <= tcut mana pun,
tapi setiap event hanya diproses SEKALI saat datang, bukan dihitung ulang dari awal
skrip pada setiap penilaian. Biaya per detik ~ jumlah event baru di detik itu.

Yang dipertahankan per root (pohon proses):
  - token terakhir (maks 5) tiap thread (puid, tid)  -> n-gram 3..6 baru saat token masuk
  - hitungan n-gram, flag, dan fitur struktur (n_events, n_threads, n_procs, ...)
  - anggota pohon: proses baru ditambahkan saat ProcessStart-nya datang dan
    induk/creator-nya sudah anggota (aturan sama dengan descendants())

Syarat keidentikan: event diproses urut waktu (stable). LiveEngine menahan event di
buffer sampai "watermark" (waktu data terbaru - lag), lalu mengurutkan dan memprosesnya.

Pemakaian (lihat monitor_realtime.py):
  eng = LiveEngine(root_regex, on_root=..., on_snapshot=..., step=1.0)
  eng.push(df_baris_baru)     # berulang; t sudah dalam detik
  eng.advance(watermark)      # proses event s/d watermark; snapshot tiap `step` detik
"""
import re
from collections import deque

import build_dataset_v4 as bd

LO, HI = bd.NGRAM_RANGE
SKIP_TOKEN = {"ProcessStart", "ProcessStop", "ProcessRundown", "ThreadStop"}
NET_CONNECT = {"Net.TCP.Connectionattempted", "Net.TCP.Reconnectattempted"}
PS_NAMES = {"powershell.exe", "pwsh.exe", "powershell_ise.exe"}
SCRIPT_RE = re.compile(r"([^\\/\"' ]+\.ps1)", re.I)


# ------------------------------------------------------------------ skema token
# 1 = skema asli (identik dengan build_dataset_v4)
# 2 = skema diperkaya: kategori DLL, proses anak, area registry tambahan, tipe file
# 3 = skema 2 + folder Windows dicek dari awalan path (bukan substring) dan program bernama
#     sistem yang berjalan di luar C:\Windows diberi token Proc.Start:masquerade (kasus hm_013)
# 4 = skema 3 + kategori dari audit 2026-10-20 (audit_skema_token.md):
#     Proc.Start:dotnet_lolbin (aspnet_compiler, RegAsm, InstallUtil, MSBuild, ...),
#     Proc.Start:browser (chrome/msedge/firefox dibuka pohon sample),
#     Proc.Start:shell:tersembunyi (powershell anak dengan -w hidden / -ep bypass / -nop / -enc),
#     ImageLoad:dotnet_ui (system.windows.forms), ImageLoad:wow64 (proses 32-bit)
# 5 = skema 4 + baris PS.ScriptBlock (event 4104, ETWCapture v5+) DIABAIKAN seluruhnya (tidak jadi
#     token/hitungan apa pun) -> fitur perilaku identik skema 4 walau CSV memuat 4104 (v15-ulang)
# 6 = skema 5 + fitur teks script 4104 pohon root: per script_id (potongan digabung urut
#     MessageNumber), tiap kategori SCRIPT_KAT dihitung sekali sebagai fitur "Script:<kategori>"
#     (masuk kamus n-gram sebagai fitur tunggal; n-gram perilaku tidak berubah). Prelude launcher
#     dataset dibuang dulu (artefak label benign). Blok runner tidak masuk karena di luar pohon root.
# Penanganan 4104 juga bisa dipasang terpisah dari skema token lewat set_ps() (build_perdetik --ps):
#   PS_MODE 0 = seperti skema dasarnya, 1 = abaikan 4104 (= aturan skema 5), 2 = + fitur Script:* (= skema 6)
#   mis. --token 2 --ps 1 -> v15-ulang (skema v15 + abaikan 4104), --token 2 --ps 2 -> v16
SKEMA_TOKEN = 1
PS_MODE = 0
PS_EV = "PS.ScriptBlock"
# skema 6: kategori teks script (regex, tidak peka huruf besar; dicari pada teks dengan "\n" di-unescape)
SCRIPT_KAT = [
    ("frombase64", r"frombase64string"),
    ("iex", r"invoke-expression|\biex\b"),
    ("add_type", r"add-type"),
    ("dllimport", r"dllimport"),
    ("download", r"downloadstring|downloadfile|downloaddata|webclient|invoke-webrequest|\biwr\b"
                 r"|invoke-restmethod|\birm\b|start-bitstransfer"),
    ("reflection_load", r"reflection\.assembly|::load\s*\(|::loadfile|::loadfrom"),
    ("amsi_bypass", r"amsiutils|amsiinitfailed|amsiscanbuffer|amsi\.dll"),
    ("bxor", r"-bxor\b"),
    ("mem_api", r"virtualalloc|virtualprotect|writeprocessmemory|createremotethread|ntunmapviewofsection"),
    ("compress", r"gzipstream|deflatestream|io\.compression"),
    ("persist", r"register-scheduledtask|schtasks|currentversion\\run|new-service\b"),
]
_SCRIPT_RE = [(f"Script:{k}", re.compile(p, re.I)) for k, p in SCRIPT_KAT]
# prelude yang ditambahkan launcher dataset ke skrip benign (lihat ratakan_benign*.py)
_PRELUDE_RE = re.compile(r"# --- pengaturan dari launcher dataset.*?# --- akhir pengaturan launcher ---", re.S)
_TAIL = 64                                   # sambungan antar-potongan (kata kunci terpotong di batas)


def set_skema(n):
    """dipanggil build_perdetik (--token) dan monitor (dari model) sebelum memproses event."""
    global SKEMA_TOKEN
    SKEMA_TOKEN = int(n or 1)


def set_ps(mode):
    """penanganan baris PS.ScriptBlock terlepas dari skema token (0 = ikut skema, 1 = abaikan, 2 = + Script:*)."""
    global PS_MODE
    PS_MODE = int(mode or 0)


def _ps_mode():
    return max(PS_MODE, 1 if SKEMA_TOKEN == 5 else 2 if SKEMA_TOKEN >= 6 else 0)


def _base(p):
    p = (p or "").lower().replace("/", "\\")
    return p.rsplit("\\", 1)[-1]


# skema 3: folder Windows hanya jika path DIAWALI <drive>:\windows\ (atau \device\harddiskvolumeN\,
# \??\, \\?\, \systemroot\); skema 2 mencocokkan substring sehingga AppData\...\Microsoft\Windows\ ikut
_WIN_PREFIX = re.compile(r"^(?:\\\?\?\\|\\\\\?\\)?(?:[a-z]:|\\device\\harddiskvolume\d+)?\\windows\\")


def _in_windows(p):
    p = (p or "").lower()
    if SKEMA_TOKEN >= 3:
        return bool(_WIN_PREFIX.match(p)) or p.startswith("\\systemroot\\")
    return "\\windows\\" in p or p.startswith("\\systemroot\\")


# kategori DLL (berdasarkan nama file, tanpa path)
_DLL_CAT = [
    ("net", ("winhttp", "wininet", "ws2_32", "mswsock", "dnsapi", "iphlpapi", "webio",
             "urlmon", "netapi32", "winnsi", "nlaapi")),
    ("crypto", ("crypt32", "bcrypt", "ncrypt", "rsaenh", "cryptsp", "cryptbase", "dpapi",
                "vaultcli", "bcryptprimitives")),
    ("dotnet", ("clr.dll", "clrjit", "mscoree", "mscoreei", "coreclr", "mscorlib")),
    ("script", ("amsi", "jscript", "vbscript", "scrrun", "msscript")),
    ("wmi", ("wbemprox", "wbemsvc", "fastprox", "wmiutils", "wbemcomn")),
    ("auth", ("samlib", "secur32", "sspicli", "wintrust", "wldp", "credui")),
]


def _dll_token(path):
    b = _base(path)
    if path and not _in_windows(path):
        return "ImageLoad:nonsystem"          # DLL dari luar folder Windows
    if SKEMA_TOKEN >= 4:
        if b.startswith("system.windows.forms"):
            return "ImageLoad:dotnet_ui"      # loader .NET dengan GUI (27 mal / 0 ben di audit)
        if b.startswith("wow64"):
            return "ImageLoad:wow64"          # proses 32-bit (42 mal / 6 ben)
    if b.endswith(".ni.dll"):
        return "ImageLoad:dotnet"
    for tag, keys in _DLL_CAT:
        if any(b.startswith(k) for k in keys):
            return f"ImageLoad:{tag}"
    return "ImageLoad:other"


# kategori proses anak (berdasarkan nama program)
_PROC_CAT = [
    ("shell", ("cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe",
               "mshta.exe")),
    ("compiler", ("csc.exe", "cvtres.exe", "vbc.exe", "msbuild.exe", "ilasm.exe", "jsc.exe")),
    ("systool", ("rundll32.exe", "regsvr32.exe", "regasm.exe", "regsvcs.exe",
                 "installutil.exe", "schtasks.exe", "reg.exe", "sc.exe", "net.exe",
                 "net1.exe", "netsh.exe", "wmic.exe", "certutil.exe", "bitsadmin.exe",
                 "curl.exe", "tar.exe", "taskkill.exe", "tasklist.exe", "whoami.exe")),
    ("installer", ("msiexec.exe",)),
    ("conhost", ("conhost.exe",)),
]


# nama program bawaan Windows yang sering ditiru malware (skema 3)
_SYS_NAMES = ({n for _, names in _PROC_CAT for n in names} - {"pwsh.exe"}) | {
    "svchost.exe", "runtimebroker.exe", "explorer.exe", "lsass.exe", "csrss.exe", "smss.exe",
    "winlogon.exe", "services.exe", "dllhost.exe", "taskhostw.exe", "spoolsv.exe", "wininit.exe",
    "taskmgr.exe", "sihost.exe", "ctfmon.exe", "searchindexer.exe", "wmiprvse.exe", "notepad.exe",
    "werfault.exe", "audiodg.exe", "fontdrvhost.exe", "dwm.exe"}


def is_masquerade(img):
    """program bernama sistem (conhost, svchost, RuntimeBroker, ...) yang berjalan di luar C:\\Windows.
    Dipakai aturan monitor (setelan resmi); tidak bergantung skema token dan tidak mengubah fitur."""
    p = (img or "").lower().replace("/", "\\")
    if not p:
        return False
    b = p.rsplit("\\", 1)[-1]
    return b in _SYS_NAMES and not (_WIN_PREFIX.match(p) or p.startswith("\\systemroot\\"))


# skema 4
_DOTNET_LOLBIN = {"aspnet_compiler.exe", "regasm.exe", "regsvcs.exe", "installutil.exe", "msbuild.exe",
                  "addinprocess.exe", "addinprocess32.exe", "addinutil.exe", "applaunch.exe"}
_BROWSER = {"chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "iexplore.exe"}
_PS_TERSEMBUNYI = re.compile(r"-w(indowstyle)?\s+h(idden)?\b|-ep\s+bypass|-exec(utionpolicy)?\s+bypass"
                             r"|-nop(rofile)?\b|-e(nc|ncodedcommand)?\s+[a-z0-9+/=]{20,}", re.I)


def _proc_token(r):
    img = r.get("image") or ""
    b = _base(img) or (r.get("process_name") or "").lower()
    if SKEMA_TOKEN >= 3 and img and b in _SYS_NAMES and not _in_windows(img):
        return "Proc.Start:masquerade"        # nama sistem, lokasi di luar C:\Windows
    if SKEMA_TOKEN >= 4:
        if b in _DOTNET_LOLBIN:
            return "Proc.Start:dotnet_lolbin"
        if b in _BROWSER:
            return "Proc.Start:browser"
        if b in ("powershell.exe", "pwsh.exe") and _PS_TERSEMBUNYI.search(r.get("command_line") or ""):
            return "Proc.Start:shell:tersembunyi"
    for tag, names in _PROC_CAT:
        if b in names:
            return f"Proc.Start:{tag}"
    if img and not _in_windows(img):
        return "Proc.Start:nonsystem"         # program dari luar folder Windows
    return "Proc.Start:system"


# area registry tambahan (selain yang sudah ada di skema 1)
_REG_EXTRA = [
    ("\\currentcontrolset\\services\\", "services"),
    ("\\winlogon", "winlogon"),
    ("\\image file execution options", "ifeo"),
    ("\\schedule\\taskcache", "taskcache"),
    ("\\windows defender", "defender"),
]

# tipe file berdasarkan ekstensi
_FTYPE = [
    ("bin", (".exe", ".dll", ".sys", ".scr", ".com")),
    ("script", (".ps1", ".psm1", ".vbs", ".js", ".bat", ".cmd", ".hta", ".wsf")),
    ("lnk", (".lnk",)),
    ("archive", (".zip", ".rar", ".7z", ".cab", ".iso")),
    ("doc", (".doc", ".docx", ".xls", ".xlsx", ".pdf", ".txt", ".csv")),
]


def _rich_obj_token(ev, name):
    tok = bd._obj_token(ev, name)
    p = (name or "").lower()
    if ev.startswith("Reg.") and ":" not in tok:
        for key, tag in _REG_EXTRA:
            if key in p:
                return f"{tok}:{tag}"
        return tok
    if ev.startswith("File.") and p:
        if "\\start menu\\programs\\startup" in p:
            tok = f"File.{ev.split('.', 1)[1]}:startup"
        for tag, exts in _FTYPE:
            if p.endswith(exts):
                return f"{tok}+{tag}"
    return tok


def token_of(ev, r):
    """token satu event, persis seperti bd.thread_sequences (None = tidak jadi token).
    Skema 2 menambah kategori DLL, proses anak, area registry, dan tipe file."""
    if SKEMA_TOKEN >= 2:
        if ev == "ImageLoad":
            return _dll_token(r["file_name"])
    if ev in SKIP_TOKEN:
        return None
    if ev in ("ThreadStart", "ThreadRundown"):
        tok = "ThreadStart"
        fl = r["flags"]
        if fl and r["process_name"].lower() not in bd.FP_FLAG_PROCS:
            for f in fl.split(";"):
                if f:
                    tok += f"|{f}"
        return tok
    if ev.startswith("Net."):
        name = f"{r['net_daddr']}|{r['net_dport']}"
    else:
        name = r["file_name"] or r["key_name"]
    if SKEMA_TOKEN >= 2:
        return _rich_obj_token(ev, name)
    return bd._obj_token(ev, name)


class TreeState:
    """fitur satu graphlet (root + turunannya) yang diperbarui event demi event."""

    def __init__(self, root, t0, info, skip_file=None):
        self.root, self.t0, self.info = root, t0, info
        # ablation --buang-skrip: abaikan event File.* pada file .ps1 sampel itu sendiri
        self.skip_file = skip_file
        self.skipped = 0
        self.skipped_noname = 0
        self.members = {root}
        self.last = {}                       # (puid, tid) -> deque token terakhir (maks HI)
        self.ngram = {}
        self.flags = {f: 0 for f in bd.FLAGS}
        self.n_events = 0
        self.threads = set()
        self.procs = set()
        self.noargs_seen = {}                # puid -> bool (baris Start/Rundown pertama)
        self.n_net = 0
        self.dirs = set()
        self.masq = 0                        # aturan monitor: proses anak bernama sistem di luar C:\Windows
        self.sblk = {}                       # skema 6: script_id -> [no potongan terakhir, ekor teks, kategori]

    def add_script(self, r):
        """skema 6: satu potongan 4104 -> fitur Script:<kategori> (sekali per script_id per kategori)."""
        sid = r.get("script_id", "")
        try:
            no = int(str(r.get("script_part", "")).split("/")[0])
        except ValueError:
            no = 0
        teks = (r.get("script_text") or "").replace("\\n", "\n")
        if no <= 1:
            teks = _PRELUDE_RE.sub("", teks)
        st = self.sblk.get(sid)
        if st is None:
            st = self.sblk[sid] = [0, "", set()]
        cari = (st[1] + teks) if no == st[0] + 1 else teks
        st[0], st[1] = no, teks[-_TAIL:]
        for nama, rx in _SCRIPT_RE:
            if nama not in st[2] and rx.search(cari):
                st[2].add(nama)
                self.ngram[nama] = self.ngram.get(nama, 0) + 1

    def add(self, puid, ev, r):
        if ev == PS_EV and _ps_mode() >= 1:           # 4104 bukan event perilaku
            if _ps_mode() >= 2:
                self.add_script(r)
            return
        if self.skip_file and ev.startswith("File."):
            fn = (r["file_name"] or "").lower()
            if fn.endswith(self.skip_file) or fn == self.skip_file[1:]:
                self.skipped += 1
                return
            # Event file TANPA NAMA (ETW gagal menyelesaikan nama file). Sebagian besar adalah
            # pembacaan file skrip sampel sendiri, jadi ikut dibuang agar --buang-skrip tidak bocor.
            if not fn:
                self.skipped_noname += 1
                return
        self.n_events += 1
        self.procs.add(puid)
        fl = r["flags"]
        if fl and r["process_name"].lower() not in bd.FP_FLAG_PROCS:
            for f in fl.split(";"):
                if f in self.flags:
                    self.flags[f] += 1
        if ev == "ThreadStart":
            self.threads.add((puid, r["tid"]))
        if ev == "ProcessStart" and puid != self.root and is_masquerade(r.get("image")):
            self.masq += 1
        if ev in ("ProcessStart", "ProcessRundown") and puid not in self.noargs_seen:
            self.noargs_seen[puid] = bd._no_args(r["command_line"])
        if ev in NET_CONNECT:
            self.n_net += 1
        if ev.startswith("File."):
            s = r["file_name"]
            self.dirs.add(s.rsplit("\\", 1)[0] if s else "")
        tok = token_of(ev, r)
        if tok is None:
            return
        self.push_token((puid, r["tid"]), tok)

    def push_token(self, key, tok):
        q = self.last.get(key)
        if q is None:
            q = self.last[key] = deque(maxlen=HI)
        q.append(tok)                         # n-gram baru = yang berakhir di token ini
        seq = list(q)
        L = len(seq)
        for n in range(LO, min(HI, L) + 1):
            g = "_".join(seq[L - n:])
            self.ngram[g] = self.ngram.get(g, 0) + 1

    def snapshot(self):
        struct = dict(n_events=self.n_events, n_threads=len(self.threads),
                      n_procs=len(self.procs),
                      n_proc_noargs=int(sum(self.noargs_seen.values())),
                      n_net_connect=self.n_net, n_dir_unique=len(self.dirs))
        return self.ngram, dict(self.flags), struct


class LiveEngine:
    """urutkan event per watermark, beri puid, pelihara pohon proses & fitur per root."""

    def __init__(self, root_regex, on_root=None, on_snapshot=None, step=1.0,
                 horizon=240.0, fixed_root=None, skip_script_file=False):
        self.skip_script_file = skip_script_file
        self.root_re = re.compile(root_regex, re.I) if root_regex else None
        self.fixed_root = (fixed_root or "").lower() or None   # mode uji: seperti find_root
        self.on_root, self.on_snapshot = on_root, on_snapshot
        self.step, self.horizon = step, horizon
        self.pending = []                    # (t, seq, row) belum diproses
        self.seq = 0
        self.gen = {}                        # pid -> generasi sekarang
        self.proc = {}                       # puid -> dict(tstart, parent, creator, name, cmd, ev)
        self.trees = {}                      # root puid -> TreeState
        self.owner = {}                      # puid -> root puid (anggota pohon mana)
        self.next_snap = {}                  # root -> tcut berikutnya (relatif t0)
        self.done = set()

    # ---------------------------------------------------------------- masukan
    def push(self, rows):
        """rows: iterable dict dengan kunci kolom CSV + 't' (detik float)."""
        for r in rows:
            self.pending.append((r["t"], self.seq, r))
            self.seq += 1

    def advance(self, watermark):
        """proses event ber-t <= watermark (urut stabil), keluarkan snapshot yang jatuh tempo."""
        if self.pending:
            self.pending.sort(key=lambda x: (x[0], x[1]))
            k = 0
            while k < len(self.pending) and self.pending[k][0] <= watermark:
                k += 1
            ready, self.pending = self.pending[:k], self.pending[k:]
            for t, _, r in ready:
                self._emit_until(t, strict=True)
                self._process(t, r)
        self._emit_until(watermark, strict=False)

    # ---------------------------------------------------------------- inti
    def _resolve(self, pid):
        return f"{pid}#{self.gen.get(pid, 0)}" if pid else ""

    def _process(self, t, r):
        ev, pid = r["event"], str(r["pid"])
        if ev == "ProcessStart":
            self.gen[pid] = self.gen.get(pid, 0) + 1
        puid = f"{pid}#{self.gen.get(pid, 0)}"

        if ev in ("ProcessStart", "ProcessRundown") and puid not in self.proc:
            creator_pid = r["creator_pid"] or r["ppid"]
            p = dict(tstart=t, ev=ev, name=(r["process_name"] or "").lower(),
                     cmd=r["command_line"], parent=self._resolve(r["ppid"]),
                     creator=self._resolve(creator_pid))
            self.proc[puid] = p
            if ev == "ProcessStart":
                self._attach_or_root(puid, p, t)

        root = self.owner.get(puid)
        if root is not None and root not in self.done:
            self.trees[root].add(puid, ev, r)
            # skema 2: proses anak menjadi token di urutan thread INDUK yang membuatnya
            if SKEMA_TOKEN >= 2 and ev == "ProcessStart" and puid != root:
                p = self.proc.get(puid, {})
                par = p.get("creator") or p.get("parent")
                if par in self.owner:
                    self.trees[root].push_token((par, r["tid"]), _proc_token(r))

    def _attach_or_root(self, puid, p, t):
        # anak dari pohon yang sedang dipantau?
        for par in {p["parent"], p["creator"]}:
            if par and par != puid and par in self.owner:
                if t >= self.proc.get(par, {}).get("tstart", float("inf")):
                    root = self.owner[par]
                    self.trees[root].members.add(puid)
                    self.owner[puid] = root
                    return
        # root baru?
        cmd = p["cmd"] or ""
        if self.fixed_root is not None:
            ok = self.fixed_root in cmd.lower() and not self.trees
        else:
            ok = p["name"] in PS_NAMES and self.root_re.search(cmd)
        if not ok:
            return
        m = SCRIPT_RE.search(cmd)
        info = dict(pid=puid.split("#")[0], cmd=cmd, name=p["name"],
                    script=m.group(1) if m else p["name"])
        skip = None
        if self.skip_script_file and info["script"].lower().endswith(".ps1"):
            skip = "\\" + info["script"].lower()
        self.trees[puid] = TreeState(puid, t, info, skip_file=skip)
        self.owner[puid] = puid
        self.next_snap[puid] = self.step
        if self.on_root:
            self.on_root(puid, info)

    def _emit_until(self, t, strict):
        """snapshot untuk setiap tcut yang sudah terlewati (strict: tcut < t)."""
        for root, tree in self.trees.items():
            if root in self.done:
                continue
            while True:
                tc = self.next_snap[root]
                tcut = tree.t0 + tc
                if (tcut < t) if strict else (tcut <= t):
                    if self.on_snapshot:
                        self.on_snapshot(root, tree, tc)
                    self.next_snap[root] = round(tc + self.step, 6)
                    if tc >= self.horizon:
                        self.done.add(root)
                        break
                else:
                    break
