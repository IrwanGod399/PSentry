// etw_capture.cpp  --  v6
// Perubahan v6 (dari v5):
//   [O1] Antrean luapan (overflow) untuk ring manifest (File/Registry/Network). Uji 2026-10-22: drop v4/v5
//        2-6% per run, semuanya di 1-16 detik lonjakan (80-116 rb event/dtk), sampai 146 rb event dalam
//        1-2 dtk. Ring lebih besar tidak cukup (5 KB/slot). Saat ring penuh, event disalin RINGKAS
//        (header Ev + text sepanjang yang terpakai, ~1 KB) ke antrean heap; writer menguras ring dulu,
//        lalu antrean -> urutan event tetap sama dengan v5. Batas kOvfMaxBytes; lewat batas -> drop (dihitung).
//   [O2] Statistik per detik: ovf=<event di antrean> peak=<MB>; ringkasan akhir: luapan & puncak.
//        Kolom CSV tidak berubah (35 kolom, sama dengan v5).
//   [O3] script_text: CR dibuang (bukan "\n"), supaya CRLF yang terpotong di batas bagian tidak
//        menjadi "\n" ganda (uji mal_026: v5 +56 karakter pada 28 batas). CR tunggal (jarang) hilang.
//
// Perubahan v5 (dari v4):
//   [S1] Provider Microsoft-Windows-PowerShell {A0C1853B-5C40-4B15-8766-3CF1C58F985A}, hanya
//        event 4104 (ScriptBlock Logging; disaring di kernel + dicek lagi di callback). Butuh
//        HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
//        EnableScriptBlockLogging=1 agar SEMUA script block tercatat (tanpa itu hanya yang
//        dianggap mencurigakan oleh PowerShell).
//   [S2] 4 kolom baru di AKHIR header (kolom 32-35): script_id, script_part, script_text,
//        script_path. Baris event = "PS.ScriptBlock"; script_part = MessageNumber/MessageTotal;
//        script_text di-escape: kutip ganda digandakan, CR/LF/CRLF -> teks "\n" (satu baris CSV).
//        Event lain mengisi 4 kolom ini kosong; 31 kolom pertama tidak berubah.
//   [S3] Teks script bisa puluhan KB per bagian -> tidak lewat ring Ev (ukuran tetap), tapi
//        antrean terpisah ber-mutex (volume 4104 kecil). Antrean penuh -> dibuang & dihitung.
//
// Perubahan v4 (dari v3):
//   [P1] Output NAMED PIPE (\\.\pipe\etwcapture): baris CSV yang sama persis dikirim langsung ke
//        monitor lewat memori, tanpa menulis ke disk. File CSV jadi opsional (--csv).
//        - Thread pengirim terpisah + buffer: kalau monitor lambat/belum tersambung, baris untuk
//          pipe dibuang & dihitung (drop pipe); capture ETW tidak pernah tersendat.
//        - Monitor boleh putus-sambung; setiap sambungan baru diawali header CSV.
//        - Keamanan: DACL hanya SYSTEM + Administrators, tolak klien jarak jauh, dan
//          FILE_FLAG_FIRST_PIPE_INSTANCE (gagal kalau nama pipe sudah dipakai proses lain).
//   [P2] --flush-ms N: buffer ETW dikirim tiap N milidetik (EVENT_TRACE_USE_MS_FLUSH_TIMER,
//        Windows 8+). Default 100. --flush-ms 0 = perilaku lama (1 detik).
//   [P3] Argumen bernama:  --csv <file>  --pipe [nama]  --dur <detik>  --flush-ms <ms>
//        Bentuk lama tetap diterima: etw_capture.exe [events.csv] [durasi_detik]
//
// Perubahan v3 (dari v2):
//   [A3] Kolom baru cmd_len (kolom ke-31, paling akhir): panjang asli CommandLine sebelum
//        dipotong kMaxTextChars. Terpotong  <=>  cmd_len > panjang command_line.
//   [A4] Registry: RelativeName (CreateKey/OpenKey) digabung dengan BaseName (key induk),
//        sehingga key_name berupa path lengkap \REGISTRY\... bila BaseName tersedia.
//   [A5] ProcessStop tidak langsung menghapus info proses; dihapus setelah 5 detik
//        (waktu event). Event File/Reg/Net yang datang terlambat tetap dapat process_name.
//   [B6] Event File/Registry dari ETWCapture sendiri dibuang di callback.
//   [J]  Output JSONL (format Graphite) dihapus. Dataset Graphite yang dirilis berbentuk graph
//        (pickle x/edge_list/edge_attr), jadi konversi dilakukan dari CSV oleh adapter Python.
//        Argumen: etw_capture.exe [events.csv] [durasi_detik]
//        Bentuk lama 3 argumen (csv, jsonl|-, durasi) tetap diterima; argumen ke-2 diabaikan.
// Menangkap event dari dua sesi ETW secara bersamaan:
//   Sesi 1 (kernel_trace)  : Process + Thread + Image  -- provider klasik MOF
//     * Keunggulan: dapat CommandLine, ada di semua Windows 8+
//   Sesi 2 (user_trace)    : File + Registry + Network -- provider manifest
//     * Microsoft-Windows-Kernel-File     {EDD08927-9CC4-4E65-B970-C2560FB5C289}
//     * Microsoft-Windows-Kernel-Registry {70EB4F03-C1DE-4F73-A051-33D13D5413BD}
//     * Microsoft-Windows-Kernel-Network  {7DD42A49-5329-4832-8DFD-43D979153A88}
//
// Setiap sesi menghasilkan satu thread ETW (produsen); keduanya menulis ke
// ring SPSC masing-masing. Satu thread penulis menguras kedua ring dan
// menulis output:
//   <output>.csv                 -- semua event, 31 kolom
//
// Build (x64 Native Tools Command Prompt for VS):
//   cl /std:c++17 /O2 /EHsc /MT /DNDEBUG /I krabsetw\krabs etw_capture.cpp
// Jalankan sebagai Administrator:
//   etw_capture.exe --pipe                          (realtime ke monitor, TANPA file)
//   etw_capture.exe --pipe --csv events.csv         (realtime + arsip CSV untuk dataset)
//   etw_capture.exe --csv events.csv --dur 150      (seperti v3, hanya file)
//   etw_capture.exe [events.csv] [durasi_detik]
//   (bentuk lama: etw_capture.exe [events.csv] [apa saja] [durasi_detik] -- argumen ke-2 diabaikan)
//   durasi_detik (opsional): berhenti otomatis setelah N detik. 0 / tidak diisi = sampai Ctrl+C.

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <psapi.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <sddl.h>

#include <krabs.hpp>

#ifndef EVENT_TRACE_USE_MS_FLUSH_TIMER
#define EVENT_TRACE_USE_MS_FLUSH_TIMER 0x00000010   // [P2] Windows 8+
#endif
#pragma comment(lib, "advapi32.lib")

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <deque>
#include <map>
#include <mutex>
#include <memory>
#include <share.h>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ws2_32.lib")

// ============================================================================
// Konfigurasi
// ============================================================================
namespace cfg {
    constexpr const wchar_t* kKernelSession   = L"EtwCaptureKernel";
    constexpr const wchar_t* kManifestSession = L"EtwCaptureManifest";
    constexpr size_t         kRingSlots       = 1u << 13;   // 8192 slot: ring manifest (File/Registry/Network)
    // Ring kernel lebih besar: saat trace mulai, rundown (semua proses/thread/DLL yang sudah ada)
    // datang sekaligus (~25.000 event dalam 1 detik) dan 8192 slot tidak cukup.
    constexpr size_t         kKernelRingSlots = 1u << 15;   // 32768 slot (~160 MB)
    constexpr size_t         kMaxTextChars    = 2048;       // command_line / file_name / relative_name
    constexpr size_t         kMaxNameChars    = 64;         // ImageFileName (maks ~15 karakter dari kernel)
    constexpr size_t         kMaxTaskChars    = 96;         // nama task manifest (ada yang berupa kalimat ~60 karakter)
    constexpr bool           kCaptureImage    = true;
    constexpr bool           kCaptureThread   = true;
    constexpr bool           kInspectMemory   = true;
    constexpr bool           kWriteRundown    = false;      // semua rundown (proses+thread+DLL) ke CSV
    // ProcessRundown saja ke CSV: proses yang sudah hidup sebelum capture (PPID, image, command line).
    // Hanya ratusan baris.
    constexpr bool           kWriteProcessRundown = true;
    constexpr bool           kCaptureFile     = true;       // File I/O events
    constexpr bool           kCaptureRegistry = true;       // Registry events
    constexpr bool           kCaptureNetwork  = true;       // Network events
    constexpr bool           kCapturePsScript = true;       // [S1] PowerShell 4104 ScriptBlock
    constexpr const wchar_t* kPsProviderGuid  = L"{A0C1853B-5C40-4B15-8766-3CF1C58F985A}";
    constexpr unsigned short kPsScriptBlockId = 4104;
    constexpr size_t         kPsQueueMax      = 20000;      // [S3] batas antrean event 4104
    constexpr size_t         kOvfMaxBytes     = 512u << 20; // [O1] batas antrean luapan manifest (512 MB)
    // Kernel-File: semua keyword kecuali 0x40 (OperationEnd, volume sangat tinggi, jarang berguna)
    constexpr ULONGLONG      kFileKeywords    = ~0x40ull;
    constexpr bool           kDropFileOperationEnd = true;  // buang File.OperationEnd (lihat onFileEvent)

    // ---- Profil event File/Registry ----
    //   Full : semua event dari provider, sama seperti dataset Graphite (default).
    //          Eksperimen Tahap 1 di dataset Graphite: sinyal terkuat justru ada di registry
    //          read (OpenKey, QueryKey, QueryValueKey, ...), yang dibuang oleh Lean. Rekam
    //          semuanya, lalu pilih event saat melatih model.
    //   Lean : hanya event tulis/ubah; disaring di kernel (EVENT_FILTER_TYPE_EVENT_ID).
    //          Hemat ~80% ruang, tapi di eksperimen hampir acak sebelum ~8.000 event.
    enum class Profile { Lean, Full };
    constexpr Profile kProfile = Profile::Full;

    // Event ID Microsoft-Windows-Kernel-File yang disimpan pada profil Lean.
    // Cek di Windows kamu: wevtutil gp Microsoft-Windows-Kernel-File /ge:true /gm:true
    //   12 Create, 14 Close, 15 Read, 16 Write, 19 Rename,
    //   26 DeletePath, 27 RenamePath, 30 CreateNewFile
    // Dibuang: 10/11 NameCreate/NameDelete, 13 Cleanup, 17 SetInformation, 18 SetDelete,
    //   20 DirEnum, 21 Flush, 22 QueryInformation, 23 FSCTL, 25 DirNotify, dll.
    inline const std::vector<unsigned short> kLeanFileIds = { 12, 14, 15, 16, 19, 26, 27, 30 };

    // Event ID Microsoft-Windows-Kernel-Registry yang disimpan pada profil Lean.
    //   1 CreateKey, 3 DeleteKey, 5 SetValueKey, 6 DeleteValueKey
    // Dibuang: 2 OpenKey, 4 QueryKey, 7 QueryValueKey, 8/9 Enumerate, 13 CloseKey, dll.
    // (Event "membaca" ini ~62% volume, tapi justru pembeda terkuat di dataset Graphite.)
    inline const std::vector<unsigned short> kLeanRegIds  = { 1, 3, 5, 6 };
    // Network tidak disaring: volumenya kecil dibanding File/Registry.
    constexpr size_t         kMaxMapEntries   = 1u << 20;   // batas tabel FileObject/KeyObject -> nama
    constexpr size_t         kFileBufBytes    = 8u << 20;
}

// Opcode provider klasik kernel (MOF)
enum : UCHAR { OP_START = 1, OP_END = 2, OP_DC_START = 3, OP_IMG_LOAD = 10 };

constexpr uint32_t kInvalidId = 0xFFFFFFFFu;


// ============================================================================
// Jenis event
// ============================================================================
enum class Kind : uint16_t {
    // --- provider klasik (kernel_trace) ---
    ProcessStart, ProcessStop, ProcessRundown,
    ThreadStart, ThreadStop, ThreadRundown,
    ImageLoad, ImageRundown, ImageUnload,
    // --- provider manifest (user_trace) ---
    FileIo,     // Microsoft-Windows-Kernel-File
    RegOp,      // Microsoft-Windows-Kernel-Registry
    NetOp,      // Microsoft-Windows-Kernel-Network
};

// ============================================================================
// Struct event yang disimpan ke ring (ukuran tetap, tanpa alokasi heap)
// ============================================================================
struct Ev {
    uint64_t ts;            // FILETIME (100 ns sejak 1601, UTC)
    uint64_t imageBase;     // ImageLoad:base | File:FileObject | Reg:KeyObject | Net:connid
    uint64_t imageSize;     // ImageLoad:size | File:FileKey
    uint64_t startAddr;     // Thread: Win32StartAddr
    uint32_t pid;           // PID dari isi event (Network: field PID)
    uint32_t tid;           // TID dari isi event (File: IssuingThreadId bila ada)
    uint32_t hdrPid;        // PID di header event
    uint32_t hdrTid;        // TID di header event
    uint32_t ppid;          // event proses
    uint32_t sessionId;     // event proses
    uint32_t exitStatus;    // ProcessStop
    uint32_t textFull;      // [A3] panjang asli CommandLine (sebelum dipotong)
    uint16_t netSport;      // Network: source port (host byte order)
    uint16_t netDport;      // Network: dest port (host byte order)
    uint8_t  netSaddr[16];  // Network: IPv4 (4 byte pertama) atau IPv6
    uint8_t  netDaddr[16];
    uint8_t  netV6;         // 1 = alamat IPv6
    uint8_t  netHasAddr;    // 1 = field alamat berhasil dibaca
    uint8_t  opcode;        // EventDescriptor.Opcode
    uint16_t eventId;       // EventDescriptor.Id
    Kind     kind;
    uint16_t nameLen;       // panjang name[]
    uint16_t textLen;       // panjang text[]
    uint16_t valueLen;      // panjang value[]
    char     name[cfg::kMaxNameChars];     // ImageFileName ANSI (dari kernel)
    char     taskName[cfg::kMaxTaskChars]; // Task name dari manifest (UTF-8), mis. "Create", "SetValueKey"
    char     opName[cfg::kMaxTaskChars];   // Opcode name dari manifest, mis. "Datasent"
    wchar_t  value[256];                   // Reg: ValueName
    wchar_t  text[cfg::kMaxTextChars];     // Proses:CommandLine | Image/File:FileName | Reg:RelativeName/KeyName
};

// ============================================================================
// Ring buffer SPSC lock-free
// ============================================================================
class SpscRing {
public:
    explicit SpscRing(size_t slots) : slots_(slots), mask_(slots - 1), buf_(new Ev[slots]) {}

    Ev* reserve() {
        const size_t h = head_.load(std::memory_order_relaxed);
        if (h - tail_.load(std::memory_order_acquire) >= slots_) return nullptr;
        return &buf_[h & mask_];
    }
    void commit() { head_.store(head_.load(std::memory_order_relaxed) + 1, std::memory_order_release); }

    Ev* front() {
        const size_t t = tail_.load(std::memory_order_relaxed);
        if (t == head_.load(std::memory_order_acquire)) return nullptr;
        return &buf_[t & mask_];
    }
    void pop() { tail_.store(tail_.load(std::memory_order_relaxed) + 1, std::memory_order_release); }

    size_t size() const {
        return head_.load(std::memory_order_acquire) - tail_.load(std::memory_order_acquire);
    }

private:
    static_assert((cfg::kRingSlots & (cfg::kRingSlots - 1)) == 0, "kRingSlots harus pangkat 2");
    static_assert((cfg::kKernelRingSlots & (cfg::kKernelRingSlots - 1)) == 0, "kKernelRingSlots harus pangkat 2");
    const size_t slots_;
    const size_t mask_;
    std::unique_ptr<Ev[]> buf_;
    alignas(64) std::atomic<size_t> head_{0};
    alignas(64) std::atomic<size_t> tail_{0};
};

// ============================================================================
// State global
// ============================================================================
static SpscRing              g_kernelRing(cfg::kKernelRingSlots);   // producer: thread ETW kernel_trace
static SpscRing              g_manifestRing(cfg::kRingSlots);       // producer: thread ETW user_trace

static std::atomic<bool>     g_stop{false};
static std::atomic<bool>     g_writerStop{false};
static std::atomic<bool>     g_done{false};

static std::atomic<uint64_t> g_kReceived{0};    // kernel_trace: diterima callback
static std::atomic<uint64_t> g_kDropped{0};     // kernel_trace: ring penuh
static std::atomic<uint64_t> g_mReceived{0};    // user_trace: diterima callback
static std::atomic<uint64_t> g_mDropped{0};     // user_trace: ring penuh
static std::atomic<uint64_t> g_cbErrors{0};     // exception di callback
static std::atomic<uint64_t> g_flagged{0};      // baris berkategori mencurigakan
static std::atomic<uint64_t> g_selfSkipped{0};  // [B6] event File/Reg milik ETWCapture sendiri
static const uint32_t        g_selfPid = GetCurrentProcessId();

// [S3] Antrean event 4104 (ScriptBlock). Producer: thread ETW user_trace, consumer: Writer.
struct PsEv {
    uint64_t     ts;
    uint32_t     pid, tid;
    int32_t      msgNum, msgTotal;
    std::wstring id, path, text;
};
static std::mutex            g_psMu;
static std::deque<PsEv>      g_psQueue;
static std::atomic<uint64_t> g_psReceived{0};
static std::atomic<uint64_t> g_psDropped{0};

// ============================================================================
// Helper parsing krabsetw
// ============================================================================
template <typename CharT, size_t N>
static uint16_t copyString(krabs::parser& p, const wchar_t* name, CharT (&dst)[N],
                           uint32_t* fullLen = nullptr) {
    try {
        krabs::predicates::adapters::generic_string<CharT> adapter;
        auto v = p.view_of(name, adapter);
        const size_t total = static_cast<size_t>(v.end() - v.begin());
        if (fullLen) *fullLen = static_cast<uint32_t>(total);      // [A3]
        size_t n = std::min(total, N);
        std::memcpy(dst, v.begin(), n * sizeof(CharT));
        return static_cast<uint16_t>(n);
    } catch (...) { return 0; }
}

template <typename T>
static T field(krabs::parser& p, const wchar_t* name) {
    T v{};
    p.try_parse(name, v);
    return v;
}

static uint64_t fieldPtr(krabs::parser& p, const wchar_t* name) {
    krabs::pointer v{};
    return p.try_parse(name, v) ? v.address : 0;
}

// Isi field umum Ev dari header event
static void initEv(Ev* e, const EVENT_RECORD& r, Kind k) {
    e->ts         = static_cast<uint64_t>(r.EventHeader.TimeStamp.QuadPart);
    e->hdrPid     = r.EventHeader.ProcessId;
    e->hdrTid     = r.EventHeader.ThreadId;
    e->pid        = r.EventHeader.ProcessId;
    e->tid        = r.EventHeader.ThreadId;
    e->ppid       = 0; e->sessionId = 0; e->exitStatus = 0; e->textFull = 0;
    e->imageBase  = 0; e->imageSize = 0; e->startAddr = 0;
    e->netSport   = 0; e->netDport = 0; e->netV6 = 0; e->netHasAddr = 0;
    e->opcode     = r.EventHeader.EventDescriptor.Opcode;
    e->eventId    = r.EventHeader.EventDescriptor.Id;
    e->nameLen    = 0; e->textLen = 0; e->valueLen = 0;
    e->taskName[0]= '\0';
    e->opName[0]  = '\0';
    e->kind       = k;
}

static Ev* beginKernelEvent(const EVENT_RECORD& r, Kind k) {
    Ev* e = g_kernelRing.reserve();
    if (!e) { g_kDropped.fetch_add(1, std::memory_order_relaxed); return nullptr; }
    initEv(e, r, k);
    e->pid = 0;                                  // diisi dari isi event
    return e;
}

// [O1] Antrean luapan manifest. Producer: thread ETW user_trace (satu thread), consumer: Writer.
// Aturan urutan: selama antrean tidak kosong (g_ovfActive), producer TIDAK menulis ke ring; Writer
// hanya mengambil antrean saat ring kosong. Jadi semua isi ring selalu lebih tua dari isi antrean.
static std::mutex                     g_ovfMu;
static std::deque<std::vector<char>>  g_ovfQueue;
static std::atomic<bool>              g_ovfActive{false};
static std::atomic<size_t>            g_ovfBytes{0};
static std::atomic<size_t>            g_ovfCount{0};    // event di antrean (untuk statistik)
static std::atomic<uint64_t>          g_ovfTotal{0};    // event yang pernah lewat antrean
static std::atomic<size_t>            g_ovfPeakBytes{0};
static Ev                             g_ovfScratch;     // diisi callback saat ring penuh
static bool                           g_usingScratch = false;

static Ev* beginManifestEvent(const EVENT_RECORD& r, Kind k) {
    Ev* e = g_ovfActive.load(std::memory_order_acquire) ? nullptr : g_manifestRing.reserve();
    g_usingScratch = (e == nullptr);
    if (!e) e = &g_ovfScratch;
    initEv(e, r, k);
    return e;
}

// pengganti g_manifestRing.commit() di callback manifest
static void commitManifestEvent() {
    if (!g_usingScratch) { g_manifestRing.commit(); return; }
    const Ev& e = g_ovfScratch;
    const size_t n = offsetof(Ev, text) + static_cast<size_t>(e.textLen) * sizeof(wchar_t);
    if (g_ovfBytes.load(std::memory_order_relaxed) + n > cfg::kOvfMaxBytes) {
        g_mDropped.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    std::vector<char> blob(n);
    std::memcpy(blob.data(), &e, n);
    std::lock_guard<std::mutex> lk(g_ovfMu);
    g_ovfQueue.push_back(std::move(blob));
    const size_t b = g_ovfBytes.fetch_add(n, std::memory_order_relaxed) + n;
    if (b > g_ovfPeakBytes.load(std::memory_order_relaxed)) g_ovfPeakBytes.store(b, std::memory_order_relaxed);
    g_ovfCount.fetch_add(1, std::memory_order_relaxed);
    g_ovfTotal.fetch_add(1, std::memory_order_relaxed);
    g_ovfActive.store(true, std::memory_order_release);
}

// Salin string wide (dari schema) ke buffer UTF-8 berukuran N
template <size_t N>
static void copyUtf8(const wchar_t* s, char (&dst)[N]) {
    dst[0] = '\0';
    if (!s || !*s) return;
    const int len = (int)std::min(wcslen(s), N - 1);
    int n = WideCharToMultiByte(CP_UTF8, 0, s, len, dst, (int)N - 1, nullptr, nullptr);
    dst[n > 0 ? n : 0] = '\0';                  // nama task/opcode praktis selalu ASCII
}

// Task name + opcode name dari manifest (dipakai untuk kolom event CSV)
static void copyNames(Ev* e, const krabs::schema& schema) {
    copyUtf8(schema.task_name(),   e->taskName);
    copyUtf8(schema.opcode_name(), e->opName);
}

// ============================================================================
// Callback provider kernel klasik (kernel_trace)
// ============================================================================
static void onProcessEvent(const EVENT_RECORD& r, const krabs::trace_context& ctx) {
    try {
        Kind k;
        switch (r.EventHeader.EventDescriptor.Opcode) {
        case OP_START:    k = Kind::ProcessStart;   break;
        case OP_END:      k = Kind::ProcessStop;    break;
        case OP_DC_START: k = Kind::ProcessRundown; break;
        default: return;
        }
        g_kReceived.fetch_add(1, std::memory_order_relaxed);
        krabs::schema schema(r, ctx.schema_locator);
        krabs::parser p(schema);
        Ev* e = beginKernelEvent(r, k);
        if (!e) return;
        e->pid        = field<uint32_t>(p, L"ProcessId");
        e->ppid       = field<uint32_t>(p, L"ParentId");
        e->sessionId  = field<uint32_t>(p, L"SessionId");
        e->exitStatus = field<uint32_t>(p, L"ExitStatus");
        e->nameLen    = copyString(p, L"ImageFileName", e->name);
        e->textLen    = copyString(p, L"CommandLine",   e->text, &e->textFull);   // [A3]
        g_kernelRing.commit();
    } catch (...) { g_cbErrors.fetch_add(1, std::memory_order_relaxed); }
}

static void onThreadEvent(const EVENT_RECORD& r, const krabs::trace_context& ctx) {
    try {
        Kind k;
        switch (r.EventHeader.EventDescriptor.Opcode) {
        case OP_START:    k = Kind::ThreadStart;   break;
        case OP_END:      k = Kind::ThreadStop;    break;
        case OP_DC_START: k = Kind::ThreadRundown; break;
        default: return;
        }
        g_kReceived.fetch_add(1, std::memory_order_relaxed);
        krabs::schema schema(r, ctx.schema_locator);
        krabs::parser p(schema);
        Ev* e = beginKernelEvent(r, k);
        if (!e) return;
        e->pid       = field<uint32_t>(p, L"ProcessId");
        e->tid       = field<uint32_t>(p, L"TThreadId");
        e->startAddr = fieldPtr(p, L"Win32StartAddr");
        if (!e->startAddr) e->startAddr = fieldPtr(p, L"StartAddr");
        g_kernelRing.commit();
    } catch (...) { g_cbErrors.fetch_add(1, std::memory_order_relaxed); }
}

static void onImageEvent(const EVENT_RECORD& r, const krabs::trace_context& ctx) {
    try {
        Kind k;
        switch (r.EventHeader.EventDescriptor.Opcode) {
        case OP_IMG_LOAD: k = Kind::ImageLoad;    break;
        case OP_DC_START: k = Kind::ImageRundown; break;
        case OP_END:      k = Kind::ImageUnload;  break;
        default: return;
        }
        g_kReceived.fetch_add(1, std::memory_order_relaxed);
        krabs::schema schema(r, ctx.schema_locator);
        krabs::parser p(schema);
        Ev* e = beginKernelEvent(r, k);
        if (!e) return;
        e->pid       = field<uint32_t>(p, L"ProcessId");
        e->imageBase = fieldPtr(p, L"ImageBase");
        e->imageSize = fieldPtr(p, L"ImageSize");
        if (k != Kind::ImageUnload) e->textLen = copyString(p, L"FileName", e->text);
        g_kernelRing.commit();
    } catch (...) { g_cbErrors.fetch_add(1, std::memory_order_relaxed); }
}

// ============================================================================
// Callback provider manifest (user_trace)
// ============================================================================

// File I/O  --  Microsoft-Windows-Kernel-File
static void onFileEvent(const EVENT_RECORD& r, const krabs::trace_context& ctx) {
    try {
        // [B6] I/O milik ETWCapture sendiri (menulis CSV) tidak direkam
        if (r.EventHeader.ProcessId == g_selfPid) { g_selfSkipped.fetch_add(1, std::memory_order_relaxed); return; }
        krabs::schema schema(r, ctx.schema_locator);
        // OperationEnd: penanda selesainya I/O (tanpa nama file). Di uji coba ~32% dari semua baris,
        // dan tidak ada sama sekali di dataset Graphite. Keyword 0x40 ternyata tidak menyaringnya,
        // jadi dibuang di sini berdasarkan task name.
        if (cfg::kDropFileOperationEnd && wcscmp(schema.task_name(), L"OperationEnd") == 0) return;
        g_mReceived.fetch_add(1, std::memory_order_relaxed);
        krabs::parser p(schema);
        Ev* e = beginManifestEvent(r, Kind::FileIo);
        if (!e) return;
        copyNames(e, schema);
        // FileObject: objek file per-handle (Create -> Read/Write -> Close)
        e->imageBase = fieldPtr(p, L"FileObject");
        // FileKey: objek file per-file (NameCreate, Read, Write, Close)
        e->imageSize = fieldPtr(p, L"FileKey");
        // Thread yang sebenarnya mengeluarkan I/O (bisa beda dengan thread di header)
        uint32_t issuing = 0;
        if (p.try_parse(L"IssuingThreadId", issuing) && issuing) e->tid = issuing;
        // Path hanya ada di sebagian event (Create, NameCreate, DeletePath, RenamePath, ...).
        // Read/Write/Close diisi belakangan oleh writer lewat tabel FileObject/FileKey -> path.
        e->textLen = copyString(p, L"FileName", e->text);
        if (!e->textLen) e->textLen = copyString(p, L"FilePath", e->text);
        commitManifestEvent();
    } catch (...) { g_cbErrors.fetch_add(1, std::memory_order_relaxed); }
}

// Registry  --  Microsoft-Windows-Kernel-Registry
static void onRegEvent(const EVENT_RECORD& r, const krabs::trace_context& ctx) {
    try {
        // [B6] akses registry milik ETWCapture sendiri tidak direkam
        if (r.EventHeader.ProcessId == g_selfPid) { g_selfSkipped.fetch_add(1, std::memory_order_relaxed); return; }
        g_mReceived.fetch_add(1, std::memory_order_relaxed);
        krabs::schema schema(r, ctx.schema_locator);
        krabs::parser p(schema);
        Ev* e = beginManifestEvent(r, Kind::RegOp);
        if (!e) return;
        copyNames(e, schema);
        // KeyObject: objek key (CreateKey/OpenKey -> SetValueKey/QueryValueKey -> CloseKey)
        e->imageBase = fieldPtr(p, L"KeyObject");
        // CreateKey/OpenKey: RelativeName. Event lain (SetValueKey, DeleteKey, ...): KeyName
        e->textLen = copyString(p, L"RelativeName", e->text);
        if (e->textLen) {
            // [A4] RelativeName relatif terhadap key induk yang dibuka (BaseName).
            //      Gabungkan -> path lengkap, mis. \REGISTRY\USER\S-1-5-..\Software\...\Run
            //      Cek nama field di Windows kamu: wevtutil gp Microsoft-Windows-Kernel-Registry /ge /gm
            wchar_t base[512];
            size_t bl = copyString(p, L"BaseName", base);
            while (bl && (base[bl - 1] == L'\0' || base[bl - 1] == L'\\')) --bl;   // buang null/backslash di akhir
            size_t rl = e->textLen;
            while (rl && e->text[rl - 1] == L'\0') --rl;
            size_t skip = 0;                                                    // backslash di awal RelativeName
            while (skip < rl && e->text[skip] == L'\\') ++skip;
            const bool relAbs = rl >= 9 && _wcsnicmp(e->text, L"\\REGISTRY", 9) == 0;
            if (bl && !relAbs && bl + 1 + (rl - skip) <= cfg::kMaxTextChars) {
                std::memmove(e->text + bl + 1, e->text + skip, (rl - skip) * sizeof(wchar_t));
                std::memcpy(e->text, base, bl * sizeof(wchar_t));
                e->text[bl] = L'\\';
                e->textLen = static_cast<uint16_t>(bl + 1 + (rl - skip));
            }
        } else {
            e->textLen = copyString(p, L"KeyName", e->text);
        }
        // SetValueKey / DeleteValueKey / QueryValueKey: nama value
        e->valueLen = copyString(p, L"ValueName", e->value);
        commitManifestEvent();
    } catch (...) { g_cbErrors.fetch_add(1, std::memory_order_relaxed); }
}

// Network  --  Microsoft-Windows-Kernel-Network
// Catatan field: nama field tergantung versi Windows dan tipe event.
// try_parse gagal senyap; kolom kosong kalau field tidak ada.
static void onNetEvent(const EVENT_RECORD& r, const krabs::trace_context& ctx) {
    try {
        g_mReceived.fetch_add(1, std::memory_order_relaxed);
        krabs::schema schema(r, ctx.schema_locator);
        krabs::parser p(schema);
        Ev* e = beginManifestEvent(r, Kind::NetOp);
        if (!e) return;
        copyNames(e, schema);

        // Event network sering dicatat di konteks System/DPC, jadi PID header tidak bisa
        // dipercaya. Proses pemilik koneksi ada di field PID.
        uint32_t ownerPid = 0;
        if (p.try_parse(L"PID", ownerPid)) e->pid = ownerPid;

        e->imageBase = fieldPtr(p, L"connid");   // krabs::pointer menerima field 4 atau 8 byte

        // Alamat: krabs::ip_address menangani IPv4 dan IPv6 sesuai OutType di manifest
        krabs::ip_address sa{}, da{};
        if (p.try_parse(L"saddr", sa) && p.try_parse(L"daddr", da)) {
            e->netHasAddr = 1;
            e->netV6 = sa.is_ipv6 ? 1 : 0;
            if (sa.is_ipv6) { std::memcpy(e->netSaddr, sa.v6, 16); std::memcpy(e->netDaddr, da.v6, 16); }
            else            { std::memcpy(e->netSaddr, &sa.v4, 4); std::memcpy(e->netDaddr, &da.v4, 4); }
        }
        // Port disimpan big-endian di event (OutType Port)
        uint16_t sport = 0, dport = 0;
        if (p.try_parse(L"sport", sport)) e->netSport = ntohs(sport);
        if (p.try_parse(L"dport", dport)) e->netDport = ntohs(dport);

        commitManifestEvent();
    } catch (...) { g_cbErrors.fetch_add(1, std::memory_order_relaxed); }
}

// PowerShell ScriptBlock  --  Microsoft-Windows-PowerShell, event 4104  [S1]
// Field (manifest): MessageNumber, MessageTotal (Int32), ScriptBlockText, ScriptBlockId, Path
// (UnicodeString). Script panjang dipecah PowerShell menjadi beberapa event dengan
// ScriptBlockId sama; urutannya MessageNumber/MessageTotal.
static void onPsEvent(const EVENT_RECORD& r, const krabs::trace_context& ctx) {
    try {
        if (r.EventHeader.EventDescriptor.Id != cfg::kPsScriptBlockId) return;
        g_psReceived.fetch_add(1, std::memory_order_relaxed);
        krabs::schema schema(r, ctx.schema_locator);
        krabs::parser p(schema);
        PsEv e;
        e.ts       = static_cast<uint64_t>(r.EventHeader.TimeStamp.QuadPart);
        e.pid      = r.EventHeader.ProcessId;
        e.tid      = r.EventHeader.ThreadId;
        e.msgNum   = field<int32_t>(p, L"MessageNumber");
        e.msgTotal = field<int32_t>(p, L"MessageTotal");
        p.try_parse(L"ScriptBlockText", e.text);
        p.try_parse(L"ScriptBlockId",   e.id);
        p.try_parse(L"Path",            e.path);
        std::lock_guard<std::mutex> lk(g_psMu);
        if (g_psQueue.size() >= cfg::kPsQueueMax) { g_psDropped.fetch_add(1, std::memory_order_relaxed); return; }
        g_psQueue.push_back(std::move(e));
    } catch (...) { g_cbErrors.fetch_add(1, std::memory_order_relaxed); }
}

// ============================================================================
// Helper Windows
// ============================================================================
static void enableDebugPrivilege() {
    HANDLE tok;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return;
    TOKEN_PRIVILEGES tp{};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (LookupPrivilegeValueW(nullptr, L"SeDebugPrivilege", &tp.Privileges[0].Luid))
        AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), nullptr, nullptr);
    CloseHandle(tok);
}

static bool isKernelAddress(uint64_t a) { return a >= 0xFFFF800000000000ull; }

static const char* memTypeStr(DWORD state, DWORD type) {
    if (state == MEM_FREE)    return "FREE";
    if (state == MEM_RESERVE) return "RESERVED";
    switch (type) {
    case MEM_IMAGE:   return "IMAGE";
    case MEM_MAPPED:  return "MAPPED";
    case MEM_PRIVATE: return "PRIVATE";
    }
    return "?";
}

static std::string protectStr(DWORD p) {
    std::string s;
    switch (p & 0xFF) {
    case PAGE_NOACCESS:          s = "NA";   break;
    case PAGE_READONLY:          s = "R";    break;
    case PAGE_READWRITE:         s = "RW";   break;
    case PAGE_WRITECOPY:         s = "WC";   break;
    case PAGE_EXECUTE:           s = "X";    break;
    case PAGE_EXECUTE_READ:      s = "RX";   break;
    case PAGE_EXECUTE_READWRITE: s = "RWX";  break;
    case PAGE_EXECUTE_WRITECOPY: s = "RXWC"; break;
    default: return p ? "0x" + std::to_string(p) : std::string();
    }
    if (p & PAGE_GUARD)        s += "+G";
    if (p & PAGE_NOCACHE)      s += "+NC";
    if (p & PAGE_WRITECOMBINE) s += "+WCB";
    return s;
}

static bool isExec(DWORD p) {
    switch (p & 0xFF) {
    case PAGE_EXECUTE: case PAGE_EXECUTE_READ: case PAGE_EXECUTE_READWRITE: case PAGE_EXECUTE_WRITECOPY:
        return true;
    }
    return false;
}

// Alamat IP (byte urutan jaringan) -> teks. buf minimal 64 byte.
static const char* fmtIp(const uint8_t* a, bool v6, char* buf, size_t n) {
    buf[0] = '\0';
    if (!InetNtopA(v6 ? AF_INET6 : AF_INET, a, buf, n)) buf[0] = '\0';
    return buf;
}

// Protokol dari nama task Kernel-Network (mis. "KERNEL_NETWORK_TASK_TCPIP")
static const char* protoFromTask(const char* task) {
    std::string t(task);
    for (char& c : t) c = (char)toupper((unsigned char)c);
    if (t.find("TCP") != std::string::npos) return "TCP";
    if (t.find("UDP") != std::string::npos) return "UDP";
    return "";
}

// Buang karakter selain huruf/angka (nama opcode bisa mengandung titik/spasi, mis. "Datasent.")
static std::string alnumOnly(const char* s) {
    std::string r;
    for (; *s; ++s) if (isalnum((unsigned char)*s)) r += *s;
    return r;
}

// ============================================================================
// Header CSV (35 kolom) -- dipakai file & pipe
// ============================================================================
static const char kCsvHeader[] =
    "timestamp,event,pid,tid,process_name,"
    "ppid,image,command_line,session_id,exit_status,"
    "file_name,image_base,image_size,"
    "start_address,creator_pid,start_module,start_mem_type,start_protect,start_alloc_protect,flags,"
    "file_object,key_object,key_name,value_name,"
    "net_saddr,net_daddr,net_sport,net_dport,net_proto,net_connid,"
    "cmd_len,"                                                   // [A3] kolom ke-31
    "script_id,script_part,script_text,script_path\n";           // [S2] kolom 32-35
static const char kEmptyScriptCols[] = ",,,,";                   // [S2] untuk event selain 4104

// ============================================================================
// [P1] Named pipe: kirim baris CSV ke monitor tanpa lewat disk
// ============================================================================
static std::atomic<uint64_t> g_pipeSentBytes{0};
static std::atomic<uint64_t> g_pipeDropped{0};     // baris dibuang (monitor lambat)
static std::atomic<bool>     g_pipeConnected{false};

class PipeSink {
public:
    static constexpr size_t kMaxPending = 64u << 20;   // 64 MB antrean maksimum

    bool open(const std::wstring& name) {
        name_ = name;
        // hanya SYSTEM & Administrators; D:P = DACL terlindungi (tidak mewarisi)
        PSECURITY_DESCRIPTOR sd = nullptr;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
                L"D:P(A;;GA;;;SY)(A;;GA;;;BA)", SDDL_REVISION_1, &sd, nullptr)) {
            std::fwprintf(stderr, L"[pipe] gagal membuat security descriptor (%lu)\n", GetLastError());
            return false;
        }
        SECURITY_ATTRIBUTES sa{ sizeof(sa), sd, FALSE };
        h_ = CreateNamedPipeW(name_.c_str(),
                              PIPE_ACCESS_OUTBOUND | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                              PIPE_TYPE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                              1, 4u << 20, 0, 0, &sa);
        LocalFree(sd);
        if (h_ == INVALID_HANDLE_VALUE) {
            DWORD err = GetLastError();
            std::fwprintf(stderr, L"[pipe] gagal membuat %s (%lu)%s\n", name_.c_str(), err,
                          err == ERROR_ACCESS_DENIED || err == ERROR_PIPE_BUSY
                              ? L" -- nama pipe sudah dipakai proses lain!" : L"");
            return false;
        }
        ev_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        th_ = std::thread([this] { loop(); });
        return true;
    }

    // dipanggil thread Writer untuk setiap baris
    void push(const std::string& line) {
        if (!g_pipeConnected.load(std::memory_order_relaxed)) return;   // belum ada monitor
        std::lock_guard<std::mutex> lk(mu_);
        if (pending_.size() + line.size() > kMaxPending) {
            g_pipeDropped.fetch_add(1, std::memory_order_relaxed);
            return;
        }
        pending_ += line;
    }

    void close() {
        stop_ = true;
        if (th_.joinable()) th_.join();
        if (h_ != INVALID_HANDLE_VALUE) { DisconnectNamedPipe(h_); CloseHandle(h_); }
        if (ev_) CloseHandle(ev_);
        h_ = INVALID_HANDLE_VALUE; ev_ = nullptr;
    }

    ~PipeSink() { close(); }

private:
    // tunggu operasi overlapped selesai, sambil memeriksa permintaan berhenti
    bool waitIo(OVERLAPPED& ov, DWORD* n) {
        for (;;) {
            DWORD w = WaitForSingleObject(ov.hEvent, 200);
            if (w == WAIT_OBJECT_0) return GetOverlappedResult(h_, &ov, n, FALSE) != 0;
            if (stop_) { CancelIoEx(h_, &ov); GetOverlappedResult(h_, &ov, n, TRUE); return false; }
        }
    }

    bool writeAll(const char* p, size_t len) {
        while (len > 0) {
            OVERLAPPED ov{}; ov.hEvent = ev_; ResetEvent(ev_);
            DWORD chunk = (DWORD)std::min<size_t>(len, 1u << 20), n = 0;
            if (!WriteFile(h_, p, chunk, nullptr, &ov)) {
                if (GetLastError() != ERROR_IO_PENDING) return false;
            }
            if (!waitIo(ov, &n) || n == 0) return false;
            p += n; len -= n;
            g_pipeSentBytes.fetch_add(n, std::memory_order_relaxed);
        }
        return true;
    }

    void loop() {
        std::string out;
        while (!stop_) {
            // ---- tunggu monitor tersambung
            OVERLAPPED ov{}; ov.hEvent = ev_; ResetEvent(ev_);
            bool ok = ConnectNamedPipe(h_, &ov) != 0;
            DWORD err = GetLastError();
            if (!ok && err == ERROR_IO_PENDING) { DWORD n; ok = waitIo(ov, &n); }
            else if (!ok && err == ERROR_PIPE_CONNECTED) ok = true;
            if (!ok) { if (!stop_) Sleep(200); continue; }

            std::printf("\n[pipe] monitor tersambung\n");
            { std::lock_guard<std::mutex> lk(mu_); pending_.clear(); }
            g_pipeConnected = true;
            bool alive = writeAll(kCsvHeader, sizeof(kCsvHeader) - 1);
            // ---- kirim antrean terus-menerus
            while (alive && !stop_) {
                { std::lock_guard<std::mutex> lk(mu_); out.swap(pending_); }
                if (out.empty()) { Sleep(20); continue; }
                alive = writeAll(out.data(), out.size());
                out.clear();
            }
            if (stop_) {                                           // kirim sisa sebelum keluar
                std::lock_guard<std::mutex> lk(mu_); out.swap(pending_);
            }
            if (alive && !out.empty()) writeAll(out.data(), out.size());
            g_pipeConnected = false;
            FlushFileBuffers(h_);
            DisconnectNamedPipe(h_);
            if (!stop_) std::printf("\n[pipe] monitor terputus, menunggu sambungan baru\n");
        }
    }

    std::wstring      name_;
    HANDLE            h_  = INVALID_HANDLE_VALUE;
    HANDLE            ev_ = nullptr;
    std::thread       th_;
    std::mutex        mu_;
    std::string       pending_;
    std::atomic<bool> stop_{false};
};

// ============================================================================
// Thread penulis: korelasi + format CSV
// ============================================================================
class Writer {
public:
    // fCsv boleh nullptr (hanya pipe); pipe boleh nullptr (hanya file)
    Writer(FILE* fCsv, PipeSink* pipe) : fCsv_(fCsv), pipe_(pipe) {
        line_.reserve(8192);
        buildDriveMap();
        buildLoadLibraryTable();
        if (fCsv_) std::fputs(kCsvHeader, fCsv_);                 // header CSV (35 kolom)
    }

    ~Writer() {
        for (auto& [pid, h] : handles_) if (h) CloseHandle(h);
    }

    void run() {
        auto lastFlush = std::chrono::steady_clock::now();
        int idleSpins = 0;
        for (;;) {
            bool any = false;
            if (Ev* e = g_kernelRing.front())   { handle(*e); g_kernelRing.pop();   any = true; }
            if (Ev* e = g_manifestRing.front())  { handle(*e); g_manifestRing.pop(); any = true; }
            else if (drainOvf()) any = true;                              // [O1] hanya saat ring kosong
            if (drainPs()) any = true;                                    // [S3]
            if (any) { idleSpins = 0; continue; }

            bool bothEmpty = g_kernelRing.size() == 0 && g_manifestRing.size() == 0 &&
                             !g_ovfActive.load(std::memory_order_acquire);
            if (g_writerStop.load(std::memory_order_acquire) && bothEmpty) { drainPs(); break; }

            if (++idleSpins < 64) { std::this_thread::yield(); continue; }
            auto now = std::chrono::steady_clock::now();
            if (now - lastFlush > std::chrono::seconds(1)) {
                if (fCsv_) std::fflush(fCsv_);
                lastFlush = now;
            }
            Sleep(1);
        }
        if (fCsv_) std::fflush(fCsv_);
    }

    uint64_t written() const { return written_; }

private:
    struct ProcInfo {
        std::wstring name;
        std::wstring image;
        uint32_t     ppid = 0;
        uint32_t     creatorPid = kInvalidId;
        bool         initialThreadPending = false;
    };
    struct Module { uint64_t size; std::wstring name; };
    struct MemInfo { bool ok = false; DWORD state = 0, type = 0, protect = 0, allocProtect = 0; uint64_t allocBase = 0; };

    FILE*    fCsv_;
    PipeSink* pipe_;
    std::string  line_;
    std::string  utf8_;
    std::wstring tmp_;
    uint64_t written_ = 0;
    std::unordered_map<uint32_t, ProcInfo> procs_;
    std::unordered_map<uint32_t, uint32_t> threads_;
    std::unordered_map<uint32_t, std::map<uint64_t, Module>> modules_;
    std::unordered_map<uint32_t, HANDLE> handles_;
    std::vector<uint64_t> loadLibAddrs_;
    std::vector<std::pair<std::wstring, std::wstring>> drives_;
    // Event File Read/Write/Close dan Registry SetValue/Close sering tidak membawa nama.
    // Tabel ini mengingat nama dari event pembuka (Create / NameCreate / CreateKey / OpenKey).
    std::unordered_map<uint64_t, std::wstring> fileByObj_;   // FileObject -> path DOS
    std::unordered_map<uint64_t, std::wstring> fileByKey_;   // FileKey    -> path DOS
    std::unordered_map<uint64_t, std::wstring> keyByObj_;    // KeyObject  -> nama key
    // [A5] Proses yang sudah ProcessStop: info-nya disimpan dulu kStopGrace (waktu event),
    //      karena event File/Reg/Net-nya bisa tiba sedikit setelah ProcessStop.
    static constexpr uint64_t kStopGrace = 5ull * 10000000ull;       // 5 detik dalam 100 ns
    std::unordered_map<uint32_t, uint64_t> stopped_;                 // pid -> ts ProcessStop
    uint64_t lastSweep_ = 0;

    void sweepStopped(uint64_t now) {
        lastSweep_ = now;
        for (auto it = stopped_.begin(); it != stopped_.end();) {
            if (now > it->second + kStopGrace) {
                procs_.erase(it->first);
                modules_.erase(it->first);
                it = stopped_.erase(it);
            } else ++it;
        }
    }

    template <typename M>
    static void remember(M& m, uint64_t k, const std::wstring& v) {
        if (!k || v.empty()) return;
        if (m.size() >= cfg::kMaxMapEntries) m.clear();      // pengaman kalau Close terlewat
        m[k] = v;
    }
    template <typename M>
    static const std::wstring* lookup(const M& m, uint64_t k) {
        if (!k) return nullptr;
        auto it = m.find(k);
        return it == m.end() ? nullptr : &it->second;
    }

    void buildDriveMap() {
        wchar_t target[MAX_PATH];
        for (wchar_t d = L'A'; d <= L'Z'; ++d) {
            wchar_t drive[3] = { d, L':', 0 };
            if (QueryDosDeviceW(drive, target, MAX_PATH)) drives_.emplace_back(target, drive);
        }
    }

    const std::wstring& toDosPath(const wchar_t* s, size_t len) {
        tmp_.assign(s, len);
        for (const auto& [dev, drive] : drives_) {
            if (tmp_.size() > dev.size() && tmp_.compare(0, dev.size(), dev) == 0 && tmp_[dev.size()] == L'\\') {
                tmp_.replace(0, dev.size(), drive);
                break;
            }
        }
        return tmp_;
    }

    void buildLoadLibraryTable() {
        const struct { const wchar_t* mod; const char* fn; } list[] = {
            { L"kernel32.dll",   "LoadLibraryA" },  { L"kernel32.dll",   "LoadLibraryW" },
            { L"kernel32.dll",   "LoadLibraryExA" },{ L"kernel32.dll",   "LoadLibraryExW" },
            { L"kernelbase.dll", "LoadLibraryA" },  { L"kernelbase.dll", "LoadLibraryW" },
            { L"kernelbase.dll", "LoadLibraryExA" },{ L"kernelbase.dll", "LoadLibraryExW" },
            { L"ntdll.dll",      "LdrLoadDll" },
        };
        for (const auto& it : list) {
            if (HMODULE m = GetModuleHandleW(it.mod))
                if (FARPROC p = GetProcAddress(m, it.fn))
                    loadLibAddrs_.push_back(reinterpret_cast<uint64_t>(p));
        }
    }

    bool isLoadLibrary(uint64_t a) const {
        return a && std::find(loadLibAddrs_.begin(), loadLibAddrs_.end(), a) != loadLibAddrs_.end();
    }

    HANDLE processHandle(uint32_t pid) {
        auto it = handles_.find(pid);
        if (it != handles_.end()) return it->second;
        HANDLE h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
        handles_[pid] = h;
        return h;
    }
    void dropHandle(uint32_t pid) {
        auto it = handles_.find(pid);
        if (it == handles_.end()) return;
        if (it->second) CloseHandle(it->second);
        handles_.erase(it);
    }

    MemInfo queryMemory(uint32_t pid, uint64_t addr) {
        MemInfo mi;
        if (!addr || isKernelAddress(addr)) return mi;
        HANDLE h = processHandle(pid);
        if (!h) return mi;
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQueryEx(h, reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) != sizeof(mbi)) return mi;
        mi.ok = true;
        mi.state = mbi.State;
        mi.type = mbi.Type;
        mi.protect = mbi.Protect;
        mi.allocProtect = mbi.AllocationProtect;
        mi.allocBase = reinterpret_cast<uint64_t>(mbi.AllocationBase);
        return mi;
    }

    std::wstring moduleFor(uint32_t pid, uint64_t addr, const MemInfo& mi) {
        if (!addr) return {};
        uint32_t key = isKernelAddress(addr) ? 0 : pid;
        auto mit = modules_.find(key);
        if (mit != modules_.end() && !mit->second.empty()) {
            auto it = mit->second.upper_bound(addr);
            if (it != mit->second.begin()) {
                --it;
                if (addr < it->first + it->second.size) return withOffset(it->second.name, addr - it->first);
            }
        }
        if (mi.ok && (mi.type == MEM_IMAGE || mi.type == MEM_MAPPED)) {
            if (HANDLE h = processHandle(pid)) {
                wchar_t buf[MAX_PATH * 2];
                DWORD n = GetMappedFileNameW(h, reinterpret_cast<LPVOID>(mi.allocBase), buf, ARRAYSIZE(buf));
                if (n) return withOffset(baseName(std::wstring(buf, n)), addr - mi.allocBase);
            }
        }
        return {};
    }

    static std::wstring withOffset(const std::wstring& name, uint64_t off) {
        wchar_t b[32];
        swprintf(b, 32, L"+0x%llX", static_cast<unsigned long long>(off));
        return name + b;
    }

    static std::wstring queryImagePath(uint32_t pid) {
        std::wstring out;
        if (HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid)) {
            wchar_t buf[MAX_PATH * 2];
            DWORD n = ARRAYSIZE(buf);
            if (QueryFullProcessImageNameW(h, 0, buf, &n)) out.assign(buf, n);
            CloseHandle(h);
        }
        return out;
    }

    static std::wstring baseName(const std::wstring& path) {
        size_t pos = path.find_last_of(L'\\');
        return pos == std::wstring::npos ? path : path.substr(pos + 1);
    }

    // Token pertama command line sebagai path image, mis. "C:\...\x.exe" arg -> C:\...\x.exe
    // Hanya diterima kalau berupa path lengkap (ada '\'); awalan NT "\??\" dibuang.
    static std::wstring imageFromCommandLine(const wchar_t* s, size_t len) {
        std::wstring cl(s, len), tok;
        size_t i = cl.find_first_not_of(L" \t");
        if (i == std::wstring::npos) return {};
        if (cl[i] == L'"') {
            size_t j = cl.find(L'"', i + 1);
            tok = cl.substr(i + 1, j == std::wstring::npos ? std::wstring::npos : j - i - 1);
        } else {
            size_t j = cl.find_first_of(L" \t", i);
            tok = cl.substr(i, j == std::wstring::npos ? std::wstring::npos : j - i);
        }
        if (tok.rfind(L"\\??\\", 0) == 0) tok.erase(0, 4);
        return tok.find(L'\\') == std::wstring::npos ? std::wstring{} : tok;
    }

    // Info proses untuk PID; kalau belum dikenal (mis. rundown-nya terlewat), coba buka prosesnya
    // sekali lalu simpan hasilnya (termasuk kalau gagal, supaya tidak dicoba terus-menerus).
    const ProcInfo& procFor(uint32_t pid) {
        auto it = procs_.find(pid);
        if (it != procs_.end()) return it->second;
        ProcInfo& pi = procs_[pid];
        if (pid == 0)      pi.name = L"Idle";
        else if (pid == 4) pi.name = L"System";
        else if (pid != kInvalidId) {
            pi.image = queryImagePath(pid);
            pi.name  = baseName(pi.image);
        }
        return pi;
    }

    static std::wstring ansiToWide(const char* s, size_t len) {
        if (!len) return {};
        std::wstring w;
        int n = MultiByteToWideChar(CP_ACP, 0, s, (int)len, nullptr, 0);
        w.resize(n);
        MultiByteToWideChar(CP_ACP, 0, s, (int)len, w.data(), n);
        return w;
    }

    uint32_t resolveCreator(const Ev& e) const {
        if (e.hdrPid != kInvalidId) return e.hdrPid;
        if (e.hdrTid != kInvalidId) {
            auto it = threads_.find(e.hdrTid);
            if (it != threads_.end()) return it->second;
        }
        return kInvalidId;
    }

    // ---- Format CSV ----
    void sep() { line_ += ','; }
    void appendU32(uint32_t v)  { char b[16]; line_.append(b, std::snprintf(b, sizeof(b), "%u", v)); }
    void appendU64(uint64_t v)  { char b[24]; line_.append(b, std::snprintf(b, sizeof(b), "%llu", (unsigned long long)v)); }
    void appendHex(uint64_t v)  { char b[24]; line_.append(b, std::snprintf(b, sizeof(b), "0x%llX", (unsigned long long)v)); }
    void appendId(uint32_t id)  { if (id != kInvalidId) appendU32(id); }

    // Waktu lokal: yyyy-mm-dd hh:mm:ss.ffffff (dipakai CSV)
    std::string fmtTime(uint64_t ft) {
        FILETIME utc{ static_cast<DWORD>(ft), static_cast<DWORD>(ft >> 32) };
        SYSTEMTIME su{}, sl{};
        FileTimeToSystemTime(&utc, &su);
        SystemTimeToTzSpecificLocalTime(nullptr, &su, &sl);
        char b[40];
        std::snprintf(b, sizeof(b), "%04u-%02u-%02u %02u:%02u:%02u.%06u",
                      sl.wYear, sl.wMonth, sl.wDay, sl.wHour, sl.wMinute, sl.wSecond,
                      static_cast<unsigned>((ft % 10000000ull) / 10));
        return b;
    }

    void appendQuoted(const wchar_t* s, size_t len) {
        line_ += '"';
        if (len) {
            int need = WideCharToMultiByte(CP_UTF8, 0, s, (int)len, nullptr, 0, nullptr, nullptr);
            utf8_.resize(need);
            WideCharToMultiByte(CP_UTF8, 0, s, (int)len, utf8_.data(), need, nullptr, nullptr);
            for (char c : utf8_) { if (c == '"') line_ += '"'; line_ += c; }
        }
        line_ += '"';
    }
    void appendQuoted(const std::wstring& s) { appendQuoted(s.data(), s.size()); }

    // [S2] Teks script: seperti appendQuoted, tapi CR/LF/CRLF -> "\n" (2 karakter) supaya
    // satu event tetap satu baris CSV; karakter NUL dibuang.
    void appendScriptText(const std::wstring& s) {
        line_ += '"';
        if (!s.empty()) {
            int need = WideCharToMultiByte(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0, nullptr, nullptr);
            utf8_.resize(need);
            WideCharToMultiByte(CP_UTF8, 0, s.data(), (int)s.size(), utf8_.data(), need, nullptr, nullptr);
            for (size_t i = 0; i < utf8_.size(); ++i) {
                const char c = utf8_[i];
                // [O3] CR dibuang; LF -> "\n". PowerShell bisa memotong CRLF di batas bagian (bagian
                //      berakhir CR, berikutnya diawali LF); di v5 itu menjadi "\n" ganda saat digabung.
                if (c == '\r') continue;
                else if (c == '\n') line_ += "\\n";
                else if (c == '"')  line_ += "\"\"";
                else if (c != '\0') line_ += c;
            }
        }
        line_ += '"';
    }

    // [O1] ambil seluruh antrean luapan (dipanggil saat ring manifest kosong); urutan = urutan masuk
    bool drainOvf() {
        if (!g_ovfActive.load(std::memory_order_acquire)) return false;
        std::deque<std::vector<char>> batch;
        {
            std::lock_guard<std::mutex> lk(g_ovfMu);
            batch.swap(g_ovfQueue);
            g_ovfActive.store(false, std::memory_order_release);
        }
        for (auto& blob : batch) {
            std::memcpy(&ovfEv_, blob.data(), blob.size());
            handle(ovfEv_);
            g_ovfBytes.fetch_sub(blob.size(), std::memory_order_relaxed);
            g_ovfCount.fetch_sub(1, std::memory_order_relaxed);
            std::vector<char>().swap(blob);                       // lepas memori segera
        }
        return !batch.empty();
    }
    Ev ovfEv_{};

    // [S3] kuras antrean 4104; true kalau ada yang ditulis
    bool drainPs() {
        std::deque<PsEv> batch;
        { std::lock_guard<std::mutex> lk(g_psMu); batch.swap(g_psQueue); }
        for (const auto& e : batch) handlePs(e);
        return !batch.empty();
    }

    void handlePs(const PsEv& e) {
        const ProcInfo& pi = procFor(e.pid);
        line_.clear();
        line_ += fmtTime(e.ts);                                // timestamp
        sep(); line_ += "PS.ScriptBlock";                      // event
        sep(); appendU32(e.pid);                               // pid
        sep(); appendId(e.tid);                                // tid
        sep(); appendQuoted(pi.name);                          // process_name
        for (int i = 0; i < 26; ++i) sep();                    // kolom 6-31 kosong
        sep(); appendQuoted(e.id);                             // script_id
        sep();                                                 // script_part
        line_ += std::to_string(e.msgNum); line_ += '/'; line_ += std::to_string(e.msgTotal);
        sep(); appendScriptText(e.text);                       // script_text
        sep(); appendQuoted(e.path);                           // script_path
        line_ += '\n';
        if (fCsv_) std::fwrite(line_.data(), 1, line_.size(), fCsv_);
        if (pipe_) pipe_->push(line_);
        ++written_;
    }

    // ---- Nama event ----
    // CSV : "File.Create", "Reg.SetValueKey", "Net.TCP.Datasent" -> mudah difilter di viewer
    // Nama event Kernel-Registry berdasarkan Event ID (dipakai hanya bila manifest tidak memberi nama)
    static std::string regNameById(uint16_t id) {
        static const char* const names[] = {
            nullptr, "CreateKey", "OpenKey", "DeleteKey", "QueryKey", "SetValueKey", "DeleteValueKey",
            "QueryValueKey", "EnumerateKey", "EnumerateValueKey", "QueryMultipleValueKey",
            "SetInformationKey", "FlushKey", "CloseKey", "QuerySecurityKey", "SetSecurityKey",
        };
        if (id < sizeof(names) / sizeof(names[0]) && names[id]) return names[id];
        return {};
    }

    static std::string csvEventName(const Ev& e) {
        switch (e.kind) {
        case Kind::ProcessStart:   return "ProcessStart";
        case Kind::ProcessStop:    return "ProcessStop";
        case Kind::ProcessRundown: return "ProcessRundown";
        case Kind::ThreadStart:    return "ThreadStart";
        case Kind::ThreadStop:     return "ThreadStop";
        case Kind::ThreadRundown:  return "ThreadRundown";
        case Kind::ImageLoad:      return "ImageLoad";
        case Kind::ImageRundown:   return "ImageRundown";
        case Kind::ImageUnload:    return "ImageUnload";
        default: break;
        }
        const char* prefix = e.kind == Kind::FileIo ? "File." : e.kind == Kind::RegOp ? "Reg." : "Net.";
        std::string task = alnumOnly(e.taskName);
        // Kernel-Registry umumnya tidak punya task name di manifest -> pakai tabel Event ID
        if (task.empty() && e.kind == Kind::RegOp) task = regNameById(e.eventId);
        // Task Kernel-Registry yang namanya berupa kalimat panjang (performa flush hive)
        if (e.kind == Kind::RegOp && task.rfind("Thisgroupofevents", 0) == 0) task = "HiveFlushPerf";
        std::string s = prefix;
        if (e.kind == Kind::NetOp) {
            const char* proto = protoFromTask(e.taskName);
            std::string op = alnumOnly(e.opName);
            if (*proto) { s += proto; s += '.'; }
            else if (!task.empty()) { s += task; s += '.'; }
            s += op.empty() ? ("Event" + std::to_string(e.eventId)) : op;
        } else {
            s += task.empty() ? ("Event" + std::to_string(e.eventId)) : task;
        }
        return s;
    }

    static void addFlag(std::string& flags, const char* f) {
        if (!flags.empty()) flags += ';';
        flags += f;
    }

    // ---- Proses satu event ----
    void handle(const Ev& e) {
        if (e.ts > lastSweep_ + 10000000ull) sweepStopped(e.ts);    // [A5] sapu tiap ~1 detik
        const bool isProc    = e.kind == Kind::ProcessStart || e.kind == Kind::ProcessStop ||
                               e.kind == Kind::ProcessRundown;
        const bool isThread  = e.kind == Kind::ThreadStart || e.kind == Kind::ThreadStop ||
                               e.kind == Kind::ThreadRundown;
        const bool isImage   = e.kind == Kind::ImageLoad || e.kind == Kind::ImageRundown;
        const bool isFile    = e.kind == Kind::FileIo;
        const bool isReg     = e.kind == Kind::RegOp;
        const bool isNet     = e.kind == Kind::NetOp;
        const bool isRundown = e.kind == Kind::ProcessRundown || e.kind == Kind::ThreadRundown ||
                               e.kind == Kind::ImageRundown;

        // ================= perbarui tabel korelasi =================
        uint32_t creator = kInvalidId;

        if (e.kind == Kind::ProcessStart || e.kind == Kind::ProcessRundown) {
            if (e.kind == Kind::ProcessStart) { dropHandle(e.pid); modules_.erase(e.pid); stopped_.erase(e.pid); }
            ProcInfo& pi = procs_[e.pid];
            pi = ProcInfo{};
            pi.image = queryImagePath(e.pid);
            // Proses yang sangat singkat sering sudah keluar sebelum sempat dibuka.
            // Fallback: path di token pertama command line (hanya kalau berupa path lengkap).
            if (pi.image.empty() && e.textLen) pi.image = imageFromCommandLine(e.text, e.textLen);
            pi.name  = pi.image.empty() ? ansiToWide(e.name, e.nameLen) : baseName(pi.image);
            pi.ppid  = e.ppid;
            if (e.kind == Kind::ProcessStart) {
                creator = resolveCreator(e);
                pi.creatorPid = creator;
                pi.initialThreadPending = true;
            }
        } else if (e.kind == Kind::ProcessStop && procs_.find(e.pid) == procs_.end()) {
            procs_[e.pid].name = ansiToWide(e.name, e.nameLen);
        }

        if (isImage) {
            std::wstring dos = toDosPath(e.text, e.textLen);
            modules_[e.pid][e.imageBase] = Module{ e.imageSize, baseName(dos) };
        } else if (e.kind == Kind::ImageUnload) {
            auto it = modules_.find(e.pid);
            if (it != modules_.end()) it->second.erase(e.imageBase);
            return;
        }

        // ================= File: path dari event atau dari tabel =================
        std::wstring filePath;
        if (isFile) {
            if (e.textLen) {
                filePath = toDosPath(e.text, e.textLen);
                remember(fileByObj_, e.imageBase, filePath);
                remember(fileByKey_, e.imageSize, filePath);
            } else if (auto* p = lookup(fileByObj_, e.imageBase)) {
                filePath = *p;
            } else if (auto* p2 = lookup(fileByKey_, e.imageSize)) {
                filePath = *p2;
            }
            // Close: FileObject tidak dipakai lagi. NameDelete: FileKey tidak dipakai lagi.
            if (std::strcmp(e.taskName, "Close") == 0)      fileByObj_.erase(e.imageBase);
            if (std::strcmp(e.taskName, "NameDelete") == 0) fileByKey_.erase(e.imageSize);
        }

        // ================= Registry: nama key dari event atau dari tabel =================
        std::wstring keyName, valueName;
        if (isReg) {
            if (e.textLen) {
                keyName.assign(e.text, e.textLen);
                remember(keyByObj_, e.imageBase, keyName);
            } else if (auto* p = lookup(keyByObj_, e.imageBase)) {
                keyName = *p;
            }
            valueName.assign(e.value, e.valueLen);
            if (std::strcmp(e.taskName, "CloseKey") == 0 || (!e.taskName[0] && e.eventId == 13))
                keyByObj_.erase(e.imageBase);
        }

        // ================= analisis thread =================
        std::wstring startModule;
        MemInfo mi;
        std::string flags;

        if (isThread) {
            if (e.kind == Kind::ThreadStart) creator = resolveCreator(e);
            const bool inspect = e.kind == Kind::ThreadStart ||
                                 (e.kind == Kind::ThreadRundown && cfg::kWriteRundown);
            if (inspect) {
                if (cfg::kInspectMemory) mi = queryMemory(e.pid, e.startAddr);
                startModule = moduleFor(e.pid, e.startAddr, mi);
                // PID 0/4 = kernel. Thread pool (worker factory) membuat thread pekerja "atas nama"
                // System (PID 4); di uji coba 316 dari 317 REMOTE_THREAD berasal dari sini
                // (start di ntdll!TppWorkerThread). Thread di dalam proses System adalah thread kernel.
                const bool kernelSide = creator == 0 || creator == 4 || e.pid == 0 || e.pid == 4;
                if (e.kind == Kind::ThreadStart && creator != kInvalidId && creator != e.pid && !kernelSide) {
                    bool initial = false;
                    auto pit = procs_.find(e.pid);
                    if (pit != procs_.end() && pit->second.initialThreadPending &&
                        (creator == pit->second.creatorPid || creator == pit->second.ppid))
                        initial = true;
                    if (!initial) addFlag(flags, "REMOTE_THREAD");
                }
                if (isLoadLibrary(e.startAddr)) addFlag(flags, "LOADLIBRARY_START");
                if (mi.ok && mi.state == MEM_COMMIT) {
                    if (mi.type == MEM_PRIVATE && isExec(mi.protect)) addFlag(flags, "UNBACKED_EXEC");
                    if ((mi.protect & 0xFF) == PAGE_EXECUTE_READWRITE) addFlag(flags, "RWX");
                    if (mi.type != MEM_IMAGE && isExec(mi.protect) &&
                        (mi.allocProtect & 0xFF) != (mi.protect & 0xFF)) addFlag(flags, "PROTECT_CHANGED");
                }
            }
            if (e.kind == Kind::ThreadStart) {
                auto pit = procs_.find(e.pid);
                if (pit != procs_.end()) pit->second.initialThreadPending = false;
            }
            if (e.kind == Kind::ThreadStart || e.kind == Kind::ThreadRundown) threads_[e.tid] = e.pid;
        }

        if (e.kind == Kind::ProcessStart && creator != kInvalidId && creator != e.ppid)
            addFlag(flags, "PARENT_MISMATCH");

        // ================= tulis =================
        const bool procRundownCsvOnly = e.kind == Kind::ProcessRundown && cfg::kWriteProcessRundown && !cfg::kWriteRundown;
        if (!isRundown || cfg::kWriteRundown || procRundownCsvOnly) {
            const ProcInfo& pi = procFor(e.pid);

            const bool isStop      = e.kind == Kind::ProcessStop;
            const bool showCreator = e.kind == Kind::ProcessStart || e.kind == Kind::ThreadStart;
            const bool showMem     = isThread && mi.ok;
            const std::string ts   = fmtTime(e.ts);
            const std::string ev   = csvEventName(e);

            char sa[64] = "", da[64] = "";
            if (isNet && e.netHasAddr) {
                fmtIp(e.netSaddr, e.netV6, sa, sizeof(sa));
                fmtIp(e.netDaddr, e.netV6, da, sizeof(da));
            }
            const char* proto = isNet ? protoFromTask(e.taskName) : "";

            // ---------- CSV (30 kolom) ----------
            line_.clear();
            line_ += ts;                                           // timestamp
            sep(); line_ += ev;                                    // event
            sep(); appendU32(e.pid);                               // pid
            sep(); appendId(e.tid);                                // tid
            sep(); appendQuoted(pi.name);                          // process_name
            sep(); if (isProc) appendU32(e.ppid);                  // ppid
            sep(); if (isProc) appendQuoted(pi.image);             // image
            sep(); if (isProc) appendQuoted(e.text, e.textLen);    // command_line
            sep(); if (isProc) appendU32(e.sessionId);             // session_id
            sep(); if (isStop) appendHex(e.exitStatus);            // exit_status
            sep();                                                 // file_name
            if (isImage) appendQuoted(toDosPath(e.text, e.textLen));
            else if (isFile) appendQuoted(filePath);
            sep(); if (isImage) appendHex(e.imageBase);            // image_base
            sep(); if (isImage) appendU64(e.imageSize);            // image_size
            sep(); if (isThread) appendHex(e.startAddr);           // start_address
            sep(); if (showCreator) appendId(creator);             // creator_pid
            sep(); if (isThread) appendQuoted(startModule);        // start_module
            sep(); if (showMem) line_ += memTypeStr(mi.state, mi.type);    // start_mem_type
            sep(); if (showMem) line_ += protectStr(mi.protect);           // start_protect
            sep(); if (showMem) line_ += protectStr(mi.allocProtect);      // start_alloc_protect
            sep(); line_ += flags;                                 // flags
            sep(); if (isFile && e.imageBase) appendHex(e.imageBase);      // file_object
            sep(); if (isReg && e.imageBase)  appendHex(e.imageBase);      // key_object
            sep(); if (isReg) appendQuoted(keyName);               // key_name
            sep(); if (isReg) appendQuoted(valueName);             // value_name
            sep(); line_ += sa;                                    // net_saddr
            sep(); line_ += da;                                    // net_daddr
            sep(); if (isNet && e.netHasAddr) appendU32(e.netSport);       // net_sport
            sep(); if (isNet && e.netHasAddr) appendU32(e.netDport);       // net_dport
            sep(); line_ += proto;                                 // net_proto
            sep(); if (isNet && e.imageBase) appendHex(e.imageBase);       // net_connid
            sep(); if (isProc) appendU32(e.textFull);              // cmd_len [A3]
            line_ += kEmptyScriptCols;                             // script_* kosong [S2]
            line_ += '\n';
            if (fCsv_) std::fwrite(line_.data(), 1, line_.size(), fCsv_);
            if (pipe_) pipe_->push(line_);                         // [P1]
            ++written_;
            if (!flags.empty()) g_flagged.fetch_add(1, std::memory_order_relaxed);
        }

        // ================= bersihkan =================
        if (e.kind == Kind::ThreadStop) threads_.erase(e.tid);
        if (e.kind == Kind::ProcessStop) {
            // [A5] jangan langsung hapus procs_/modules_; lihat sweepStopped()
            stopped_[e.pid] = e.ts;
            dropHandle(e.pid);
        }
    }
};

// ============================================================================
// Ctrl+C / tutup jendela
// ============================================================================
static BOOL WINAPI onCtrl(DWORD type) {
    if (type == CTRL_C_EVENT || type == CTRL_BREAK_EVENT || type == CTRL_CLOSE_EVENT) {
        g_stop.store(true, std::memory_order_release);
        if (type == CTRL_CLOSE_EVENT) {
            for (int i = 0; i < 90 && !g_done.load(); ++i) Sleep(50);
        }
        return TRUE;
    }
    return FALSE;
}

// ============================================================================
// main
// ============================================================================
int wmain(int argc, wchar_t** argv) {
    // [P3] argumen bernama; kalau argumen pertama bukan "--", pakai bentuk lama v3
    std::wstring csvArg, pipeName;
    int  maxSeconds = 0;                                  // 0 = jalan sampai Ctrl+C
    int  flushMs    = 100;                                // [P2] 0 = 1 detik (perilaku lama)
    bool usePipe    = false;
    if (argc > 1 && wcsncmp(argv[1], L"--", 2) == 0) {
        for (int i = 1; i < argc; ++i) {
            std::wstring a = argv[i];
            auto next = [&](const wchar_t* def) -> std::wstring {
                if (i + 1 < argc && wcsncmp(argv[i + 1], L"--", 2) != 0) return argv[++i];
                return def ? def : L"";
            };
            if      (a == L"--csv")      csvArg = next(nullptr);
            else if (a == L"--pipe")     { usePipe = true; pipeName = next(L"etwcapture"); }
            else if (a == L"--dur")      maxSeconds = _wtoi(next(L"0").c_str());
            else if (a == L"--flush-ms") flushMs = _wtoi(next(L"100").c_str());
            else { std::fwprintf(stderr, L"Argumen tidak dikenal: %s\n", a.c_str()); return 1; }
        }
        if (csvArg.empty() && !usePipe) { std::fwprintf(stderr, L"Pakai --csv <file> dan/atau --pipe\n"); return 1; }
    } else {
        csvArg = argc > 1 ? argv[1] : L"etw_events.csv";
        // [J] durasi = argumen ke-2; bentuk lama (csv, jsonl|-, durasi) -> argumen ke-3
        maxSeconds = argc > 3 ? _wtoi(argv[3]) : argc > 2 ? _wtoi(argv[2]) : 0;
    }
    if (pipeName.find(L"\\") == std::wstring::npos && usePipe) pipeName = L"\\\\.\\pipe\\" + pipeName;

    FILE* fCsv = nullptr;
    if (!csvArg.empty()) {
        fCsv = _wfsopen(csvArg.c_str(), L"wb", _SH_DENYWR);
        if (!fCsv) { std::fwprintf(stderr, L"Gagal membuka %s\n", csvArg.c_str()); return 1; }
        std::setvbuf(fCsv, nullptr, _IOFBF, cfg::kFileBufBytes);
    }
    PipeSink pipe;
    if (usePipe && !pipe.open(pipeName)) { if (fCsv) std::fclose(fCsv); return 1; }

    SetConsoleCtrlHandler(onCtrl, TRUE);
    enableDebugPrivilege();

    // ---- Session 1: kernel_trace (Process / Thread / Image) ----
    krabs::kernel_trace kernelTrace(cfg::kKernelSession);
    {
        SYSTEM_INFO si;
        GetSystemInfo(&si);
        EVENT_TRACE_PROPERTIES props{};
        props.BufferSize     = 256;
        props.MinimumBuffers = std::max<ULONG>(si.dwNumberOfProcessors * 2, 16);
        props.MaximumBuffers = props.MinimumBuffers * 4;
        props.FlushTimer     = flushMs > 0 ? (ULONG)flushMs : 1;
        props.LogFileMode    = EVENT_TRACE_REAL_TIME_MODE
                             | (flushMs > 0 ? EVENT_TRACE_USE_MS_FLUSH_TIMER : 0);   // [P2]
        kernelTrace.set_trace_properties(&props);
    }

    krabs::kernel::process_provider procProvider;
    procProvider.add_on_event_callback(onProcessEvent);
    kernelTrace.enable(procProvider);

    krabs::kernel::image_load_provider imageProvider;
    if (cfg::kCaptureImage) {
        imageProvider.add_on_event_callback(onImageEvent);
        kernelTrace.enable(imageProvider);
    }

    krabs::kernel::thread_provider threadProvider;
    if (cfg::kCaptureThread) {
        threadProvider.add_on_event_callback(onThreadEvent);
        kernelTrace.enable(threadProvider);
    }

    // ---- Session 2: user_trace (File / Registry / Network) ----
    krabs::user_trace manifestTrace(cfg::kManifestSession);
    {
        SYSTEM_INFO si;
        GetSystemInfo(&si);
        EVENT_TRACE_PROPERTIES props{};
        props.BufferSize     = 256;
        props.MinimumBuffers = std::max<ULONG>(si.dwNumberOfProcessors * 2, 16);
        props.MaximumBuffers = props.MinimumBuffers * 4;
        props.FlushTimer     = flushMs > 0 ? (ULONG)flushMs : 1;
        props.LogFileMode    = EVENT_TRACE_REAL_TIME_MODE
                             | (flushMs > 0 ? EVENT_TRACE_USE_MS_FLUSH_TIMER : 0);   // [P2]
        manifestTrace.set_trace_properties(&props);
    }

    // Microsoft-Windows-Kernel-File
    krabs::provider<> fileProvider(L"Microsoft-Windows-Kernel-File");
    if (cfg::kCaptureFile) {
        fileProvider.any(cfg::kFileKeywords);
        fileProvider.level(5);                  // TRACE_LEVEL_VERBOSE
        fileProvider.add_on_event_callback(onFileEvent);
        // Filter Event ID di kernel (Windows 8.1+). Filter ini tanpa callback: hanya menentukan
        // event mana yang boleh lewat; callback provider di atas tetap dipanggil.
        if (cfg::kProfile == cfg::Profile::Lean)
            fileProvider.add_filter(krabs::event_filter(cfg::kLeanFileIds));
        manifestTrace.enable(fileProvider);
    }

    // Microsoft-Windows-Kernel-Registry
    krabs::provider<> regProvider(L"Microsoft-Windows-Kernel-Registry");
    if (cfg::kCaptureRegistry) {
        regProvider.any(0xFFFFFFFFFFFFFFFF);
        regProvider.level(5);
        regProvider.add_on_event_callback(onRegEvent);
        if (cfg::kProfile == cfg::Profile::Lean)
            regProvider.add_filter(krabs::event_filter(cfg::kLeanRegIds));
        manifestTrace.enable(regProvider);
    }

    // Microsoft-Windows-Kernel-Network
    krabs::provider<> netProvider(L"Microsoft-Windows-Kernel-Network");
    if (cfg::kCaptureNetwork) {
        netProvider.any(0xFFFFFFFFFFFFFFFF);
        netProvider.level(5);
        netProvider.add_on_event_callback(onNetEvent);
        manifestTrace.enable(netProvider);
    }

    // [S1] Microsoft-Windows-PowerShell: hanya event 4104 (disaring di kernel)
    krabs::provider<> psProvider{ static_cast<GUID>(krabs::guid(cfg::kPsProviderGuid)) };
    if (cfg::kCapturePsScript) {
        psProvider.any(0xFFFFFFFFFFFFFFFF);
        psProvider.level(5);
        psProvider.add_on_event_callback(onPsEvent);
        psProvider.add_filter(krabs::event_filter(std::vector<unsigned short>{ cfg::kPsScriptBlockId }));
        manifestTrace.enable(psProvider);
    }

    // ---- Thread penulis ----
    Writer writer(fCsv, usePipe ? &pipe : nullptr);
    std::thread writerThread([&] { writer.run(); });

    // ---- Thread ETW kernel ----
    std::atomic<bool> kernelFailed{false};
    std::thread kernelThread([&] {
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
        try { kernelTrace.start(); }
        catch (const std::exception& ex) {
            std::fprintf(stderr, "\n[ERROR] kernelTrace.start(): %s\n"
                                 "Pastikan dijalankan sebagai Administrator.\n", ex.what());
            kernelFailed = true;
            g_stop = true;
        }
    });

    // ---- Thread ETW manifest ----
    std::atomic<bool> manifestFailed{false};
    std::thread manifestThread([&] {
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
        try { manifestTrace.start(); }
        catch (const std::exception& ex) {
            std::fprintf(stderr, "\n[ERROR] manifestTrace.start(): %s\n"
                                 "Kalau provider tidak dikenal, periksa nama dengan:\n"
                                 "  wevtutil ep | findstr /i Kernel\n", ex.what());
            manifestFailed = true;
            // Jangan set g_stop; kernel session tetap berjalan
        }
    });

    std::wprintf(L"CSV   : %s\n", fCsv ? csvArg.c_str() : L"(tidak ditulis)");
    if (usePipe) std::wprintf(L"Pipe  : %s (hanya SYSTEM/Administrators)\n", pipeName.c_str());
    std::wprintf(L"Flush : %s\n", flushMs > 0 ? (std::to_wstring(flushMs) + L" ms").c_str() : L"1 s");
    std::wprintf(L"Profil: %s\n", cfg::kProfile == cfg::Profile::Lean
                 ? L"Lean (File/Registry disaring per Event ID)"
                 : L"Full (semua event, setara dataset Graphite)");
    if (maxSeconds > 0) std::wprintf(L"Berhenti otomatis setelah %d detik (atau Ctrl+C).\n\n", maxSeconds);
    else                std::wprintf(L"Tekan Ctrl+C untuk berhenti.\n\n");

    // ---- Statistik tiap detik ----
    uint64_t lastK = 0, lastM = 0;
    int elapsedSeconds = 0;
    while (!g_stop.load(std::memory_order_acquire)) {
        Sleep(1000);
        uint64_t recvK = g_kReceived.load();
        uint64_t recvM = g_mReceived.load();
        uint32_t kLost = 0, mLost = 0;
        try { kLost = kernelTrace.query_stats().eventsLost; }   catch (...) {}
        try { mLost = manifestTrace.query_stats().eventsLost; } catch (...) {}
        if (usePipe)
            std::printf("\r pipe:%s %6.1fMB drop=%llu |", g_pipeConnected ? "ON " : "off",
                        g_pipeSentBytes.load() / 1048576.0, (unsigned long long)g_pipeDropped.load());
        std::printf("%s K:%6llu/s M:%6llu/s | total K=%llu M=%llu | drop K=%llu M=%llu | lost K=%u M=%u | flag=%llu"
                    " | ovf=%zu peak=%zuMB   ",
                    usePipe ? "" : "\r",
                    (unsigned long long)(recvK - lastK),
                    (unsigned long long)(recvM - lastM),
                    (unsigned long long)recvK,
                    (unsigned long long)recvM,
                    (unsigned long long)g_kDropped.load(),
                    (unsigned long long)g_mDropped.load(),
                    kLost, mLost,
                    (unsigned long long)g_flagged.load(),
                    g_ovfCount.load(), g_ovfPeakBytes.load() >> 20);
        std::fflush(stdout);
        lastK = recvK; lastM = recvM;
        if (maxSeconds > 0 && ++elapsedSeconds >= maxSeconds) {
            std::printf("\nDurasi %d detik tercapai.", maxSeconds);
            g_stop.store(true, std::memory_order_release);
        }
    }

    // ---- Shutdown bersih ----
    std::printf("\nMenghentikan session...\n");
    try { kernelTrace.stop(); }   catch (...) {}
    try { manifestTrace.stop(); } catch (...) {}
    if (kernelThread.joinable())   kernelThread.join();
    if (manifestThread.joinable()) manifestThread.join();
    g_writerStop = true;
    if (writerThread.joinable()) writerThread.join();

    pipe.close();
    if (fCsv) std::fclose(fCsv);

    std::printf(
        "Selesai.\n"
        "  Ditulis   : %llu baris CSV\n"
        "  Pipe      : %.1f MB terkirim, %llu baris dibuang\n"
        "  Kernel    : diterima=%llu  drop=%llu\n"
        "  Manifest  : diterima=%llu  drop=%llu\n"
        "  Flagged   : %llu\n"
        "  CB errors : %llu\n"
        "  Self skip : %llu (event File/Reg ETWCapture sendiri)\n"
        "  PS 4104   : diterima=%llu  drop=%llu\n"
        "  Luapan    : %llu event lewat antrean, puncak %.1f MB (batas %zu MB)\n",
        (unsigned long long)writer.written(),
        g_pipeSentBytes.load() / 1048576.0, (unsigned long long)g_pipeDropped.load(),
        (unsigned long long)g_kReceived.load(), (unsigned long long)g_kDropped.load(),
        (unsigned long long)g_mReceived.load(), (unsigned long long)g_mDropped.load(),
        (unsigned long long)g_flagged.load(),
        (unsigned long long)g_cbErrors.load(),
        (unsigned long long)g_selfSkipped.load(),
        (unsigned long long)g_psReceived.load(), (unsigned long long)g_psDropped.load(),
        (unsigned long long)g_ovfTotal.load(), g_ovfPeakBytes.load() / 1048576.0, cfg::kOvfMaxBytes >> 20);

    g_done = true;
    return (kernelFailed || manifestFailed) ? 2 : 0;
}
