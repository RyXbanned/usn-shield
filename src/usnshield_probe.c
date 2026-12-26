// language: C, file: usnshield_probe.c, output: usnshield_probe.exe, target: Windows 10/11 x64 (console, zig cc)
// Live self-test for usnshield.sys. Run elevated with the driver loaded. Reproduces the JournalTrace.exe
// FSCTL path (FSCTL_QUERY_USN_JOURNAL + FSCTL_READ_USN_JOURNAL, 131072-byte buffer, reason mask
// 0x803FFF53) plus FSCTL_ENUM_USN_DATA, against artifacts created in %PUBLIC%:
//   - basename-protected file          (ADD_NAMES hash)
//   - protected directory + nested file (ADD_FRNS of the directory FRN, learned subtree)
//   - visible directory + nested file   (control, must survive both scans)
// Every check runs through the real volume handle and the real filter; nothing is mocked.

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include "usn_client.h"

#define USN_FSCTL_QUERY_JOURNAL 0x000900F4u
#define USN_FSCTL_READ_JOURNAL  0x000900BBu
#define USN_FSCTL_ENUM_DATA     0x000900B3u
#define USN_FSCTL_READ_UNPRIV_JOURNAL 0x000903ABu
#define USN_FSCTL_READ_FILE_USN_DATA  0x000900EBu
#define USN_FSCTL_GET_NTFS_FILE_RECORD 0x00090068u
#define USN_WIN32_JOURNAL_ENTRY_DELETED 1181u
#define USN_READ_REASON_MASK    0x803FFF53u   // exact mask used by JournalTrace.exe
#define PROBE_READ_BUF          131072u       // exact buffer size used by JournalTrace.exe
#define PROBE_ENUM_BUF          262144u

typedef struct probe_journal_data {
    usn_u64 journal_id;
    usn_i64 first_usn;
    usn_i64 next_usn;
    usn_i64 lowest_valid_usn;
    usn_i64 max_usn;
    usn_u64 maximum_size;
    usn_u64 allocation_delta;
} probe_journal_data;

typedef struct probe_read_data {
    usn_i64 start_usn;
    usn_u32 reason_mask;
    usn_u32 return_only_on_close;
    usn_u64 timeout;
    usn_u64 bytes_to_wait_for;
    usn_u64 journal_id;
} probe_read_data;

typedef struct probe_mft_enum_data {
    usn_u64 start_frn;
    usn_i64 low_usn;
    usn_i64 high_usn;
} probe_mft_enum_data;

typedef struct probe_markers {
    usn_u64 hash_hidden_file;
    usn_u64 hash_hidden_dir;
    usn_u64 hash_nested;
    usn_u64 hash_visible_dir;
    usn_u64 hash_visible_file;
    usn_u64 frn_hidden_dir;
    usn_u64 frn_hidden_file;
    usn_u64 frn_visible_dir;
} probe_markers;

typedef struct probe_hits {
    usn_u64 records;
    usn_u64 hidden_file_hits;
    usn_u64 hidden_dir_hits;
    usn_u64 nested_hits;
    usn_u64 visible_dir_hits;
    usn_u64 visible_file_hits;
} probe_hits;

static void print_utf8(const wchar_t* s) {
    if (s == NULL) { printf("(null)"); return; }
    int need = WideCharToMultiByte(CP_UTF8, 0, s, -1, NULL, 0, NULL, NULL);
    if (need <= 1) { printf("?"); return; }
    char* buf = (char*)malloc((size_t)need);
    if (buf == NULL) { printf("?"); return; }
    WideCharToMultiByte(CP_UTF8, 0, s, -1, buf, need, NULL, NULL);
    printf("%s", buf);
    free(buf);
}

static void print_stats(const usn_stats* s) {
    printf("  filter enabled   : %s\n", s->filter_enabled ? "yes" : "no");
    printf("  policy finalized : %s\n", s->device_finalized ? "yes" : "no");
    printf("  volumes attached : %u  disks attached: %u\n",
           (unsigned)s->volumes_attached, (unsigned)s->disks_attached);
    printf("  buffers scanned  : %llu\n", (unsigned long long)s->buffers_scanned);
    printf("  records seen     : %llu\n", (unsigned long long)s->records_seen);
    printf("  records dropped  : %llu\n", (unsigned long long)s->records_dropped);
    printf("  FRN table        : %u / %u slots (registered %llu, learned %llu)\n",
           (unsigned)s->frn_table_used, (unsigned)USN_FRN_SLOTS,
           (unsigned long long)s->frns_registered, (unsigned long long)s->frns_learned);
    printf("  name table       : %u / %u slots (registered %llu)\n",
           (unsigned)s->name_table_used, (unsigned)USN_NAME_SLOTS,
           (unsigned long long)s->names_registered);
    printf("  raw blocks       : $J=%llu disk=%llu volume_io=%llu admin_io=%llu\n",
           (unsigned long long)s->raw_journal_blocked, (unsigned long long)s->raw_disk_blocked,
           (unsigned long long)s->raw_volume_blocked, (unsigned long long)s->volume_admin_blocked);
    printf("  handle sweep     : %llu closed over %llu sweeps\n",
           (unsigned long long)s->handles_closed, (unsigned long long)s->handle_sweeps);
    printf("  cursor model     : %llu remaps, %llu renumbered (in-place keeps both 0)\n",
           (unsigned long long)s->cursor_remaps, (unsigned long long)s->records_renumbered);
    printf("  cover stream     : %llu bytes over %u harvested templates\n",
           (unsigned long long)s->cover_bytes_written, (unsigned)s->cover_templates);
    printf("  records skipped  : %llu malformed/unknown records left untouched\n",
           (unsigned long long)s->records_skipped);
    printf("  unpriv reads     : %llu  file USN reads: %llu  MFT records blocked: %llu\n",
           (unsigned long long)s->unpriv_reads_filtered,
           (unsigned long long)s->file_usn_reads_filtered,
           (unsigned long long)s->mft_records_blocked);
    printf("  policy flags     : 0x%08X%s%s (policy-hidden %llu)\n", (unsigned)s->policy_flags,
           (s->policy_flags & USN_POLICY_DROP_UNICODE) ? " drop-unicode" : "",
           (s->policy_flags & USN_POLICY_HIDE_ALL) ? " hide-all" : "",
           (unsigned long long)s->policy_hidden);
    printf("  Bam writes       : %llu registry value writes vetoed\n", (unsigned long long)s->bam_writes_blocked);
    printf("  path rules       : %u / %u used (BAM device-path prefixes)\n",
           (unsigned)s->path_rules_used, (unsigned)USN_PATH_SLOTS);
    printf("  auto paths       : %u / %u used (lineage image paths, registered %llu)\n",
           (unsigned)s->auto_paths_used, (unsigned)USN_AUTO_PATH_SLOTS,
           (unsigned long long)s->bam_auto_paths_registered);
    printf("  lineaged pids    : %u / %u tainted (protected images + children)\n",
           (unsigned)s->lineaged_pids, (unsigned)USN_PID_SLOTS);
    printf("  table rejects    : %llu\n", (unsigned long long)s->table_rejected);
}

static void path_join(wchar_t* dst, size_t cap, const wchar_t* dir, const wchar_t* name) {
    size_t la = wcslen(dir), lb = wcslen(name);
    if (la + 1 + lb + 1 > cap) { dst[0] = L'\0'; return; }
    memcpy(dst, dir, (la + 1) * sizeof(wchar_t));
    dst[la] = L'\\';
    memcpy(dst + la + 1, name, (lb + 1) * sizeof(wchar_t));
}

static void make_unique_name(wchar_t* out, size_t cap, const char* prefix, const char* suffix) {
    char nb[128];
    snprintf(nb, sizeof(nb), "%s%lu_%llu%s", prefix, (unsigned long)GetCurrentProcessId(),
             (unsigned long long)GetTickCount64(), suffix);
    int n = MultiByteToWideChar(CP_ACP, 0, nb, -1, out, (int)cap);
    if (n <= 0) out[0] = L'\0';
}

static int make_dir_if_needed(const wchar_t* path) {
    if (CreateDirectoryW(path, NULL)) return 1;
    DWORD e = GetLastError();
    return e == ERROR_ALREADY_EXISTS ? 1 : 0;
}

static int write_probe_file(const wchar_t* path) {
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    char data[16];
    memset(data, 'P', sizeof(data));
    DWORD wrote = 0;
    BOOL ok = WriteFile(h, data, (DWORD)sizeof(data), &wrote, NULL);
    if (ok) FlushFileBuffers(h);
    CloseHandle(h);
    return ok && wrote == (DWORD)sizeof(data);
}

static int get_frn(const wchar_t* path, usn_u64* frn) {
    HANDLE h = CreateFileW(path, FILE_READ_ATTRIBUTES,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    BY_HANDLE_FILE_INFORMATION fi;
    ZeroMemory(&fi, sizeof(fi));
    BOOL ok = GetFileInformationByHandle(h, &fi);
    CloseHandle(h);
    if (!ok) return 0;
    *frn = ((usn_u64)fi.nFileIndexHigh << 32) | (usn_u64)fi.nFileIndexLow;
    return 1;
}

// Counts records matching the probe basenames. usn_limit != 0 restricts to records below that
// NextUsn so the before/after READ_USN_JOURNAL scans cover the exact same journal range.
static void collect_record(const usn_u8* rec, usn_u32 len, usn_i64 usn_limit,
                            const probe_markers* m, probe_hits* h) {
    usn_record_view v;
    if (!usn_record_parse(rec, len, &v)) return;
    if (usn_limit != 0 && v.usn >= usn_limit) return;
    h->records++;
    if (v.file_name_length == 0) return;
    usn_u64 name_hash = usn_hash_name(v.file_name, v.file_name_length);
    if (name_hash == m->hash_hidden_file) h->hidden_file_hits++;
    else if (name_hash == m->hash_hidden_dir) h->hidden_dir_hits++;
    else if (name_hash == m->hash_nested) h->nested_hits++;
    else if (name_hash == m->hash_visible_dir) h->visible_dir_hits++;
    else if (name_hash == m->hash_visible_file) h->visible_file_hits++;
}

// Walks FSCTL_READ_USN_JOURNAL / FSCTL_READ_UNPRIVILEGED_USN_JOURNAL from start_usn to end_usn
// exactly as a journal reader does: header u64 next-USN followed by tightly packed records.
static int scan_read_ctl(HANDLE volume, DWORD ctl, usn_u64 journal_id, usn_i64 start_usn,
                         usn_i64 end_usn, const probe_markers* m, probe_hits* hits, DWORD* err_out) {
    ZeroMemory(hits, sizeof(*hits));
    usn_u8* buf = (usn_u8*)malloc(PROBE_READ_BUF);
    if (buf == NULL) return 0;

    probe_read_data rd;
    ZeroMemory(&rd, sizeof(rd));
    rd.start_usn = start_usn;
    rd.reason_mask = USN_READ_REASON_MASK;
    rd.journal_id = journal_id;

    int ok = 1;
    for (unsigned iter = 0; iter < 2000000u; ++iter) {
        DWORD br = 0;
        if (!DeviceIoControl(volume, ctl, &rd, (DWORD)sizeof(rd),
                             buf, PROBE_READ_BUF, &br, NULL)) {
            DWORD e = GetLastError();
            if (e != ERROR_HANDLE_EOF) { if (err_out) *err_out = e; ok = 0; }
            break;
        }
        if (br < 8u) break;
        usn_i64 next = (usn_i64)usn_rd64(buf);
        usn_u32 off = 8u;
        while (off + 4u <= br) {
            usn_u32 reclen = usn_rd32(buf + off);
            if (reclen < 60u || (reclen & 3u) != 0 || reclen > br - off) break;
            collect_record(buf + off, reclen, end_usn, m, hits);
            off += reclen;
        }
        if (next >= end_usn) break;
        if (next <= rd.start_usn) break;
        rd.start_usn = next;
    }
    free(buf);
    return ok;
}

static int scan_read(HANDLE volume, usn_u64 journal_id, usn_i64 start_usn, usn_i64 end_usn,
                     const probe_markers* m, probe_hits* hits, DWORD* err_out) {
    return scan_read_ctl(volume, USN_FSCTL_READ_JOURNAL, journal_id, start_usn, end_usn, m, hits, err_out);
}

static int read_file_usn_record(HANDLE file, usn_u8* out, DWORD cap, DWORD* bytes_out) {
    DWORD br = 0;
    if (!DeviceIoControl(file, USN_FSCTL_READ_FILE_USN_DATA, NULL, 0, out, cap, &br, NULL)) return 0;
    if (bytes_out != NULL) *bytes_out = br;
    return 1;
}

static int get_mft_record(HANDLE volume, usn_u64 frn, usn_u8* out, DWORD cap, DWORD* bytes_out) {
    usn_u64 in = frn;
    DWORD br = 0;
    if (!DeviceIoControl(volume, USN_FSCTL_GET_NTFS_FILE_RECORD, &in, (DWORD)sizeof(in),
                         out, cap, &br, NULL)) return 0;
    if (bytes_out != NULL) *bytes_out = br;
    return 1;
}

// Walks the full MFT through FSCTL_ENUM_USN_DATA: header u64 next-FRN followed by records.
static int scan_enum(HANDLE volume, const probe_markers* m, probe_hits* hits, DWORD* err_out) {
    ZeroMemory(hits, sizeof(*hits));
    usn_u8* buf = (usn_u8*)malloc(PROBE_ENUM_BUF);
    if (buf == NULL) return 0;

    probe_mft_enum_data ed;
    ZeroMemory(&ed, sizeof(ed));
    ed.start_frn = 0;
    ed.low_usn = 0;
    ed.high_usn = 0x7FFFFFFFFFFFFFFFLL;

    int ok = 1;
    for (unsigned iter = 0; iter < 4000000u; ++iter) {
        DWORD br = 0;
        if (!DeviceIoControl(volume, USN_FSCTL_ENUM_DATA, &ed, (DWORD)sizeof(ed),
                             buf, PROBE_ENUM_BUF, &br, NULL)) {
            DWORD e = GetLastError();
            if (e != ERROR_HANDLE_EOF && e != ERROR_NO_MORE_FILES) { if (err_out) *err_out = e; ok = 0; }
            break;
        }
        if (br < 8u) break;
        usn_u64 next_frn = usn_rd64(buf);
        usn_u32 off = 8u;
        while (off + 4u <= br) {
            usn_u32 reclen = usn_rd32(buf + off);
            if (reclen < 60u || (reclen & 3u) != 0 || reclen > br - off) break;
            collect_record(buf + off, reclen, 0, m, hits);
            off += reclen;
        }
        if (next_frn == 0 || next_frn <= ed.start_frn) break;
        ed.start_frn = next_frn;
    }
    free(buf);
    return ok;
}

static void print_hits(const char* label, const probe_hits* h) {
    printf("%-28s records=%-8llu hidden_file=%-3llu hidden_dir=%-3llu nested=%-3llu visible_dir=%-3llu visible_file=%-3llu\n",
           label, (unsigned long long)h->records, (unsigned long long)h->hidden_file_hits,
           (unsigned long long)h->hidden_dir_hits, (unsigned long long)h->nested_hits,
           (unsigned long long)h->visible_dir_hits, (unsigned long long)h->visible_file_hits);
}

static int query_journal(HANDLE volume, probe_journal_data* q) {
    ZeroMemory(q, sizeof(*q));
    DWORD br = 0;
    return DeviceIoControl(volume, USN_FSCTL_QUERY_JOURNAL, NULL, 0, q, (DWORD)sizeof(*q), &br, NULL) != 0;
}

static int usage(void) {
    printf("usage: usnshield_probe [drive-letter]     default drive letter: C\n");
    printf("  Run elevated after loading usnshield.sys. Creates and deletes a few marker artifacts in %%PUBLIC%%.\n");
    printf("  The probe registers its own marker name/FRN in the running filter and never clears or finalizes it.\n");
    return 0;
}

int wmain(int argc, wchar_t** argv) {
    if (argc >= 2 && (wcscmp(argv[1], L"-h") == 0 || wcscmp(argv[1], L"--help") == 0 || wcscmp(argv[1], L"/?") == 0)) {
        return usage();
    }
    wchar_t drive = L'C';
    if (argc >= 2 && argv[1][0] != L'\0') drive = argv[1][0];

    printf("usnshield probe - live self-test of the volume USN FSCTL path\n");

    int checks = 0, passed = 0, have_artifacts = 0, rc = 1;
    probe_journal_data q2;
    ZeroMemory(&q2, sizeof(q2));
    int journal_ok = 0;
    HANDLE hidden_file = INVALID_HANDLE_VALUE;
    HANDLE visible_file = INVALID_HANDLE_VALUE;

    HANDLE device = usn_open_ctl(1);
    if (device == INVALID_HANDLE_VALUE) return 1;

    usn_stats st;
    ZeroMemory(&st, sizeof(st));
    LONG status = usn_get_stats(device, &st);
    if (status < 0) {
        printf("GET_STATS failed: NTSTATUS 0x%08lX\n", (unsigned long)status);
        NtClose(device);
        return 1;
    }
    printf("driver state before probe:\n");
    print_stats(&st);
    if (st.volumes_attached == 0 || st.disks_attached == 0) {
        status = usn_refresh(device, &st);
        printf("missing attachments; refresh -> status 0x%08lX, volumes %u, disks %u\n",
               (unsigned long)status, (unsigned)st.volumes_attached, (unsigned)st.disks_attached);
    }
    if (st.filter_enabled == 0) {
        printf("filter is disabled; enable it before probing\n");
        NtClose(device);
        return 1;
    }

    // Hide-all replaces every real journal record with synthetic cover entries. Clear it for the
    // baseline/rule-drop checks and temporarily re-enable it for the hide-all check; the original
    // policy is restored before exit.
    usn_u32 orig_policy = st.policy_flags;
    int policy_touched = 0;
    if ((orig_policy & USN_POLICY_HIDE_ALL) != 0) {
        status = usn_set_policy(device, orig_policy & ~USN_POLICY_HIDE_ALL, &st);
        if (status < 0) {
            printf("failed to clear hide-all for probe: NTSTATUS 0x%08lX\n", (unsigned long)status);
            NtClose(device);
            return 1;
        }
        printf("hide-all was enabled; temporarily cleared for baseline marker checks\n");
        policy_touched = 1;
    }

    wchar_t volume_path[8] = { L'\\', L'\\', L'.', L'\\', drive, L':', L'\0', L'\0' };
    HANDLE volume = CreateFileW(volume_path, GENERIC_READ | GENERIC_WRITE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (volume == INVALID_HANDLE_VALUE) {
        printf("open volume failed: win32 error %lu (run elevated?)\n", (unsigned long)GetLastError());
        if (policy_touched) { usn_set_policy(device, orig_policy, &st); }
        NtClose(device);
        return 1;
    }

    probe_journal_data q0;
    if (!query_journal(volume, &q0)) {
        DWORD e = GetLastError();
        printf("FSCTL_QUERY_USN_JOURNAL failed: win32 error %lu", (unsigned long)e);
        if (e == ERROR_JOURNAL_NOT_ACTIVE) printf(" (journal not active; create it with: fsutil usn createjournal m=67108864 a=8388608 %c:)", drive);
        printf("\n");
        if (policy_touched) { usn_set_policy(device, orig_policy, &st); }
        CloseHandle(volume);
        NtClose(device);
        return 1;
    }
    printf("journal: id=0x%016llX first=%lld next=%lld lowest=%lld max=%lld maxsize=%llu delta=%llu\n",
           (unsigned long long)q0.journal_id, (long long)q0.first_usn, (long long)q0.next_usn,
           (long long)q0.lowest_valid_usn, (long long)q0.max_usn,
           (unsigned long long)q0.maximum_size, (unsigned long long)q0.allocation_delta);

    wchar_t pub[MAX_PATH];
    DWORD pub_len = GetEnvironmentVariableW(L"PUBLIC", pub, MAX_PATH);
    if (pub_len == 0 || pub_len >= MAX_PATH) wcscpy(pub, L"C:\\Users\\Public");

    wchar_t name_hidden_file[64], name_hidden_dir[64], name_nested[64];
    wchar_t name_visible_dir[64], name_visible_file[64];
    make_unique_name(name_hidden_file, 64, "ZsProbeH_", ".bin");
    make_unique_name(name_hidden_dir, 64, "ZsProbeD_", "");
    make_unique_name(name_nested, 64, "ZsProbeN_", ".bin");
    make_unique_name(name_visible_dir, 64, "ZsProbeVD_", "");
    make_unique_name(name_visible_file, 64, "ZsProbeFV_", ".bin");

    wchar_t path_hidden_file[MAX_PATH], path_hidden_dir[MAX_PATH], path_nested[MAX_PATH];
    wchar_t path_visible_dir[MAX_PATH], path_visible_file[MAX_PATH];
    path_join(path_hidden_file, MAX_PATH, pub, name_hidden_file);
    path_join(path_hidden_dir, MAX_PATH, pub, name_hidden_dir);
    path_join(path_nested, MAX_PATH, path_hidden_dir, name_nested);
    path_join(path_visible_dir, MAX_PATH, pub, name_visible_dir);
    path_join(path_visible_file, MAX_PATH, path_visible_dir, name_visible_file);
    have_artifacts = 1;

    if (!make_dir_if_needed(path_hidden_dir) || !make_dir_if_needed(path_visible_dir) ||
        !write_probe_file(path_hidden_file) || !write_probe_file(path_nested) ||
        !write_probe_file(path_visible_file)) {
        printf("failed to create marker artifacts under %ls: win32 error %lu\n", pub, (unsigned long)GetLastError());
        goto cleanup;
    }

    probe_markers m;
    ZeroMemory(&m, sizeof(m));
    m.hash_hidden_file = usn_hash_name((const usn_u16*)name_hidden_file, (usn_u16)(wcslen(name_hidden_file) * sizeof(wchar_t)));
    m.hash_hidden_dir = usn_hash_name((const usn_u16*)name_hidden_dir, (usn_u16)(wcslen(name_hidden_dir) * sizeof(wchar_t)));
    m.hash_nested = usn_hash_name((const usn_u16*)name_nested, (usn_u16)(wcslen(name_nested) * sizeof(wchar_t)));
    m.hash_visible_dir = usn_hash_name((const usn_u16*)name_visible_dir, (usn_u16)(wcslen(name_visible_dir) * sizeof(wchar_t)));
    m.hash_visible_file = usn_hash_name((const usn_u16*)name_visible_file, (usn_u16)(wcslen(name_visible_file) * sizeof(wchar_t)));
    if (!get_frn(path_hidden_dir, &m.frn_hidden_dir) ||
        !get_frn(path_hidden_file, &m.frn_hidden_file) ||
        !get_frn(path_visible_dir, &m.frn_visible_dir)) {
        printf("failed to resolve marker FRNs: win32 error %lu\n", (unsigned long)GetLastError());
        goto cleanup;
    }
    printf("markers:\n");
    printf("  hidden file  hash=0x%016llX frn=0x%016llX  ",
           (unsigned long long)m.hash_hidden_file, (unsigned long long)m.frn_hidden_file);
    print_utf8(path_hidden_file); printf("\n");
    printf("  hidden dir   hash=0x%016llX frn=0x%016llX  ",
           (unsigned long long)m.hash_hidden_dir, (unsigned long long)m.frn_hidden_dir);
    print_utf8(path_hidden_dir); printf("\n");
    printf("  nested file  hash=0x%016llX  ", (unsigned long long)m.hash_nested); print_utf8(path_nested); printf("\n");
    printf("  visible dir  hash=0x%016llX frn=0x%016llX  ",
           (unsigned long long)m.hash_visible_dir, (unsigned long long)m.frn_visible_dir);
    print_utf8(path_visible_dir); printf("\n");
    printf("  visible file hash=0x%016llX  ", (unsigned long long)m.hash_visible_file); print_utf8(path_visible_file); printf("\n");

    hidden_file = CreateFileW(path_hidden_file, GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              NULL, OPEN_EXISTING, 0, NULL);
    visible_file = CreateFileW(path_visible_file, GENERIC_READ,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               NULL, OPEN_EXISTING, 0, NULL);
    if (hidden_file == INVALID_HANDLE_VALUE || visible_file == INVALID_HANDLE_VALUE) {
        printf("failed to open marker files: win32 error %lu\n", (unsigned long)GetLastError());
        goto cleanup;
    }

    probe_journal_data q1;
    int have_q1 = 0;
    for (int attempt = 0; attempt < 40; ++attempt) {
        if (!query_journal(volume, &q1)) break;
        if (q1.next_usn > q0.next_usn) { have_q1 = 1; break; }
        Sleep(25);
    }
    if (!have_q1) {
        printf("journal NextUsn did not advance after marker creation; aborting\n");
        goto cleanup;
    }
    usn_i64 window_start = q0.next_usn;
    usn_i64 window_end = q1.next_usn;
    printf("window: USN [%lld, %lld)  (%lld bytes of journal)\n", (long long)window_start,
           (long long)window_end, (long long)(window_end - window_start));

    probe_hits before, after, en;
    DWORD werr = 0;
    if (!scan_read(volume, q0.journal_id, window_start, window_end, &m, &before, &werr)) {
        printf("baseline FSCTL_READ_USN_JOURNAL failed: win32 error %lu\n", (unsigned long)werr);
        goto cleanup;
    }
    print_hits("before registration:", &before);

    // Baseline for the additional journal / MFT surfaces before any rule is registered.
    probe_hits unpriv_before;
    ZeroMemory(&unpriv_before, sizeof(unpriv_before));
    DWORD uerr = 0;
    int unpriv_before_ok = scan_read_ctl(volume, USN_FSCTL_READ_UNPRIV_JOURNAL, q0.journal_id,
                                         window_start, window_end, &m, &unpriv_before, &uerr);
    print_hits("unpriv baseline:", &unpriv_before);

    usn_u8 rec_buf[1024];
    DWORD rec_len = 0;
    int fileusn_before_ok = read_file_usn_record(hidden_file, rec_buf, sizeof(rec_buf), &rec_len);
    usn_record_view fv_before;
    memset(&fv_before, 0, sizeof(fv_before));
    int fileusn_before_match = fileusn_before_ok && rec_len >= 60u &&
        usn_record_parse(rec_buf, rec_len, &fv_before) &&
        fv_before.frn == m.frn_hidden_file &&
        usn_hash_name(fv_before.file_name, fv_before.file_name_length) == m.hash_hidden_file;
    DWORD fileusn_before_err = fileusn_before_ok ? 0 : GetLastError();
    printf("baseline READ_FILE_USN_DATA: ok=%d len=%lu frn=0x%016llX err=%lu\n",
           fileusn_before_ok, (unsigned long)rec_len,
           (unsigned long long)((fileusn_before_ok && rec_len >= 60u) ? fv_before.frn : 0),
           (unsigned long)fileusn_before_err);

    usn_u8 mft_buf[12 + 4096];
    DWORD mft_len = 0;
    int mft_before_ok = get_mft_record(volume, m.frn_hidden_file, mft_buf, sizeof(mft_buf), &mft_len);
    int mft_before_match = mft_before_ok && mft_len >= 60u &&
        usn_rd64(mft_buf) == m.frn_hidden_file && usn_rd32(mft_buf + 8u) >= 48u &&
        usn_rd32(mft_buf + 12u) == 0x454C4946u;
    DWORD mft_before_err = mft_before_ok ? 0 : GetLastError();
    printf("baseline GET_NTFS_FILE_RECORD: ok=%d info=%lu err=%lu\n",
           mft_before_ok, (unsigned long)mft_len, (unsigned long)mft_before_err);

    usn_stats add_stats;
    ZeroMemory(&add_stats, sizeof(add_stats));
    status = usn_add_values(device, USN_IOCTL_ADD_NAMES, &m.hash_hidden_file, 1, &add_stats);
    if (status < 0) { printf("ADD_NAMES failed: NTSTATUS 0x%08lX\n", (unsigned long)status); goto cleanup; }
    status = usn_add_values(device, USN_IOCTL_ADD_FRNS, &m.frn_hidden_dir, 1, &add_stats);
    if (status < 0) { printf("ADD_FRNS failed: NTSTATUS 0x%08lX\n", (unsigned long)status); goto cleanup; }
    printf("registered: name hash 0x%016llX + dir FRN 0x%016llX\n",
           (unsigned long long)m.hash_hidden_file, (unsigned long long)m.frn_hidden_dir);

    werr = 0;
    if (!scan_read(volume, q0.journal_id, window_start, window_end, &m, &after, &werr)) {
        printf("post-registration FSCTL_READ_USN_JOURNAL failed: win32 error %lu\n", (unsigned long)werr);
        goto cleanup;
    }
    print_hits("after registration:", &after);

    werr = 0;
    if (!scan_enum(volume, &m, &en, &werr)) {
        printf("FSCTL_ENUM_USN_DATA failed: win32 error %lu\n", (unsigned long)werr);
        goto cleanup;
    }
    print_hits("enum after registration:", &en);

    // Additional surfaces after registration: unprivileged journal stream, single-file USN query,
    // and direct MFT record read.
    usn_stats pre_new;
    ZeroMemory(&pre_new, sizeof(pre_new));
    usn_get_stats(device, &pre_new);

    probe_hits unpriv_after;
    ZeroMemory(&unpriv_after, sizeof(unpriv_after));
    uerr = 0;
    int unpriv_after_ok = scan_read_ctl(volume, USN_FSCTL_READ_UNPRIV_JOURNAL, q0.journal_id,
                                        window_start, window_end, &m, &unpriv_after, &uerr);
    print_hits("unpriv after registration:", &unpriv_after);

    rec_len = 0;
    int fileusn_after_ok = read_file_usn_record(hidden_file, rec_buf, sizeof(rec_buf), &rec_len);
    DWORD fileusn_after_err = fileusn_after_ok ? 0 : GetLastError();
    rec_len = 0;
    int visible_usn_ok = read_file_usn_record(visible_file, rec_buf, sizeof(rec_buf), &rec_len);
    usn_record_view vv;
    memset(&vv, 0, sizeof(vv));
    int visible_usn_match = visible_usn_ok && rec_len >= 60u && usn_record_parse(rec_buf, rec_len, &vv) &&
        usn_hash_name(vv.file_name, vv.file_name_length) == m.hash_visible_file;
    DWORD visible_usn_err = visible_usn_ok ? 0 : GetLastError();

    mft_len = 0;
    int mft_after_ok = get_mft_record(volume, m.frn_hidden_file, mft_buf, sizeof(mft_buf), &mft_len);
    DWORD mft_after_err = mft_after_ok ? 0 : GetLastError();
    mft_len = 0;
    int mft_visible_ok = get_mft_record(volume, m.frn_visible_dir, mft_buf, sizeof(mft_buf), &mft_len);
    DWORD mft_visible_err = mft_visible_ok ? 0 : GetLastError();
    int mft_visible_valid = mft_visible_ok && mft_len >= 60u &&
        usn_rd64(mft_buf) == m.frn_visible_dir && usn_rd32(mft_buf + 8u) >= 48u &&
        usn_rd32(mft_buf + 12u) == 0x454C4946u;

    usn_stats post_new;
    ZeroMemory(&post_new, sizeof(post_new));
    usn_get_stats(device, &post_new);
    printf("new FSCTLs: unpriv_ok=%d hidden=%llu/%llu visible=%llu/%llu | file_usn hidden_ok=%d err=%lu visible_ok=%d err=%lu | mft hidden_ok=%d err=%lu visible_ok=%d err=%lu\n",
           unpriv_after_ok, (unsigned long long)unpriv_after.hidden_file_hits,
           (unsigned long long)unpriv_after.hidden_dir_hits,
           (unsigned long long)unpriv_after.visible_dir_hits,
           (unsigned long long)unpriv_after.visible_file_hits,
           fileusn_after_ok, (unsigned long)fileusn_after_err,
           visible_usn_ok, (unsigned long)visible_usn_err,
           mft_after_ok, (unsigned long)mft_after_err,
           mft_visible_ok, (unsigned long)mft_visible_err);

    journal_ok = query_journal(volume, &q2) && q2.journal_id == q0.journal_id && q2.next_usn >= q1.next_usn;
    printf("journal re-query: %s (id=0x%016llX next=%lld)\n", journal_ok ? "active" : "FAILED",
           (unsigned long long)q2.journal_id, (long long)q2.next_usn);

    // Raw-access hardening checks. The volume handle is a raw volume open (\\.\C:): raw sector
    // reads and volume-admin FSCTLs must be denied while FSCTL journal queries keep working.
    // PhysicalDrive0 and the $UsnJrnl:$J stream must be denied too.
    usn_stats rb, ra;
    ZeroMemory(&rb, sizeof(rb));
    usn_get_stats(device, &rb);
    DWORD dummy_br = 0;
    BOOL lock_denied = !DeviceIoControl(volume, 0x00090018u, NULL, 0, NULL, 0, &dummy_br, NULL) &&
                       GetLastError() == ERROR_ACCESS_DENIED;
    void* raw_buf = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD raw_read = 0;
    BOOL raw_read_denied = raw_buf != NULL &&
        !ReadFile(volume, raw_buf, 512, &raw_read, NULL) &&
        GetLastError() == ERROR_ACCESS_DENIED;
    DWORD raw_read_err = GetLastError();
    if (raw_buf != NULL) VirtualFree(raw_buf, 0, MEM_RELEASE);
    wchar_t raw_j_path[64];
    swprintf(raw_j_path, sizeof(raw_j_path) / sizeof(raw_j_path[0]),
             L"%ls\\$Extend\\$UsnJrnl:$J", volume_path);
    HANDLE raw_j = CreateFileW(raw_j_path, GENERIC_READ,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               NULL, OPEN_EXISTING, 0, NULL);
    DWORD raw_j_err = GetLastError();
    BOOL raw_j_denied = raw_j == INVALID_HANDLE_VALUE && raw_j_err == ERROR_ACCESS_DENIED;
    if (raw_j != INVALID_HANDLE_VALUE) CloseHandle(raw_j);
    HANDLE raw_disk = CreateFileW(L"\\\\.\\PhysicalDrive0", GENERIC_READ,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    DWORD raw_disk_err = GetLastError();
    BOOL raw_disk_denied = raw_disk == INVALID_HANDLE_VALUE && raw_disk_err == ERROR_ACCESS_DENIED;
    if (raw_disk != INVALID_HANDLE_VALUE) CloseHandle(raw_disk);
    ZeroMemory(&ra, sizeof(ra));
    usn_get_stats(device, &ra);
    printf("raw checks: lock_denied=%d raw_read_denied=%d(err=%lu) raw_j_denied=%d(err=%lu) raw_disk_denied=%d(err=%lu)\n",
           (int)lock_denied, (int)raw_read_denied, (unsigned long)raw_read_err,
           (int)raw_j_denied, (unsigned long)raw_j_err, (int)raw_disk_denied, (unsigned long)raw_disk_err);

    // Hide-all: every real record must vanish behind benign cover records while the synthetic
    // cursor walk completes and terminates exactly like a clean journal.
    status = usn_set_policy(device, orig_policy | USN_POLICY_HIDE_ALL, &st);
    policy_touched = 1;
    probe_hits hidden;
    ZeroMemory(&hidden, sizeof(hidden));
    werr = 0;
    int hide_ok = status >= 0 &&
        scan_read(volume, q0.journal_id, window_start, window_end, &m, &hidden, &werr);
    print_hits("hide-all stream:", &hidden);
    if (status < 0) printf("enable hide-all failed: NTSTATUS 0x%08lX\n", (unsigned long)status);

    probe_hits hidden_unpriv;
    ZeroMemory(&hidden_unpriv, sizeof(hidden_unpriv));
    DWORD herr = 0;
    int hide_unpriv_ok = hide_ok &&
        scan_read_ctl(volume, USN_FSCTL_READ_UNPRIV_JOURNAL, q0.journal_id, window_start, window_end,
                      &m, &hidden_unpriv, &herr);
    print_hits("hide-all unpriv stream:", &hidden_unpriv);

    rec_len = 0;
    int fileusn_hide_hidden_ok = read_file_usn_record(hidden_file, rec_buf, sizeof(rec_buf), &rec_len);
    DWORD fileusn_hide_hidden_err = fileusn_hide_hidden_ok ? 0 : GetLastError();
    rec_len = 0;
    int fileusn_hide_visible_ok = read_file_usn_record(visible_file, rec_buf, sizeof(rec_buf), &rec_len);
    DWORD fileusn_hide_visible_err = fileusn_hide_visible_ok ? 0 : GetLastError();
    printf("hide-all READ_FILE_USN_DATA: hidden_ok=%d err=%lu visible_ok=%d err=%lu\n",
           fileusn_hide_hidden_ok, (unsigned long)fileusn_hide_hidden_err,
           fileusn_hide_visible_ok, (unsigned long)fileusn_hide_visible_err);
    mft_len = 0;
    int mft_hide_hidden_ok = get_mft_record(volume, m.frn_hidden_file, mft_buf, sizeof(mft_buf), &mft_len);
    DWORD mft_hide_hidden_err = mft_hide_hidden_ok ? 0 : GetLastError();
    mft_len = 0;
    int mft_hide_visible_ok = get_mft_record(volume, m.frn_visible_dir, mft_buf, sizeof(mft_buf), &mft_len);
    DWORD mft_hide_visible_err = mft_hide_visible_ok ? 0 : GetLastError();
    printf("hide-all GET_NTFS_FILE_RECORD: hidden_ok=%d err=%lu visible_ok=%d err=%lu\n",
           mft_hide_hidden_ok, (unsigned long)mft_hide_hidden_err,
           mft_hide_visible_ok, (unsigned long)mft_hide_visible_err);

#define CHECK(cond, text) do { checks++; if (cond) { passed++; printf("[PASS] %s\n", text); } else { printf("[FAIL] %s\n", text); } } while (0)
    CHECK(before.hidden_file_hits >= 1, "baseline journal shows the hidden-file marker records");
    CHECK(before.hidden_dir_hits >= 1, "baseline journal shows the hidden-directory marker records");
    CHECK(before.nested_hits >= 1, "baseline journal shows the nested-file marker records");
    CHECK(before.visible_dir_hits >= 1 && before.visible_file_hits >= 1, "baseline journal shows the visible control records");
    CHECK(unpriv_before_ok && unpriv_before.hidden_file_hits >= 1 && unpriv_before.hidden_dir_hits >= 1 &&
          unpriv_before.visible_dir_hits >= 1 && unpriv_before.visible_file_hits >= 1,
          "baseline READ_UNPRIVILEGED_USN_JOURNAL matches the normal journal view");
    CHECK(fileusn_before_ok && fileusn_before_match, "baseline READ_FILE_USN_DATA returns the hidden file's real USN record");
    CHECK(mft_before_ok && mft_before_match, "baseline GET_NTFS_FILE_RECORD returns the hidden file's real MFT record");
    CHECK(after.hidden_file_hits == 0, "READ_USN_JOURNAL drops the name-matched file records");
    CHECK(after.hidden_dir_hits == 0 && after.nested_hits == 0, "READ_USN_JOURNAL drops the protected directory subtree records");
    CHECK(after.visible_dir_hits == before.visible_dir_hits && after.visible_file_hits == before.visible_file_hits,
          "READ_USN_JOURNAL keeps the visible control records intact");
    CHECK(en.hidden_file_hits == 0 && en.hidden_dir_hits == 0 && en.nested_hits == 0,
          "ENUM_USN_DATA hides the same protected records");
    CHECK(en.visible_dir_hits >= 1 && en.visible_file_hits >= 1, "ENUM_USN_DATA still returns the visible control records");
    CHECK(unpriv_after_ok && unpriv_after.hidden_file_hits == 0 && unpriv_after.hidden_dir_hits == 0 &&
          unpriv_after.nested_hits == 0 &&
          unpriv_after.visible_dir_hits == unpriv_before.visible_dir_hits &&
          unpriv_after.visible_file_hits == unpriv_before.visible_file_hits,
          "READ_UNPRIVILEGED_USN_JOURNAL hides protected records and keeps visible controls");
    CHECK(!fileusn_after_ok && fileusn_after_err == USN_WIN32_JOURNAL_ENTRY_DELETED,
          "READ_FILE_USN_DATA denies the registered file's USN record");
    CHECK(visible_usn_ok && visible_usn_match,
          "READ_FILE_USN_DATA still returns the visible control file's record");
    CHECK(!mft_after_ok && mft_after_err == ERROR_ACCESS_DENIED,
          "GET_NTFS_FILE_RECORD blocks the registered file's raw MFT record");
    CHECK(mft_visible_ok && mft_visible_valid,
          "GET_NTFS_FILE_RECORD still returns an unregistered file's MFT record");
    CHECK(post_new.unpriv_reads_filtered > pre_new.unpriv_reads_filtered &&
          post_new.file_usn_reads_filtered >= pre_new.file_usn_reads_filtered + 2 &&
          post_new.mft_records_blocked > pre_new.mft_records_blocked,
          "new FSCTL counters advance for unprivileged reads, file-USN reads, and MFT blocks");
    CHECK(journal_ok, "USN journal remains active and queryable (never disabled or truncated)");
    CHECK(lock_denied && ra.volume_admin_blocked > rb.volume_admin_blocked,
          "FSCTL_LOCK_VOLUME denied on the raw volume handle and counted");
    CHECK(raw_read_denied && ra.raw_volume_blocked > rb.raw_volume_blocked,
          "raw volume READ denied on the raw volume handle and counted");
    CHECK(raw_j_denied && ra.raw_journal_blocked > rb.raw_journal_blocked,
          "raw $UsnJrnl:$J stream open denied and counted");
    CHECK(raw_disk_denied && ra.raw_disk_blocked > rb.raw_disk_blocked,
          "PhysicalDrive0 raw open denied and counted");
    CHECK(hide_ok, "hide-all READ_USN_JOURNAL walk completes with in-place cover substitution");
    CHECK(hide_ok && hidden.hidden_file_hits == 0 && hidden.hidden_dir_hits == 0 &&
          hidden.nested_hits == 0 && hidden.visible_dir_hits == 0 && hidden.visible_file_hits == 0,
          "hide-all hides every real marker and control record");
    CHECK(hide_ok && hidden.records > 0, "hide-all returns benign cover records in place");
    CHECK(hide_unpriv_ok && hidden_unpriv.hidden_file_hits == 0 && hidden_unpriv.hidden_dir_hits == 0 &&
          hidden_unpriv.nested_hits == 0 && hidden_unpriv.visible_dir_hits == 0 &&
          hidden_unpriv.visible_file_hits == 0 && hidden_unpriv.records > 0,
          "hide-all covers READ_UNPRIVILEGED_USN_JOURNAL records as well");
    CHECK(!fileusn_hide_hidden_ok && fileusn_hide_hidden_err == USN_WIN32_JOURNAL_ENTRY_DELETED &&
          !fileusn_hide_visible_ok && fileusn_hide_visible_err == USN_WIN32_JOURNAL_ENTRY_DELETED,
          "hide-all denies every READ_FILE_USN_DATA record");
    CHECK(!mft_hide_hidden_ok && mft_hide_hidden_err == ERROR_ACCESS_DENIED &&
          !mft_hide_visible_ok && mft_hide_visible_err == ERROR_ACCESS_DENIED,
          "hide-all denies every GET_NTFS_FILE_RECORD read");
#undef CHECK

    printf("RESULT: %s (%d/%d checks)\n", passed == checks ? "PASS" : "FAIL", passed, checks);
    rc = (passed == checks) ? 0 : 2;

cleanup:
    if (policy_touched) {
        usn_stats pst;
        ZeroMemory(&pst, sizeof(pst));
        LONG ps = usn_set_policy(device, orig_policy, &pst);
        printf("policy restore -> status 0x%08lX flags=0x%08X\n", (unsigned long)ps,
               (unsigned)(pst.policy_flags));
    }
    if (have_artifacts) {
        // Unique names; deleting only what exists, so a partial creation failure still cleans up.
        DeleteFileW(path_hidden_file);
        DeleteFileW(path_nested);
        DeleteFileW(path_visible_file);
        RemoveDirectoryW(path_hidden_dir);
        RemoveDirectoryW(path_visible_dir);
    }
    CloseHandle(volume);
    ZeroMemory(&st, sizeof(st));
    if (usn_get_stats(device, &st) >= 0) {
        printf("driver state after probe:\n");
        print_stats(&st);
    }
    NtClose(device);
    return rc;
}
