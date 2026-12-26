// language: C, file: usn_cycle.c, target: Windows 11 x64, zig cc (usn_cycle.exe)
// Measures the NTFS $J change journal on a volume and generates benign file churn until every
// pre-existing USN record has aged out of the journal allocation (FirstUsn passes the recorded
// start NextUsn, or NextUsn wraps / the journal is recreated). This is ordinary user file
// activity: the journal stays valid and active, the driver is untouched, and no USN record is
// forged or deleted. Prints the before/after cursors and the churn statistics.
//
// Usage:
//   usn_cycle.exe [--drive C] [--dir <churn directory>] [--timeout <sec>] [--max-files <n>] [--quiet]

#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

#ifndef FSCTL_QUERY_USN_JOURNAL
#define FSCTL_QUERY_USN_JOURNAL CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 61, METHOD_BUFFERED, FILE_ANY_ACCESS)
#endif

// USN_JOURNAL_DATA_V0 (winioctl.h)
typedef struct usn_journal_data_local {
    uint64_t UsnJournalID;
    uint64_t FirstUsn;
    int64_t NextUsn;
    int64_t LowestValidUsn;
    int64_t MaxUsn;
    uint64_t MaximumSize;
    uint64_t AllocationDelta;
} usn_journal_data_local;

typedef struct journal_state {
    uint64_t journal_id;
    uint64_t first_usn;
    uint64_t next_usn;
    uint64_t lowest_valid_usn;
    uint64_t max_usn;
    uint64_t maximum_size;
    uint64_t allocation_delta;
    int valid;
} journal_state;

static int query_journal(HANDLE vol, journal_state* out) {
    memset(out, 0, sizeof(*out));
    usn_journal_data_local d;
    DWORD bytes = 0;
    if (!DeviceIoControl(vol, FSCTL_QUERY_USN_JOURNAL, NULL, 0, &d, sizeof(d), &bytes, NULL)) return 0;
    if (bytes < sizeof(usn_journal_data_local)) return 0;
    out->journal_id = d.UsnJournalID;
    out->first_usn = d.FirstUsn;
    out->next_usn = (uint64_t)d.NextUsn;
    out->lowest_valid_usn = (uint64_t)d.LowestValidUsn;
    out->max_usn = (uint64_t)d.MaxUsn;
    out->maximum_size = d.MaximumSize;
    out->allocation_delta = d.AllocationDelta;
    out->valid = 1;
    return 1;
}

static int aged_out(const journal_state* start, const journal_state* now) {
    if (!now->valid) return 0;
    if (now->journal_id != start->journal_id) return 1; // journal recreated
    if (now->next_usn < start->next_usn) return 1;      // cursor wrapped (recreated or reset)
    if (now->first_usn > start->next_usn) return 1;     // every pre-existing record trimmed
    return 0;
}

static double now_seconds(void) {
    LARGE_INTEGER f, c;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&c);
    return (double)c.QuadPart / (double)f.QuadPart;
}

static int churn_once(const wchar_t* dir, unsigned long long seq) {
    wchar_t path[1024];
    if (swprintf(path, sizeof(path) / sizeof(path[0]), L"%ls\\usnc_%lu_%llu.tmp", dir,
                 (unsigned long)GetCurrentProcessId(), seq) < 0)
        return 0;
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    char data[64];
    memset(data, (int)(seq & 0x7F), sizeof(data));
    DWORD wrote = 0;
    WriteFile(h, data, sizeof(data), &wrote, NULL);
    CloseHandle(h);
    wchar_t renamed[1040];
    if (swprintf(renamed, sizeof(renamed) / sizeof(renamed[0]), L"%ls.r", path) >= 0) {
        MoveFileExW(path, renamed, MOVEFILE_REPLACE_EXISTING);
        DeleteFileW(renamed);
    } else {
        DeleteFileW(path);
    }
    return 1;
}

static void print_state(const char* label, const journal_state* s) {
    printf("%-8s journal=0x%016llX first=%llu next=%llu lowest_valid=%llu max=%llu size=%llu delta=%llu\n",
           label, (unsigned long long)s->journal_id, (unsigned long long)s->first_usn,
           (unsigned long long)s->next_usn, (unsigned long long)s->lowest_valid_usn,
           (unsigned long long)s->max_usn, (unsigned long long)s->maximum_size,
           (unsigned long long)s->allocation_delta);
}

int wmain(int argc, wchar_t** argv) {
    wchar_t drive = 0;
    wchar_t dir[MAX_PATH] = L"";
    unsigned long long timeout_ms = 600000ULL;
    unsigned long long max_files = 0; // 0 = until aged out or timeout
    int quiet = 0;
    for (int i = 1; i < argc; ++i) {
        if (wcscmp(argv[i], L"--drive") == 0 && i + 1 < argc) {
            const wchar_t* d = argv[++i];
            drive = d[0];
            continue;
        }
        if (wcscmp(argv[i], L"--dir") == 0 && i + 1 < argc) {
            wcsncpy(dir, argv[++i], MAX_PATH - 1);
            continue;
        }
        if (wcscmp(argv[i], L"--timeout") == 0 && i + 1 < argc) {
            long long s = _wtoi64(argv[++i]);
            if (s > 0) timeout_ms = (unsigned long long)s * 1000ULL;
            continue;
        }
        if (wcscmp(argv[i], L"--max-files") == 0 && i + 1 < argc) {
            long long n = _wtoi64(argv[++i]);
            if (n > 0) max_files = (unsigned long long)n;
            continue;
        }
        if (wcscmp(argv[i], L"--quiet") == 0) { quiet = 1; continue; }
        printf("usage: usn_cycle [--drive C] [--dir <churn dir>] [--timeout <sec>] [--max-files <n>] [--quiet]\n");
        return 1;
    }

    if (drive == 0) {
        wchar_t windir[MAX_PATH];
        UINT wn = GetWindowsDirectoryW(windir, MAX_PATH);
        drive = (wn >= 2 && windir[1] == L':') ? windir[0] : L'C';
    }
    if ((drive >= L'a' && drive <= L'z')) drive = (wchar_t)(drive - 32);
    if (dir[0] == 0) {
        DWORD tn = GetTempPathW(MAX_PATH, dir);
        if (tn == 0 || tn >= MAX_PATH) {
            printf("usn_cycle: cannot resolve a churn directory; pass --dir\n");
            return 1;
        }
        size_t l = wcslen(dir);
        if (l > 0 && dir[l - 1] == L'\\') dir[l - 1] = 0;
    }
    wchar_t churn_drive = (wcslen(dir) >= 2 && dir[1] == L':') ? dir[0] : 0;
    if (churn_drive >= L'a' && churn_drive <= L'z') churn_drive = (wchar_t)(churn_drive - 32);
    if (churn_drive != 0 && churn_drive != drive) {
        printf("usn_cycle: warning: churn dir %ls is not on %c: - its records land in that volume's journal\n",
               dir, drive);
    }

    wchar_t vol_path[16];
    swprintf(vol_path, sizeof(vol_path) / sizeof(vol_path[0]), L"\\\\.\\%c:", drive);
    HANDLE vol = CreateFileW(vol_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (vol == INVALID_HANDLE_VALUE) {
        printf("usn_cycle: cannot open %ls (win32 %lu)\n", vol_path, (unsigned long)GetLastError());
        return 1;
    }
    journal_state start;
    if (!query_journal(vol, &start)) {
        printf("usn_cycle: FSCTL_QUERY_USN_JOURNAL failed on %ls (win32 %lu); journal missing or "
               "raw volume access blocked\n", vol_path, (unsigned long)GetLastError());
        CloseHandle(vol);
        return 1;
    }
    print_state("start", &start);
    printf("churn    dir=%ls\n", dir);
    fflush(stdout);

    const double t0 = now_seconds();
    const unsigned long long deadline = GetTickCount64() + timeout_ms;
    unsigned long long files = 0, created = 0;
    journal_state last = start;
    int done = 0;
    while (!done) {
        for (int batch = 0; batch < 256; ++batch) {
            if (churn_once(dir, files)) created++;
            files++;
            if (max_files != 0 && files >= max_files) { done = 1; break; }
        }
        if (!query_journal(vol, &last)) {
            printf("usn_cycle: journal query failed mid-run (win32 %lu)\n", (unsigned long)GetLastError());
            break;
        }
        if (aged_out(&start, &last)) { done = 2; break; }
        if (GetTickCount64() >= deadline) { done = 3; break; }
        if (!quiet && (files % 4096ULL) == 0) {
            printf("  files=%llu first=%llu next=%llu\n", files, (unsigned long long)last.first_usn,
                   (unsigned long long)last.next_usn);
            fflush(stdout);
        }
        Sleep(1); // let the lazy writer commit records
    }
    if (done == 0) query_journal(vol, &last);
    CloseHandle(vol);

    const double elapsed = now_seconds() - t0;
    print_state("end", &last);
    printf("usn_cycle: files=%llu created=%llu elapsed=%.1fs records_delta=%lld aged_out=%s\n",
           files, created, elapsed,
           (long long)(last.next_usn >= start.next_usn ? (last.next_usn - start.next_usn)
                                                        : -(long long)(start.next_usn - last.next_usn)),
           (done == 2 || aged_out(&start, &last)) ? "yes" : "no");
    if (done == 2 || aged_out(&start, &last)) return 0;
    if (done == 3) printf("usn_cycle: timeout reached before the journal wrapped\n");
    return 2;
}
