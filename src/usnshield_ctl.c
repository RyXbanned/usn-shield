// language: C, file: usnshield_ctl.c, output: usnshield_ctl.exe, target: Windows 10/11 x64 (console, zig cc)
// Usermode controller for usnshield.sys. Run elevated after the driver is loaded. The control device
// has no symbolic link; this tool opens \Device\UsnSh0x<token> directly through NtOpenFile.
//
// Workflow: add-dir / add-path / add-name (register everything the cheat touches; the same
// name/substr tables plus add-dir device-path prefixes drive the BAM registry guard that vetoes
// matching Services\bam\UserSettings value writes) -> refresh if volumes arrive -> optional
// finalize (seals tables, policy, and unload until reboot).

#define WIN32_LEAN_AND_MEAN
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>
#include "usn_client.h"
#include "usn_hive_scrub.h"
#include "usn_artifact_clean.h"

enum clean_target {
    CT_PREFETCH = 0, CT_AMCACHE, CT_APPCOMPAT, CT_SRUM, CT_USERASSIST, CT_MUICACHE, CT_RECENTS,
    CT_JUMPLISTS, CT_STAGED, CT_COUNT
};
#define CLEAN_ALL_TARGETS ((1u << CT_COUNT) - 1u)

static void print_usage(void) {
    printf("usage:\n");
    printf("  usnshield_ctl hash <name> [more...]          print FNV-1a 64 basename hashes (no driver needed)\n");
    printf("  usnshield_ctl device                         print the control device path compiled into this build\n");
    printf("  usnshield_ctl status | stats                 show filter state and counters\n");
    printf("  usnshield_ctl add-path [-r] <path> [more...]  register FRN (+ basename hash for files)\n");
    printf("                                                -r on a directory walks its whole tree\n");
    printf("  usnshield_ctl add-name <basename> [more...]  hide every USN record with this basename (Unicode upcase)\n");
    printf("  usnshield_ctl add-frn <hex> [more...]        register raw 64-bit file reference numbers\n");
    printf("  usnshield_ctl add-hash <hex> [more...]       register raw FNV-1a 64 name hashes\n");
    printf("  usnshield_ctl add-substr <text> [more...]    hide records whose basename contains text (Unicode upcase)\n");
    printf("  usnshield_ctl add-dir <dir> [more...]        directory-scoped coverage: BAM path-prefix rule + whole-tree USN registration\n");
    printf("  usnshield_ctl policy [hide-all on|off | drop-unicode on|off | set <hex>]\n");
    printf("  usnshield_ctl preset phantom                 register ReShade/updater/scope_v3/crash/driver/task rules + hide-all\n");
    printf("  usnshield_ctl refresh                        attach new volumes/VSS/disks now and sweep raw handles\n");
    printf("  usnshield_ctl enable | disable               toggle in-place USN record scrubbing\n");
    printf("  usnshield_ctl clear                          wipe FRN/name/substr tables (rejected after finalize)\n");
    printf("  usnshield_ctl arm-unload                     allow the driver to unload (rejected after finalize)\n");
    printf("  usnshield_ctl scan-bam                       read live bam\\State\\UserSettings and list values matching the policy\n");
    printf("  usnshield_ctl monitor [ms] [count]           keep one handle open and poll status (ms default 1000, count 0 = until Ctrl-C)\n");
    printf("                                               works after finalize; new status opens fail once the device name is removed\n");
    printf("  usnshield_ctl finalize                       seal + lock unload, unlink module/DriverObject/control device (service key already gone)\n");
    printf("  usnshield_ctl install                        stage usnshield.sys to a random-named copy, load via NtLoadDriver, delete build\\usnshield.sys\n");
    printf("                                               (no SCM install/state events; driver deletes its service key in DriverEntry; staged\n");
    printf("                                               copy is pinned while loaded and swept on the next run after unload/reboot)\n");
    printf("  usnshield_ctl deploy [--dir <d>]... [--temp] [--shadows] [--clean] [--no-preset] [--no-wait] [--] <exe> [args...]\n");
    printf("                                               one-shot launch discipline: install if needed, add-dir target dir + --dir + --temp,\n");
    printf("                                               add target basename, preset phantom, report BAM residue, finalize, close the control\n");
    printf("                                               handle, optionally delete VSS snapshots (--shadows), launch, wait; --clean runs\n");
    printf("                                               clean-artifacts --apply after the target exits (prefetch/registry/jump lists/target dir)\n");
    printf("  usnshield_ctl reap [--wait-pid <pid>] [--self] [-- <path>...]\n");
    printf("                                               post-exit cleanup: wait for pid, then queue paths to the driver reap worker\n");
    printf("                                               (delete once unlocked; --self queues this exe so it disappears after exit)\n");
    printf("  usnshield_ctl inspect-hive --hive <file> [--key auto|<rel>]\n");
    printf("                                               offline regf inspection of Services\\bam\\State\\UserSettings (no driver, no elevation)\n");
    printf("  usnshield_ctl scrub-hive --hive <file> [--out <file>] [--key auto|<rel>] [--names a,b] [--substrs c,d]\n");
    printf("                            [--no-preset] [--keep-free] [--dry-run] [--backup]\n");
    printf("                                               offline BAM value scrubber (native port of bam_hive_scrub.py; run on a copy/offline hive;\n");
    printf("                                               in-place writes drop <hive>.LOG1/.LOG2 so pending log replay cannot resurrect cells)\n");
    printf("  usnshield_ctl clean-artifacts [--apply] [--backup] [--no-preset] [--names a,b] [--substrs c,d] [--all-prefetch]\n");
    printf("                                [--quiet] [--purge-dir <dir>]... [target...]\n");
    printf("                                               non-BAM artifact sweep, dry-run unless --apply. targets: prefetch, amcache,\n");
    printf("                                               appcompat, srum, userassist, muicache, recents, jumplists, staged, all (default)\n");
    printf("  usnshield_ctl baseline-bam [--apply] [--name <value name>]\n");
    printf("                                               report whether live BAM UserSettings has a genuine value older than last logon;\n");
    printf("                                               --apply seeds one benign old value when none exists (never deletes BAM values)\n");
}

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

static const char* status_text(LONG status) {
    switch ((ULONG)status) {
    case 0x00000000UL: return "ok";
    case 0xC000000DUL: return "invalid parameter";
    case 0xC0000010UL: return "invalid device request";
    case 0xC0000022UL: return "access denied";
    case 0xC0000023UL: return "buffer too small";
    case 0xC0000034UL: return "object not found";
    case 0xC000009AUL: return "insufficient resources";
    case 0xC0000184UL: return "invalid device state (policy finalized; reload driver to change)";
    default: return "error";
    }
}

static int report_status(const char* what, LONG status) {
    if (status >= 0) return 0;
    printf("%s failed: NTSTATUS 0x%08lX (%s)\n", what, (unsigned long)status, status_text(status));
    return 1;
}

static void print_stats(const usn_stats* s) {
    printf("  filter enabled   : %s\n", s->filter_enabled ? "yes" : "no");
    printf("  policy finalized : %s\n", s->device_finalized ? "yes (sealed)" : "no");
    printf("  volumes attached : %u\n", (unsigned)s->volumes_attached);
    printf("  disks attached   : %u\n", (unsigned)s->disks_attached);
    printf("  buffers scanned  : %llu\n", (unsigned long long)s->buffers_scanned);
    printf("  records seen     : %llu\n", (unsigned long long)s->records_seen);
    printf("  records dropped  : %llu\n", (unsigned long long)s->records_dropped);
    printf("  FRN table        : %u / %u slots (registered %llu, learned %llu)\n",
           (unsigned)s->frn_table_used, (unsigned)USN_FRN_SLOTS,
           (unsigned long long)s->frns_registered, (unsigned long long)s->frns_learned);
    printf("  name table       : %u / %u slots (registered %llu)\n",
           (unsigned)s->name_table_used, (unsigned)USN_NAME_SLOTS,
           (unsigned long long)s->names_registered);
    printf("  raw $J opens     : %llu denied\n", (unsigned long long)s->raw_journal_blocked);
    printf("  raw disk opens   : %llu denied\n", (unsigned long long)s->raw_disk_blocked);
    printf("  raw volume I/O   : %llu denied\n", (unsigned long long)s->raw_volume_blocked);
    printf("  volume admin IO  : %llu denied (lock/unlock/dismount/delete journal)\n",
           (unsigned long long)s->volume_admin_blocked);
    printf("  raw handle sweep : %llu closed over %llu sweeps\n",
           (unsigned long long)s->handles_closed, (unsigned long long)s->handle_sweeps);
    printf("  cursor model     : %llu remaps, %llu renumbered (in-place substitution keeps both 0)\n",
           (unsigned long long)s->cursor_remaps, (unsigned long long)s->records_renumbered);
    printf("  cover stream     : %llu bytes written over %u harvested templates\n",
           (unsigned long long)s->cover_bytes_written, (unsigned)s->cover_templates);
    printf("  records skipped  : %llu malformed/unknown framed records left untouched\n",
           (unsigned long long)s->records_skipped);
    printf("  unpriv reads     : %llu READ_UNPRIVILEGED_USN_JOURNAL buffers filtered\n",
           (unsigned long long)s->unpriv_reads_filtered);
    printf("  file USN reads   : %llu READ_FILE_USN_DATA buffers filtered\n",
           (unsigned long long)s->file_usn_reads_filtered);
    printf("  MFT records      : %llu GET_NTFS_FILE_RECORD reads blocked\n",
           (unsigned long long)s->mft_records_blocked);
    printf("  BAM writes       : %llu registry value writes vetoed\n",
           (unsigned long long)s->bam_writes_blocked);
    printf("  policy-hidden    : %llu records (hide-all)\n", (unsigned long long)s->policy_hidden);
    printf("  substr rules     : %u / %u used (registered %llu)\n",
           (unsigned)s->substr_used, (unsigned)USN_SUBSTR_SLOTS,
           (unsigned long long)s->substr_registered);
    printf("  path rules       : %u / %u used (BAM device-path prefixes)\n",
           (unsigned)s->path_rules_used, (unsigned)USN_PATH_SLOTS);
    printf("  auto paths       : %u / %u used (lineage image paths, registered %llu)\n",
           (unsigned)s->auto_paths_used, (unsigned)USN_AUTO_PATH_SLOTS,
           (unsigned long long)s->bam_auto_paths_registered);
    printf("  lineaged pids    : %u / %u tainted (protected images + children)\n",
           (unsigned)s->lineaged_pids, (unsigned)USN_PID_SLOTS);
    printf("  policy flags     : 0x%08X%s%s\n", (unsigned)s->policy_flags,
           (s->policy_flags & USN_POLICY_DROP_UNICODE) ? " (drop-unicode)" : "",
           (s->policy_flags & USN_POLICY_HIDE_ALL) ? " (hide-all)" : "");
    printf("  table rejects    : %llu\n", (unsigned long long)s->table_rejected);
    printf("  pnp events       : %u\n", (unsigned)s->pnp_events);
    printf("  unload armed     : %s\n", s->unload_armed ? "yes (sc stop allowed)" : "no (locked)");
    if ((usn_u64)s->frn_table_used * 4ULL >= (usn_u64)USN_FRN_SLOTS * 3ULL)
        printf("  WARNING: FRN table at the 75%% load cap; new entries are being rejected\n");
    if ((usn_u64)s->name_table_used * 4ULL >= (usn_u64)USN_NAME_SLOTS * 3ULL)
        printf("  WARNING: name table at the 75%% load cap; new entries are being rejected\n");
    if (s->substr_used >= USN_SUBSTR_SLOTS)
        printf("  WARNING: substring rule table full (%u); new rules are being rejected\n", (unsigned)USN_SUBSTR_SLOTS);
}

static const wchar_t* basename_of(const wchar_t* path) {
    const wchar_t* base = path;
    for (const wchar_t* p = path; *p != L'\0'; ++p) {
        if (*p == L'\\' || *p == L'/') base = p + 1;
    }
    return base;
}

static int parse_hex64(const wchar_t* text, usn_u64* out) {
    if (text == NULL || *text == L'\0') return 0;
    if (text[0] == L'0' && (text[1] == L'x' || text[1] == L'X')) text += 2;
    if (*text == L'\0') return 0;
    usn_u64 v = 0;
    int digits = 0;
    for (; *text != L'\0'; ++text) {
        wchar_t c = *text;
        unsigned d;
        if (c >= L'0' && c <= L'9') d = (unsigned)(c - L'0');
        else if (c >= L'a' && c <= L'f') d = (unsigned)(c - L'a') + 10u;
        else if (c >= L'A' && c <= L'F') d = (unsigned)(c - L'A') + 10u;
        else return 0;
        if (++digits > 16) return 0;
        v = (v << 4) | (usn_u64)d;
    }
    *out = v;
    return 1;
}

typedef struct u64_vec {
    usn_u64* items;
    size_t count;
    size_t cap;
} u64_vec;

static int vec_push(u64_vec* v, usn_u64 x) {
    if (v->count == v->cap) {
        size_t nc = v->cap ? v->cap * 2u : 256u;
        if (nc > 0x7FFFFFFFu) return 0;
        usn_u64* p = (usn_u64*)realloc(v->items, nc * sizeof(usn_u64));
        if (p == NULL) return 0;
        v->items = p;
        v->cap = nc;
    }
    v->items[v->count++] = x;
    return 1;
}

static int path_frn(const wchar_t* path, int is_dir, usn_u64* out) {
    HANDLE h = CreateFileW(path, FILE_READ_ATTRIBUTES,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, is_dir ? FILE_FLAG_BACKUP_SEMANTICS : 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    BY_HANDLE_FILE_INFORMATION fi;
    ZeroMemory(&fi, sizeof(fi));
    BOOL ok = GetFileInformationByHandle(h, &fi);
    CloseHandle(h);
    if (!ok) return 0;
    *out = ((usn_u64)fi.nFileIndexHigh << 32) | (usn_u64)fi.nFileIndexLow;
    return 1;
}

#define USN_TREE_MAX_DEPTH 32u
#define USN_TREE_MAX_ITEMS 200000u

typedef struct tree_stats {
    ULONG dirs;
    ULONG files;
    ULONG errors;
    int oom;
} tree_stats;

static void collect_tree(const wchar_t* dir, u64_vec* frns, u64_vec* names, ULONG depth, tree_stats* ts) {
    if (ts->oom) return;
    if (depth > USN_TREE_MAX_DEPTH || frns->count >= USN_TREE_MAX_ITEMS) {
        ts->errors++;
        return;
    }
    wchar_t pattern[1024];
    if (swprintf(pattern, sizeof(pattern) / sizeof(pattern[0]), L"%ls\\*", dir) < 0) {
        ts->errors++;
        return;
    }
    WIN32_FIND_DATAW fd;
    HANDLE find = FindFirstFileW(pattern, &fd);
    if (find == INVALID_HANDLE_VALUE) {
        ts->errors++;
        return;
    }
    for (;;) {
        if (wcscmp(fd.cFileName, L".") != 0 && wcscmp(fd.cFileName, L"..") != 0) {
            wchar_t child[1024];
            if (swprintf(child, sizeof(child) / sizeof(child[0]), L"%ls\\%ls", dir, fd.cFileName) < 0) {
                ts->errors++;
            } else {
                int is_dir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
                int is_reparse = (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
                usn_u64 frn = 0;
                if (path_frn(child, is_dir, &frn)) {
                    if (!vec_push(frns, frn)) ts->oom = 1;
                } else {
                    ts->errors++;
                }
                if (is_dir) {
                    ts->dirs++;
                    if (!is_reparse) collect_tree(child, frns, names, depth + 1u, ts);
                } else {
                    ts->files++;
                    if (!vec_push(names, usn_hash_wide_basename(fd.cFileName))) ts->oom = 1;
                }
            }
        }
        if (!FindNextFileW(find, &fd)) break;
    }
    DWORD last = GetLastError();
    FindClose(find);
    if (last != ERROR_NO_MORE_FILES) ts->errors++;
}

static int submit_vec(HANDLE device, ULONG code, const char* what, const u64_vec* v, usn_stats* stats) {
    if (v->count == 0) return 0;
    if (v->count > 0xFFFFFFFFu) {
        printf("%s: too many values for one command\n", what);
        return 1;
    }
    LONG st = usn_add_values(device, code, v->items, (ULONG)v->count, stats);
    return report_status(what, st);
}

static int register_single_path(HANDLE device, const wchar_t* path, const char* attr_note, usn_stats* stats) {
    DWORD attr = GetFileAttributesW(path);
    if (attr == INVALID_FILE_ATTRIBUTES) {
        printf("cannot stat "); print_utf8(path);
        printf(": win32 error %lu%s\n", (unsigned long)GetLastError(), attr_note);
        return 1;
    }
    int is_dir = (attr & FILE_ATTRIBUTE_DIRECTORY) != 0;
    usn_u64 frn = 0;
    if (!path_frn(path, is_dir, &frn)) {
        printf("cannot query file id for "); print_utf8(path);
        printf(": win32 error %lu\n", (unsigned long)GetLastError());
        return 1;
    }

    LONG st = usn_add_values(device, USN_IOCTL_ADD_FRNS, &frn, 1, stats);
    if (report_status("add-frn", st)) return 1;

    if (is_dir) {
        printf("directory  frn=0x%016llX  subtree hidden  ", (unsigned long long)frn);
        print_utf8(path);
        printf("\n");
    } else {
        usn_u64 name_hash = usn_hash_wide_basename(path);
        st = usn_add_values(device, USN_IOCTL_ADD_NAMES, &name_hash, 1, stats);
        if (report_status("add-name", st)) return 1;
        printf("file       frn=0x%016llX  name=0x%016llX  ", (unsigned long long)frn,
               (unsigned long long)name_hash);
        print_utf8(path);
        printf("\n");
    }
    return 0;
}

static int register_tree(HANDLE device, const wchar_t* path, usn_stats* stats) {
    u64_vec frns;
    u64_vec names;
    ZeroMemory(&frns, sizeof(frns));
    ZeroMemory(&names, sizeof(names));
    usn_u64 root_frn = 0;
    if (!path_frn(path, 1, &root_frn) || !vec_push(&frns, root_frn)) {
        printf("cannot read root directory "); print_utf8(path);
        printf(": win32 error %lu\n", (unsigned long)GetLastError());
        free(frns.items);
        free(names.items);
        return 1;
    }
    tree_stats ts;
    ZeroMemory(&ts, sizeof(ts));
    collect_tree(path, &frns, &names, 1u, &ts);
    int bad = 0;
    if (ts.oom) { printf("out of memory while walking "); print_utf8(path); printf("\n"); bad = 1; }
    if (frns.count >= USN_TREE_MAX_ITEMS) { printf("tree walk hit the %u entry cap at ", USN_TREE_MAX_ITEMS); print_utf8(path); printf("\n"); bad = 1; }
    if (!bad) {
        bad |= submit_vec(device, USN_IOCTL_ADD_FRNS, "add-frn", &frns, stats);
        bad |= submit_vec(device, USN_IOCTL_ADD_NAMES, "add-name", &names, stats);
    }
    printf("tree       frns=%llu (dirs=%lu files=%lu) names=%llu errors=%lu  ",
           (unsigned long long)frns.count, (unsigned long)ts.dirs, (unsigned long)ts.files,
           (unsigned long long)names.count, (unsigned long)ts.errors);
    print_utf8(path);
    printf("\n");
    if (ts.errors != 0) printf("note: %lu entries could not be read and were skipped\n", (unsigned long)ts.errors);
    free(frns.items);
    free(names.items);
    return bad;
}

static int cmd_add_path(HANDLE device, int argc, wchar_t** argv) {
    usn_stats stats;
    ZeroMemory(&stats, sizeof(stats));
    int failures = 0;
    int recursive = 0;
    int start = 2;
    if (argc >= 3 && wcscmp(argv[2], L"-r") == 0) {
        recursive = 1;
        start = 3;
    }
    if (start >= argc) {
        print_usage();
        return 1;
    }

    for (int i = start; i < argc; ++i) {
        const wchar_t* path = argv[i];
        DWORD attr = GetFileAttributesW(path);
        int is_dir = attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0;
        if (!recursive || !is_dir) {
            failures += register_single_path(device, path, recursive ? "" : " (for files not created yet use add-name)", &stats);
            continue;
        }
        failures += register_tree(device, path, &stats);
    }

    printf("driver state:\n");
    print_stats(&stats);
    return failures == 0 ? 0 : 1;
}

// Resolve a DOS path (C:\dir, \\?\C:\dir) to its NT device path (\Device\HarddiskVolumeN\dir\),
// which is the form BAM uses for its UserSettings value names.
static int dos_to_device_path(const wchar_t* input, wchar_t* out, size_t out_cap) {
    wchar_t full[1024];
    DWORD n = GetFullPathNameW(input, (DWORD)(sizeof(full) / sizeof(full[0])), full, NULL);
    if (n == 0 || n >= sizeof(full) / sizeof(full[0])) return 0;
    const wchar_t* p = full;
    if (wcsncmp(p, L"\\\\?\\", 4) == 0) p += 4;
    if (((p[0] >= L'A' && p[0] <= L'Z') || (p[0] >= L'a' && p[0] <= L'z')) && p[1] == L':' && (p[2] == L'\\' || p[2] == L'\0')) {
        wchar_t drive[3] = { p[0], L':', L'\0' };
        wchar_t target[1024];
        DWORD t = QueryDosDeviceW(drive, target, (DWORD)(sizeof(target) / sizeof(target[0])));
        if (t == 0) return 0;
        size_t tl = wcslen(target);
        const wchar_t* rest = p + 2; // starts with '\'
        if (tl + wcslen(rest) + 2 >= out_cap) return 0;
        wcscpy(out, target);
        wcscat(out, rest);
        size_t l = wcslen(out);
        if (l == 0 || out[l - 1] != L'\\') {
            if (l + 2 >= out_cap) return 0;
            out[l] = L'\\';
            out[l + 1] = L'\0';
        }
        return 1;
    }
    if (wcsncmp(full, L"\\\\", 2) == 0) {
        if (wcslen(full) + 2 >= out_cap) return 0;
        wcscpy(out, full); // UNC: keep as-is; the driver folds slashes and requires a leading '\'
        size_t l = wcslen(out);
        if (out[l - 1] != L'\\' && l + 2 < out_cap) { out[l] = L'\\'; out[l + 1] = L'\0'; }
        return 1;
    }
    return 0;
}

// add-dir: directory-scoped coverage. Registers a device-path prefix rule (vetoes every BAM value
// under the directory regardless of basename) and registers the whole tree for the USN side.
static int add_dir_one(HANDLE device, const wchar_t* path, usn_stats* stats) {
    DWORD attr = GetFileAttributesW(path);
    if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        printf("not a directory: "); print_utf8(path); printf("\n");
        return 1;
    }
    wchar_t dev[1024];
    if (!dos_to_device_path(path, dev, sizeof(dev) / sizeof(dev[0]))) {
        printf("cannot resolve device path for "); print_utf8(path);
        printf(": win32 error %lu\n", (unsigned long)GetLastError());
        return 1;
    }
    LONG st = usn_add_path_rule(device, dev, stats);
    if (report_status("add-dir", st)) return 1;
    printf("dir-prefix ");
    print_utf8(dev);
    printf("\n");
    return register_tree(device, path, stats);
}

static int cmd_add_dir(HANDLE device, int argc, wchar_t** argv) {
    if (argc < 3) { print_usage(); return 1; }
    usn_stats stats;
    ZeroMemory(&stats, sizeof(stats));
    int failures = 0;
    for (int i = 2; i < argc; ++i) failures += add_dir_one(device, argv[i], &stats);
    printf("driver state:\n");
    print_stats(&stats);
    return failures == 0 ? 0 : 1;
}

static int apply_preset_phantom(HANDLE device, usn_stats* out_stats);

// ---- install / deploy ---------------------------------------------------------------------
// The installer writes the service key directly and calls NtLoadDriver instead of going through
// SCM CreateService/StartService, so the Service Control Manager never records an install (7045)
// or state-change (7036) event for this driver. The driver deletes the service key itself at
// FINALIZE (USN_HIDE_SERVICE_KEY).
typedef LONG (NTAPI *nt_load_driver_fn)(const USN_CLIENT_UNICODE_STRING* service_name);

static int get_module_dir(wchar_t* out, size_t cap) {
    wchar_t self[1024];
    DWORD n = GetModuleFileNameW(NULL, self, (DWORD)(sizeof(self) / sizeof(self[0])));
    if (n == 0 || n >= sizeof(self) / sizeof(self[0])) return 0;
    size_t cut = 0;
    for (size_t i = 0; i < n; ++i) {
        if (self[i] == L'\\' || self[i] == L'/') cut = i + 1;
    }
    if (cut == 0 || cut + 1 >= cap) return 0;
    for (size_t i = 0; i < cut; ++i) out[i] = self[i];
    out[cut] = L'\0';
    return 1;
}

// Stage usnshield.sys as a random-named copy under %ProgramData%\Microsoft\Windows\Caches so the
// loaded image path carries no "usnshield" fingerprint. On success the original build copy is
// deleted by the caller; the staged copy serves the loaded driver.
static int stage_driver_copy(const wchar_t* src, wchar_t* dst_out, size_t cap) {
    wchar_t pd[MAX_PATH];
    DWORD n = GetEnvironmentVariableW(L"ProgramData", pd, (DWORD)(sizeof(pd) / sizeof(pd[0])));
    if (n == 0 || n >= sizeof(pd) / sizeof(pd[0])) wcscpy(pd, L"C:\\ProgramData");
    wchar_t d1[1024], d2[1024], dir[1024];
    if (swprintf(d1, sizeof(d1) / sizeof(d1[0]), L"%ls\\Microsoft", pd) < 0) return 0;
    CreateDirectoryW(d1, NULL);
    if (swprintf(d2, sizeof(d2) / sizeof(d2[0]), L"%ls\\Windows", d1) < 0) return 0;
    CreateDirectoryW(d2, NULL);
    if (swprintf(dir, sizeof(dir) / sizeof(dir[0]), L"%ls\\Caches", d2) < 0) return 0;
    CreateDirectoryW(dir, NULL);
    LARGE_INTEGER qpc;
    QueryPerformanceCounter(&qpc);
    ULONGLONG mix = (ULONGLONG)qpc.QuadPart ^ ((ULONGLONG)GetCurrentProcessId() << 32) ^ GetTickCount64();
    mix ^= mix >> 29;
    mix *= 0xBF58476D1CE4E5B9ULL;
    mix ^= mix >> 32;
    wchar_t staged[1024];
    if (swprintf(staged, sizeof(staged) / sizeof(staged[0]), L"%ls\\%08X%08X.sys",
                 dir, (unsigned)(mix & 0xFFFFFFFFu), (unsigned)(mix >> 32)) < 0)
        return 0;
    if (!CopyFileW(src, staged, TRUE)) return 0;
    if (wcslen(staged) + 1 > cap) {
        DeleteFileW(staged);
        return 0;
    }
    wcscpy(dst_out, staged);
    return 1;
}

static int staged_cache_dir(wchar_t* out, size_t cap) {
    wchar_t pd[MAX_PATH];
    DWORD n = GetEnvironmentVariableW(L"ProgramData", pd, (DWORD)(sizeof(pd) / sizeof(pd[0])));
    if (n == 0 || n >= sizeof(pd) / sizeof(pd[0])) wcscpy(pd, L"C:\\ProgramData");
    return swprintf(out, cap, L"%ls\\Microsoft\\Windows\\Caches", pd) > 0;
}

// Delete stale <16hex>.sys staged driver copies once their image is no longer loaded. A loaded
// image pins its file (even POSIX delete fails with STATUS_CANNOT_DELETE), so pinned files are
// left for the next run after unload/reboot. Returns the number of still-pinned files.
static int sweep_staged_driver(int dry_run, int verbose) {
    wchar_t dir[1024];
    if (!staged_cache_dir(dir, sizeof(dir) / sizeof(dir[0]))) return 0;
    int m = 0, d = 0, pinned = 0;
    usn_clean_staged_dir(dir, dry_run, verbose, &m, &d, &pinned);
    if (verbose && m > 0) {
        printf("staged driver: found %d, %s %d, pinned %d%s\n", m, dry_run ? "would-remove" : "removed", d, pinned,
               (pinned && !dry_run) ? " (pinned by a loaded image; swept on the next run after unload/reboot)" : "");
    }
    return pinned;
}

// Built-in extra names on top of the preset: loader/cycle artifacts that the Phantom preset does
// not name verbatim.
static void clean_add_builtin_names(usn_hive_policy* p) {
    static const wchar_t* const extra[] = { L"MoonV2Loader.exe", L"MoonV2Loader", L"MoonV2.dll", L"usn_cycle.exe" };
    for (size_t i = 0; i < sizeof(extra) / sizeof(extra[0]); ++i)
        usn_hive_policy_add_name(p, extra[i], (usn_u32)wcslen(extra[i]));
}

static int clean_run(const usn_hive_policy* p, unsigned targets, int apply, int backup, int verbose,
                     int all_prefetch, const wchar_t* const* purge_dirs, int npurge) {
    const int dry = !apply;
    int errors = 0;
    wchar_t windir[MAX_PATH];
    UINT wn = GetWindowsDirectoryW(windir, (UINT)(sizeof(windir) / sizeof(windir[0])));
    if (wn == 0 || wn >= sizeof(windir) / sizeof(windir[0])) wcscpy(windir, L"C:\\Windows");

    if (targets & (1u << CT_PREFETCH)) {
        wchar_t dir[1024];
        if (swprintf(dir, sizeof(dir) / sizeof(dir[0]), L"%ls\\Prefetch", windir) > 0) {
            int m = 0, d = 0, e = 0;
            int ok = usn_clean_dir(dir, L"*.pf", p, all_prefetch ? 3 : 1, dry, &m, &d, &e);
            printf("prefetch  : matched %d, %s %d%s\n", m, dry ? "would-remove" : "removed", d,
                   ok ? "" : " (Prefetch unreadable; elevated admin required)");
            if (apply) errors += e;
        }
    }
    if (targets & (1u << CT_AMCACHE)) {
        wchar_t hive[1024];
        if (swprintf(hive, sizeof(hive) / sizeof(hive[0]), L"%ls\\AppCompat\\Programs\\Amcache.hve", windir) > 0) {
            DWORD av = GetFileAttributesW(hive);
            if (av == INVALID_FILE_ATTRIBUTES && GetLastError() != ERROR_FILE_NOT_FOUND &&
                GetLastError() != ERROR_PATH_NOT_FOUND) {
                printf("amcache   : unreadable (win32 %lu; elevated admin required)\n", (unsigned long)GetLastError());
            } else if (av == INVALID_FILE_ATTRIBUTES) {
                printf("amcache   : not present\n");
            } else {
                usn_hive_scrub_result res;
                ZeroMemory(&res, sizeof(res));
                int rc = usn_hive_amcache_clean_file(hive, p, 0, dry, backup, verbose, &res);
                printf("amcache   : matched %d, removed %d, kept %d, zeroed %d%s%s\n",
                       res.matched, res.removed, res.kept, res.free_zeroed, dry ? " (dry-run)" : "",
                       rc == 0 ? "" : " (error: hive locked/unreadable; run offline)");
                if (rc != 0 && apply) errors++;
            }
        }
    }
    if (targets & (1u << CT_APPCOMPAT)) {
        HKEY h = NULL;
        const wchar_t* key = L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCompatCache";
        LONG r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, key, 0, KEY_QUERY_VALUE | (apply ? KEY_SET_VALUE : 0), &h);
        if (r != ERROR_SUCCESS) {
            printf("appcompat : key not accessible (win32 %ld%s)\n", r, apply ? "" : "; elevated admin may be required");
            if (apply) errors++;
        } else {
            DWORD dlen = 0, type = 0;
            r = RegQueryValueExW(h, L"AppCompatCache", NULL, &type, NULL, &dlen);
            if (r == ERROR_FILE_NOT_FOUND || r == ERROR_PATH_NOT_FOUND) {
                printf("appcompat : AppCompatCache value absent\n");
            } else if (r != ERROR_SUCCESS) {
                printf("appcompat : value query failed (win32 %ld)\n", r);
                if (apply) errors++;
            } else if (!apply) {
                printf("appcompat : AppCompatCache present (%lu bytes, type %lu); --apply deletes it (regenerated next boot)\n",
                       (unsigned long)dlen, (unsigned long)type);
            } else {
                LONG dr = RegDeleteValueW(h, L"AppCompatCache");
                if (dr == ERROR_SUCCESS) {
                    printf("appcompat : AppCompatCache deleted (%lu bytes; regenerated next boot)\n", (unsigned long)dlen);
                } else {
                    printf("appcompat : delete failed (win32 %ld; elevated admin required)\n", dr);
                    errors++;
                }
            }
            RegCloseKey(h);
        }
    }
    if (targets & (1u << CT_SRUM)) {
        wchar_t dir[1024];
        if (swprintf(dir, sizeof(dir) / sizeof(dir[0]), L"%ls\\System32\\sru", windir) > 0) {
            int m = 0, d = 0, e = 0;
            int listed = usn_clean_srum_dir(dir, dry, &m, &d, &e);
            printf("srum      : matched %d, %s %d%s\n", m, dry ? "would-remove" : "removed", d,
                   listed ? "" : " (sru unreadable; elevated admin required)");
            if (apply) errors += e;
        }
    }
    if (targets & (1u << CT_USERASSIST)) {
        int m = 0, d = 0, e = 0;
        int r = usn_clean_reg_walk(HKEY_CURRENT_USER,
                                   L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist", p,
                                   USN_CLEAN_MODE_ROT13, 2, dry, verbose, &m, &d, &e);
        printf("userassist: matched %d, %s %d%s\n", m, dry ? "would-remove" : "removed", d,
               r < 0 ? " (key not accessible)" : (r == 0 ? " (key absent)" : ""));
        if (apply) errors += e;
    }
    if (targets & (1u << CT_MUICACHE)) {
        int m = 0, d = 0, e = 0;
        int r = usn_clean_reg_walk(HKEY_CURRENT_USER,
                                   L"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache", p,
                                   USN_CLEAN_MODE_MUI, 0, dry, verbose, &m, &d, &e);
        printf("muicache  : matched %d, %s %d%s\n", m, dry ? "would-remove" : "removed", d,
               r < 0 ? " (key not accessible)" : (r == 0 ? " (key absent)" : ""));
        if (apply) errors += e;
    }
    if (targets & (1u << CT_RECENTS)) {
        int m = 0, d = 0, e = 0;
        int r = usn_clean_reg_walk(HKEY_CURRENT_USER,
                                   L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs", p,
                                   USN_CLEAN_MODE_DATA, 1, dry, verbose, &m, &d, &e);
        printf("recents   : matched %d, %s %d%s\n", m, dry ? "would-remove" : "removed", d,
               r < 0 ? " (key not accessible)" : (r == 0 ? " (key absent)" : ""));
        if (apply) errors += e;
    }
    if (targets & (1u << CT_JUMPLISTS)) {
        wchar_t appdata[MAX_PATH];
        DWORD an = GetEnvironmentVariableW(L"APPDATA", appdata, (DWORD)(sizeof(appdata) / sizeof(appdata[0])));
        if (an == 0 || an >= sizeof(appdata) / sizeof(appdata[0])) {
            printf("jumplists : APPDATA not set\n");
        } else {
            wchar_t dir[1024];
            int m = 0, d = 0, e = 0, listed = 0;
            if (swprintf(dir, sizeof(dir) / sizeof(dir[0]), L"%ls\\Microsoft\\Windows\\Recent\\AutomaticDestinations", appdata) > 0)
                listed |= usn_clean_dir_scan(dir, L"*.automaticDestinations-ms", p, dry, verbose, &m, &d, &e);
            int m2 = 0, d2 = 0, e2 = 0;
            if (swprintf(dir, sizeof(dir) / sizeof(dir[0]), L"%ls\\Microsoft\\Windows\\Recent\\CustomDestinations", appdata) > 0)
                listed |= usn_clean_dir_scan(dir, L"*.customDestinations-ms", p, dry, verbose, &m2, &d2, &e2);
            int m3 = 0, d3 = 0, e3 = 0;
            if (swprintf(dir, sizeof(dir) / sizeof(dir[0]), L"%ls\\Microsoft\\Windows\\Recent", appdata) > 0)
                listed |= usn_clean_dir_scan(dir, L"*.lnk", p, dry, verbose, &m3, &d3, &e3);
            printf("jumplists : matched %d, %s %d%s\n", m + m2 + m3, dry ? "would-remove" : "removed", d + d2 + d3,
                   listed ? "" : " (Recent directories unreadable)");
            if (apply) errors += e + e2 + e3;
        }
    }
    if (targets & (1u << CT_STAGED)) {
        wchar_t dir[1024];
        if (staged_cache_dir(dir, sizeof(dir) / sizeof(dir[0]))) {
            int m = 0, d = 0, pinned = 0;
            usn_clean_staged_dir(dir, dry, verbose, &m, &d, &pinned);
            printf("staged    : found %d, %s %d%s\n", m, dry ? "would-remove" : "removed", d,
                   (pinned && !dry) ? " (pinned by loaded image; swept after unload/reboot)" : "");
        }
    }
    for (int i = 0; i < npurge; ++i) {
        int m = 0, d = 0, e = 0;
        int ok = usn_clean_dir(purge_dirs[i], L"*", p, USN_CLEAN_MODE_NAME, dry, &m, &d, &e);
        printf("purge-dir : matched %d, %s %d in ", m, dry ? "would-remove" : "removed", d);
        print_utf8(purge_dirs[i]);
        printf("%s\n", ok ? "" : " (directory unreadable)");
        if (apply) errors += e;
    }
    return errors;
}

static int ctl_install_driver(void) {
    wchar_t dir[1024];
    if (!get_module_dir(dir, sizeof(dir) / sizeof(dir[0]))) {
        printf("install: cannot locate the current module directory\n");
        return 1;
    }
    wchar_t sys_path[1200];
    if (swprintf(sys_path, sizeof(sys_path) / sizeof(sys_path[0]), L"%lsusnshield.sys", dir) < 0) {
        printf("install: driver path too long\n");
        return 1;
    }
    if (GetFileAttributesW(sys_path) == INVALID_FILE_ATTRIBUTES) {
        printf("install: driver not found next to usnshield_ctl.exe: ");
        print_utf8(sys_path);
        printf("\n");
        return 1;
    }
    // Remove stale staged copies left by a previous session whose driver is no longer loaded.
    sweep_staged_driver(0, 1);

    // SeLoadDriverPrivilege is present in an elevated admin token; enable it explicitly.
    HANDLE tok = NULL;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) {
        LUID luid;
        if (LookupPrivilegeValueW(NULL, SE_LOAD_DRIVER_NAME, &luid)) {
            TOKEN_PRIVILEGES tp;
            tp.PrivilegeCount = 1;
            tp.Privileges[0].Luid = luid;
            tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), NULL, NULL);
        }
        CloseHandle(tok);
    }

    wchar_t staged[1024];
    if (!stage_driver_copy(sys_path, staged, sizeof(staged) / sizeof(staged[0]))) {
        printf("install: cannot stage the driver copy (win32 %lu)\n", (unsigned long)GetLastError());
        return 1;
    }

    LARGE_INTEGER qpc;
    QueryPerformanceCounter(&qpc);
    DWORD rnd = (DWORD)((qpc.QuadPart ^ ((DWORD)GetCurrentProcessId() << 16) ^ GetTickCount64()) & 0xFFFFFFFFu);
    wchar_t svc[32];
    swprintf(svc, sizeof(svc) / sizeof(svc[0]), L"UsnSh%08lX", (unsigned long)rnd);
    wchar_t keypath[320];
    swprintf(keypath, sizeof(keypath) / sizeof(keypath[0]), L"SYSTEM\\CurrentControlSet\\Services\\%ls", svc);

    HKEY hk = NULL;
    LONG r = RegCreateKeyExW(HKEY_LOCAL_MACHINE, keypath, 0, NULL, REG_OPTION_NON_VOLATILE,
                             KEY_SET_VALUE | KEY_QUERY_VALUE, NULL, &hk, NULL);
    if (r != ERROR_SUCCESS) {
        printf("install: cannot create the service key (win32 %ld; elevated?) (%ls)\n", r, svc);
        DeleteFileW(staged);
        return 1;
    }
    wchar_t image[1300];
    swprintf(image, sizeof(image) / sizeof(image[0]), L"\\??\\%ls", staged);
    DWORD type = 1, start = 3, errctl = 1;
    RegSetValueExW(hk, L"ImagePath", 0, REG_EXPAND_SZ, (const BYTE*)image,
                   (DWORD)((wcslen(image) + 1) * sizeof(wchar_t)));
    RegSetValueExW(hk, L"Type", 0, REG_DWORD, (const BYTE*)&type, sizeof(type));
    RegSetValueExW(hk, L"Start", 0, REG_DWORD, (const BYTE*)&start, sizeof(start));
    RegSetValueExW(hk, L"ErrorControl", 0, REG_DWORD, (const BYTE*)&errctl, sizeof(errctl));
    RegCloseKey(hk);

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    nt_load_driver_fn load = ntdll ? (nt_load_driver_fn)(void*)GetProcAddress(ntdll, "NtLoadDriver") : NULL;
    if (load == NULL) {
        printf("install: NtLoadDriver not resolvable\n");
        RegDeleteTreeW(HKEY_LOCAL_MACHINE, keypath);
        DeleteFileW(staged);
        return 1;
    }
    wchar_t ntpath[360];
    swprintf(ntpath, sizeof(ntpath) / sizeof(ntpath[0]),
             L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\%ls", svc);
    USN_CLIENT_UNICODE_STRING sname;
    sname.Buffer = ntpath;
    sname.Length = (USHORT)(wcslen(ntpath) * sizeof(wchar_t));
    sname.MaximumLength = (USHORT)(sname.Length + sizeof(wchar_t));
    LONG st = load(&sname);
    if (st < 0) {
        printf("install: NtLoadDriver failed: NTSTATUS 0x%08lX (already loaded, driver signature enforcement, or not elevated)\n",
               (unsigned long)st);
        RegDeleteTreeW(HKEY_LOCAL_MACHINE, keypath);
        DeleteFileW(staged);
        return 1;
    }
    // The driver deletes its own service key in DriverEntry; remove the original build copy now
    // that the loaded image comes from the staged file.
    BOOL removed_original = DeleteFileW(sys_path);
    for (int tries = 0; tries < 40; ++tries) {
        HANDLE d = usn_open_ctl(0);
        if (d != INVALID_HANDLE_VALUE) {
            NtClose(d);
            // A loaded image pins its backing file (STATUS_CANNOT_DELETE even with POSIX delete),
            // so this normally fails while the driver is loaded; the next controller run sweeps it.
            BOOL staged_removed = DeleteFileW(staged);
            printf("install: driver loaded (service key %ls removed at DriverEntry; staged image: ", svc);
            print_utf8(staged);
            printf(": %s; original build copy %s)\n",
                   staged_removed ? "deleted" : "pinned while loaded, swept on the next run after unload/reboot",
                   removed_original ? "deleted" : "delete failed (in use?)");
            return 0;
        }
        Sleep(50);
    }
    printf("install: driver loaded as %ls but the control device did not appear (staged: ", svc);
    print_utf8(staged);
    printf(")\n");
    return 1;
}

// Reads live bam\State\UserSettings through the driver (USN_IOCTL_SCAN_BAM) and reports values
// matching the registered policy. Read-only: pre-existing entries are reported, never deleted.
static int report_bam_residue(HANDLE device, int verbose) {
    usn_residue_report rep;
    LONG st = usn_scan_bam(device, &rep);
    if (st < 0) {
        if (report_status("scan-bam", st)) return 1;
        return 0;
    }
    if (rep.matched_values == 0) {
        printf("bam residue      : %u total values, 0 match the policy\n", (unsigned)rep.total_values);
        return 0;
    }
    printf("bam residue      : %u total values, %u MATCH the policy (pre-existing entries; not deleted by design)\n",
           (unsigned)rep.total_values, (unsigned)rep.matched_values);
    if (verbose) {
        for (usn_u32 i = 0; i < rep.returned; ++i)
            printf("  match: %ls\n", (const wchar_t*)rep.paths[i]);
        if (rep.matched_values > rep.returned)
            printf("  ... %u more\n", (unsigned)(rep.matched_values - rep.returned));
    }
    return 0;
}

static int cmd_install(void) {
    int rc = ctl_install_driver();
    if (rc != 0) return rc;
    HANDLE device = usn_open_ctl(1);
    if (device == INVALID_HANDLE_VALUE) return 1;
    usn_stats stats;
    ZeroMemory(&stats, sizeof(stats));
    LONG st = usn_get_stats(device, &stats);
    rc = report_status("status", st);
    if (rc == 0) print_stats(&stats);
    NtClose(device);
    return rc;
}

// Append one argument to a CreateProcessW command line, quoting when it contains whitespace or
// quotes (internal quotes are backslash-escaped).
static int cmdline_append(wchar_t* cmd, size_t cap, size_t* len, const wchar_t* arg) {
    size_t al = wcslen(arg);
    int need = (al == 0);
    for (size_t i = 0; i < al; ++i) {
        if (arg[i] == L' ' || arg[i] == L'\t' || arg[i] == L'"') need = 1;
    }
    size_t extra = 1 + (need ? 2 : 0) + al;
    if (need) {
        for (size_t i = 0; i < al; ++i) if (arg[i] == L'"') extra++;
    }
    if (*len + extra + 1 >= cap) return 0;
    cmd[(*len)++] = L' ';
    if (need) cmd[(*len)++] = L'"';
    for (size_t i = 0; i < al; ++i) {
        if (need && arg[i] == L'"') cmd[(*len)++] = L'\\';
        cmd[(*len)++] = arg[i];
    }
    if (need) cmd[(*len)++] = L'"';
    cmd[*len] = L'\0';
    return 1;
}

static int run_shadow_delete(void) {
    wchar_t sysdir[MAX_PATH];
    UINT n = GetSystemDirectoryW(sysdir, (UINT)(sizeof(sysdir) / sizeof(sysdir[0])));
    if (n == 0 || n >= sizeof(sysdir) / sizeof(sysdir[0])) {
        printf("deploy: cannot resolve the system directory for vssadmin\n");
        return 1;
    }
    wchar_t tool[1200];
    if (swprintf(tool, sizeof(tool) / sizeof(tool[0]), L"%ls\\vssadmin.exe", sysdir) < 0) return 1;
    wchar_t cmd[] = L"\"vssadmin.exe\" delete shadows /all /quiet";
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si));
    ZeroMemory(&pi, sizeof(pi));
    si.cb = sizeof(si);
    if (!CreateProcessW(tool, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        printf("deploy: vssadmin launch failed (win32 %lu); VSS snapshots untouched\n",
               (unsigned long)GetLastError());
        return 1;
    }
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    printf("deploy: vssadmin delete shadows /all /quiet exit=%lu (%s)\n", (unsigned long)code,
           code == 0 ? "old snapshots deleted" : "no shadows or access denied");
    return code == 0 ? 0 : 1;
}

// deploy: one command from cold boot to protected launch. Installs the driver if it is not
// loaded, registers the target's directory + --dir directories (+ %TEMP% with --temp) as BAM
// path-prefix rules and USN trees, registers the target's basename, applies preset phantom unless
// --no-preset, reports pre-existing BAM residue matching the policy, finalizes the policy, reads
// the launch counters, CLOSES the control handle so the child never runs under it, optionally
// deletes old VSS snapshots (--shadows), then launches the target and waits for it. The lineage
// guard covers any executable the target spawns or copies anywhere afterwards.
static int cmd_deploy(int argc, wchar_t** argv) {
    const wchar_t* dirs[32];
    int ndirs = 0, opt_temp = 0, no_preset = 0, no_wait = 0, opt_shadows = 0, opt_clean = 0;
    int i = 2;
    for (; i < argc; ++i) {
        const wchar_t* a = argv[i];
        if (wcscmp(a, L"--dir") == 0 && i + 1 < argc) {
            if (ndirs < (int)(sizeof(dirs) / sizeof(dirs[0]))) dirs[ndirs++] = argv[++i];
            else i++;
            continue;
        }
        if (wcscmp(a, L"--temp") == 0) { opt_temp = 1; continue; }
        if (wcscmp(a, L"--shadows") == 0) { opt_shadows = 1; continue; }
        if (wcscmp(a, L"--clean") == 0) { opt_clean = 1; continue; }
        if (wcscmp(a, L"--no-preset") == 0) { no_preset = 1; continue; }
        if (wcscmp(a, L"--no-wait") == 0) { no_wait = 1; continue; }
        if (wcscmp(a, L"--") == 0) { ++i; break; }
        if (a[0] == L'-' && a[1] == L'-') {
            printf("deploy: unknown option "); print_utf8(a); printf("\n");
            return 1;
        }
        break;
    }
    if (i >= argc) {
        printf("usage: usnshield_ctl deploy [--dir <dir>]... [--temp] [--shadows] [--clean] [--no-preset] [--no-wait] [--] <exe> [args...]\n");
        return 1;
    }
    const int exe_arg = i;
    wchar_t exe_full[1024];
    DWORD fl = GetFullPathNameW(argv[exe_arg], (DWORD)(sizeof(exe_full) / sizeof(exe_full[0])), exe_full, NULL);
    if (fl == 0 || fl >= sizeof(exe_full) / sizeof(exe_full[0])) {
        printf("deploy: cannot resolve "); print_utf8(argv[exe_arg]); printf("\n");
        return 1;
    }
    if (GetFileAttributesW(exe_full) == INVALID_FILE_ATTRIBUTES) {
        printf("deploy: not found: "); print_utf8(exe_full); printf("\n");
        return 1;
    }

    sweep_staged_driver(0, 0);
    HANDLE device = usn_open_ctl(0);
    if (device == INVALID_HANDLE_VALUE) {
        printf("deploy: driver not loaded, installing...\n");
        if (ctl_install_driver() != 0) return 1;
        device = usn_open_ctl(1);
        if (device == INVALID_HANDLE_VALUE) return 1;
    }

    usn_stats stats;
    ZeroMemory(&stats, sizeof(stats));
    int failures = 0;
    LONG st = 0;

    // Target directory + explicit directories + optional %TEMP%.
    wchar_t exe_dir[1024];
    size_t cut = 0;
    for (size_t k = 0; exe_full[k] != L'\0'; ++k) {
        if (exe_full[k] == L'\\' || exe_full[k] == L'/') cut = k + 1;
    }
    if (cut == 0 || cut + 1 >= sizeof(exe_dir) / sizeof(exe_dir[0])) {
        printf("deploy: invalid target directory\n");
        NtClose(device);
        return 1;
    }
    for (size_t k = 0; k < cut; ++k) exe_dir[k] = exe_full[k];
    exe_dir[cut] = L'\0';
    failures += add_dir_one(device, exe_dir, &stats);
    for (int d = 0; d < ndirs; ++d) failures += add_dir_one(device, dirs[d], &stats);
    if (opt_temp) {
        wchar_t tmp[MAX_PATH + 2];
        DWORD tn = GetTempPathW((DWORD)(sizeof(tmp) / sizeof(tmp[0])), tmp);
        if (tn > 0 && tn < sizeof(tmp) / sizeof(tmp[0])) failures += add_dir_one(device, tmp, &stats);
        else printf("deploy: cannot resolve %%TEMP%%\n");
    }

    // Target basename hash (covers the case where the prefix table is full).
    const wchar_t* base = argv[exe_arg];
    for (const wchar_t* p = base; *p; ++p) {
        if (*p == L'\\' || *p == L'/') base = p + 1;
    }
    if (*base != L'\0') {
        usn_u64 hash = usn_hash_wide_basename(base);
        LONG nst = usn_add_values(device, USN_IOCTL_ADD_NAMES, &hash, 1, &stats);
        if (report_status("deploy target name", nst)) failures++;
    }

    if (!no_preset) {
        st = apply_preset_phantom(device, &stats);
        failures += st;
    }
    if (failures != 0) {
        printf("deploy: %d registration failure(s); aborting before finalize\n", failures);
        NtClose(device);
        return 1;
    }

    // Pre-existing BAM residue is reported, never deleted (live BAM values stay untouched by design).
    printf("deploy: scanning live BAM UserSettings against the registered policy...\n");
    report_bam_residue(device, 1);

    st = usn_finalize(device, &stats);
    if (report_status("deploy finalize", st)) { NtClose(device); return 1; }
    printf("deploy: policy sealed; pre-launch counters:\n");
    print_stats(&stats);
    // Release the control handle before the child runs: no deploy-held handle outlives this point.
    NtClose(device);
    device = INVALID_HANDLE_VALUE;

    if (opt_shadows) {
        printf("deploy: deleting old VSS snapshots...\n");
        run_shadow_delete();
    }

    printf("deploy: launching ");
    print_utf8(exe_full);
    printf("\n");
    fflush(stdout);

    wchar_t* cmdline = (wchar_t*)calloc(32768, sizeof(wchar_t));
    if (cmdline == NULL) return 1;
    size_t clen = 0;
    // exe_full is always quoted; arguments are appended with quoting only when needed.
    if (2 + wcslen(exe_full) >= 32768) { free(cmdline); return 1; }
    cmdline[clen++] = L'"';
    for (size_t k = 0; exe_full[k]; ++k) cmdline[clen++] = exe_full[k];
    cmdline[clen++] = L'"';
    cmdline[clen] = L'\0';
    int ok = 1;
    for (int k = exe_arg + 1; k < argc; ++k) {
        if (!cmdline_append(cmdline, 32768, &clen, argv[k])) { ok = 0; break; }
    }
    if (!ok) {
        printf("deploy: command line too long\n");
        free(cmdline);
        return 1;
    }

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si));
    ZeroMemory(&pi, sizeof(pi));
    si.cb = sizeof(si);
    if (!CreateProcessW(exe_full, cmdline, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
        printf("deploy: CreateProcess failed: win32 error %lu\n", (unsigned long)GetLastError());
        free(cmdline);
        return 1;
    }
    free(cmdline);
    if (no_wait) {
        printf("deploy: launched pid=%lu (not waiting)\n", (unsigned long)pi.dwProcessId);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return 0;
    }
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 0;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    // The control device name is unlinked at finalize, so a fresh open is no longer possible; the
    // sealed state cannot be re-read from this process. Live counters are read via `monitor` on
    // a handle opened before finalize.
    printf("deploy: target exited with code %lu (final counters require a pre-finalize handle; use monitor)\n",
           (unsigned long)code);
    if (opt_clean) {
        usn_hive_policy pol;
        usn_hive_policy_build(&pol, NULL, NULL, 0);
        clean_add_builtin_names(&pol);
        usn_hive_policy_add_name(&pol, base, (usn_u32)wcslen(base));
        const wchar_t* pd[1] = { exe_dir };
        printf("deploy: post-exit clean-artifacts --apply (policy %u names / %u substrs)...\n",
               pol.name_count, pol.substr_count);
        int cerr = clean_run(&pol, CLEAN_ALL_TARGETS, 1, 0, 1, 0, pd, 1);
        printf("deploy: post-exit cleanup %s (errors %d)\n", cerr == 0 ? "clean" : "incomplete", cerr);
    }
    return (int)code;
}

// mode 0: hash each argument as a basename; mode 1: parse each argument as 64-bit hex.
static int cmd_add_values(HANDLE device, ULONG code, int mode, const char* what, int argc, wchar_t** argv) {
    if (argc < 3) { print_usage(); return 1; }
    usn_u64* values = (usn_u64*)calloc((size_t)(argc - 2), sizeof(usn_u64));
    if (values == NULL) { printf("out of memory\n"); return 1; }
    int count = 0;
    int failures = 0;
    for (int i = 2; i < argc; ++i) {
        usn_u64 v = 0;
        if (mode == 0) {
            const wchar_t* base = basename_of(argv[i]);
            if (*base == L'\0') { printf("empty basename: "); print_utf8(argv[i]); printf("\n"); failures++; continue; }
            v = usn_hash_wide_basename(base);
            printf("%s 0x%016llX  ", what, (unsigned long long)v);
            print_utf8(base);
            printf("\n");
        } else {
            if (!parse_hex64(argv[i], &v) || v == 0) {
                printf("invalid 64-bit hex value: "); print_utf8(argv[i]); printf("\n");
                failures++;
                continue;
            }
            printf("%s 0x%016llX\n", what, (unsigned long long)v);
        }
        values[count++] = v;
    }

    usn_stats stats;
    ZeroMemory(&stats, sizeof(stats));
    if (count > 0) {
        LONG st = usn_add_values(device, code, values, (ULONG)count, &stats);
        if (report_status(what, st)) failures++;
    } else {
        LONG st = usn_get_stats(device, &stats);
        if (report_status("status", st)) failures++;
    }
    free(values);
    printf("driver state:\n");
    print_stats(&stats);
    return failures == 0 ? 0 : 1;
}

static int cmd_add_substr(HANDLE device, int argc, wchar_t** argv) {
    if (argc < 3) { print_usage(); return 1; }
    usn_stats stats;
    ZeroMemory(&stats, sizeof(stats));
    int failures = 0;
    for (int i = 2; i < argc; ++i) {
        size_t len = wcslen(argv[i]);
        if (len == 0 || len > (size_t)USN_SUBSTR_MAX) {
            printf("invalid substring length (1..%u): ", (unsigned)USN_SUBSTR_MAX);
            print_utf8(argv[i]);
            printf("\n");
            failures++;
            continue;
        }
        LONG st = usn_add_substr(device, argv[i], &stats);
        if (report_status("add-substr", st)) { failures++; continue; }
        printf("substr     ");
        print_utf8(argv[i]);
        printf("\n");
    }
    printf("driver state:\n");
    print_stats(&stats);
    return failures == 0 ? 0 : 1;
}

static int cmd_policy(HANDLE device, int argc, wchar_t** argv) {
    usn_stats stats;
    ZeroMemory(&stats, sizeof(stats));
    if (argc == 2) {
        LONG st = usn_get_stats(device, &stats);
        if (report_status("policy", st)) return 1;
        printf("policy flags: 0x%08X\n", (unsigned)stats.policy_flags);
        printf("  drop-unicode : %s\n", (stats.policy_flags & USN_POLICY_DROP_UNICODE) ? "on" : "off");
        printf("  hide-all     : %s\n", (stats.policy_flags & USN_POLICY_HIDE_ALL) ? "on" : "off");
        return 0;
    }
    usn_u32 flags = 0;
    if (argc >= 4 && wcscmp(argv[2], L"set") == 0) {
        usn_u64 parsed = 0;
        if (!parse_hex64(argv[3], &parsed) || parsed > 0xFFFFFFFFu) {
            printf("invalid policy flags: "); print_utf8(argv[3]); printf("\n");
            return 1;
        }
        flags = (usn_u32)parsed;
    } else if (argc >= 4 &&
               (wcscmp(argv[2], L"drop-unicode") == 0 || wcscmp(argv[2], L"hide-all") == 0)) {
        int hide = (wcscmp(argv[2], L"hide-all") == 0);
        usn_u32 bit = hide ? USN_POLICY_HIDE_ALL : USN_POLICY_DROP_UNICODE;
        LONG gs = usn_get_stats(device, &stats);
        if (report_status("policy", gs)) return 1;
        flags = stats.policy_flags & ~bit;
        if (wcscmp(argv[3], L"on") == 0) flags |= bit;
        else if (wcscmp(argv[3], L"off") != 0) {
            printf("usage: usnshield_ctl policy %ls on|off\n", argv[2]);
            return 1;
        }
    } else {
        printf("usage: usnshield_ctl policy [hide-all on|off | drop-unicode on|off | set <hex>]\n");
        return 1;
    }
    LONG st = usn_set_policy(device, flags, &stats);
    if (report_status("policy", st)) return 1;
    printf("policy flags set to 0x%08X: drop-unicode=%s hide-all=%s\n", (unsigned)stats.policy_flags,
           (stats.policy_flags & USN_POLICY_DROP_UNICODE) ? "on" : "off",
           (stats.policy_flags & USN_POLICY_HIDE_ALL) ? "on" : "off");
    return 0;
}

// Phantom v2.9 USN/journal detection surfaces: ReShade files, updater.node, scope_v3.json, crash
// dumps/deleted crash files, mapped driver drops, scheduled-task files, Prefetch artifacts,
// deleted EVTX, JNativeHook and JournalTrace itself. Registers exact basenames, folded substring
// rules, enables Unicode-name dropping and hide-all (every real record replaced by benign cover
// records; `policy hide-all off` reverts to rule-based hiding). Non-USN checks (Event Log/Sysmon,
// loaded modules, processes, on-disk Prefetch/EVTX) are loader/Umbra stack scope.
static int apply_preset_phantom(HANDLE device, usn_stats* out_stats) {
    static const wchar_t* const names[] = {
        L"ReShade", L"ReShade64.dll", L"ReShade32.dll", L"ReShade.ini", L"ReShadePreset.ini",
        L"updater.node", L"scope_v3.json",
        L"JournalTrace.exe", L"JournalTrace++.exe", L"JournalTrace.exe.config",
        L"usnshield.sys", L"usnshield_ctl.exe", L"usnshield_probe.exe", L"usn-shield",
        L"KellerSS.exe", L"KellerSS.dll", L"Phantom.exe", L"Phantom.dll",
        L"Keller.xml", L"sysmon_raw_dump.xml", L"Sysmon.exe", L"Sysmon64.exe", L"SysmonDrv.sys",
        L"JNativeHook.dll", L"JNativeHook.jar"
    };
    static const wchar_t* const substrs[] = {
        L"reshade", L"updater.node", L"scope_v3", L".dmp", L"crash", L"journaltrace",
        L"usnshield", L"usn-shield", L".evtx", L".pf",
        L".sys", L"drivers", L"tasks", L"prefetch", L"jnativehook", L"keller",
        L"phantom", L"sysmon", L"umbra", L"hook", L"inject", L"cheat", L"loader"
    };
    int failures = 0;

    const ULONG name_count = (ULONG)(sizeof(names) / sizeof(names[0]));
    usn_u64 hashes[sizeof(names) / sizeof(names[0])];
    for (ULONG i = 0; i < name_count; ++i) hashes[i] = usn_hash_wide_basename(names[i]);
    LONG st = usn_add_values(device, USN_IOCTL_ADD_NAMES, hashes, name_count, out_stats);
    if (report_status("preset names", st)) failures++;

    for (ULONG i = 0; i < (ULONG)(sizeof(substrs) / sizeof(substrs[0])); ++i) {
        st = usn_add_substr(device, substrs[i], out_stats);
        if (report_status("preset substr", st)) failures++;
    }

    // System directories whose subtrees Phantom correlates with task/driver/Prefetch events.
    static const wchar_t* const dirs[] = {
        L"C:\\Windows\\System32\\Tasks",
        L"C:\\Windows\\SysWOW64\\Tasks",
        L"C:\\Windows\\Prefetch",
        L"C:\\Windows\\System32\\drivers",
        L"C:\\Windows\\System32\\DriverStore\\FileRepository",
        L"C:\\ProgramData\\Microsoft\\Windows\\WER"
    };
    ULONG frn_count = 0;
    usn_u64 frns[sizeof(dirs) / sizeof(dirs[0])];
    for (ULONG i = 0; i < (ULONG)(sizeof(dirs) / sizeof(dirs[0])); ++i) {
        DWORD attr = GetFileAttributesW(dirs[i]);
        if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY) == 0) continue;
        usn_u64 frn = 0;
        if (path_frn(dirs[i], 1, &frn) && frn != 0) frns[frn_count++] = frn;
    }
    if (frn_count > 0) {
        st = usn_add_values(device, USN_IOCTL_ADD_FRNS, frns, frn_count, out_stats);
        if (report_status("preset subtree FRNs", st)) failures++;
    }

    st = usn_set_policy(device, USN_POLICY_DROP_UNICODE | USN_POLICY_HIDE_ALL, out_stats);
    if (report_status("preset policy", st)) failures++;

    printf("preset phantom: %u basenames, %u substring rules, %u system subtrees, drop-unicode + hide-all on\n",
           (unsigned)name_count, (unsigned)(sizeof(substrs) / sizeof(substrs[0])), (unsigned)frn_count);
    return failures == 0 ? 0 : 1;
}

static int cmd_preset(HANDLE device, int argc, wchar_t** argv) {
    if (argc < 3 || wcscmp(argv[2], L"phantom") != 0) {
        printf("usage: usnshield_ctl preset phantom\n");
        return 1;
    }
    usn_stats stats;
    ZeroMemory(&stats, sizeof(stats));
    int rc = apply_preset_phantom(device, &stats);
    printf("driver state:\n");
    print_stats(&stats);
    return rc;
}

// Convert a DOS path to the context-independent NT device path (\Device\HarddiskVolumeN\...)
// accepted by the driver reap worker (which runs in the System process where \??\C: may not
// resolve). Appends no trailing backslash.
static int dos_to_nt_path(const wchar_t* input, wchar_t* out, size_t out_cap) {
    if (wcsncmp(input, L"\\Device\\", 8) == 0) {
        if (wcslen(input) + 1 > out_cap) return 0;
        wcscpy(out, input);
        return 1;
    }
    if (wcsncmp(input, L"\\??\\", 4) == 0) {
        if (wcslen(input) + 1 > out_cap) return 0;
        wcscpy(out, input);
        return 1;
    }
    wchar_t full[1024];
    DWORD n = GetFullPathNameW(input, (DWORD)(sizeof(full) / sizeof(full[0])), full, NULL);
    if (n == 0 || n >= sizeof(full) / sizeof(full[0])) return 0;
    if (!(((full[0] >= L'A' && full[0] <= L'Z') || (full[0] >= L'a' && full[0] <= L'z')) &&
          full[1] == L':' && full[2] == L'\\')) {
        if (wcslen(full) + 1 > out_cap) return 0;
        wcscpy(out, full);
        return 1;
    }
    wchar_t drive[3] = { full[0], L':', L'\0' };
    wchar_t target[1024];
    DWORD t = QueryDosDeviceW(drive, target, (DWORD)(sizeof(target) / sizeof(target[0])));
    if (t == 0) return 0;
    size_t tl = wcslen(target);
    const wchar_t* rest = full + 2;
    if (tl + wcslen(rest) + 1 > out_cap) return 0;
    wcscpy(out, target);
    wcscat(out, rest);
    return 1;
}

// reap [--wait-pid <pid>] [--self] [--] <path>...
// Waits for the given pid to exit, then queues every path to the driver's reap worker (which
// deletes it once the file is no longer locked) and, when the driver is unreachable, retries
// DeleteFileW directly for up to 15 seconds. --self queues the running usnshield_ctl.exe so it
// disappears after this process exits. No PendingFileRenameOperations entry is ever written.
static int cmd_reap(int argc, wchar_t** argv) {
    DWORD wait_pid = 0;
    int self = 0;
    int start = 2;
    for (; start < argc; ++start) {
        const wchar_t* a = argv[start];
        if (wcscmp(a, L"--wait-pid") == 0 && start + 1 < argc) {
            wait_pid = (DWORD)_wtol(argv[++start]);
            continue;
        }
        if (wcscmp(a, L"--self") == 0) { self = 1; continue; }
        if (wcscmp(a, L"--") == 0) { ++start; break; }
        if (a[0] == L'-' && a[1] == L'-') {
            printf("reap: unknown option "); print_utf8(a); printf("\n");
            return 1;
        }
        break;
    }
    if (wait_pid != 0) {
        HANDLE proc = OpenProcess(SYNCHRONIZE, FALSE, wait_pid);
        if (proc != NULL) {
            WaitForSingleObject(proc, 60000);
            CloseHandle(proc);
        }
    }
    enum { MAX_PATHS = 24 };
    const wchar_t* paths[MAX_PATHS];
    int npaths = 0;
    for (int i = start; i < argc && npaths < MAX_PATHS; ++i) paths[npaths++] = argv[i];
    wchar_t self_path[1024];
    if (self) {
        DWORD n = GetModuleFileNameW(NULL, self_path, (DWORD)(sizeof(self_path) / sizeof(self_path[0])));
        if (n > 0 && n < sizeof(self_path) / sizeof(self_path[0])) paths[npaths++] = self_path;
    }
    if (npaths == 0) {
        printf("usage: usnshield_ctl reap [--wait-pid <pid>] [--self] [-- <path>...]\n");
        return 1;
    }

    HANDLE device = usn_open_ctl(0);
    int queued = 0, deleted = 0, failed = 0;
    for (int i = 0; i < npaths; ++i) {
        wchar_t nt_path[1024];
        if (device == INVALID_HANDLE_VALUE || !dos_to_nt_path(paths[i], nt_path, sizeof(nt_path) / sizeof(nt_path[0]))) {
            // No driver: retry a direct delete until the file unlocks (max 15 s).
            int done = 0;
            for (int tries = 0; tries < 150; ++tries) {
                if (DeleteFileW(paths[i])) { done = 1; break; }
                DWORD e = GetLastError();
                if (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND) { done = 1; break; }
                if (e != ERROR_ACCESS_DENIED && e != ERROR_SHARING_VIOLATION) break;
                Sleep(100);
            }
            if (done) {
                deleted++;
            } else {
                printf("reap: could not delete ");
                print_utf8(paths[i]);
                printf(" (driver unavailable, win32 %lu)\n", (unsigned long)GetLastError());
                failed++;
            }
            continue;
        }
        LONG st = usn_queue_delete(device, nt_path, NULL);
        if (st >= 0) {
            queued++;
        } else {
            printf("reap: queue failed for 0x%08lX: ", (unsigned long)st);
            print_utf8(nt_path);
            printf("\n");
            failed++;
        }
    }
    if (device != INVALID_HANDLE_VALUE) NtClose(device);
    else sweep_staged_driver(0, 0); // no driver loaded: remove any staged copy left from a prior session
    printf("reap: queued %d path(s) for driver deletion, deleted %d directly, failed %d\n",
           queued, deleted, failed);
    return failed == 0 ? 0 : 1;
}

static int cmd_inspect_hive(int argc, wchar_t** argv) {
    const wchar_t* hive = NULL;
    const wchar_t* key = L"auto";
    for (int i = 2; i < argc; ++i) {
        if (wcscmp(argv[i], L"--hive") == 0 && i + 1 < argc) { hive = argv[++i]; continue; }
        if (wcscmp(argv[i], L"--key") == 0 && i + 1 < argc) { key = argv[++i]; continue; }
        printf("inspect-hive: unknown or incomplete option "); print_utf8(argv[i]); printf("\n");
        return 1;
    }
    if (hive == NULL) {
        printf("usage: usnshield_ctl inspect-hive --hive <file> [--key auto|<rel>]\n");
        return 1;
    }
    return usn_hive_inspect_file(hive, key, 1);
}

static int cmd_scrub_hive(int argc, wchar_t** argv) {
    const wchar_t *hive = NULL, *out = NULL, *key = L"auto", *names = NULL, *substrs = NULL;
    int no_preset = 0, keep_free = 0, dry_run = 0, backup = 0;
    for (int i = 2; i < argc; ++i) {
        const wchar_t* a = argv[i];
        if (wcscmp(a, L"--hive") == 0 && i + 1 < argc) { hive = argv[++i]; continue; }
        if (wcscmp(a, L"--out") == 0 && i + 1 < argc) { out = argv[++i]; continue; }
        if (wcscmp(a, L"--key") == 0 && i + 1 < argc) { key = argv[++i]; continue; }
        if (wcscmp(a, L"--names") == 0 && i + 1 < argc) { names = argv[++i]; continue; }
        if (wcscmp(a, L"--substrs") == 0 && i + 1 < argc) { substrs = argv[++i]; continue; }
        if (wcscmp(a, L"--no-preset") == 0) { no_preset = 1; continue; }
        if (wcscmp(a, L"--keep-free") == 0) { keep_free = 1; continue; }
        if (wcscmp(a, L"--dry-run") == 0) { dry_run = 1; continue; }
        if (wcscmp(a, L"--backup") == 0) { backup = 1; continue; }
        printf("scrub-hive: unknown or incomplete option "); print_utf8(a); printf("\n");
        return 1;
    }
    if (hive == NULL) {
        printf("usage: usnshield_ctl scrub-hive --hive <file> [--out <file>] [--key auto|<rel>] [--names a,b] [--substrs c,d]\n");
        printf("                               [--no-preset] [--keep-free] [--dry-run] [--backup]\n");
        return 1;
    }
    usn_hive_scrub_result res;
    int rc = usn_hive_scrub_file(hive, out, key, names, substrs, no_preset, keep_free, dry_run, backup, 1, &res);
    if (rc == 0) {
        printf("scrub-hive: matched %d, removed %d, kept %d, zeroed free cells %d, raw hits %d\n",
               res.matched, res.removed, res.kept, res.free_zeroed, res.raw_hits);
    } else if (rc == 2) {
        printf("scrub-hive: verification failed: matching values remain\n");
    } else if (rc == 3) {
        printf("scrub-hive: verification failed: removed basenames still present in raw bytes\n");
    }
    return rc;
}

static unsigned clean_target_bit(const wchar_t* name) {
    static const struct { const wchar_t* n; unsigned bit; } map[] = {
        { L"prefetch", 1u << CT_PREFETCH }, { L"amcache", 1u << CT_AMCACHE },
        { L"appcompat", 1u << CT_APPCOMPAT }, { L"srum", 1u << CT_SRUM },
        { L"userassist", 1u << CT_USERASSIST }, { L"muicache", 1u << CT_MUICACHE },
        { L"recents", 1u << CT_RECENTS }, { L"jumplists", 1u << CT_JUMPLISTS },
        { L"staged", 1u << CT_STAGED }, { L"all", CLEAN_ALL_TARGETS }
    };
    for (size_t i = 0; i < sizeof(map) / sizeof(map[0]); ++i) {
        if (_wcsicmp(name, map[i].n) == 0) return map[i].bit;
    }
    return 0;
}

// clean-artifacts [--apply] [--backup] [--no-preset] [--names a,b] [--substrs c,d] [--all-prefetch]
//                 [--quiet] [--purge-dir <dir>]... [target...]
// Non-BAM execution artifact sweep: Prefetch, Amcache.hve, AppCompatCache, SRUM, UserAssist,
// MUICache, RecentDocs, jump lists/shortcuts, stale staged driver copy, optional directory purge.
// Dry-run unless --apply. Targets needing elevation report access errors instead of failing silently.
static int cmd_clean_artifacts(int argc, wchar_t** argv) {
    int apply = 0, backup = 0, no_preset = 0, all_prefetch = 0, verbose = 1;
    const wchar_t *names = NULL, *substrs = NULL;
    const wchar_t* purge_dirs[8];
    int npurge = 0;
    unsigned targets = 0;
    int target_seen = 0;
    for (int i = 2; i < argc; ++i) {
        const wchar_t* a = argv[i];
        if (wcscmp(a, L"--apply") == 0) { apply = 1; continue; }
        if (wcscmp(a, L"--dry-run") == 0) { apply = 0; continue; }
        if (wcscmp(a, L"--backup") == 0) { backup = 1; continue; }
        if (wcscmp(a, L"--no-preset") == 0) { no_preset = 1; continue; }
        if (wcscmp(a, L"--all-prefetch") == 0) { all_prefetch = 1; continue; }
        if (wcscmp(a, L"--quiet") == 0) { verbose = 0; continue; }
        if (wcscmp(a, L"--names") == 0 && i + 1 < argc) { names = argv[++i]; continue; }
        if (wcscmp(a, L"--substrs") == 0 && i + 1 < argc) { substrs = argv[++i]; continue; }
        if (wcscmp(a, L"--purge-dir") == 0 && i + 1 < argc) {
            if (npurge < (int)(sizeof(purge_dirs) / sizeof(purge_dirs[0]))) purge_dirs[npurge++] = argv[++i];
            else i++;
            continue;
        }
        if (a[0] == L'-' && a[1] == L'-') {
            printf("clean-artifacts: unknown or incomplete option "); print_utf8(a); printf("\n");
            return 1;
        }
        unsigned bit = clean_target_bit(a);
        if (bit == 0) {
            printf("clean-artifacts: unknown target "); print_utf8(a); printf("\n");
            return 1;
        }
        targets |= bit;
        target_seen = 1;
    }
    if (!target_seen) targets = CLEAN_ALL_TARGETS;
    usn_hive_policy policy;
    usn_hive_policy_build(&policy, names, substrs, no_preset);
    clean_add_builtin_names(&policy);
    printf("clean-artifacts: %s, policy %u names / %u substrs\n",
           apply ? "APPLY" : "dry-run (use --apply to delete)", policy.name_count, policy.substr_count);
    int errors = clean_run(&policy, targets, apply, backup, verbose, all_prefetch, purge_dirs, npurge);
    printf("clean-artifacts: %s (errors %d)\n", apply ? "done" : "dry-run complete", errors);
    return errors == 0 ? 0 : 1;
}

// baseline-bam [--apply] [--name <value name>]
// BAM cleaning-check baseline diagnostic. Deletes nothing. Reports whether the current user's
// BAM UserSettings key holds at least one value older than the last logon; if none exists and
// --apply is passed, writes one benign old entry (REG_BINARY FILETIME, logon - 7 days) so the
// baseline is not empty/fresh. Default seed name: \Device\HarddiskVolumeN\Windows\System32\svchost.exe.
static int cmd_baseline_bam(int argc, wchar_t** argv) {
    int apply = 0;
    const wchar_t* name_override = NULL;
    for (int i = 2; i < argc; ++i) {
        if (wcscmp(argv[i], L"--apply") == 0) { apply = 1; continue; }
        if (wcscmp(argv[i], L"--name") == 0 && i + 1 < argc) { name_override = argv[++i]; continue; }
        printf("baseline-bam: unknown or incomplete option "); print_utf8(argv[i]); printf("\n");
        return 1;
    }
    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
        printf("baseline-bam: OpenProcessToken failed (win32 %lu)\n", (unsigned long)GetLastError());
        return 1;
    }
    BYTE tu[256];
    DWORD tlen = 0;
    BOOL got_tu = GetTokenInformation(tok, TokenUser, tu, sizeof(tu), &tlen);
    CloseHandle(tok);
    if (!got_tu) {
        printf("baseline-bam: GetTokenInformation failed (win32 %lu)\n", (unsigned long)GetLastError());
        return 1;
    }
    LPWSTR sid = NULL;
    if (!ConvertSidToStringSidW(((TOKEN_USER*)tu)->User.Sid, &sid)) {
        printf("baseline-bam: ConvertSidToStringSid failed (win32 %lu)\n", (unsigned long)GetLastError());
        return 1;
    }
    wchar_t keypath[512];
    swprintf(keypath, sizeof(keypath) / sizeof(keypath[0]),
             L"SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings\\%ls", sid);
    LocalFree(sid);

    FILETIME ft_now;
    GetSystemTimeAsFileTime(&ft_now);
    usn_u64 now_ft = ((usn_u64)ft_now.dwHighDateTime << 32) | ft_now.dwLowDateTime;
    usn_u64 uptime_ms = (usn_u64)GetTickCount64();
    usn_u64 boot_delta = uptime_ms * 10000ULL;
    usn_u64 logon_ft = now_ft > boot_delta ? now_ft - boot_delta : 0;

    HKEY h = NULL;
    REGSAM access = KEY_READ | (apply ? KEY_SET_VALUE : 0);
    LONG r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, keypath, 0, access, &h);
    if (r == ERROR_FILE_NOT_FOUND || r == ERROR_PATH_NOT_FOUND) {
        if (!apply) {
            printf("baseline-bam: user BAM key does not exist yet (created on the first BAM write)\n");
            printf("baseline-bam: no genuine old value present; --apply seeds one after creating the key\n");
            return 2;
        }
        r = RegCreateKeyExW(HKEY_LOCAL_MACHINE, keypath, 0, NULL, 0, KEY_READ | KEY_SET_VALUE, NULL, &h, NULL);
        if (r != ERROR_SUCCESS) {
            printf("baseline-bam: cannot create the user BAM key (win32 %ld; elevated admin required)\n", r);
            return 1;
        }
    } else if (r != ERROR_SUCCESS) {
        printf("baseline-bam: cannot open the user BAM key (win32 %ld; elevated admin required?)\n", r);
        return 1;
    }

    DWORD total = 0, old = 0;
    for (DWORD idx = 0;; ++idx) {
        WCHAR vn[1024];
        BYTE data[64];
        DWORD nlen = (DWORD)(sizeof(vn) / sizeof(vn[0]));
        DWORD dlen = (DWORD)sizeof(data);
        DWORD type = 0;
        LONG er = RegEnumValueW(h, idx, vn, &nlen, NULL, &type, data, &dlen);
        if (er == ERROR_NO_MORE_ITEMS) break;
        if (er != ERROR_SUCCESS) {
            printf("baseline-bam: value enumeration stopped (win32 %ld)\n", er);
            break;
        }
        total++;
        if (type == REG_BINARY && dlen >= 8 && usn_clean_bam_value_older(data, dlen, logon_ft)) {
            old++;
            if (old <= 3) {
                printf("baseline-bam: old value  ");
                print_utf8(vn);
                printf("\n");
            }
        }
    }
    printf("baseline-bam: %lu value(s) in user BAM key, %lu older than last logon\n",
           (unsigned long)total, (unsigned long)old);
    if (old > 0) {
        RegCloseKey(h);
        printf("baseline-bam: genuine baseline present; nothing written\n");
        return 0;
    }
    if (!apply) {
        RegCloseKey(h);
        printf("baseline-bam: NO value older than last logon (empty/fresh baseline looks cleaned)\n");
        printf("              re-run with --apply to seed one benign old value, or scrub the offline SYSTEM hive\n");
        return 2;
    }

    wchar_t seed_name[1024];
    if (name_override != NULL) {
        wcsncpy(seed_name, name_override, sizeof(seed_name) / sizeof(seed_name[0]) - 1u);
        seed_name[sizeof(seed_name) / sizeof(seed_name[0]) - 1u] = 0;
    } else {
        wchar_t windir[MAX_PATH];
        UINT wn = GetWindowsDirectoryW(windir, (UINT)(sizeof(windir) / sizeof(windir[0])));
        if (wn == 0 || wn >= sizeof(windir) / sizeof(windir[0])) wcscpy(windir, L"C:\\Windows");
        wchar_t drive[3] = { windir[0], L':', L'\0' };
        wchar_t dev[512];
        DWORD dn = QueryDosDeviceW(drive, dev, (DWORD)(sizeof(dev) / sizeof(dev[0])));
        if (dn == 0) {
            printf("baseline-bam: QueryDosDeviceW failed (win32 %lu)\n", (unsigned long)GetLastError());
            RegCloseKey(h);
            return 1;
        }
        swprintf(seed_name, sizeof(seed_name) / sizeof(seed_name[0]), L"%ls\\Windows\\System32\\svchost.exe", dev);
    }
    usn_hive_policy policy;
    usn_hive_policy_build(&policy, NULL, NULL, 0);
    clean_add_builtin_names(&policy);
    if (usn_clean_match(&policy, seed_name)) {
        printf("baseline-bam: seed name matches the cleaning policy; pass --name with a benign path\n");
        RegCloseKey(h);
        return 1;
    }
    usn_u64 seed_ft = usn_clean_bam_seed_time(now_ft, uptime_ms);
    usn_u8 blob[8];
    usn_clean_put_u64le(blob, seed_ft);
    LONG wr = RegSetValueExW(h, seed_name, 0, REG_BINARY, blob, (DWORD)sizeof(blob));
    RegCloseKey(h);
    if (wr != ERROR_SUCCESS) {
        printf("baseline-bam: seed write failed (win32 %ld; elevated admin required, BAM key ACL may deny write)\n", wr);
        return 1;
    }
    printf("baseline-bam: seeded ");
    print_utf8(seed_name);
    printf(" with FILETIME %llu (one week before last logon)\n", (unsigned long long)seed_ft);
    return 0;
}

int wmain(int argc, wchar_t** argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 2) { print_usage(); return 1; }
    const wchar_t* cmd = argv[1];

    if (wcscmp(cmd, L"scrub-hive") == 0) return cmd_scrub_hive(argc, argv);
    if (wcscmp(cmd, L"inspect-hive") == 0) return cmd_inspect_hive(argc, argv);
    if (wcscmp(cmd, L"clean-artifacts") == 0) return cmd_clean_artifacts(argc, argv);
    if (wcscmp(cmd, L"baseline-bam") == 0) return cmd_baseline_bam(argc, argv);
    if (wcscmp(cmd, L"reap") == 0) return cmd_reap(argc, argv);

    if (wcscmp(cmd, L"help") == 0 || wcscmp(cmd, L"-h") == 0 || wcscmp(cmd, L"--help") == 0) {
        print_usage();
        return 0;
    }
    if (wcscmp(cmd, L"device") == 0) {
        printf("%ls\n", USN_DEVICE_NAME);
        return 0;
    }
    if (wcscmp(cmd, L"hash") == 0) {
        if (argc < 3) { print_usage(); return 1; }
        for (int i = 2; i < argc; ++i) {
            const wchar_t* base = basename_of(argv[i]);
            if (*base == L'\0') { printf("empty basename\n"); return 1; }
            printf("0x%016llX  ", (unsigned long long)usn_hash_wide_basename(base));
            print_utf8(base);
            printf("\n");
        }
        return 0;
    }
    if (wcscmp(cmd, L"install") == 0) return cmd_install();
    if (wcscmp(cmd, L"deploy") == 0) return cmd_deploy(argc, argv);

    HANDLE device = usn_open_ctl(1);
    if (device == INVALID_HANDLE_VALUE) return 1;

    usn_stats stats;
    ZeroMemory(&stats, sizeof(stats));
    LONG st = 0;
    int rc = 0;

    if (wcscmp(cmd, L"status") == 0 || wcscmp(cmd, L"stats") == 0) {
        st = usn_get_stats(device, &stats);
        rc = report_status("status", st);
        if (rc == 0) print_stats(&stats);
    } else if (wcscmp(cmd, L"scan-bam") == 0 || wcscmp(cmd, L"residue") == 0) {
        rc = report_bam_residue(device, 1);
    } else if (wcscmp(cmd, L"add-path") == 0) {
        if (argc < 3) { print_usage(); rc = 1; }
        else rc = cmd_add_path(device, argc, argv);
    } else if (wcscmp(cmd, L"add-name") == 0) {
        rc = cmd_add_values(device, USN_IOCTL_ADD_NAMES, 0, "name", argc, argv);
    } else if (wcscmp(cmd, L"add-hash") == 0) {
        rc = cmd_add_values(device, USN_IOCTL_ADD_NAMES, 1, "hash", argc, argv);
    } else if (wcscmp(cmd, L"add-frn") == 0) {
        rc = cmd_add_values(device, USN_IOCTL_ADD_FRNS, 1, "frn", argc, argv);
    } else if (wcscmp(cmd, L"add-substr") == 0) {
        rc = cmd_add_substr(device, argc, argv);
    } else if (wcscmp(cmd, L"add-dir") == 0) {
        rc = cmd_add_dir(device, argc, argv);
    } else if (wcscmp(cmd, L"policy") == 0) {
        rc = cmd_policy(device, argc, argv);
    } else if (wcscmp(cmd, L"preset") == 0) {
        rc = cmd_preset(device, argc, argv);
    } else if (wcscmp(cmd, L"refresh") == 0) {
        st = usn_refresh(device, &stats);
        rc = report_status("refresh", st);
        if (rc == 0) { printf("driver state:\n"); print_stats(&stats); }
    } else if (wcscmp(cmd, L"enable") == 0) {
        st = usn_set_enable(device, 1, &stats);
        rc = report_status("enable", st);
        if (rc == 0) { printf("driver state:\n"); print_stats(&stats); }
    } else if (wcscmp(cmd, L"disable") == 0) {
        st = usn_set_enable(device, 0, &stats);
        rc = report_status("disable", st);
        if (rc == 0) { printf("driver state:\n"); print_stats(&stats); }
    } else if (wcscmp(cmd, L"finalize") == 0) {
        st = usn_finalize(device, &stats);
        rc = report_status("finalize", st);
        if (rc == 0) {
            printf("policy sealed; tables and enable flag are frozen until the driver is reloaded\n");
            printf("driver names removed: new control opens fail, existing handles (e.g. monitor) keep working\n");
            printf("driver state:\n");
            print_stats(&stats);
        }
    } else if (wcscmp(cmd, L"monitor") == 0) {
        DWORD interval_ms = 1000;
        unsigned long count = 0;
        if (argc >= 3) {
            int v = _wtoi(argv[2]);
            if (v > 0) interval_ms = (DWORD)v;
        }
        if (argc >= 4) {
            long v = _wtol(argv[3]);
            if (v > 0) count = (unsigned long)v;
        }
        if (interval_ms < 50) interval_ms = 50;
        for (unsigned long iter = 0; count == 0 || iter < count; ++iter) {
            ZeroMemory(&stats, sizeof(stats));
            st = usn_get_stats(device, &stats);
            rc = report_status("monitor", st);
            if (rc != 0) break;
            printf("--- sample %lu ---\n", iter + 1);
            print_stats(&stats);
            fflush(stdout);
            if (count != 0 && iter + 1 >= count) break;
            Sleep(interval_ms);
        }
    } else if (wcscmp(cmd, L"clear") == 0) {
        st = usn_clear(device, &stats);
        rc = report_status("clear", st);
        if (rc == 0) { printf("driver state:\n"); print_stats(&stats); }
    } else if (wcscmp(cmd, L"arm-unload") == 0) {
        st = usn_arm_unload(device, &stats);
        rc = report_status("arm-unload", st);
        if (rc == 0) {
            printf("unload armed; sc stop is now accepted, but finalize will lock it again\n");
            printf("driver state:\n");
            print_stats(&stats);
        }
    } else {
        print_usage();
        rc = 1;
    }

    NtClose(device);
    return rc;
}
