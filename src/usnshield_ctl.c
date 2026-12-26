// language: C, file: usnshield_ctl.c, output: usnshield_ctl.exe, target: Windows 10/11 x64 (console, zig cc)
// Usermode controller for usnshield.sys. Run elevated after the driver is loaded. The control device
// has no symbolic link; this tool opens \Device\UsnSh0x<token> directly through NtOpenFile.
//
// Workflow: add-path / add-name (register everything the cheat touches) -> refresh if volumes arrive
// -> optional finalize (seals tables + enable flag until the driver is reloaded).

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>
#include "usn_client.h"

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
    printf("  usnshield_ctl policy [hide-all on|off | drop-unicode on|off | set <hex>]\n");
    printf("  usnshield_ctl preset phantom                 register ReShade/updater/scope_v3/crash/driver/task rules + hide-all\n");
    printf("  usnshield_ctl refresh                        attach new volumes/VSS/disks now and sweep raw handles\n");
    printf("  usnshield_ctl enable | disable               toggle in-place USN record scrubbing\n");
    printf("  usnshield_ctl clear                          wipe FRN/name/substr tables (rejected after finalize)\n");
    printf("  usnshield_ctl arm-unload                     allow the driver to unload (rejected after finalize)\n");
    printf("  usnshield_ctl monitor [ms] [count]           keep one handle open and poll status (ms default 1000, count 0 = until Ctrl-C)\n");
    printf("                                               works after finalize; new status opens fail once the device name is removed\n");
    printf("  usnshield_ctl finalize                       seal + lock unload, unlink module/DriverObject/control device, delete service key\n");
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
    printf("  policy-hidden    : %llu records (hide-all)\n", (unsigned long long)s->policy_hidden);
    printf("  substr rules     : %u / %u used (registered %llu)\n",
           (unsigned)s->substr_used, (unsigned)USN_SUBSTR_SLOTS,
           (unsigned long long)s->substr_registered);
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

        u64_vec frns;
        u64_vec names;
        ZeroMemory(&frns, sizeof(frns));
        ZeroMemory(&names, sizeof(names));
        usn_u64 root_frn = 0;
        if (!path_frn(path, 1, &root_frn) || !vec_push(&frns, root_frn)) {
            printf("cannot read root directory "); print_utf8(path);
            printf(": win32 error %lu\n", (unsigned long)GetLastError());
            failures++;
            free(frns.items);
            free(names.items);
            continue;
        }
        tree_stats ts;
        ZeroMemory(&ts, sizeof(ts));
        collect_tree(path, &frns, &names, 1u, &ts);
        int bad = 0;
        if (ts.oom) { printf("out of memory while walking "); print_utf8(path); printf("\n"); bad = 1; }
        if (frns.count >= USN_TREE_MAX_ITEMS) { printf("tree walk hit the %u entry cap at ", USN_TREE_MAX_ITEMS); print_utf8(path); printf("\n"); bad = 1; }
        if (!bad) {
            bad |= submit_vec(device, USN_IOCTL_ADD_FRNS, "add-frn", &frns, &stats);
            bad |= submit_vec(device, USN_IOCTL_ADD_NAMES, "add-name", &names, &stats);
        }
        printf("tree       frns=%llu (dirs=%lu files=%lu) names=%llu errors=%lu  ",
               (unsigned long long)frns.count, (unsigned long)ts.dirs, (unsigned long)ts.files,
               (unsigned long long)names.count, (unsigned long)ts.errors);
        print_utf8(path);
        printf("\n");
        if (ts.errors != 0) printf("note: %lu entries could not be read and were skipped\n", (unsigned long)ts.errors);
        failures += bad;
        free(frns.items);
        free(names.items);
    }

    printf("driver state:\n");
    print_stats(&stats);
    return failures == 0 ? 0 : 1;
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
static int cmd_preset(HANDLE device, int argc, wchar_t** argv) {
    if (argc < 3 || wcscmp(argv[2], L"phantom") != 0) {
        printf("usage: usnshield_ctl preset phantom\n");
        return 1;
    }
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
    usn_stats stats;
    ZeroMemory(&stats, sizeof(stats));
    int failures = 0;

    const ULONG name_count = (ULONG)(sizeof(names) / sizeof(names[0]));
    usn_u64 hashes[sizeof(names) / sizeof(names[0])];
    for (ULONG i = 0; i < name_count; ++i) hashes[i] = usn_hash_wide_basename(names[i]);
    LONG st = usn_add_values(device, USN_IOCTL_ADD_NAMES, hashes, name_count, &stats);
    if (report_status("preset names", st)) failures++;

    for (ULONG i = 0; i < (ULONG)(sizeof(substrs) / sizeof(substrs[0])); ++i) {
        st = usn_add_substr(device, substrs[i], &stats);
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
        st = usn_add_values(device, USN_IOCTL_ADD_FRNS, frns, frn_count, &stats);
        if (report_status("preset subtree FRNs", st)) failures++;
    }

    st = usn_set_policy(device, USN_POLICY_DROP_UNICODE | USN_POLICY_HIDE_ALL, &stats);
    if (report_status("preset policy", st)) failures++;

    printf("preset phantom: %u basenames, %u substring rules, %u system subtrees, drop-unicode + hide-all on\n",
           (unsigned)name_count, (unsigned)(sizeof(substrs) / sizeof(substrs[0])), (unsigned)frn_count);
    printf("driver state:\n");
    print_stats(&stats);
    return failures == 0 ? 0 : 1;
}

int wmain(int argc, wchar_t** argv) {
    if (argc < 2) { print_usage(); return 1; }
    const wchar_t* cmd = argv[1];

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
