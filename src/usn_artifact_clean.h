// language: C, file: usn_artifact_clean.h, target: shared (usnshield_ctl clean-artifacts/baseline-bam / host tests)
// Non-BAM userland artifact cleaner helpers. Policy matching reuses usn_hive_policy (preset phantom
// names/substrings + --names/--substrs). Pure matching helpers plus file/registry walkers are
// host-tested in test_core against scratch keys/files; usnshield_ctl clean-artifacts drives them
// against the real locations. Defaults to dry-run there; --apply mutates.

#ifndef USN_ARTIFACT_CLEAN_H
#define USN_ARTIFACT_CLEAN_H

#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>
#include "usn_hive_scrub.h"

// ROT13 over ASCII letters (UserAssist value names are ROT13-encoded paths).
static void usn_clean_rot13_wide(const WCHAR* in, WCHAR* out, size_t cap) {
    size_t n = 0;
    for (; in[n] != 0 && n + 1u < cap; ++n) {
        WCHAR c = in[n];
        if (c >= L'A' && c <= L'Z') c = (WCHAR)(L'A' + ((c - L'A' + 13) % 26));
        else if (c >= L'a' && c <= L'z') c = (WCHAR)(L'a' + ((c - L'a' + 13) % 26));
        out[n] = c;
    }
    out[n] = 0;
}

static int usn_clean_match(const usn_hive_policy* p, const WCHAR* text) {
    if (p == NULL || text == NULL) return 0;
    usn_u32 why = 0;
    usn_u32 len = 0;
    while (text[len] != 0) ++len;
    return usn_hive_value_matches(p, text, len, &why) != 0;
}

static int usn_clean_match_rot13(const usn_hive_policy* p, const WCHAR* encoded) {
    WCHAR dec[1024];
    usn_clean_rot13_wide(encoded, dec, sizeof(dec) / sizeof(dec[0]));
    return usn_clean_match(p, dec);
}

// Strip a case-insensitive suffix. Returns 1 when the suffix was present (out length trimmed).
static int usn_clean_strip_suffix_ci(WCHAR* s, size_t* len, const WCHAR* suffix) {
    size_t sl = wcslen(suffix);
    if (*len < sl) return 0;
    for (size_t i = 0; i < sl; ++i) {
        WCHAR a = s[*len - sl + i];
        WCHAR b = suffix[i];
        if (a >= L'A' && a <= L'Z') a = (WCHAR)(a + 32);
        if (b >= L'A' && b <= L'Z') b = (WCHAR)(b + 32);
        if (a != b) return 0;
    }
    *len -= sl;
    s[*len] = 0;
    return 1;
}

// MUICache value names look like "<full path>.FriendlyAppName" / "<full path>.ApplicationCompany".
static int usn_clean_match_mui(const usn_hive_policy* p, const WCHAR* value_name) {
    WCHAR buf[1024];
    size_t n = 0;
    while (value_name[n] != 0 && n + 1u < sizeof(buf) / sizeof(buf[0])) { buf[n] = value_name[n]; ++n; }
    buf[n] = 0;
    static const WCHAR* const suffixes[] = {
        L".FriendlyAppName", L".ApplicationCompany", L".FriendlyAppDescription", L".NoDescription"
    };
    for (size_t i = 0; i < sizeof(suffixes) / sizeof(suffixes[0]); ++i) {
        size_t l = n;
        if (usn_clean_strip_suffix_ci(buf, &l, suffixes[i])) break;
    }
    return usn_clean_match(p, buf);
}

// Prefetch file names are "EXE-1A2B3C4D.pf" (or "EXE-HASH.pf.pf" variants); extract "EXE".
static int usn_clean_prefetch_exe(const WCHAR* file, WCHAR* out, size_t cap) {
    size_t n = 0;
    while (file[n] != 0 && n + 1u < cap) { out[n] = file[n]; ++n; }
    out[n] = 0;
    for (int k = 0; k < 2; ++k) {
        size_t l = n;
        if (usn_clean_strip_suffix_ci(out, &l, L".pf")) n = l;
        else break;
    }
    size_t dash = 0;
    int have_dash = 0;
    for (size_t i = 0; i < n; ++i) {
        if (out[i] == L'-') { dash = i; have_dash = 1; }
    }
    if (have_dash && n - dash - 1u >= 4u && n - dash - 1u <= 16u) {
        int allhex = 1;
        for (size_t i = dash + 1u; i < n; ++i) {
            WCHAR c = out[i];
            if (!((c >= L'0' && c <= L'9') || (c >= L'A' && c <= L'F') || (c >= L'a' && c <= L'f'))) {
                allhex = 0;
                break;
            }
        }
        if (allhex) { out[dash] = 0; n = dash; }
    }
    return n > 0;
}

static int usn_clean_match_prefetch(const usn_hive_policy* p, const WCHAR* filename) {
    WCHAR exe[512];
    if (!usn_clean_prefetch_exe(filename, exe, sizeof(exe) / sizeof(exe[0]))) return 0;
    if (usn_clean_match(p, exe)) return 1;
    size_t l = wcslen(exe);
    if (l + 5u < sizeof(exe) / sizeof(exe[0])) {
        wcscat(exe, L".exe");
        return usn_clean_match(p, exe);
    }
    return 0;
}

// Directory cleaner modes:
//   0 = match basename against policy, 1 = prefetch name match, 2 = delete every file, 3 = every .pf
static int usn_clean_dir(const WCHAR* dir, const WCHAR* pattern, const usn_hive_policy* p, int mode,
                         int dry_run, int* matched_out, int* deleted_out, int* errors_out) {
    *matched_out = 0;
    *deleted_out = 0;
    *errors_out = 0;
    WCHAR search[1024];
    if (swprintf(search, sizeof(search) / sizeof(search[0]), L"%ls\\%ls", dir, pattern) < 0) return 0;
    WIN32_FIND_DATAW fd;
    HANDLE f = FindFirstFileW(search, &fd);
    if (f == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();
        return (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND || e == ERROR_NO_MORE_FILES) ? 1 : 0;
    }
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        int hit = 0;
        if (mode == 2 || mode == 3) hit = 1;
        else if (mode == 1) hit = usn_clean_match_prefetch(p, fd.cFileName);
        else hit = usn_clean_match(p, fd.cFileName);
        if (!hit) continue;
        (*matched_out)++;
        if (dry_run) { (*deleted_out)++; continue; }
        WCHAR full[1024];
        if (swprintf(full, sizeof(full) / sizeof(full[0]), L"%ls\\%ls", dir, fd.cFileName) > 0 &&
            DeleteFileW(full)) {
            (*deleted_out)++;
        } else {
            (*errors_out)++;
        }
    } while (FindNextFileW(f, &fd));
    FindClose(f);
    return 1;
}

static int usn_clean_srum_dir(const WCHAR* dir, int dry_run, int* matched_out, int* deleted_out,
                              int* errors_out) {
    *matched_out = 0;
    *deleted_out = 0;
    *errors_out = 0;
    static const WCHAR* const patterns[] = { L"SRUDB.dat", L"SRU*.log", L"SRU*.jfm", L"SRU*.tmp", L"SRU*.edb" };
    int listed = 0;
    for (size_t i = 0; i < sizeof(patterns) / sizeof(patterns[0]); ++i) {
        int m = 0, d = 0, e = 0;
        int ok = usn_clean_dir(dir, patterns[i], NULL, 2, dry_run, &m, &d, &e);
        *matched_out += m;
        *deleted_out += d;
        *errors_out += e;
        if (ok) listed = 1;
    }
    return listed;
}

// ---------------------------------------------------------------------------------------------
// File-content scan: look for policy tokens inside binary files (jump lists, .lnk shortcuts,
// crash-like blobs) as UTF-16LE and as single-byte ANSI, ASCII-case-insensitive. Tokens shorter
// than 3 characters are skipped.

static int usn_clean_ascii_fold(WCHAR c) {
    if (c >= L'A' && c <= L'Z') return (int)(c + 32);
    if (c >= L'a' && c <= L'z') return (int)c;
    return (int)c;
}

// Content scans skip tokens shorter than 4 chars (".pf" would false-hit arbitrary binary data).
static int usn_clean_token_len(const WCHAR* t, usn_u32 len) {
    (void)t;
    return len >= 4u;
}

static int usn_clean_tokens_hit_utf16(const usn_hive_policy* p, const WCHAR* t, usn_u32 tl,
                                      const usn_u8* data, size_t len) {
    if (!usn_clean_token_len(t, tl) || len < (size_t)tl * 2u) return 0;
    for (size_t off = 0; off + (size_t)tl * 2u <= len; off += 2u) {
        usn_u32 i = 0;
        for (; i < tl; ++i) {
            WCHAR c = (WCHAR)(data[off + (size_t)i * 2u] | ((WCHAR)data[off + (size_t)i * 2u + 1u] << 8));
            if (usn_clean_ascii_fold(c) != usn_clean_ascii_fold(t[i])) break;
        }
        if (i == tl) return 1;
    }
    return 0;
}

static int usn_clean_tokens_hit_ansi(const WCHAR* t, usn_u32 tl, const usn_u8* data, size_t len) {
    if (!usn_clean_token_len(t, tl) || len < (size_t)tl) return 0;
    for (size_t off = 0; off + (size_t)tl <= len; ++off) {
        usn_u32 i = 0;
        for (; i < tl; ++i) {
            WCHAR c = (WCHAR)data[off + i];
            if (c >= 0x80) break;
            if (usn_clean_ascii_fold(c) != usn_clean_ascii_fold(t[i])) break;
        }
        if (i == tl) return 1;
    }
    return 0;
}

// Returns 1 and the matched token in hit_out when any policy name/substring occurs in the buffer.
static int usn_clean_buf_hit(const usn_hive_policy* p, const usn_u8* data, size_t len,
                             WCHAR* hit_out, size_t hit_cap) {
    for (usn_u32 i = 0; i < p->name_count; ++i) {
        if (usn_clean_tokens_hit_utf16(p, p->name_text[i], p->name_lens[i], data, len) ||
            usn_clean_tokens_hit_ansi(p->name_text[i], p->name_lens[i], data, len)) {
            if (hit_out != NULL && hit_cap > 0) {
                wcsncpy(hit_out, p->name_text[i], hit_cap - 1u);
                hit_out[hit_cap - 1u] = 0;
            }
            return 1;
        }
    }
    for (usn_u32 i = 0; i < p->substr_count; ++i) {
        if (usn_clean_tokens_hit_utf16(p, p->substr_text[i], p->substr_lens[i], data, len) ||
            usn_clean_tokens_hit_ansi(p->substr_text[i], p->substr_lens[i], data, len)) {
            if (hit_out != NULL && hit_cap > 0) {
                wcsncpy(hit_out, p->substr_text[i], hit_cap - 1u);
                hit_out[hit_cap - 1u] = 0;
            }
            return 1;
        }
    }
    return 0;
}

// Read a file (max 64 MiB) and scan it. 1 hit, 0 no hit / too large, -1 read error.
static int usn_clean_file_hit(const WCHAR* path, const usn_hive_policy* p, WCHAR* hit_out, size_t hit_cap) {
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return -1;
    LARGE_INTEGER size;
    if (!GetFileSizeEx(f, &size) || size.QuadPart <= 0 || size.QuadPart > 64LL * 1024 * 1024) {
        CloseHandle(f);
        return 0;
    }
    size_t len = (size_t)size.QuadPart;
    usn_u8* buf = (usn_u8*)malloc(len);
    if (buf == NULL) { CloseHandle(f); return 0; }
    DWORD got = 0;
    BOOL ok = ReadFile(f, buf, (DWORD)len, &got, NULL);
    CloseHandle(f);
    if (!ok) { free(buf); return -1; }
    int hit = usn_clean_buf_hit(p, buf, got, hit_out, hit_cap);
    free(buf);
    return hit;
}

static int usn_clean_dir_scan(const WCHAR* dir, const WCHAR* pattern, const usn_hive_policy* p, int dry_run,
                              int verbose, int* matched_out, int* deleted_out, int* errors_out) {
    *matched_out = 0;
    *deleted_out = 0;
    *errors_out = 0;
    WCHAR search[1024];
    if (swprintf(search, sizeof(search) / sizeof(search[0]), L"%ls\\%ls", dir, pattern) < 0) return 0;
    WIN32_FIND_DATAW fd;
    HANDLE f = FindFirstFileW(search, &fd);
    if (f == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();
        return (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND || e == ERROR_NO_MORE_FILES) ? 1 : 0;
    }
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        WCHAR full[1024];
        if (swprintf(full, sizeof(full) / sizeof(full[0]), L"%ls\\%ls", dir, fd.cFileName) < 0) continue;
        WCHAR hit[USN_HIVE_POLICY_ENTRY_CAP];
        hit[0] = 0;
        int h = usn_clean_file_hit(full, p, hit, sizeof(hit) / sizeof(hit[0]));
        if (h < 0) { (*errors_out)++; continue; }
        if (!h) continue;
        (*matched_out)++;
        if (verbose) {
            printf("  match [content:%ls] ", hit);
            usn_hive_print_wide(fd.cFileName);
            printf("\n");
        }
        if (dry_run) { (*deleted_out)++; continue; }
        if (DeleteFileW(full)) (*deleted_out)++;
        else (*errors_out)++;
    } while (FindNextFileW(f, &fd));
    FindClose(f);
    return 1;
}

// ---------------------------------------------------------------------------------------------
// Registry value cleaners

#define USN_CLEAN_MODE_NAME   0  // value name matches policy
#define USN_CLEAN_MODE_ROT13  1  // ROT13(value name) matches policy (UserAssist)
#define USN_CLEAN_MODE_MUI    2  // MUICache "<path>.FriendlyAppName" style names
#define USN_CLEAN_MODE_DATA   3  // value data is a UTF-16LE path (RecentDocs)

// Decode a UTF-16LE string from value data (REG_SZ/REG_EXPAND_SZ directly, REG_BINARY skipping a
// leading non-printable count word) and test it against the policy.
static int usn_clean_match_value_data(const usn_hive_policy* p, DWORD type, const BYTE* data, DWORD dlen) {
    if (dlen < 2 || data == NULL) return 0;
    DWORD start = 0;
    if (type == REG_BINARY) {
        WCHAR first = (WCHAR)(data[0] | ((WCHAR)data[1] << 8));
        if (first < 0x20 || first > 0x7E) start = 2;
    } else if (type != REG_SZ && type != REG_EXPAND_SZ) {
        return 0;
    }
    WCHAR tmp[1024];
    usn_u32 n = 0;
    for (DWORD i = start; i + 1u < dlen && n + 1u < sizeof(tmp) / sizeof(tmp[0]); i += 2) {
        WCHAR c = (WCHAR)(data[i] | ((WCHAR)data[i + 1] << 8));
        if (c == 0) break;
        tmp[n++] = c;
    }
    tmp[n] = 0;
    if (n == 0) return 0;
    usn_u32 why = 0;
    return usn_hive_value_matches(p, tmp, n, &why) != 0;
}

static int usn_clean_reg_value_hit(const usn_hive_policy* p, int mode, const WCHAR* name, DWORD type,
                                   const BYTE* data, DWORD dlen) {
    switch (mode) {
    case USN_CLEAN_MODE_ROT13: return usn_clean_match_rot13(p, name);
    case USN_CLEAN_MODE_MUI: return usn_clean_match_mui(p, name);
    case USN_CLEAN_MODE_DATA: return usn_clean_match_value_data(p, type, data, dlen);
    default: return usn_clean_match(p, name);
    }
}

// Parse a decimal MRU value name ("0".."999"). Returns 1 when the whole name is digits.
static int usn_clean_parse_index(const WCHAR* name, DWORD* out) {
    if (name == NULL || name[0] == 0) return 0;
    DWORD v = 0;
    for (size_t i = 0; name[i] != 0; ++i) {
        if (name[i] < L'0' || name[i] > L'9') return 0;
        if (i >= 6u) return 0;
        v = v * 10u + (DWORD)(name[i] - L'0');
    }
    *out = v;
    return 1;
}

// Remove index from the RecentDocs MRUListEx DWORD list (terminated by 0xFFFFFFFF) when present.
static void usn_clean_reg_mru_remove(HKEY hkey, DWORD removed_index) {
    BYTE buf[1024];
    DWORD dlen = sizeof(buf), type = 0;
    if (RegQueryValueExW(hkey, L"MRUListEx", NULL, &type, buf, &dlen) != ERROR_SUCCESS) return;
    if (type != REG_BINARY || dlen < 4u || (dlen % 4u) != 0 || dlen > sizeof(buf)) return;
    DWORD out[256];
    DWORD n = 0;
    for (DWORD i = 0; i + 4u <= dlen && n + 1u < sizeof(out) / sizeof(out[0]); i += 4u) {
        DWORD v = (DWORD)(buf[i] | (buf[i + 1] << 8) | (buf[i + 2] << 16) | ((DWORD)buf[i + 3] << 24));
        if (v == 0xFFFFFFFFu) break;
        if (v == removed_index) continue;
        out[n++] = v;
    }
    out[n++] = 0xFFFFFFFFu;
    RegSetValueExW(hkey, L"MRUListEx", 0, REG_BINARY, (const BYTE*)out, n * 4u);
}

// Remove every matching value under one opened key. Restarts enumeration after each delete so
// index shifting cannot skip a value.
static void usn_clean_reg_key_values(HKEY hkey, const usn_hive_policy* p, int mode, int dry_run,
                                     int verbose, int* matched, int* deleted, int* errors) {
    for (;;) {
        DWORD idx = 0;
        int removed_one = 0;
        for (;;) {
            WCHAR name[512];
            BYTE data[4096];
            DWORD nlen = (DWORD)(sizeof(name) / sizeof(name[0]));
            DWORD dlen = (DWORD)sizeof(data);
            DWORD type = 0;
            LONG r = RegEnumValueW(hkey, idx, name, &nlen, NULL, &type, data, &dlen);
            if (r == ERROR_NO_MORE_ITEMS) break;
            if (r != ERROR_SUCCESS) { (*errors)++; break; }
            idx++;
            if (nlen == 0) continue; // default value
            if (dlen > sizeof(data)) dlen = 0; // oversized value: name-only modes still work
            int hit = (mode == USN_CLEAN_MODE_DATA)
                          ? (dlen > 0 && usn_clean_reg_value_hit(p, mode, name, type, data, dlen))
                          : usn_clean_reg_value_hit(p, mode, name, type, data, dlen);
            if (!hit) continue;
            (*matched)++;
            if (verbose) {
                WCHAR dec[1024];
                if (mode == USN_CLEAN_MODE_ROT13) {
                    usn_clean_rot13_wide(name, dec, sizeof(dec) / sizeof(dec[0]));
                    printf("  match [%ls] ", dec);
                } else {
                    printf("  match ");
                }
                usn_hive_print_wide(name);
                printf("\n");
            }
            if (dry_run) { (*deleted)++; continue; } // dry-run: deleted counts would-remove matches
            DWORD mru_index = 0;
            int is_index = (mode == USN_CLEAN_MODE_DATA) && usn_clean_parse_index(name, &mru_index);
            if (RegDeleteValueW(hkey, name) == ERROR_SUCCESS) {
                (*deleted)++;
                if (is_index) usn_clean_reg_mru_remove(hkey, mru_index);
                removed_one = 1;
                break;
            }
            (*errors)++;
        }
        if (!removed_one) break;
    }
}

// Walk a registry key (and optionally subkeys up to depth) deleting values matching the mode.
// Returns 1 when the key opened, 0 when absent, -1 when access was denied/other open error.
static int usn_clean_reg_walk(HKEY root, const WCHAR* subpath, const usn_hive_policy* p, int mode,
                              int depth, int dry_run, int verbose, int* matched, int* deleted, int* errors) {
    REGSAM access = KEY_READ | (dry_run ? 0 : KEY_SET_VALUE);
    HKEY h = NULL;
    LONG r = RegOpenKeyExW(root, subpath, 0, access, &h);
    if (r == ERROR_FILE_NOT_FOUND || r == ERROR_PATH_NOT_FOUND) return 0;
    if (r != ERROR_SUCCESS) return -1;
    usn_clean_reg_key_values(h, p, mode, dry_run, verbose, matched, deleted, errors);
    if (depth > 0) {
        DWORD sidx = 0;
        for (;;) {
            WCHAR sub[512];
            DWORD slen = (DWORD)(sizeof(sub) / sizeof(sub[0]));
            LONG sr = RegEnumKeyExW(h, sidx, sub, &slen, NULL, NULL, NULL, NULL);
            if (sr == ERROR_NO_MORE_ITEMS) break;
            if (sr != ERROR_SUCCESS) { (*errors)++; break; }
            sidx++;
            HKEY child = NULL;
            if (RegOpenKeyExW(h, sub, 0, access, &child) != ERROR_SUCCESS) { (*errors)++; continue; }
            usn_clean_reg_key_values(child, p, mode, dry_run, verbose, matched, deleted, errors);
            if (depth > 1) {
                // Recurse through grandchildren (UserAssist: GUID\Count; RecentDocs: extension keys
                // have no children, handled by the same code).
                DWORD gidx = 0;
                for (;;) {
                    WCHAR gsub[512];
                    DWORD glen = (DWORD)(sizeof(gsub) / sizeof(gsub[0]));
                    LONG gr = RegEnumKeyExW(child, gidx, gsub, &glen, NULL, NULL, NULL, NULL);
                    if (gr == ERROR_NO_MORE_ITEMS) break;
                    if (gr != ERROR_SUCCESS) { (*errors)++; break; }
                    gidx++;
                    HKEY gchild = NULL;
                    if (RegOpenKeyExW(child, gsub, 0, access, &gchild) != ERROR_SUCCESS) { (*errors)++; continue; }
                    usn_clean_reg_key_values(gchild, p, mode, dry_run, verbose, matched, deleted, errors);
                    RegCloseKey(gchild);
                }
            }
            RegCloseKey(child);
        }
    }
    RegCloseKey(h);
    return 1;
}

// ---------------------------------------------------------------------------------------------
// BAM baseline helpers

// Cleaning-check seed time: an entry older than the last logon by one week. uptime_ms is
// GetTickCount64() (ms since boot); now_ft is the current FILETIME.
static usn_u64 usn_clean_bam_seed_time(usn_u64 now_ft, usn_u64 uptime_ms) {
    usn_u64 boot_delta = uptime_ms * 10000ULL;
    usn_u64 logon_ft = now_ft > boot_delta ? now_ft - boot_delta : now_ft;
    const usn_u64 week = 7ULL * 86400ULL * 10000000ULL;
    if (logon_ft > week + 116444736000000000ULL) return logon_ft - week;
    return logon_ft > week ? logon_ft - week : 1;
}

// True when an 8-byte little-endian FILETIME REG_BINARY value is strictly older than logon_ft.
static int usn_clean_bam_value_older(const usn_u8* data, usn_u32 len, usn_u64 logon_ft) {
    if (data == NULL || len < 8u) return 0;
    usn_u64 ft = 0;
    for (int i = 7; i >= 0; --i) ft = (ft << 8) | (usn_u64)data[i];
    return ft != 0 && ft < logon_ft;
}

static void usn_clean_put_u64le(usn_u8 out[8], usn_u64 v) {
    for (int i = 0; i < 8; ++i) out[i] = (usn_u8)(v >> (8 * i));
}

// ---------------------------------------------------------------------------------------------
// Staged driver sweep helper (usnshield_ctl calls this from install/deploy/clean-artifacts)

// True for the random staged driver name: exactly 16 hex digits + ".sys".
static int usn_clean_is_staged_name(const WCHAR* name) {
    if (name == NULL) return 0;
    for (int i = 0; i < 16; ++i) {
        WCHAR c = name[i];
        if (!((c >= L'0' && c <= L'9') || (c >= L'A' && c <= L'F') || (c >= L'a' && c <= L'f'))) return 0;
    }
    return _wcsicmp(name + 16, L".sys") == 0;
}

// Enumerate %ProgramData%\Microsoft\Windows\Caches\<16hex>.sys. With apply, deletes every file
// that is no longer pinned by a loaded image. matched = files found, deleted = removed (dry-run
// counts deletable files as would-delete), errors = delete failures (pinned/locked files are
// reported through pinned_out, not errors).
static int usn_clean_staged_dir(const WCHAR* dir, int dry_run, int verbose, int* matched_out,
                                int* deleted_out, int* pinned_out) {
    *matched_out = 0;
    *deleted_out = 0;
    *pinned_out = 0;
    WCHAR search[1024];
    if (swprintf(search, sizeof(search) / sizeof(search[0]), L"%ls\\*.sys", dir) < 0) return 0;
    WIN32_FIND_DATAW fd;
    HANDLE f = FindFirstFileW(search, &fd);
    if (f == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();
        return (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND || e == ERROR_NO_MORE_FILES) ? 1 : 0;
    }
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        if (!usn_clean_is_staged_name(fd.cFileName)) continue;
        (*matched_out)++;
        WCHAR full[1024];
        if (swprintf(full, sizeof(full) / sizeof(full[0]), L"%ls\\%ls", dir, fd.cFileName) < 0) continue;
        if (dry_run) {
            // Probe deletability without deleting: a delete-pending probe is not possible, so
            // report every staged file as present (dry run).
            (*deleted_out)++;
            if (verbose) { printf("  staged    "); usn_hive_print_wide(fd.cFileName); printf("\n"); }
            continue;
        }
        if (DeleteFileW(full)) {
            (*deleted_out)++;
            if (verbose) { printf("  removed   "); usn_hive_print_wide(fd.cFileName); printf("\n"); }
        } else {
            (*pinned_out)++;
            if (verbose) {
                printf("  pinned    ");
                usn_hive_print_wide(fd.cFileName);
                printf(" (win32 %lu; loaded image or access denied)\n", (unsigned long)GetLastError());
            }
        }
    } while (FindNextFileW(f, &fd));
    FindClose(f);
    return 1;
}

#endif // USN_ARTIFACT_CLEAN_H
