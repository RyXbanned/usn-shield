// language: C, file: test_core.c, output: test_core.exe, target: host unit test (zig cc, Windows userspace)
// Exercises usn_filter_core.h without a driver: V2/V3 parsing, FNV-1a folded name hashing,
// length-preserving in-place cover substitution, template selection, unknown-record passthrough,
// and raw MFT FILE-record scanning ($FILE_NAME attributes + update-sequence fixups).

#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include "usn_filter_core.h"
#define USN_HIVE_NO_FILE_CLI
#include "usn_hive_scrub.h"
#include "usn_artifact_clean.h"

static int g_checks;
static int g_failed;

#define EXPECT(cond, msg) do { \
    g_checks++; \
    if (!(cond)) { g_failed++; printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, msg); } \
} while (0)

static void w16(usn_u8* p, usn_u16 v) { p[0] = (usn_u8)v; p[1] = (usn_u8)(v >> 8); }
static void w32(usn_u8* p, usn_u32 v) {
    for (int i = 0; i < 4; ++i) p[i] = (usn_u8)(v >> (8 * i));
}
static void w64(usn_u8* p, usn_u64 v) {
    for (int i = 0; i < 8; ++i) p[i] = (usn_u8)(v >> (8 * i));
}

static const usn_u64 TEST_TS = 0x0123456789ABCDEFULL;

// Builds a USN_RECORD_V2 with an ASCII name.
static usn_u32 put_v2(usn_u8* out, usn_u64 frn, usn_u64 parent, usn_i64 usn, const char* name) {
    usn_u32 chars = (usn_u32)strlen(name);
    usn_u32 name_bytes = chars * 2u;
    usn_u32 rec_len = (60u + name_bytes + 3u) & ~3u;
    memset(out, 0, rec_len);
    w32(out + 0, rec_len);
    w16(out + 4, 2u);
    w16(out + 6, 0u);
    w64(out + 8, frn);
    w64(out + 16, parent);
    w64(out + 24, (usn_u64)usn);
    w64(out + 32, TEST_TS);
    w32(out + 40, 0x00000100u);
    w32(out + 44, 0u);
    w32(out + 48, 0u);
    w32(out + 52, 0x20u);
    w16(out + 56, (usn_u16)name_bytes);
    w16(out + 58, 60u);
    for (usn_u32 i = 0; i < chars; ++i) w16(out + 60 + i * 2, (usn_u16)(unsigned char)name[i]);
    return rec_len;
}

// Builds a USN_RECORD_V3 (128-bit FRNs, high 64 bits zero for NTFS) with an ASCII name.
static usn_u32 put_v3(usn_u8* out, usn_u64 frn, usn_u64 parent, usn_i64 usn, const char* name) {
    usn_u32 chars = (usn_u32)strlen(name);
    usn_u32 name_bytes = chars * 2u;
    usn_u32 rec_len = (76u + name_bytes + 3u) & ~3u;
    memset(out, 0, rec_len);
    w32(out + 0, rec_len);
    w16(out + 4, 3u);
    w16(out + 6, 0u);
    w64(out + 8, frn);
    w64(out + 16, 0u);
    w64(out + 24, parent);
    w64(out + 32, 0u);
    w64(out + 40, (usn_u64)usn);
    w64(out + 48, TEST_TS);
    w32(out + 56, 0x00000100u);
    w32(out + 60, 0u);
    w32(out + 64, 0u);
    w32(out + 68, 0x10u);
    w16(out + 72, (usn_u16)name_bytes);
    w16(out + 74, 76u);
    for (usn_u32 i = 0; i < chars; ++i) w16(out + 76 + i * 2, (usn_u16)(unsigned char)name[i]);
    return rec_len;
}

typedef struct drop_ctx {
    usn_u64 hashes[8];
    int count;
} drop_ctx;

static int drop_by_hash(void* pctx, const usn_record_view* v) {
    drop_ctx* c = (drop_ctx*)pctx;
    if (v->file_name_length == 0) return 0;
    usn_u64 h = usn_hash_name(v->file_name, v->file_name_length);
    for (int i = 0; i < c->count; ++i) {
        if (c->hashes[i] == h) return 1;
    }
    return 0;
}

static int drop_always(void* pctx, const usn_record_view* v) {
    (void)pctx;
    (void)v;
    return 1;
}

static usn_u32 build_templates(usn_cover_template* t) {
    static const char* const names[] = { "at.exe", "ab", "kernel32.dll", "aadauthhelper.dll" };
    static const usn_u64 frns[] = { 0x1001ULL, 0x1002ULL, 0x1003ULL, 0x1004ULL };
    usn_u32 n = (usn_u32)(sizeof(names) / sizeof(names[0]));
    memset(t, 0, sizeof(usn_cover_template) * n);
    for (usn_u32 i = 0; i < n; ++i) {
        t[i].frn = frns[i];
        t[i].parent_frn = 0x77ULL;
        t[i].attributes = 0x20u;
        t[i].name_chars = (usn_u16)strlen(names[i]);
        for (usn_u32 j = 0; j < t[i].name_chars; ++j) t[i].name[j] = (usn_u16)(unsigned char)names[i][j];
    }
    return n;
}

static void test_hash(void) {
    const wchar_t wide_name[] = L"Kernel32.DLL";
    usn_u64 ha = usn_hash_ascii("kernel32.dll");
    usn_u64 hb = usn_hash_name((const usn_u16*)wide_name, (usn_u16)(wcslen(wide_name) * 2));
    usn_u64 hc = usn_hash_ascii("KERNEL32.DLL");
    EXPECT(ha == hb, "ASCII and UTF-16 case-folded hashes match");
    EXPECT(ha == hc, "hash folds A-Z");
    EXPECT(usn_hash_ascii("abc") != usn_hash_ascii("abd"), "distinct names hash differently");
    EXPECT(usn_hash_ascii("abc") != usn_hash_ascii("ab"), "hash is length-sensitive");

    const wchar_t cyr_lo[] = L"файл.txt";
    const wchar_t cyr_up[] = L"ФАЙЛ.TXT";
    const wchar_t lat_lo[] = L"äöü.dat";
    const wchar_t lat_up[] = L"ÄÖÜ.DAT";
    usn_u64 hc1 = usn_hash_name((const usn_u16*)cyr_lo, (usn_u16)(wcslen(cyr_lo) * 2));
    usn_u64 hc2 = usn_hash_name((const usn_u16*)cyr_up, (usn_u16)(wcslen(cyr_up) * 2));
    usn_u64 hl1 = usn_hash_name((const usn_u16*)lat_lo, (usn_u16)(wcslen(lat_lo) * 2));
    usn_u64 hl2 = usn_hash_name((const usn_u16*)lat_up, (usn_u16)(wcslen(lat_up) * 2));
    EXPECT(hc1 == hc2, "Cyrillic case folded to the same hash");
    EXPECT(hl1 == hl2, "Latin-1 case folded to the same hash");
    printf("ok   hash vectors\n");
}

static void test_name_helpers(void) {
    const wchar_t ascii[] = L"ReShade.ini";
    const wchar_t cyr[] = L"ФАЙЛ_тест.txt";
    const wchar_t marker[] = L"User_CrashDump_1234.DMP";
    EXPECT(!usn_name_has_non_ascii((const usn_u16*)ascii, (usn_u16)(wcslen(ascii) * 2)),
           "ASCII basename has no non-ASCII units");
    EXPECT(usn_name_has_non_ascii((const usn_u16*)cyr, (usn_u16)(wcslen(cyr) * 2)),
           "Cyrillic basename flagged by non-ASCII scan");

    const wchar_t needle_crash[] = L"crash";
    const wchar_t needle_dmp[] = L".dmp";
    const wchar_t needle_absent[] = L"journaltrace";
    const wchar_t needle_cyr[] = L"ТЕСТ";
    const wchar_t empty[] = L"";
    EXPECT(usn_name_contains_folded((const usn_u16*)marker, (usn_u16)(wcslen(marker) * 2),
                                    (const usn_u16*)needle_crash, 5u),
           "substring matches case-insensitively");
    EXPECT(usn_name_contains_folded((const usn_u16*)marker, (usn_u16)(wcslen(marker) * 2),
                                    (const usn_u16*)needle_dmp, 4u),
           "substring matches extension");
    EXPECT(!usn_name_contains_folded((const usn_u16*)marker, (usn_u16)(wcslen(marker) * 2),
                                     (const usn_u16*)needle_absent, 12u),
           "absent substring does not match");
    EXPECT(usn_name_contains_folded((const usn_u16*)cyr, (usn_u16)(wcslen(cyr) * 2),
                                    (const usn_u16*)needle_cyr, 4u),
           "Unicode substring matches invariant-upcase");
    EXPECT(!usn_name_contains_folded((const usn_u16*)empty, 0,
                                     (const usn_u16*)needle_crash, 5u),
           "empty basename matches nothing");
    EXPECT(!usn_name_contains_folded((const usn_u16*)marker, (usn_u16)(wcslen(marker) * 2),
                                     (const usn_u16*)needle_crash, 0u),
           "empty needle matches nothing");
    const wchar_t devpath[] = L"\\Device\\HarddiskVolume3\\Games\\Cheat\\MoonV2Loader.exe";
    const wchar_t prefix[] = L"\\DEVICE\\HARDDISKVOLUME3\\GAMES\\CHEAT\\";
    const wchar_t prefix_other[] = L"\\DEVICE\\HARDDISKVOLUME3\\GAMES\\CHEATX\\";
    EXPECT(usn_prefix_match_folded((const usn_u16*)devpath, (usn_u32)wcslen(devpath),
                                   (const usn_u16*)prefix, (usn_u32)wcslen(prefix)),
           "device path prefix matches case-insensitively");
    EXPECT(!usn_prefix_match_folded((const usn_u16*)devpath, (usn_u32)wcslen(devpath),
                                    (const usn_u16*)prefix_other, (usn_u32)wcslen(prefix_other)),
           "prefix rule is directory-boundary exact");
    EXPECT(!usn_prefix_match_folded((const usn_u16*)devpath, (usn_u32)wcslen(devpath),
                                    (const usn_u16*)prefix, 0u),
           "empty prefix matches nothing");
    const wchar_t exe_path[] = L"\\Device\\HarddiskVolume3\\Temp\\~DF12AB.tmp";
    const wchar_t exe_upper[] = L"\\Device\\HarddiskVolume3\\Games\\MoonV2Loader.EXE";
    const wchar_t exe_short[] = L"a.exe";
    const wchar_t not_exe[] = L"\\Device\\HarddiskVolume3\\Games\\MoonV2.dll";
    const wchar_t dot_exe[] = L".exe";
    EXPECT(!usn_path_is_exe_folded((const usn_u16*)exe_path, (usn_u32)wcslen(exe_path)),
           "temp copy path ending in .tmp is not an exe image");
    EXPECT(usn_path_is_exe_folded((const usn_u16*)exe_upper, (usn_u32)wcslen(exe_upper)),
           "uppercase .EXE extension accepted");
    EXPECT(usn_path_is_exe_folded((const usn_u16*)exe_short, (usn_u32)wcslen(exe_short)),
           "minimum 5-char a.exe accepted");
    EXPECT(!usn_path_is_exe_folded((const usn_u16*)not_exe, (usn_u32)wcslen(not_exe)),
           ".dll rejected");
    EXPECT(!usn_path_is_exe_folded((const usn_u16*)dot_exe, 0u),
           "empty length rejected");

    // PE header classification: extension-agnostic exe vs DLL detection.
    usn_u8 pe[0x100];
    memset(pe, 0, sizeof(pe));
    pe[0] = 'M'; pe[1] = 'Z';
    w32(pe + 0x3C, 0x80u);
    pe[0x80] = 'P'; pe[0x81] = 'E';
    w16(pe + 0x80 + 22, 0x0002u); // executable image
    EXPECT(usn_pe_is_exe_image(pe, sizeof(pe)) == 1, "PE exe detected without .exe extension");
    w16(pe + 0x80 + 22, 0x2002u); // DLL
    EXPECT(usn_pe_is_exe_image(pe, sizeof(pe)) == 0, "PE DLL rejected");
    w16(pe + 0x80 + 22, 0x0000u);
    EXPECT(usn_pe_is_exe_image(pe, sizeof(pe)) == 0, "non-executable PE image rejected");
    w32(pe + 0x3C, 0xFFFFu);
    EXPECT(usn_pe_is_exe_image(pe, sizeof(pe)) == 0, "out-of-range e_lfanew rejected");
    w32(pe + 0x3C, 0x80u);
    pe[0] = 'X';
    EXPECT(usn_pe_is_exe_image(pe, sizeof(pe)) == 0, "bad MZ rejected");
    EXPECT(usn_pe_is_exe_image(NULL, sizeof(pe)) == 0, "null image rejected");
    EXPECT(usn_pe_is_exe_image(pe, 0x40) == 0, "truncated image rejected");

    // LDR name pair validation before zeroing.
    const wchar_t ldr_full[] = L"\\SystemRoot\\System32\\drivers\\usnshield.sys";
    const wchar_t ldr_base[] = L"usnshield.sys";
    EXPECT(usn_ldr_names_valid((const usn_u16*)ldr_full, (usn_u32)(wcslen(ldr_full) * 2),
                               (const usn_u16*)ldr_base, (usn_u32)(wcslen(ldr_base) * 2)) == 1,
           "valid \\SystemRoot full/base .sys pair accepted");
    const wchar_t ldr_upper[] = L"USNSHIELD.SYS";
    EXPECT(usn_ldr_names_valid((const usn_u16*)ldr_full, (usn_u32)(wcslen(ldr_full) * 2),
                               (const usn_u16*)ldr_upper, (usn_u32)(wcslen(ldr_upper) * 2)) == 1,
           "LDR base match is case-insensitive");
    const wchar_t ldr_other[] = L"ntoskrnl.sys";
    EXPECT(usn_ldr_names_valid((const usn_u16*)ldr_full, (usn_u32)(wcslen(ldr_full) * 2),
                               (const usn_u16*)ldr_other, (usn_u32)(wcslen(ldr_other) * 2)) == 0,
           "base not matching full tail rejected");
    const wchar_t ldr_dll_path[] = L"\\SystemRoot\\System32\\drivers\\usnshield.dll";
    EXPECT(usn_ldr_names_valid((const usn_u16*)ldr_dll_path, (usn_u32)(wcslen(ldr_dll_path) * 2),
                               (const usn_u16*)ldr_base, (usn_u32)(wcslen(ldr_base) * 2)) == 0,
           "non-.sys full name rejected");
    const wchar_t ldr_noslash[] = L"C:\\Windows\\System32\\drivers\\usnshield.sys";
    EXPECT(usn_ldr_names_valid((const usn_u16*)ldr_noslash, (usn_u32)(wcslen(ldr_noslash) * 2),
                               (const usn_u16*)ldr_base, (usn_u32)(wcslen(ldr_base) * 2)) == 1,
           "full path with backslashes accepted");
    const wchar_t ldr_base_slash[] = L"drivers\\usnshield.sys";
    EXPECT(usn_ldr_names_valid((const usn_u16*)ldr_full, (usn_u32)(wcslen(ldr_full) * 2),
                               (const usn_u16*)ldr_base_slash, (usn_u32)(wcslen(ldr_base_slash) * 2)) == 0,
           "base name containing separator rejected");
    EXPECT(usn_ldr_names_valid((const usn_u16*)ldr_full, (usn_u32)(wcslen(ldr_full) * 2) - 1u,
                               (const usn_u16*)ldr_base, (usn_u32)(wcslen(ldr_base) * 2)) == 0,
           "odd byte length rejected");
    EXPECT(usn_ldr_names_valid((const usn_u16*)ldr_full, 0x402u,
                               (const usn_u16*)ldr_base, (usn_u32)(wcslen(ldr_base) * 2)) == 0,
           "oversized name rejected");

    // Drive-letter alias resolution.
    const usn_u16 tgt_c[] = { '\\','D','E','V','I','C','E','\\','H','A','R','D','D','I','S','K','V','O','L','U','M','E','3' };
    const usn_u16 *targets[26];
    usn_u32 tlens[26];
    memset(targets, 0, sizeof(targets));
    memset(tlens, 0, sizeof(tlens));
    targets[2] = tgt_c; tlens[2] = 23u;
    const wchar_t dos_path[] = L"c:\\Games\\Cheat\\Loader.exe";
    usn_u16 resolved[64];
    usn_u32 rchars = 0;
    EXPECT(usn_drive_alias_resolve((const usn_u16*)dos_path, (usn_u32)wcslen(dos_path), targets, tlens,
                                   resolved, 64, &rchars) == 1, "C: alias resolves");
    const wchar_t expect_path[] = L"\\DEVICE\\HARDDISKVOLUME3\\GAMES\\CHEAT\\LOADER.EXE";
    EXPECT(rchars == wcslen(expect_path) &&
           wmemcmp((const wchar_t*)resolved, expect_path, rchars) == 0, "alias target folded and joined");
    const wchar_t bad_drive[] = L"Q:\\x.exe";
    EXPECT(usn_drive_alias_resolve((const usn_u16*)bad_drive, (usn_u32)wcslen(bad_drive), targets, tlens,
                                   resolved, 64, &rchars) == 0, "unmounted drive alias rejected");
    const wchar_t relative[] = L"Games\\x.exe";
    EXPECT(usn_drive_alias_resolve((const usn_u16*)relative, (usn_u32)wcslen(relative), targets, tlens,
                                   resolved, 64, &rchars) == 0, "relative path rejected");
    EXPECT(usn_drive_alias_resolve((const usn_u16*)dos_path, (usn_u32)wcslen(dos_path), targets, tlens,
                                   resolved, 8, &rchars) == 0, "small output cap rejected");
    printf("ok   name helpers (unicode scan, folded substring, path prefix, exe extension, PE header, LDR names, drive alias)\n");
}

static void test_parse_v2(void) {
    usn_u8 rec[128];
    usn_u32 len = put_v2(rec, 0x1122334455667788ULL, 0x0000000000000005ULL, 0x1234, "Driver.sys");
    usn_record_view v;
    memset(&v, 0, sizeof(v));
    EXPECT(usn_record_parse(rec, len, &v) == 1, "V2 parses");
    EXPECT(v.record_length == len, "V2 length");
    EXPECT(v.major_version == 2, "V2 major");
    EXPECT(v.frn == 0x1122334455667788ULL, "V2 FRN");
    EXPECT(v.parent_frn == 5, "V2 parent FRN");
    EXPECT(v.usn == 0x1234, "V2 USN");
    EXPECT(v.reason == 0x100u, "V2 reason");
    EXPECT(v.file_attributes == 0x20u, "V2 attrs");
    EXPECT(v.file_name_length == 20, "V2 name length");
    EXPECT(v.file_name[0] == 'D' && v.file_name[9] == 's', "V2 name content");
    EXPECT(usn_record_parse(rec, len - 1, &v) == 0, "truncated V2 rejected");
    w32(rec, len + 3);
    EXPECT(usn_record_parse(rec, len + 3, &v) == 0, "misaligned V2 length rejected");
    printf("ok   parse V2\n");
}

static void test_parse_v3(void) {
    usn_u8 rec[128];
    usn_u32 len = put_v3(rec, 0x2000000000000ABCULL, 5ULL, 0x7777, "snapshot.dat");
    usn_record_view v;
    memset(&v, 0, sizeof(v));
    EXPECT(usn_record_parse(rec, len, &v) == 1, "V3 parses");
    EXPECT(v.major_version == 3, "V3 major");
    EXPECT(v.frn == 0x2000000000000ABCULL, "V3 FRN low 64");
    EXPECT(v.parent_frn == 5, "V3 parent FRN low 64");
    EXPECT(v.usn == 0x7777, "V3 USN");
    EXPECT(v.reason == 0x100u, "V3 reason");
    EXPECT(v.file_name_length == 24, "V3 name length");
    EXPECT(v.file_name[0] == 's' && v.file_name[8] == '.', "V3 name content");
    usn_u8 bad[128];
    usn_u32 bad_len = put_v3(bad, 1, 2, 3, "x");
    w16(bad + 74, 60u);
    EXPECT(usn_record_parse(bad, bad_len, &v) == 0, "V3 name offset below 76 rejected");
    usn_u8 v4[128];
    usn_u32 v4_len = put_v2(v4, 1, 2, 3, "x");
    w16(v4 + 4, 4u);
    EXPECT(usn_record_parse(v4, v4_len, &v) == 0, "unknown major rejected");
    printf("ok   parse V3\n");
}

static void test_inplace_mixed(void) {
    usn_u8 buf[1024], original[1024];
    usn_u8 r1[128], r2[128], r3[128], r4[128];
    usn_u32 l1 = put_v2(r1, 0x101, 0x10, 100, "alpha.dll");
    usn_u32 l2 = put_v2(r2, 0x202, 0x20, 200, "keep.txt");
    usn_u32 l3 = put_v3(r3, 0x303, 0x30, 300, "beta.dll");
    usn_u32 l4 = put_v3(r4, 0x404, 0x40, 400, "ALPHA.DLL");
    memset(buf, 0xAA, sizeof(buf));
    w64(buf, 0x0102030405060708ULL); // header NextUsn, must stay untouched
    usn_u32 at = 8;
    memcpy(buf + at, r1, l1); at += l1;
    memcpy(buf + at, r2, l2); at += l2;
    memcpy(buf + at, r3, l3); at += l3;
    memcpy(buf + at, r4, l4); at += l4;
    memcpy(original, buf, at);

    drop_ctx ctx;
    ctx.count = 2;
    ctx.hashes[0] = usn_hash_ascii("alpha.dll");
    ctx.hashes[1] = usn_hash_ascii("beta.dll");
    usn_cover_template tmpl[8];
    usn_u32 tn = build_templates(tmpl);

    usn_scrub_result r = usn_scrub_records_inplace(buf, at, 8u, drop_by_hash, &ctx, tmpl, tn);
    EXPECT(r.length == at, "in-place: length unchanged");
    EXPECT(r.next_usn == (usn_i64)0x0102030405060708ULL, "in-place: next_usn reported untouched");
    EXPECT(r.records_seen == 4, "in-place: 4 records seen");
    EXPECT(r.records_dropped == 3, "in-place: 3 records covered");
    EXPECT(r.records_kept == 1, "in-place: 1 record kept");
    EXPECT(r.records_skipped == 0, "in-place: nothing skipped");
    EXPECT(r.renumbered == 0, "in-place: never renumbered");
    EXPECT(r.cover_bytes == l1 + l3 + l4, "in-place: cover byte total");
    EXPECT(usn_rd64(buf) == 0x0102030405060708ULL, "in-place: header bytes untouched");
    EXPECT(memcmp(buf + 8 + l1, r2, l2) == 0, "in-place: kept record bytes preserved at same offset");

    // Dropped V2 record: covered in place with template FRN/parent/name, same length/USN/time.
    usn_record_view v1;
    EXPECT(usn_record_parse(buf + 8, l1, &v1) == 1, "V2 cover parses");
    EXPECT(v1.record_length == l1 && v1.major_version == 2, "V2 cover keeps length and major");
    EXPECT(v1.frn == 0x1001ULL && v1.parent_frn == 0x77ULL, "V2 cover uses harvested template FRN/parent");
    EXPECT(v1.usn == 100 && v1.timestamp == (usn_i64)TEST_TS, "V2 cover preserves USN and timestamp");
    EXPECT((v1.reason & 0x80000000u) != 0, "V2 cover carries CLOSE reason");
    EXPECT(v1.file_name_length == 12u, "V2 cover name length fits template");
    EXPECT(usn_hash_name(v1.file_name, v1.file_name_length) == usn_hash_ascii("at.exe"),
           "V2 cover basename is the template basename");

    // Dropped V3 record: low-64 FRNs filled, high-64 zero, offset/size preserved.
    usn_record_view v3;
    usn_u32 off3 = 8u + l1 + l2;
    EXPECT(usn_record_parse(buf + off3, l3, &v3) == 1, "V3 cover parses");
    EXPECT(v3.record_length == l3 && v3.major_version == 3, "V3 cover keeps length and major");
    EXPECT(v3.frn == 0x1001ULL && v3.parent_frn == 0x77ULL, "V3 cover uses template FRNs");
    EXPECT(usn_rd64(buf + off3 + 16) == 0 && usn_rd64(buf + off3 + 32) == 0, "V3 cover high-64 FRNs zero");
    EXPECT(v3.usn == 300 && v3.timestamp == (usn_i64)TEST_TS, "V3 cover preserves USN and timestamp");
    EXPECT(usn_hash_name(v3.file_name, v3.file_name_length) == usn_hash_ascii("at.exe"),
           "V3 cover basename is the template basename");

    // Aligned 12-char basename slot picks the 12-char template exactly.
    usn_u8 big[128];
    usn_u32 lb = put_v2(big, 0x9, 0x9, 555, "original.txt"); // 12 chars -> 84 bytes
    usn_scrub_result rb = usn_scrub_records_inplace(big, lb, 0u, drop_always, NULL, tmpl, tn);
    usn_record_view vb;
    EXPECT(rb.records_dropped == 1 && usn_record_parse(big, lb, &vb) == 1, "12-char slot covered");
    EXPECT(vb.frn == 0x1003ULL && vb.file_name_length == 24u, "12-char slot picks 12-char template");
    EXPECT(usn_hash_name(vb.file_name, vb.file_name_length) == usn_hash_ascii("kernel32.dll"),
           "12-char template name exact");

    // No drops: buffer byte-identical.
    usn_u8 same[1024];
    memcpy(same, original, at);
    drop_ctx empty;
    empty.count = 0;
    usn_scrub_result r0 = usn_scrub_records_inplace(same, at, 8u, drop_by_hash, &empty, tmpl, tn);
    EXPECT(r0.records_seen == 4 && r0.records_dropped == 0 && r0.cover_bytes == 0, "no-drop counters");
    EXPECT(memcmp(same, original, at) == 0, "no-drop buffer identical");
    printf("ok   in-place mixed V2/V3 cover substitution\n");
}

static void test_inplace_edges(void) {
    usn_cover_template tmpl[8];
    usn_u32 tn = build_templates(tmpl);

    // All dropped: length and header unchanged; every slot becomes a valid cover record.
    usn_u8 all[512];
    memset(all, 0xEE, sizeof(all));
    w64(all, 0xDEADBEEFCAFEF00DULL);
    usn_u8 r2[128], r3[128];
    usn_u32 l2 = put_v2(r2, 1, 2, 10, "keep1.txt");
    usn_u32 l3 = put_v3(r3, 3, 4, 20, "keep2.txt");
    memcpy(all + 8, r2, l2);
    memcpy(all + 8 + l2, r3, l3);
    usn_u32 at = 8 + l2 + l3;
    usn_scrub_result ra = usn_scrub_records_inplace(all, at, 8u, drop_always, NULL, tmpl, tn);
    EXPECT(ra.records_seen == 2 && ra.records_dropped == 2 && ra.records_kept == 0, "all-dropped counters");
    EXPECT(ra.length == at && usn_rd64(all) == 0xDEADBEEFCAFEF00DULL, "all-dropped keeps length/header");
    usn_record_view va, vb;
    EXPECT(usn_record_parse(all + 8, l2, &va) == 1 && va.major_version == 2 &&
           va.frn == 0x1001ULL && va.usn == 10, "all-dropped V2 slot covered at original offset");
    EXPECT(usn_record_parse(all + 8 + l2, l3, &vb) == 1 && vb.major_version == 3 &&
           vb.frn == 0x1001ULL && vb.usn == 20, "all-dropped V3 slot covered at original offset");

    // READ_FILE_USN_DATA shape: header_len == 0, single record, length preserved.
    usn_u8 single[256];
    usn_u32 ls = put_v2(single, 0x55, 0x66, 77, "JournalTrace.exe");
    usn_u32 orig_ls = ls;
    usn_scrub_result rs = usn_scrub_records_inplace(single, ls, 0u, drop_always, NULL, tmpl, tn);
    usn_record_view vs;
    EXPECT(rs.length == orig_ls && rs.records_seen == 1 && rs.records_dropped == 1,
           "headerless single record scrubbed in place");
    EXPECT(usn_record_parse(single, orig_ls, &vs) == 1 && vs.major_version == 2 &&
           vs.record_length == orig_ls && vs.frn == 0x1003ULL &&
           usn_hash_name(vs.file_name, vs.file_name_length) == usn_hash_ascii("kernel32.dll") &&
           vs.usn == 77,
           "headerless single record replaced by best-fitting cover template");
    usn_u8 keep[256];
    ls = put_v2(keep, 0x55, 0x66, 77, "visible.txt");
    orig_ls = ls;
    drop_ctx none;
    none.count = 0;
    usn_scrub_result rk = usn_scrub_records_inplace(keep, ls, 0u, drop_by_hash, &none, tmpl, tn);
    EXPECT(rk.records_seen == 1 && rk.records_dropped == 0 && rk.length == orig_ls, "headerless kept untouched");

    // Minimum-size V2 (60 bytes, empty name) and V3 (76 bytes, empty name): fallback still valid.
    usn_u8 tiny2[64], tiny3[80];
    usn_u32 t2 = put_v2(tiny2, 1, 2, 5, "");
    usn_u32 t3 = put_v3(tiny3, 1, 2, 6, "");
    EXPECT(t2 == 60u && t3 == 76u, "synthetic empty-name records hit minimum sizes");
    usn_scrub_result rt2 = usn_scrub_records_inplace(tiny2, t2, 0u, drop_always, NULL, tmpl, tn);
    usn_scrub_result rt3 = usn_scrub_records_inplace(tiny3, t3, 0u, drop_always, NULL, tmpl, tn);
    usn_record_view vt2, vt3;
    EXPECT(rt2.records_dropped == 1 && usn_record_parse(tiny2, t2, &vt2) == 1 &&
           vt2.record_length == 60u && vt2.frn != 0 && (vt2.frn >> 48) == 0x30ULL,
           "60-byte V2 covered by synthetic FRN with zero-length name");
    EXPECT(rt3.records_dropped == 1 && usn_record_parse(tiny3, t3, &vt3) == 1 &&
           vt3.record_length == 76u && vt3.frn != 0 && vt3.file_name_length == 0,
           "76-byte V3 covered with zero-length name");

    // 64-byte V2 (2-char name) fits the 2-char template; 68-byte (4-char name) falls back.
    usn_u8 t64[68], t68[72];
    usn_u32 l64 = put_v2(t64, 1, 2, 7, "xy");
    usn_u32 l68 = put_v2(t68, 1, 2, 8, "abcd");
    usn_scrub_records_inplace(t64, l64, 0u, drop_always, NULL, tmpl, tn);
    usn_scrub_records_inplace(t68, l68, 0u, drop_always, NULL, tmpl, tn);
    usn_record_view v64, v68;
    EXPECT(l64 == 64u && usn_record_parse(t64, l64, &v64) == 1 && v64.frn == 0x1002ULL &&
           v64.file_name_length == 4u, "64-byte slot selects 2-char template");
    EXPECT(l68 == 68u && usn_record_parse(t68, l68, &v68) == 1 && v68.frn == 0x1002ULL &&
           v68.file_name_length == 4u, "68-byte slot fits the 2-char template within alignment slack");

    // Empty bank: still valid length-preserving cover.
    usn_u8 nb[128];
    usn_u32 lnb = put_v2(nb, 9, 9, 9, "kernel32.dll");
    usn_scrub_result rn = usn_scrub_records_inplace(nb, lnb, 0u, drop_always, NULL, NULL, 0);
    usn_record_view vnb;
    EXPECT(rn.records_dropped == 1 && usn_record_parse(nb, lnb, &vnb) == 1 && vnb.frn != 0,
           "empty template bank falls back to valid synthetic cover");

    // Unknown-major framed record: skipped and left byte-identical; following record still scrubbed.
    usn_u8 v4[128], mix[512];
    usn_u32 lv4 = put_v2(v4, 0x505, 0x50, 500, "unknown.bin");
    w16(v4 + 4, 4u);
    usn_u8 good[128];
    usn_u32 lgood = put_v2(good, 0x606, 0x60, 600, "dropme.bin");
    memcpy(mix, v4, lv4);
    memcpy(mix + lv4, good, lgood);
    usn_scrub_result ru = usn_scrub_records_inplace(mix, lv4 + lgood, 0u, drop_always, NULL, tmpl, tn);
    EXPECT(ru.records_seen == 1 && ru.records_dropped == 1 && ru.records_skipped == 1,
           "V4 framed record counted skipped, not seen");
    EXPECT(ru.framing_error == 0, "V4 record has a valid frame length (no framing error)");
    EXPECT(memcmp(mix, v4, lv4) == 0, "V4 record bytes left untouched");
    usn_record_view vg;
    EXPECT(usn_record_parse(mix + lv4, lgood, &vg) == 1 && vg.frn == 0x1001ULL,
           "record after V4 still covered in place");

    // Trailing sub-header bytes stay untouched.
    usn_u8 tail[256];
    memset(tail, 0x11, sizeof(tail));
    w64(tail, 0x99ULL);
    usn_u8 tr[128];
    usn_u32 lt = put_v2(tr, 1, 2, 3, "drop.bin");
    memcpy(tail + 8, tr, lt);
    tail[8 + lt] = 'X'; tail[8 + lt + 1] = 'Y'; tail[8 + lt + 2] = 'Z';
    usn_scrub_result rtail = usn_scrub_records_inplace(tail, 8 + lt + 3, 8u, drop_always, NULL, tmpl, tn);
    EXPECT(rtail.records_dropped == 1 && memcmp(tail + 8 + lt, "XYZ", 3) == 0,
           "trailing sub-header bytes preserved");
    EXPECT(rtail.framing_error == 1, "trailing partial frame flags framing_error for fail-closed caller");
    EXPECT(tail[8 + lt + 3] == 0x11, "bytes beyond supplied length untouched");

    // Invalid RecordLength: scan stops and sets framing_error; later bytes stay untouched in core
    // (the driver discards the whole record area and returns the header only).
    usn_u8 badframe[256];
    memset(badframe, 0x22, sizeof(badframe));
    w64(badframe, 0x77ULL);
    w32(badframe + 8, 0xFFFFFFF0u);
    memcpy(badframe + 12, tr, lt);
    usn_scrub_result rbad = usn_scrub_records_inplace(badframe, 12 + lt, 8u, drop_always, NULL, tmpl, tn);
    EXPECT(rbad.framing_error == 1 && rbad.records_seen == 0 && rbad.records_dropped == 0,
           "invalid RecordLength stops scan and flags framing_error");
    EXPECT(memcmp(badframe + 12, tr, lt) == 0, "bytes after invalid RecordLength are not modified by core");

    // Short/NULL inputs are returned unchanged.
    usn_scrub_result rnul = usn_scrub_records_inplace(NULL, 64, 8u, drop_always, NULL, tmpl, tn);
    EXPECT(rnul.length == 64 && rnul.records_seen == 0, "NULL buffer reported unchanged");
    usn_u8 small[16];
    memset(small, 0xCC, sizeof(small));
    usn_scrub_result rshort = usn_scrub_records_inplace(small, 8, 8u, drop_always, NULL, tmpl, tn);
    EXPECT(rshort.length == 8 && rshort.records_seen == 0 && small[0] == 0xCC, "header-only buffer untouched");
    printf("ok   in-place edges (hide-all, headerless, minimum sizes, V4, tail)\n");
}

// --- raw MFT record fixture -----------------------------------------------------------------

// Builds a 1024-byte MFT FILE record with one resident $FILE_NAME attribute. On-disk sector-end
// words carry the update sequence number; USA at 0x30 holds the replacements 0xAAAA/0xBBBB.
static void put_mft_record(usn_u8* rec, const char* name, usn_u64 parent, usn_u32 attributes) {
    memset(rec, 0, 1024);
    w32(rec + 0, 0x454C4946u); // 'FILE'
    w16(rec + 4, 0x30u);       // USA offset
    w16(rec + 6, 3u);          // USA count for 1024 bytes / 512
    w16(rec + 20, 0x38u);      // first attribute offset
    w16(rec + 0x30, 1u);       // update sequence number
    w16(rec + 0x32, 0xAAAAu);
    w16(rec + 0x34, 0xBBBBu);
    w16(rec + 510, 1u);        // sector 0 end matches USN
    w16(rec + 1022, 1u);       // sector 1 end matches USN

    usn_u8* attr = rec + 0x38;
    usn_u32 name_chars = (usn_u32)strlen(name);
    usn_u32 val_len = 0x42u + name_chars * 2u;
    usn_u32 alen = (24u + val_len + 7u) & ~7u;
    w32(attr + 0, 0x30u);          // $FILE_NAME
    w32(attr + 4, alen);
    attr[8] = 0;                   // resident
    attr[9] = 0;                   // attr name length
    w16(attr + 10, 0);
    w16(attr + 12, 0);
    w16(attr + 14, 0);
    w32(attr + 16, val_len);
    w16(attr + 20, 24u);           // value offset
    attr[22] = 0;
    attr[23] = 0;
    usn_u8* fn = attr + 24;
    w64(fn + 0, parent);
    w32(fn + 0x38, attributes);
    fn[0x40] = (usn_u8)name_chars;
    fn[0x41] = 3;                  // Win32 namespace
    for (usn_u32 i = 0; i < name_chars; ++i) w16(fn + 0x42 + i * 2, (usn_u16)(unsigned char)name[i]);
    w32(attr + alen, 0xFFFFFFFFu); // end marker
    w32(rec + 24, 0x38u + alen + 4u); // bytes in use
}

typedef struct mft_match_ctx {
    usn_u64 frn;
    usn_u64 parent;
    usn_u64 name_hash;
} mft_match_ctx;

static int test_mft_match(void* pctx, const usn_record_view* v) {
    mft_match_ctx* c = (mft_match_ctx*)pctx;
    if (c->frn != 0 && v->frn == c->frn) return 1;
    if (c->parent != 0 && v->parent_frn == c->parent) return 1;
    if (c->name_hash != 0 && v->file_name_length >= 2u &&
        usn_hash_name(v->file_name, v->file_name_length) == c->name_hash) return 1;
    return 0;
}

static void test_mft_record_scan(void) {
    usn_u8 rec[1024], work[1024];
    put_mft_record(rec, "hidden.sys", 0x2222ULL, 0x20u);

    // Fixup application turns the on-disk sector-end words into the saved replacements.
    memcpy(work, rec, sizeof(work));
    EXPECT(usn_mft_apply_fixups(work, sizeof(work)) == 1, "MFT fixups applied");
    EXPECT(usn_rd16(work + 510) == 0xAAAAu && usn_rd16(work + 1022) == 0xBBBBu,
           "MFT sector-end words restored from USA");
    usn_u8 bad[1024];
    memcpy(bad, rec, sizeof(bad));
    bad[0] = 'X';
    EXPECT(usn_mft_apply_fixups(bad, sizeof(bad)) == 0, "non-FILE record rejected");
    EXPECT(usn_mft_apply_fixups(rec, 48) == 0, "truncated MFT record rejected");

    mft_match_ctx c;
    memset(&c, 0, sizeof(c));
    c.name_hash = usn_hash_ascii("hidden.sys");
    memcpy(work, rec, sizeof(work));
    EXPECT(usn_mft_record_hidden(work, sizeof(work), 0x999ULL, test_mft_match, &c) == 1,
           "MFT record hidden by folded basename");

    memset(&c, 0, sizeof(c));
    c.name_hash = usn_hash_ascii("HIDDEN.SYS");
    memcpy(work, rec, sizeof(work));
    EXPECT(usn_mft_record_hidden(work, sizeof(work), 0x999ULL, test_mft_match, &c) == 1,
           "MFT basename matching is case-folded");

    memset(&c, 0, sizeof(c));
    c.frn = 0x999ULL;
    memcpy(work, rec, sizeof(work));
    EXPECT(usn_mft_record_hidden(work, sizeof(work), 0x999ULL, test_mft_match, &c) == 1,
           "MFT record hidden directly by record FRN");

    memset(&c, 0, sizeof(c));
    c.parent = 0x2222ULL;
    memcpy(work, rec, sizeof(work));
    EXPECT(usn_mft_record_hidden(work, sizeof(work), 0x999ULL, test_mft_match, &c) == 1,
           "MFT record hidden via protected parent directory FRN");

    memset(&c, 0, sizeof(c));
    c.name_hash = usn_hash_ascii("visible.txt");
    c.parent = 0x3333ULL;
    memcpy(work, rec, sizeof(work));
    EXPECT(usn_mft_record_hidden(work, sizeof(work), 0x999ULL, test_mft_match, &c) == 0,
           "unrelated MFT record is not hidden");

    int valid = 0, attr_list = 0;
    memcpy(work, rec, sizeof(work));
    EXPECT(usn_mft_record_scan_ex(work, sizeof(work), 0x999ULL, test_mft_match, &c,
                                  &valid, &attr_list) == 0 && valid == 1 && attr_list == 0,
           "well-formed unrelated MFT record verifies clean");

    // Insert a resident $ATTRIBUTE_LIST (type 0x20) before the end marker.
    usn_u8 with_list[1024];
    memcpy(with_list, rec, sizeof(with_list));
    usn_u32 used = usn_rd32(with_list + 24);
    usn_u32 end_off = used - 4u;
    memset(with_list + end_off, 0, 24u);
    w32(with_list + end_off + 0, 0x20u);
    w32(with_list + end_off + 4, 24u);
    with_list[end_off + 8] = 0;
    w32(with_list + end_off + 16, 0);
    w16(with_list + end_off + 20, 24u);
    w32(with_list + end_off + 24, 0xFFFFFFFFu);
    w32(with_list + 24, used + 24u);
    memcpy(work, with_list, sizeof(work));
    valid = 0;
    attr_list = 0;
    EXPECT(usn_mft_record_scan_ex(work, sizeof(work), 0x999ULL, test_mft_match, &c,
                                  &valid, &attr_list) == 0 && valid == 1 && attr_list == 1,
           "MFT record with $ATTRIBUTE_LIST flags extension-record fail-closed");

    // Missing end marker: chain incomplete, record must be treated as unverifiable.
    usn_u8 no_end[1024];
    memcpy(no_end, rec, sizeof(no_end));
    w32(no_end + usn_rd32(no_end + 24) - 4u, 0u);
    memcpy(work, no_end, sizeof(work));
    valid = 1;
    EXPECT(usn_mft_record_scan_ex(work, sizeof(work), 0x999ULL, test_mft_match, &c,
                                  &valid, &attr_list) == 0 && valid == 0,
           "unterminated MFT attribute chain is unverifiable");
    printf("ok   raw MFT FILE record scan\n");
}

// ---- synthetic regf hive for the offline BAM hive scrubber --------------------------------
// Layout mirrors tools/gen_bam_hive.py: hbin at 0x1000 (0x20-byte header), cells 8-byte aligned,
// nk (ASCII flag 0x20), lf subkey lists, vk (ASCII flag 1), inline + external data cells.
//   Select\Current = 1
//   ControlSet001\Services\bam\State\UserSettings\S-1-5-21-1
//       \Device\HarddiskVolume3\Games\Free Fire\Phantom.exe   (policy match, ordinary data)
//       \Device\HarddiskVolume3\Games\Free Fire\keep_me.exe   (kept)
static usn_u8 g_hive[0x8000];
static size_t g_hive_pos;
static size_t g_hive_end;

static usn_u32 hcell(const void* payload, size_t len) {
    while ((0x1000u + g_hive_pos) % 8u != 0) g_hive_pos++;
    size_t size = (4u + len + 7u) & ~7u;
    if (size < 8u) size = 8u;
    usn_u32 off = (usn_u32)g_hive_pos;
    usn_i32 neg = -(usn_i32)size;
    memcpy(g_hive + 0x1000u + g_hive_pos, &neg, 4);
    memcpy(g_hive + 0x1000u + g_hive_pos + 4, payload, len);
    memset(g_hive + 0x1000u + g_hive_pos + 4 + len, 0, size - 4u - len);
    g_hive_pos += size;
    if (g_hive_pos > g_hive_end) g_hive_end = g_hive_pos;
    return off;
}

static usn_u32 hn_k(const char* name, usn_u32 skc, usn_u32 skl, usn_u32 vc, usn_u32 vl) {
    usn_u8 b[0x4C + 96];
    memset(b, 0, sizeof(b));
    size_t n = strlen(name);
    b[0] = 'n'; b[1] = 'k';
    w16(b + 2, 0x20u);
    w32(b + 0x14, skc);
    w32(b + 0x1C, skl);
    w32(b + 0x24, vc);
    w32(b + 0x28, vl);
    w16(b + 0x48, (usn_u16)n);
    memcpy(b + 0x4C, name, n);
    return hcell(b, 0x4C + n);
}

static usn_u32 hn_vk(const char* name, const usn_u8* data, usn_u32 dlen, usn_u32 dtype, int inline_data) {
    usn_u8 b[0x14 + 128];
    memset(b, 0, sizeof(b));
    size_t n = strlen(name);
    usn_u32 doff;
    usn_u32 dsize;
    if (inline_data) {
        dsize = 0x80000000u | dlen;
        usn_u32 v = 0;
        memcpy(&v, data, dlen);
        doff = v;
    } else {
        dsize = dlen;
        doff = hcell(data, dlen);
    }
    b[0] = 'v'; b[1] = 'k';
    w16(b + 2, (usn_u16)n);
    w32(b + 4, dsize);
    w32(b + 8, doff);
    w32(b + 0xC, dtype);
    w16(b + 0x10, 0x0001u); // ASCII name
    memcpy(b + 0x14, name, n);
    return hcell(b, 0x14 + n);
}

static usn_u32 hn_list(const usn_u32* offs, usn_u32 n, int lf) {
    usn_u8 b[4 + 8 * 16];
    memset(b, 0, sizeof(b));
    b[0] = (usn_u8)(lf ? 'l' : 0);
    b[1] = (usn_u8)(lf ? 'f' : 0);
    w16(b + 2, (usn_u16)n);
    for (usn_u32 i = 0; i < n; ++i) w32(b + 4 + i * (lf ? 8u : 4u), offs[i]);
    return hcell(b, 4u + n * (lf ? 8u : 4u));
}

// Value lists are a raw array of u32 vk offsets (no signature or count header).
static usn_u32 hn_vlist(const usn_u32* offs, usn_u32 n) {
    usn_u8 b[4 * 16];
    for (usn_u32 i = 0; i < n; ++i) w32(b + i * 4, offs[i]);
    return hcell(b, (size_t)n * 4u);
}

static usn_u32 hn_lf1(usn_u32 child) { return hn_list(&child, 1, 1); }

static size_t hive_build(void) {
    memset(g_hive, 0, sizeof(g_hive));
    g_hive_pos = 0x20u; // after hbin header
    g_hive_end = 0x20u;
    static const char k_phantom[] = "\\Device\\HarddiskVolume3\\Games\\Free Fire\\Phantom.exe";
    static const char k_keep[] = "\\Device\\HarddiskVolume3\\Games\\Free Fire\\keep_me.exe";
    usn_u8 ftd[8];
    w64(ftd, 132000000000000000ULL);
    usn_u32 v_phantom = hn_vk(k_phantom, ftd, 8, 11, 0);
    usn_u32 v_keep = hn_vk(k_keep, ftd, 8, 11, 0);
    usn_u32 vlist[2] = { v_phantom, v_keep };
    usn_u32 vl = hn_vlist(vlist, 2);
    usn_u32 sid = hn_k("S-1-5-21-1", 0, USN_HIVE_NIL, 2, vl);
    usn_u32 us = hn_k("UserSettings", 1, hn_lf1(sid), 0, USN_HIVE_NIL);
    usn_u32 st = hn_k("State", 1, hn_lf1(us), 0, USN_HIVE_NIL);
    usn_u32 bam = hn_k("bam", 1, hn_lf1(st), 0, USN_HIVE_NIL);
    usn_u32 svc = hn_k("Services", 1, hn_lf1(bam), 0, USN_HIVE_NIL);
    usn_u32 cs1 = hn_k("ControlSet001", 1, hn_lf1(svc), 0, USN_HIVE_NIL);
    usn_u8 one[4];
    w32(one, 1);
    usn_u32 v_cur = hn_vk("Current", one, 4, 4, 1);
    usn_u32 sel = hn_k("Select", 0, USN_HIVE_NIL, 1, hn_vlist(&v_cur, 1));
    usn_u32 root_list[2] = { cs1, sel };
    usn_u32 root = hn_k("ROOT", 2, hn_list(root_list, 2, 1), 0, USN_HIVE_NIL);
    size_t hbin_size = g_hive_end;
    // Pad the hbin to a 0x1000 multiple with a trailing free cell.
    size_t total = 0x1000u + hbin_size;
    size_t padded = (total + 0xFFFu) & ~0xFFFu;
    size_t rem = padded - total;
    if (rem != 0 && rem < 8u) { padded += 0x1000u; rem = padded - total; }
    if (rem != 0) {
        usn_i32 free_size = (usn_i32)rem;
        memcpy(g_hive + total, &free_size, 4);
    }
    hbin_size = padded - 0x1000u;
    memcpy(g_hive + 0x1000u, "hbin", 4);
    w32(g_hive + 0x1000u + 4, 0);
    w32(g_hive + 0x1000u + 8, (usn_u32)hbin_size);
    memcpy(g_hive, "regf", 4);
    w32(g_hive + 4, 1);
    w32(g_hive + 8, 1);
    w32(g_hive + 0x14, 1);
    w32(g_hive + 0x18, 5);
    w32(g_hive + 0x1C, 1);
    w32(g_hive + 0x20, 1);
    w32(g_hive + 0x24, root);
    w32(g_hive + 0x28, (usn_u32)hbin_size);
    w32(g_hive + 0x2C, 1);
    return padded;
}

static int hive_has_bytes(const usn_u8* hay, size_t n, const void* needle, size_t k) {
    for (size_t i = 0; i + k <= n; ++i) {
        if (memcmp(hay + i, needle, k) == 0) return 1;
    }
    return 0;
}

static void test_hive_scrub(void) {
    size_t total = hive_build();
    // Compute the base-block checksum over the assembled buffer.
    usn_hive h;
    memset(&h, 0, sizeof(h));
    h.d = g_hive;
    h.len = total;
    usn_hive_finalize(&h);

    static const char k_base[] = "Phantom.exe"; // basename stored inside the BAM value name
    const size_t k_blen = sizeof(k_base) - 1u;
    usn_u8 asc[16];
    for (size_t i = 0; i < k_blen; ++i) asc[i] = (usn_u8)k_base[i];
    usn_u8 u16[32];
    for (size_t i = 0; i < k_blen; ++i) { u16[i * 2] = asc[i]; u16[i * 2 + 1] = 0; }
    EXPECT(hive_has_bytes(g_hive, total, asc, k_blen) == 1, "synthetic hive contains Phantom.exe before scrub");

    EXPECT(usn_hive_open_mem(&h, g_hive, total, 0) == 1, "synthetic hive parses as regf");
    usn_hive_policy policy;
    usn_hive_policy_build(&policy, L"Phantom.exe", NULL, 1);
    usn_hive_scrub_result dry;
    EXPECT(usn_hive_scrub_mem(&h, L"auto", &policy, 0, 1, 0, &dry, NULL, 0) == 1, "dry-run scrub resolves Select\\Current");
    EXPECT(dry.matched == 1 && dry.dry_run == 1, "dry-run finds exactly one matching value");
    EXPECT(hive_has_bytes(g_hive, total, asc, k_blen) == 1, "dry-run writes nothing");

    usn_hive_scrub_result res;
    EXPECT(usn_hive_scrub_mem(&h, L"auto", &policy, 0, 0, 0, &res, NULL, 0) == 1, "scrub completes on synthetic hive");
    EXPECT(res.matched == 1 && res.removed == 1 && res.kept == 1, "scrub removes the match and keeps the other value");
    EXPECT(hive_has_bytes(g_hive, total, asc, k_blen) == 0 && hive_has_bytes(g_hive, total, u16, k_blen * 2) == 0,
           "removed name is gone from raw bytes after zero_free_cells");
    EXPECT(hive_has_bytes(g_hive, total, "keep_me.exe", 12) == 1, "non-matching value survives");

    // Re-open the mutated buffer: the hive must still parse and report zero matches.
    usn_hive vh;
    EXPECT(usn_hive_open_mem(&vh, g_hive, total, 0) == 1, "scrubbed hive still parses");
    WCHAR rel[256];
    usn_u32 vnk = USN_HIVE_NIL;
    EXPECT(usn_hive_resolve_bam_key(&vh, L"auto", rel, 256u, &vnk) == 1 && vnk != USN_HIVE_NIL,
           "BAM key resolves after scrub");
    int left = -1;
    EXPECT(usn_hive_count_matching(&vh, vnk, &policy, &left) == 1 && left == 0, "zero policy matches remain after scrub");
    usn_hive vh2;
    EXPECT(usn_hive_open_mem(&vh2, g_hive, total, 0) == 1 && usn_hive_count_matching(&vh2, vnk, &policy, &left) == 1 && left == 0,
           "no hidden residue via second pass");

    // A policy matching nothing removes nothing (kept count preserved).
    usn_hive_policy empty;
    usn_hive_policy_build(&empty, L"does_not_exist.exe", NULL, 1);
    usn_hive_scrub_result none;
    EXPECT(usn_hive_scrub_mem(&vh, L"auto", &empty, 0, 1, 0, &none, NULL, 0) == 1 && none.matched == 0 && none.kept == 1,
           "policy with no match reports kept=1, matched=0");

    // Malformed hive: truncated bins size must be rejected.
    g_hive[0x28] = 0xFF; g_hive[0x29] = 0xFF; g_hive[0x2A] = 0xFF; g_hive[0x2B] = 0x7F;
    usn_hive bad;
    EXPECT(usn_hive_open_mem(&bad, g_hive, total, 0) == 0, "oversized bins_size is rejected");
    printf("ok   offline BAM hive scrub (synthetic regf)\n");
}

// ---- synthetic Amcache.hve layout for the non-BAM hive cleaner ------------------------------
//   Root\InventoryApplicationFile\11111111  (LowerCaseLongPath = ...\Phantom.exe)       match
//   Root\InventoryApplicationFile\22222222  (LowerCaseLongPath = ...\keep_me.exe)       kept
//   Root\File\<volume>\0000000000000001      (Name = ...\MoonV2Loader.exe)              match
//   Root\File\<volume>\0000000000000002      (Name = ...\keep_me.exe)                   kept
static size_t put_utf16_ascii(usn_u8* out, size_t cap, const char* ascii) {
    size_t n = strlen(ascii);
    if ((n + 1) * 2 > cap) return 0;
    for (size_t i = 0; i <= n; ++i) { out[i * 2] = (usn_u8)ascii[i]; out[i * 2 + 1] = 0; }
    return (n + 1) * 2;
}

static size_t hive_build_amcache(void) {
    memset(g_hive, 0, sizeof(g_hive));
    g_hive_pos = 0x20u;
    g_hive_end = 0x20u;
    usn_u8 u16[256];
    size_t dl;

    dl = put_utf16_ascii(u16, sizeof(u16), "\\Device\\HarddiskVolume3\\Games\\Free Fire\\Phantom.exe");
    usn_u32 vp = hn_vk("LowerCaseLongPath", u16, (usn_u32)dl, 1, 0);
    usn_u32 lp = hn_vlist(&vp, 1);
    usn_u32 e_phantom = hn_k("11111111", 0, USN_HIVE_NIL, 1, lp);
    dl = put_utf16_ascii(u16, sizeof(u16), "\\Device\\HarddiskVolume3\\Games\\Free Fire\\keep_me.exe");
    usn_u32 vk = hn_vk("LowerCaseLongPath", u16, (usn_u32)dl, 1, 0);
    usn_u32 lk = hn_vlist(&vk, 1);
    usn_u32 e_keep = hn_k("22222222", 0, USN_HIVE_NIL, 1, lk);
    usn_u32 inv_children[2] = { e_phantom, e_keep };
    usn_u32 inv = hn_k("InventoryApplicationFile", 1, hn_list(inv_children, 2, 1), 0, USN_HIVE_NIL);

    dl = put_utf16_ascii(u16, sizeof(u16), "\\Device\\HarddiskVolume3\\Games\\MoonV2Loader.exe");
    usn_u32 vn1 = hn_vk("Name", u16, (usn_u32)dl, 1, 0);
    usn_u32 ln1 = hn_vlist(&vn1, 1);
    usn_u32 f1 = hn_k("0000000000000001", 0, USN_HIVE_NIL, 1, ln1);
    dl = put_utf16_ascii(u16, sizeof(u16), "\\Device\\HarddiskVolume3\\Games\\keep_me.exe");
    usn_u32 vn2 = hn_vk("Name", u16, (usn_u32)dl, 1, 0);
    usn_u32 ln2 = hn_vlist(&vn2, 1);
    usn_u32 f2 = hn_k("0000000000000002", 0, USN_HIVE_NIL, 1, ln2);
    usn_u32 vol_children[2] = { f1, f2 };
    usn_u32 vol = hn_k("00000000-0000-0000-0000-000000000000", 1, hn_list(vol_children, 2, 1), 0, USN_HIVE_NIL);
    usn_u32 file_key = hn_k("File", 1, hn_lf1(vol), 0, USN_HIVE_NIL);
    usn_u32 root_children[2] = { inv, file_key };
    usn_u32 root_sub = hn_k("Root", 2, hn_list(root_children, 2, 1), 0, USN_HIVE_NIL);
    usn_u32 root = hn_k("ROOT", 1, hn_lf1(root_sub), 0, USN_HIVE_NIL);

    size_t hbin_size = g_hive_end;
    size_t total = 0x1000u + hbin_size;
    size_t padded = (total + 0xFFFu) & ~0xFFFu;
    size_t rem = padded - total;
    if (rem != 0 && rem < 8u) { padded += 0x1000u; rem = padded - total; }
    if (rem != 0) {
        usn_i32 free_size = (usn_i32)rem;
        memcpy(g_hive + total, &free_size, 4);
    }
    hbin_size = padded - 0x1000u;
    memcpy(g_hive + 0x1000u, "hbin", 4);
    w32(g_hive + 0x1000u + 4, 0);
    w32(g_hive + 0x1000u + 8, (usn_u32)hbin_size);
    memcpy(g_hive, "regf", 4);
    w32(g_hive + 4, 1);
    w32(g_hive + 8, 1);
    w32(g_hive + 0x14, 1);
    w32(g_hive + 0x18, 5);
    w32(g_hive + 0x1C, 1);
    w32(g_hive + 0x20, 1);
    w32(g_hive + 0x24, root);
    w32(g_hive + 0x28, (usn_u32)hbin_size);
    w32(g_hive + 0x2C, 1);
    return padded;
}

static size_t put_rd_binary(usn_u8* out, const char* ascii) {
    size_t n = strlen(ascii);
    out[0] = (usn_u8)(n & 0xFF);
    out[1] = (usn_u8)((n >> 8) & 0xFF);
    put_utf16_ascii(out + 2, 240, ascii);
    return 2u + (n + 1u) * 2u;
}

static void test_artifact_clean(void) {
    // --- pure matching helpers ---
    {
        usn_hive_policy named;
        usn_hive_policy_build(&named, L"Phantom.exe,keep_me.exe", NULL, 1);
        WCHAR enc[256], dec[256];
        usn_clean_rot13_wide(L"C:\\Games\\Free Fire\\Phantom.exe", enc, 256);
        usn_clean_rot13_wide(enc, dec, 256);
        EXPECT(wcscmp(dec, L"C:\\Games\\Free Fire\\Phantom.exe") == 0, "ROT13 round-trips a path");
        EXPECT(usn_clean_match_rot13(&named, enc) == 1, "ROT13 value name matches policy");
        usn_clean_rot13_wide(L"C:\\Windows\\notepad.exe", enc, 256);
        EXPECT(usn_clean_match_rot13(&named, enc) == 0, "ROT13 benign value name does not match");
        EXPECT(usn_clean_match_mui(&named, L"C:\\Games\\Phantom.exe.FriendlyAppName") == 1,
               "MUICache FriendlyAppName suffix stripped for matching");
        EXPECT(usn_clean_match_mui(&named, L"C:\\Windows\\notepad.exe.FriendlyAppName") == 0,
               "MUICache benign value does not match");
        WCHAR exe[64];
        EXPECT(usn_clean_prefetch_exe(L"MOONV2LOADER-1A2B3C4D.pf", exe, 64) == 1 &&
               wcscmp(exe, L"MOONV2LOADER") == 0, "prefetch name strips -hash and .pf");
        EXPECT(usn_clean_prefetch_exe(L"NOTEPAD-ABCD1234.pf.pf", exe, 64) == 1 &&
               wcscmp(exe, L"NOTEPAD") == 0, "prefetch name handles doubled .pf");
        usn_hive_policy preset;
        usn_hive_policy_build(&preset, NULL, NULL, 0);
        EXPECT(usn_clean_match_prefetch(&preset, L"MOONV2LOADER-1A2B3C4D.pf") == 1,
               "preset substring matches MOONV2LOADER prefetch");
        EXPECT(usn_clean_match_prefetch(&preset, L"NOTEPAD-ABCD1234.pf") == 0,
               "benign prefetch does not match preset");
    }

    // --- content scan helpers (UTF-16LE + ANSI) ---
    {
        usn_hive_policy preset;
        usn_hive_policy_build(&preset, NULL, NULL, 0);
        const char* wide_src = "C:\\Games\\MoonV2Loader.exe";
        usn_u8 wbuf[128];
        size_t wl = put_utf16_ascii(wbuf, sizeof(wbuf), wide_src);
        WCHAR hit[USN_HIVE_POLICY_ENTRY_CAP];
        EXPECT(usn_clean_buf_hit(&preset, wbuf, wl, hit, USN_HIVE_POLICY_ENTRY_CAP) == 1,
               "UTF-16LE loader path hits content scan");
        const char* ansi = "junk C:\\Games\\phantom.dll junk";
        EXPECT(usn_clean_buf_hit(&preset, (const usn_u8*)ansi, strlen(ansi), hit, USN_HIVE_POLICY_ENTRY_CAP) == 1,
               "ANSI phantom path hits content scan");
        const char* clean = "hello world, nothing to see here";
        EXPECT(usn_clean_buf_hit(&preset, (const usn_u8*)clean, strlen(clean), hit, USN_HIVE_POLICY_ENTRY_CAP) == 0,
               "benign content does not hit content scan");
    }

    // --- directory cleaner + content scan on temp files ---
    {
        WCHAR tmp[MAX_PATH];
        if (GetTempPathW((DWORD)(sizeof(tmp) / sizeof(tmp[0])), tmp) == 0) tmp[0] = 0;
        WCHAR dir[1024];
        swprintf(dir, sizeof(dir) / sizeof(dir[0]), L"%lsusn_clean_test_%lu", tmp, (unsigned long)GetCurrentProcessId());
        CreateDirectoryW(dir, NULL);
        WCHAR p1[1024], p2[1024], p3[1024], p4[1024];
        swprintf(p1, 1024, L"%ls\\a.automaticDestinations-ms", dir);
        swprintf(p2, 1024, L"%ls\\b.lnk", dir);
        swprintf(p3, 1024, L"%ls\\c.lnk", dir);
        swprintf(p4, 1024, L"%ls\\MoonV2Loader.exe", dir);
        HANDLE f = CreateFileW(p1, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        usn_u8 u16[128];
        size_t ul = put_utf16_ascii(u16, sizeof(u16), "C:\\Games\\MoonV2Loader.exe");
        DWORD wr = 0;
        if (f != INVALID_HANDLE_VALUE) { WriteFile(f, u16, (DWORD)ul, &wr, NULL); CloseHandle(f); }
        f = CreateFileW(p2, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f != INVALID_HANDLE_VALUE) { WriteFile(f, "xx phantom yy", 13, &wr, NULL); CloseHandle(f); }
        f = CreateFileW(p3, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f != INVALID_HANDLE_VALUE) { WriteFile(f, "totally benign", 14, &wr, NULL); CloseHandle(f); }
        f = CreateFileW(p4, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
        usn_hive_policy preset;
        usn_hive_policy_build(&preset, NULL, NULL, 0);

        int m = 0, d = 0, e = 0;
        int ok = usn_clean_dir_scan(dir, L"*.lnk", &preset, 1, 0, &m, &d, &e);
        EXPECT(ok == 1 && m == 1 && d == 1 && e == 0, "lnk content scan dry-run matches phantom only");
        EXPECT(GetFileAttributesW(p2) != INVALID_FILE_ATTRIBUTES, "dry-run leaves lnk file in place");
        ok = usn_clean_dir_scan(dir, L"*.lnk", &preset, 0, 0, &m, &d, &e);
        EXPECT(ok == 1 && m == 1 && d == 1 && e == 0, "lnk content scan apply deletes phantom lnk");
        EXPECT(GetFileAttributesW(p2) == INVALID_FILE_ATTRIBUTES, "matching lnk deleted");
        EXPECT(GetFileAttributesW(p3) != INVALID_FILE_ATTRIBUTES, "benign lnk kept");
        ok = usn_clean_dir(dir, L"*.exe", &preset, USN_CLEAN_MODE_NAME, 1, &m, &d, &e);
        EXPECT(ok == 1 && m == 1 && d == 1 && e == 0, "dir cleaner dry-run matches MoonV2Loader.exe");
        ok = usn_clean_dir(dir, L"*.exe", &preset, USN_CLEAN_MODE_NAME, 0, &m, &d, &e);
        EXPECT(ok == 1 && m == 1 && d == 1 && e == 0 && GetFileAttributesW(p4) == INVALID_FILE_ATTRIBUTES,
               "dir cleaner apply deletes loader exe");
        DeleteFileW(p1);
        DeleteFileW(p3);
        RemoveDirectoryW(dir);
    }

    // --- registry cleaner: UserAssist ROT13 walk ---
    {
        WCHAR base[160];
        swprintf(base, 160, L"Software\\UsnShieldCleanTest_%lu", (unsigned long)GetCurrentProcessId());
        RegDeleteTreeW(HKEY_CURRENT_USER, base);
        WCHAR count_path[256];
        swprintf(count_path, 256, L"%ls\\{TESTGUID}\\Count", base);
        HKEY k = NULL;
        EXPECT(RegCreateKeyExW(HKEY_CURRENT_USER, count_path, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL) == ERROR_SUCCESS,
               "scratch UserAssist key created");
        WCHAR enc_bad[256], enc_good[256];
        usn_clean_rot13_wide(L"C:\\Games\\Phantom.exe", enc_bad, 256);
        usn_clean_rot13_wide(L"C:\\Windows\\notepad.exe", enc_good, 256);
        const wchar_t* one = L"1";
        if (k != NULL) {
            RegSetValueExW(k, enc_bad, 0, REG_SZ, (const BYTE*)one, 4);
            RegSetValueExW(k, enc_good, 0, REG_SZ, (const BYTE*)one, 4);
            RegCloseKey(k);
        }
        usn_hive_policy named;
        usn_hive_policy_build(&named, L"Phantom.exe", NULL, 1);
        int m = 0, d = 0, e = 0;
        int r = usn_clean_reg_walk(HKEY_CURRENT_USER, base, &named, USN_CLEAN_MODE_ROT13, 2, 1, 0, &m, &d, &e);
        EXPECT(r == 1 && m == 1 && d == 1 && e == 0, "UserAssist dry-run walk finds one ROT13 match");
        WCHAR val[4];
        DWORD vl = sizeof(val);
        EXPECT(RegGetValueW(HKEY_CURRENT_USER, count_path, enc_bad, RRF_RT_REG_SZ, NULL, val, &vl) == ERROR_SUCCESS,
               "dry-run leaves ROT13 value present");
        m = d = e = 0;
        r = usn_clean_reg_walk(HKEY_CURRENT_USER, base, &named, USN_CLEAN_MODE_ROT13, 2, 0, 0, &m, &d, &e);
        EXPECT(r == 1 && m == 1 && d == 1 && e == 0, "UserAssist apply walk deletes one ROT13 match");
        EXPECT(RegGetValueW(HKEY_CURRENT_USER, count_path, enc_bad, RRF_RT_REG_SZ, NULL, val, &vl) == ERROR_FILE_NOT_FOUND,
               "matching ROT13 value deleted");
        EXPECT(RegGetValueW(HKEY_CURRENT_USER, count_path, enc_good, RRF_RT_REG_SZ, NULL, val, &vl) == ERROR_SUCCESS,
               "benign ROT13 value kept");
        RegDeleteTreeW(HKEY_CURRENT_USER, base);
    }

    // --- registry cleaner: RecentDocs binary data + MRUListEx update ---
    {
        WCHAR rd[160];
        swprintf(rd, 160, L"Software\\UsnShieldCleanTestRD_%lu", (unsigned long)GetCurrentProcessId());
        RegDeleteTreeW(HKEY_CURRENT_USER, rd);
        HKEY k = NULL;
        EXPECT(RegCreateKeyExW(HKEY_CURRENT_USER, rd, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL) == ERROR_SUCCESS,
               "scratch RecentDocs key created");
        if (k != NULL) {
            usn_u8 b0[128], b1[128];
            size_t l0 = put_rd_binary(b0, "C:\\Games\\Phantom.exe");
            size_t l1 = put_rd_binary(b1, "C:\\Games\\keep_me.exe");
            RegSetValueExW(k, L"0", 0, REG_BINARY, b0, (DWORD)l0);
            RegSetValueExW(k, L"1", 0, REG_BINARY, b1, (DWORD)l1);
            DWORD mru[3] = { 0, 1, 0xFFFFFFFFu };
            RegSetValueExW(k, L"MRUListEx", 0, REG_BINARY, (const BYTE*)mru, sizeof(mru));
            RegCloseKey(k);
        }
        usn_hive_policy named;
        usn_hive_policy_build(&named, L"Phantom.exe", NULL, 1);
        int m = 0, d = 0, e = 0;
        int r = usn_clean_reg_walk(HKEY_CURRENT_USER, rd, &named, USN_CLEAN_MODE_DATA, 0, 0, 0, &m, &d, &e);
        EXPECT(r == 1 && m == 1 && d == 1 && e == 0, "RecentDocs walk deletes binary-data match");
        DWORD mru_after[8];
        DWORD ml = sizeof(mru_after);
        LONG mr = RegGetValueW(HKEY_CURRENT_USER, rd, L"MRUListEx", RRF_RT_REG_BINARY, NULL, mru_after, &ml);
        EXPECT(mr == ERROR_SUCCESS && ml == 8u && mru_after[0] == 1u && mru_after[1] == 0xFFFFFFFFu,
               "MRUListEx reindexed after deleting RecentDocs value");
        BYTE val[256];
        DWORD vl = sizeof(val);
        EXPECT(RegGetValueW(HKEY_CURRENT_USER, rd, L"0", RRF_RT_REG_BINARY, NULL, val, &vl) == ERROR_FILE_NOT_FOUND,
               "matched RecentDocs value deleted");
        vl = sizeof(val);
        EXPECT(RegGetValueW(HKEY_CURRENT_USER, rd, L"1", RRF_RT_REG_BINARY, NULL, val, &vl) == ERROR_SUCCESS,
               "unmatched RecentDocs value kept");
        RegDeleteTreeW(HKEY_CURRENT_USER, rd);
    }

    // --- BAM baseline helpers + staged-name matcher ---
    {
        usn_u64 now = 133000000000000000ULL;
        usn_u64 uptime_ms = 3600ULL * 1000ULL; // one hour
        usn_u64 seed = usn_clean_bam_seed_time(now, uptime_ms);
        usn_u64 week = 7ULL * 86400ULL * 10000000ULL;
        EXPECT(seed == now - uptime_ms * 10000ULL - week, "BAM seed time is one week before last logon");
        usn_u8 blob[8];
        usn_clean_put_u64le(blob, 100);
        EXPECT(usn_clean_bam_value_older(blob, 8, 200) == 1, "BAM value 100 is older than logon 200");
        usn_clean_put_u64le(blob, 300);
        EXPECT(usn_clean_bam_value_older(blob, 8, 200) == 0, "BAM value 300 is not older than logon 200");
        EXPECT(usn_clean_bam_value_older(blob, 4, 200) == 0, "short BAM value is not treated as a timestamp");
        EXPECT(usn_clean_is_staged_name(L"0123456789ABCDEF.sys") == 1, "16-hex .sys recognized as staged driver");
        EXPECT(usn_clean_is_staged_name(L"0123456789ABCDE.sys") == 0, "15-hex name not staged");
        EXPECT(usn_clean_is_staged_name(L"0123456789ABCDEF.exe") == 0, "16-hex exe not staged");
        EXPECT(usn_clean_is_staged_name(L"usnshield.sys") == 0, "plain driver name not staged");
    }

    // --- synthetic Amcache hive: recursive scan + key deletion + zero free cells ---
    {
        size_t total = hive_build_amcache();
        usn_hive h;
        EXPECT(usn_hive_open_mem(&h, g_hive, total, 0) == 1, "synthetic Amcache hive parses");
        usn_hive_policy preset;
        usn_hive_policy_build(&preset, NULL, NULL, 0);
        usn_hive_scrub_result res;
        EXPECT(usn_hive_scrub_amcache_mem(&h, &preset, 0, 1, 0, &res) == 1, "Amcache dry-run scan completes");
        EXPECT(res.matched == 2 && res.removed == 2 && res.kept == 2 && res.dry_run == 1,
               "Amcache dry-run matches two entries and keeps two");
        int left = -1;
        EXPECT(usn_hive_count_amcache_matching(&h, &preset, &left) == 1 && left == 2,
               "Amcache count reports two matches before scrub");
        usn_hive_scrub_result done;
        EXPECT(usn_hive_scrub_amcache_mem(&h, &preset, 0, 0, 0, &done) == 1, "Amcache apply scrub completes");
        EXPECT(done.matched == 2 && done.removed == 2 && done.kept == 2 && done.free_zeroed > 0,
               "Amcache apply removes two entries and zeroes free cells");
        const usn_u8* pd = (const usn_u8*)"Phantom.exe";
        EXPECT(hive_has_bytes(g_hive, total, pd, 11) == 0, "removed Phantom name gone from raw hive bytes");
        const usn_u8* ml = (const usn_u8*)"MoonV2Loader.exe";
        EXPECT(hive_has_bytes(g_hive, total, ml, 15) == 0, "removed nested MoonV2Loader name gone from raw hive bytes");
        usn_hive vh;
        EXPECT(usn_hive_open_mem(&vh, g_hive, total, 0) == 1, "scrubbed Amcache hive still parses");
        EXPECT(usn_hive_count_amcache_matching(&vh, &preset, &left) == 1 && left == 0,
               "zero Amcache matches remain after scrub");
        int kept = 0;
        usn_hive_scrub_result again;
        EXPECT(usn_hive_scrub_amcache_mem(&vh, &preset, 0, 1, 0, &again) == 1 && again.matched == 0 && again.kept == 2 &&
               (kept = again.kept) == 2, "second pass finds nothing and keeps the two benign entries");
    }

    printf("ok   non-BAM artifact cleaners (matching, scans, registry, synthetic Amcache hive)\n");
}

int main(void) {
    printf("usn_filter_core host tests\n");
    test_hash();
    test_name_helpers();
    test_parse_v2();
    test_parse_v3();
    test_inplace_mixed();
    test_inplace_edges();
    test_mft_record_scan();
    test_hive_scrub();
    test_artifact_clean();
    printf("checks: %d  failed: %d\n", g_checks, g_failed);
    return g_failed == 0 ? 0 : 1;
}
