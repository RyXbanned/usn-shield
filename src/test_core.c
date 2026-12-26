// language: C, file: test_core.c, output: test_core.exe, target: host unit test (zig cc, Windows userspace)
// Exercises usn_filter_core.h without a driver: V2/V3 parsing, FNV-1a folded name hashing,
// length-preserving in-place cover substitution, template selection, unknown-record passthrough,
// and raw MFT FILE-record scanning ($FILE_NAME attributes + update-sequence fixups).

#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include "usn_filter_core.h"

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
    printf("ok   name helpers (unicode scan, folded substring)\n");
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

int main(void) {
    printf("usn_filter_core host tests\n");
    test_hash();
    test_name_helpers();
    test_parse_v2();
    test_parse_v3();
    test_inplace_mixed();
    test_inplace_edges();
    test_mft_record_scan();
    printf("checks: %d  failed: %d\n", g_checks, g_failed);
    return g_failed == 0 ? 0 : 1;
}
