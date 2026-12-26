// language: C, file: usn_hive_scrub.h, target: shared (usnshield_ctl scrub-hive / host tests)
// Single-header offline REGF hive scrubber for BAM UserSettings values. Windows-only usermode C17,
// no allocation failures assumed fatal (returns error), every hive offset bounds-checked.
// Port of bam_hive_scrub.py: parse base block + hbins, walk nk/lf/lh/li/ri, delete matching vk
// values under Services\bam\State\UserSettings\<SID>, free + zero the value and data cells
// (including db big-data lists), optionally zero every free cell so deleted-cell recovery finds
// nothing, bump base-block sequence numbers and recompute the XOR checksum. Free cells are marked
// by a positive size header; the cell is not coalesced, which is valid for a hive that will be
// loaded by the kernel (it coalesces free blocks on mount).
//
// CLI (through usnshield_ctl):
//   inspect-hive --hive <file> [--key auto|<rel>]
//   scrub-hive   --hive <file> [--out <file>] [--key auto|<rel>] [--names a,b] [--substrs c,d]
//                [--no-preset] [--keep-free] [--dry-run] [--backup]

#ifndef USN_HIVE_SCRUB_H
#define USN_HIVE_SCRUB_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <stdint.h>
#include "usn_filter_core.h"

typedef int32_t usn_i32;
typedef int64_t usn_i64;

#define USN_HIVE_HBIN_BASE 0x1000u
#define USN_HIVE_NIL       0xFFFFFFFFu
#define USN_HIVE_BIG_DATA  16344u
#define USN_HIVE_NAME_CAP  512u

typedef struct usn_hive {
    usn_u8* d;
    size_t len;
    usn_u32 bins_size;
    usn_u32 root_off;
    int owned;               // buffer allocated by usn_hive_load (freed by usn_hive_close)
    char err[192];
} usn_hive;

typedef struct usn_hive_value {
    usn_u32 vk_off;
    usn_u32 dsize_raw;
    usn_u32 doff;
    usn_u32 dtype;
    WCHAR name[USN_HIVE_NAME_CAP];
    usn_u32 name_chars;
} usn_hive_value;

typedef struct usn_hive_scrub_result {
    int matched;
    int removed;
    int kept;
    int free_zeroed;
    int left_after;
    int raw_hits;
    int dry_run;
    int wrote;
} usn_hive_scrub_result;

static void usn_hive_seterr(usn_hive* h, const char* msg) {
    if (h != NULL && h->err[0] == 0) {
        size_t n = strlen(msg);
        if (n >= sizeof(h->err)) n = sizeof(h->err) - 1;
        memcpy(h->err, msg, n);
        h->err[n] = 0;
    }
}

static void usn_hive_print_wide(const WCHAR* s) {
    if (s == NULL) { printf("(null)"); return; }
    int need = WideCharToMultiByte(CP_UTF8, 0, s, -1, NULL, 0, NULL, NULL);
    if (need <= 1) { printf("?"); return; }
    char* buf = (char*)malloc((size_t)need);
    if (buf == NULL) { printf("?"); return; }
    WideCharToMultiByte(CP_UTF8, 0, s, -1, buf, need, NULL, NULL);
    printf("%s", buf);
    free(buf);
}

static usn_u16 usn_hive_rd16(const usn_u8* p) { return (usn_u16)((usn_u16)p[0] | ((usn_u16)p[1] << 8)); }
static usn_u32 usn_hive_rd32(const usn_u8* p) {
    return (usn_u32)p[0] | ((usn_u32)p[1] << 8) | ((usn_u32)p[2] << 16) | ((usn_u32)p[3] << 24);
}
static usn_i32 usn_hive_rdi32(const usn_u8* p) { return (usn_i32)usn_hive_rd32(p); }
static usn_u64 usn_hive_rd64(const usn_u8* p) {
    usn_u64 v = 0;
    for (int i = 7; i >= 0; --i) v = (v << 8) | (usn_u64)p[i];
    return v;
}
static void usn_hive_wr16(usn_u8* p, usn_u16 v) {
    p[0] = (usn_u8)v; p[1] = (usn_u8)(v >> 8);
}
static void usn_hive_wr32(usn_u8* p, usn_u32 v) {
    p[0] = (usn_u8)v; p[1] = (usn_u8)(v >> 8); p[2] = (usn_u8)(v >> 16); p[3] = (usn_u8)(v >> 24);
}

// ---------------------------------------------------------------------------------------------
// Primitive cell access

static int usn_hive_open_mem(usn_hive* h, usn_u8* data, size_t len, int owned) {
    memset(h, 0, sizeof(*h));
    h->d = data;
    h->len = len;
    h->owned = owned;
    if (data == NULL || len < 0x1000u || memcmp(data, "regf", 4) != 0) {
        usn_hive_seterr(h, "not a regf hive");
        return 0;
    }
    h->bins_size = usn_hive_rd32(data + 0x28);
    h->root_off = usn_hive_rd32(data + 0x24);
    if (h->bins_size < 0x1000u || (size_t)USN_HIVE_HBIN_BASE + h->bins_size > len) {
        usn_hive_seterr(h, "bins size out of range");
        return 0;
    }
    return 1;
}

static void usn_hive_close(usn_hive* h) {
    if (h == NULL) return;
    if (h->owned && h->d != NULL) free(h->d);
    h->d = NULL;
    h->len = 0;
    h->owned = 0;
}

static usn_u8* usn_hive_load(const WCHAR* path, size_t* len_out) {
    *len_out = 0;
    FILE* f = _wfopen(path, L"rb");
    if (f == NULL) return NULL;
    if (_fseeki64(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long long n = _ftelli64(f);
    if (n < 0 || n > (long long)(512u * 1024u * 1024u)) { fclose(f); return NULL; }
    if (_fseeki64(f, 0, SEEK_SET) != 0) { fclose(f); return NULL; }
    usn_u8* buf = (usn_u8*)malloc((size_t)n > 0 ? (size_t)n : 1u);
    if (buf == NULL) { fclose(f); return NULL; }
    if (n > 0 && fread(buf, 1, (size_t)n, f) != (size_t)n) { free(buf); fclose(f); return NULL; }
    fclose(f);
    *len_out = (size_t)n;
    return buf;
}

static int usn_hive_write_file(const WCHAR* path, const usn_u8* data, size_t len) {
    FILE* f = _wfopen(path, L"wb");
    if (f == NULL) return 0;
    size_t n = fwrite(data, 1, len, f);
    int ok = (n == len) && fflush(f) == 0;
    if (fclose(f) != 0) ok = 0;
    return ok;
}

static usn_u32 usn_hive_cell_size(usn_hive* h, usn_u32 off) {
    if (off == USN_HIVE_NIL || off >= h->bins_size) { usn_hive_seterr(h, "bad cell offset"); return 0; }
    size_t p = (size_t)USN_HIVE_HBIN_BASE + (size_t)off;
    if (p + 4u > h->len) { usn_hive_seterr(h, "cell header out of range"); return 0; }
    usn_i32 raw = usn_hive_rdi32(h->d + p);
    usn_u32 size = raw < 0 ? (usn_u32)(-(usn_i64)raw) : (usn_u32)raw;
    if (size < 4u || p + size > h->len) { usn_hive_seterr(h, "corrupt cell size"); return 0; }
    return size;
}

static usn_u8* usn_hive_pos(const usn_hive* h, usn_u32 off) {
    return h->d + USN_HIVE_HBIN_BASE + (size_t)off + 4u;
}

// Decode a registry name (latin-1 when compressed flag set, else UTF-16LE) into out.
static usn_u32 usn_hive_decode_name(const usn_u8* raw, usn_u32 bytes, int compressed, WCHAR* out, usn_u32 cap) {
    usn_u32 n = 0;
    if (compressed) {
        for (usn_u32 i = 0; i < bytes && n + 1u < cap; ++i) out[n++] = (WCHAR)raw[i];
    } else {
        for (usn_u32 i = 0; i + 1u < bytes && n + 1u < cap; i += 2u)
            out[n++] = (WCHAR)usn_hive_rd16(raw + i);
    }
    while (n > 0 && out[n - 1u] == 0) --n;
    out[n] = 0;
    return n;
}

// ---------------------------------------------------------------------------------------------
// Keys: nk cells and subkey lists (lf, lh, li, ri)

static usn_u32 usn_hive_nk_name(usn_hive* h, usn_u32 nk_off, WCHAR* out, usn_u32 cap) {
    usn_u32 size = usn_hive_cell_size(h, nk_off);
    if (size < 0x4Cu + 4u) { usn_hive_seterr(h, "nk cell too small"); return 0; }
    usn_u8* p = usn_hive_pos(h, nk_off);
    if (memcmp(p, "nk", 2) != 0) { usn_hive_seterr(h, "cell is not nk"); return 0; }
    usn_u16 flags = usn_hive_rd16(p + 2);
    usn_u16 nlen = usn_hive_rd16(p + 0x48);
    if ((usn_u32)nlen + 0x4Cu > size - 4u) nlen = (usn_u16)(size - 4u - 0x4Cu);
    return usn_hive_decode_name(p + 0x4Cu, nlen, (flags & 0x20u) != 0, out, cap);
}

static int usn_hive_fold_cmp(const WCHAR* a, usn_u32 alen, const WCHAR* b, usn_u32 blen) {
    if (alen != blen) return 0;
    for (usn_u32 i = 0; i < alen; ++i) {
        if (usn_fold_unit((usn_u16)a[i]) != usn_fold_unit((usn_u16)b[i])) return 0;
    }
    return 1;
}

#define USN_HIVE_MAX_SUBKEYS 4096u

static int usn_hive_subkey_list(usn_hive* h, usn_u32 off, usn_u32* out, usn_u32 cap, usn_u32* count, int depth) {
    if (off == USN_HIVE_NIL || off == 0) return 1;
    if (depth > 8) { usn_hive_seterr(h, "subkey list nesting too deep"); return 0; }
    if (usn_hive_cell_size(h, off) == 0) return 0;
    usn_u8* p = usn_hive_pos(h, off);
    usn_u16 n = usn_hive_rd16(p + 2);
    if (memcmp(p, "lf", 2) == 0 || memcmp(p, "lh", 2) == 0) {
        for (usn_u16 i = 0; i < n; ++i) {
            if (*count >= cap) { usn_hive_seterr(h, "too many subkeys"); return 0; }
            out[(*count)++] = usn_hive_rd32(p + 4u + (usn_u32)i * 8u);
        }
        return 1;
    }
    if (memcmp(p, "li", 2) == 0) {
        for (usn_u16 i = 0; i < n; ++i) {
            if (*count >= cap) { usn_hive_seterr(h, "too many subkeys"); return 0; }
            out[(*count)++] = usn_hive_rd32(p + 4u + (usn_u32)i * 4u);
        }
        return 1;
    }
    if (memcmp(p, "ri", 2) == 0) {
        for (usn_u16 i = 0; i < n; ++i) {
            usn_u32 sub = usn_hive_rd32(p + 4u + (usn_u32)i * 4u);
            if (!usn_hive_subkey_list(h, sub, out, cap, count, depth + 1)) return 0;
        }
        return 1;
    }
    usn_hive_seterr(h, "unknown subkey list signature");
    return 0;
}

static int usn_hive_subkeys(usn_hive* h, usn_u32 nk_off, usn_u32* out, usn_u32 cap, usn_u32* count) {
    *count = 0;
    if (usn_hive_cell_size(h, nk_off) == 0) return 0;
    usn_u8* p = usn_hive_pos(h, nk_off);
    if (memcmp(p, "nk", 2) != 0) { usn_hive_seterr(h, "cell is not nk"); return 0; }
    usn_u32 list_off = usn_hive_rd32(p + 0x1C);
    return usn_hive_subkey_list(h, list_off, out, cap, count, 0);
}

static int usn_hive_find_key(usn_hive* h, const WCHAR* rel_path, usn_u32* nk_off) {
    *nk_off = USN_HIVE_NIL;
    usn_u32 cur = h->root_off;
    const WCHAR* p = rel_path;
    usn_u32* subs = (usn_u32*)malloc(sizeof(usn_u32) * USN_HIVE_MAX_SUBKEYS);
    if (subs == NULL) { usn_hive_seterr(h, "out of memory"); return 0; }
    int ok = 1;
    while (*p != 0) {
        while (*p == L'\\' || *p == L'/') ++p;
        if (*p == 0) break;
        const WCHAR* start = p;
        while (*p != 0 && *p != L'\\' && *p != L'/') ++p;
        usn_u32 part_len = (usn_u32)(p - start);
        usn_u32 count = 0;
        if (!usn_hive_subkeys(h, cur, subs, USN_HIVE_MAX_SUBKEYS, &count)) { ok = 0; break; }
        usn_u32 found = USN_HIVE_NIL;
        WCHAR name[USN_HIVE_NAME_CAP];
        for (usn_u32 i = 0; i < count; ++i) {
            usn_u32 nl = usn_hive_nk_name(h, subs[i], name, USN_HIVE_NAME_CAP);
            if (nl == 0 && h->err[0] != 0) { ok = 0; break; }
            if (usn_hive_fold_cmp(name, nl, start, part_len)) { found = subs[i]; break; }
        }
        if (!ok) break;
        if (found == USN_HIVE_NIL) { ok = 1; *nk_off = USN_HIVE_NIL; free(subs); return 0; }
        cur = found;
    }
    free(subs);
    if (!ok) return 0;
    *nk_off = cur;
    return 1;
}

// ---------------------------------------------------------------------------------------------
// Values: vk cells, value lists, data cells (inline, normal, db big-data)

static int usn_hive_vk_info(usn_hive* h, usn_u32 vk_off, usn_hive_value* v) {
    memset(v, 0, sizeof(*v));
    v->vk_off = vk_off;
    usn_u32 size = usn_hive_cell_size(h, vk_off);
    if (size < 0x14u + 4u + 2u) { usn_hive_seterr(h, "vk cell too small"); return 0; }
    usn_u8* p = usn_hive_pos(h, vk_off);
    if (memcmp(p, "vk", 2) != 0) { usn_hive_seterr(h, "cell is not vk"); return 0; }
    usn_u16 nlen = usn_hive_rd16(p + 2);
    v->dsize_raw = usn_hive_rd32(p + 4);
    v->doff = usn_hive_rd32(p + 8);
    v->dtype = usn_hive_rd32(p + 0xC);
    usn_u16 flags = usn_hive_rd16(p + 0x10);
    if ((usn_u32)nlen + 0x14u > size - 4u) nlen = (usn_u16)(size - 4u - 0x14u);
    v->name_chars = usn_hive_decode_name(p + 0x14, nlen, (flags & 1u) != 0, v->name, USN_HIVE_NAME_CAP);
    return 1;
}

static int usn_hive_key_value_count(usn_hive* h, usn_u32 nk_off, usn_u32* nvals_out, usn_u32* list_off_out) {
    if (usn_hive_cell_size(h, nk_off) == 0) return 0;
    usn_u8* p = usn_hive_pos(h, nk_off);
    if (memcmp(p, "nk", 2) != 0) { usn_hive_seterr(h, "cell is not nk"); return 0; }
    usn_u32 nvals = usn_hive_rd32(p + 0x24);
    usn_u32 list_off = usn_hive_rd32(p + 0x28);
    *nvals_out = nvals;
    *list_off_out = list_off;
    return 1;
}

// Caller frees *out. Returns 1 on success (count can be 0), 0 on error.
static int usn_hive_key_values(usn_hive* h, usn_u32 nk_off, usn_hive_value** out, usn_u32* count_out) {
    *out = NULL;
    *count_out = 0;
    usn_u32 nvals = 0, list_off = 0;
    if (!usn_hive_key_value_count(h, nk_off, &nvals, &list_off)) return 0;
    if (nvals == 0 || list_off == 0 || list_off == USN_HIVE_NIL) return 1;
    usn_u32 lsize = usn_hive_cell_size(h, list_off);
    if (lsize == 0) return 0;
    if (nvals > 16384u || nvals * 4u > lsize - 4u) { usn_hive_seterr(h, "value list out of range"); return 0; }
    usn_hive_value* vals = (usn_hive_value*)calloc(nvals, sizeof(usn_hive_value));
    if (vals == NULL) { usn_hive_seterr(h, "out of memory"); return 0; }
    usn_u8* lp = usn_hive_pos(h, list_off);
    usn_u32 n = 0;
    for (usn_u32 i = 0; i < nvals; ++i) {
        usn_u32 vk_off = usn_hive_rd32(lp + i * 4u);
        if (vk_off == 0 || vk_off == USN_HIVE_NIL) continue;
        if (!usn_hive_vk_info(h, vk_off, &vals[n])) { free(vals); return 0; }
        n++;
    }
    *out = vals;
    *count_out = n;
    return 1;
}

// Length of the value data in bytes (masked size).
static usn_u32 usn_hive_value_size(const usn_hive_value* v) { return v->dsize_raw & 0x7FFFFFFFu; }

// Append the cell offsets backing a value's data (excluding the vk cell itself) to cells[].
// Returns the count, or -1 on malformed data.
static int usn_hive_data_cells(usn_hive* h, const usn_hive_value* v, usn_u32* cells, int cap) {
    int n = 0;
    if ((v->dsize_raw & 0x80000000u) != 0) return 0;
    usn_u32 size = usn_hive_value_size(v);
    if (size == 0 || v->doff == USN_HIVE_NIL || v->doff == 0) return 0;
    usn_u32 dsize = usn_hive_cell_size(h, v->doff);
    if (dsize == 0) return -1;
    if (size > USN_HIVE_BIG_DATA && dsize >= 8u && memcmp(usn_hive_pos(h, v->doff), "db", 2) == 0) {
        usn_u8* dp = usn_hive_pos(h, v->doff);
        usn_u16 db_count = usn_hive_rd16(dp + 2);
        usn_u32 list_off = usn_hive_rd32(dp + 4);
        if (n < cap) cells[n++] = v->doff;
        if (list_off == USN_HIVE_NIL || list_off == 0 || usn_hive_cell_size(h, list_off) == 0) {
            usn_hive_seterr(h, "bad db list");
            return -1;
        }
        if (n < cap) cells[n++] = list_off;
        usn_u8* lp = usn_hive_pos(h, list_off);
        usn_u32 lsize = usn_hive_cell_size(h, list_off);
        if ((usn_u32)db_count * 4u > lsize - 4u) { usn_hive_seterr(h, "db list out of range"); return -1; }
        for (usn_u16 i = 0; i < db_count; ++i) {
            usn_u32 seg = usn_hive_rd32(lp + (usn_u32)i * 4u);
            if (seg != 0 && seg != USN_HIVE_NIL) {
                if (usn_hive_cell_size(h, seg) == 0) return -1;
                if (n < cap) cells[n++] = seg;
            }
        }
        return n;
    }
    if (n < cap) cells[n++] = v->doff;
    return n;
}

// Returns a malloc'd copy of value data (caller frees) or NULL (with *len == 0).
static usn_u8* usn_hive_value_data(usn_hive* h, const usn_hive_value* v, usn_u32* len_out) {
    *len_out = 0;
    usn_u32 size = usn_hive_value_size(v);
    if ((v->dsize_raw & 0x80000000u) != 0) {
        if (size == 0 || size > 4u) return NULL;
        usn_u8* out = (usn_u8*)malloc(size);
        if (out == NULL) return NULL;
        memcpy(out, usn_hive_pos(h, v->vk_off) + 8u, size);
        *len_out = size;
        return out;
    }
    if (size == 0 || v->doff == USN_HIVE_NIL || v->doff == 0) return NULL;
    usn_u32 doff_size = usn_hive_cell_size(h, v->doff);
    if (doff_size == 0) return NULL;
    if (size > USN_HIVE_BIG_DATA && doff_size >= 8u && memcmp(usn_hive_pos(h, v->doff), "db", 2) == 0) {
        usn_u8* dp = usn_hive_pos(h, v->doff);
        usn_u16 db_count = usn_hive_rd16(dp + 2);
        usn_u32 list_off = usn_hive_rd32(dp + 4);
        if (list_off == USN_HIVE_NIL || list_off == 0 || usn_hive_cell_size(h, list_off) == 0) return NULL;
        usn_u8* lp = usn_hive_pos(h, list_off);
        usn_u32 lsize = usn_hive_cell_size(h, list_off);
        if ((usn_u32)db_count * 4u > lsize - 4u) return NULL;
        usn_u8* out = (usn_u8*)malloc(size);
        if (out == NULL) return NULL;
        usn_u32 got = 0;
        for (usn_u16 i = 0; i < db_count && got < size; ++i) {
            usn_u32 seg = usn_hive_rd32(lp + (usn_u32)i * 4u);
            if (seg == 0 || seg == USN_HIVE_NIL) continue;
            usn_u32 ssize = usn_hive_cell_size(h, seg);
            if (ssize < 8u) { free(out); usn_hive_seterr(h, "bad db segment"); return NULL; }
            usn_u32 avail = ssize - 4u;
            usn_u32 take = size - got;
            if (take > USN_HIVE_BIG_DATA) take = USN_HIVE_BIG_DATA;
            if (take > avail) take = avail;
            memcpy(out + got, usn_hive_pos(h, seg), take); // cell body starts right after the 4-byte size header
            got += take;
        }
        *len_out = size;
        return out;
    }
    usn_u8* out = (usn_u8*)malloc(size);
    if (out == NULL) return NULL;
    usn_u32 avail = doff_size - 4u;
    usn_u32 take = size < avail ? size : avail;
    memcpy(out, usn_hive_pos(h, v->doff), take);
    if (take < size) memset(out + take, 0, size - take);
    *len_out = size;
    return out;
}

// ---------------------------------------------------------------------------------------------
// Mutation

static void usn_hive_free_cell(usn_hive* h, usn_u32 off) {
    usn_u32 size = usn_hive_cell_size(h, off);
    if (size < 4u) return;
    size_t p = (size_t)USN_HIVE_HBIN_BASE + (size_t)off;
    usn_hive_wr32(h->d + p, size); // positive = free
    if (size > 4u) memset(h->d + p + 4u, 0, size - 4u);
}

static int usn_hive_delete_value(usn_hive* h, usn_u32 nk_off, const usn_hive_value* v) {
    usn_u32 nvals = 0, list_off = 0;
    if (!usn_hive_key_value_count(h, nk_off, &nvals, &list_off)) return 0;
    if (nvals == 0 || list_off == 0 || list_off == USN_HIVE_NIL) { usn_hive_seterr(h, "value not in key list"); return 0; }
    if (usn_hive_cell_size(h, list_off) == 0) return 0;
    usn_u8* lp = usn_hive_pos(h, list_off);
    usn_u32* offs = (usn_u32*)malloc(sizeof(usn_u32) * nvals);
    if (offs == NULL) { usn_hive_seterr(h, "out of memory"); return 0; }
    int found = 0;
    for (usn_u32 i = 0; i < nvals; ++i) {
        offs[i] = usn_hive_rd32(lp + i * 4u);
        if (offs[i] == v->vk_off) found = 1;
    }
    if (!found) { free(offs); usn_hive_seterr(h, "value not in key list"); return 0; }
    usn_u32 w = 0;
    for (usn_u32 i = 0; i < nvals; ++i) {
        if (offs[i] != v->vk_off) offs[w++] = offs[i];
    }
    usn_hive_wr32(usn_hive_pos(h, nk_off) + 0x24, w);
    for (usn_u32 i = 0; i < nvals; ++i) usn_hive_wr32(lp + i * 4u, i < w ? offs[i] : 0u);
    free(offs);

    usn_u32 cells[USN_HIVE_BIG_DATA + 4];
    int ncells = usn_hive_data_cells(h, v, cells, (int)(sizeof(cells) / sizeof(cells[0])));
    if (ncells < 0) return 0;
    for (int i = 0; i < ncells; ++i) usn_hive_free_cell(h, cells[i]);
    usn_hive_free_cell(h, v->vk_off);
    if (w == 0) {
        usn_hive_wr32(usn_hive_pos(h, nk_off) + 0x28, USN_HIVE_NIL);
        usn_hive_free_cell(h, list_off);
    }
    return 1;
}

// Remove child_nk from a subkey list chain (lf/lh/li/ri). 1 removed, 0 not found, -1 error.
static int usn_hive_subkey_remove_from_list(usn_hive* h, usn_u32 list_off, usn_u32 child_nk, int depth) {
    if (list_off == 0 || list_off == USN_HIVE_NIL) return 0;
    if (depth > 8) { usn_hive_seterr(h, "subkey list nesting too deep"); return -1; }
    if (usn_hive_cell_size(h, list_off) == 0) return -1;
    usn_u8* p = usn_hive_pos(h, list_off);
    usn_u16 n = usn_hive_rd16(p + 2);
    if (memcmp(p, "lf", 2) == 0 || memcmp(p, "lh", 2) == 0) {
        for (usn_u16 i = 0; i < n; ++i) {
            if (usn_hive_rd32(p + 4u + (usn_u32)i * 8u) == child_nk) {
                if (i + 1u < n)
                    memmove(p + 4u + (usn_u32)i * 8u, p + 4u + (usn_u32)(i + 1u) * 8u,
                            (size_t)(n - 1u - i) * 8u);
                memset(p + 4u + (usn_u32)(n - 1u) * 8u, 0, 8u);
                usn_hive_wr16(p + 2, (usn_u16)(n - 1u));
                return 1;
            }
        }
        return 0;
    }
    if (memcmp(p, "li", 2) == 0) {
        for (usn_u16 i = 0; i < n; ++i) {
            if (usn_hive_rd32(p + 4u + (usn_u32)i * 4u) == child_nk) {
                if (i + 1u < n)
                    memmove(p + 4u + (usn_u32)i * 4u, p + 4u + (usn_u32)(i + 1u) * 4u,
                            (size_t)(n - 1u - i) * 4u);
                usn_hive_wr32(p + 4u + (usn_u32)(n - 1u) * 4u, 0);
                usn_hive_wr16(p + 2, (usn_u16)(n - 1u));
                return 1;
            }
        }
        return 0;
    }
    if (memcmp(p, "ri", 2) == 0) {
        for (usn_u16 i = 0; i < n; ++i) {
            usn_u32 sub = usn_hive_rd32(p + 4u + (usn_u32)i * 4u);
            int r = usn_hive_subkey_remove_from_list(h, sub, child_nk, depth + 1);
            if (r != 0) return r;
        }
        return 0;
    }
    usn_hive_seterr(h, "unknown subkey list signature");
    return -1;
}

static int usn_hive_free_subkey_list(usn_hive* h, usn_u32 list_off, int depth) {
    if (list_off == 0 || list_off == USN_HIVE_NIL) return 1;
    if (depth > 8) { usn_hive_seterr(h, "subkey list nesting too deep"); return 0; }
    if (usn_hive_cell_size(h, list_off) == 0) return 0;
    usn_u8* p = usn_hive_pos(h, list_off);
    usn_u16 n = usn_hive_rd16(p + 2);
    if (memcmp(p, "ri", 2) == 0) {
        for (usn_u16 i = 0; i < n; ++i) {
            usn_u32 sub = usn_hive_rd32(p + 4u + (usn_u32)i * 4u);
            if (!usn_hive_free_subkey_list(h, sub, depth + 1)) return 0;
        }
    }
    usn_hive_free_cell(h, list_off);
    return 1;
}

// Free a key and its whole subtree (values, value list, subkey lists, children). Does not remove
// the key from its parent's subkey list (call usn_hive_delete_key for that).
static int usn_hive_free_key_tree(usn_hive* h, usn_u32 nk_off, int depth) {
    if (depth > 32) { usn_hive_seterr(h, "key tree too deep"); return 0; }
    if (usn_hive_cell_size(h, nk_off) == 0) return 0;
    usn_u8* p = usn_hive_pos(h, nk_off);
    if (memcmp(p, "nk", 2) != 0) { usn_hive_seterr(h, "cell is not nk"); return 0; }
    usn_u32 vlist_off = usn_hive_rd32(p + 0x28);
    usn_u32 slist_off = usn_hive_rd32(p + 0x1C);
    usn_hive_value* vals = NULL;
    usn_u32 nvals = 0;
    if (!usn_hive_key_values(h, nk_off, &vals, &nvals)) return 0;
    for (usn_u32 i = 0; i < nvals; ++i) {
        usn_u32 cells[USN_HIVE_BIG_DATA + 4];
        int ncells = usn_hive_data_cells(h, &vals[i], cells, (int)(sizeof(cells) / sizeof(cells[0])));
        if (ncells < 0) { free(vals); return 0; }
        for (int k = 0; k < ncells; ++k) usn_hive_free_cell(h, cells[k]);
        usn_hive_free_cell(h, vals[i].vk_off);
    }
    free(vals);
    if (nvals > 0 && vlist_off != 0 && vlist_off != USN_HIVE_NIL) usn_hive_free_cell(h, vlist_off);
    usn_u32* subs = (usn_u32*)malloc(sizeof(usn_u32) * USN_HIVE_MAX_SUBKEYS);
    if (subs == NULL) { usn_hive_seterr(h, "out of memory"); return 0; }
    usn_u32 nsubs = 0;
    if (!usn_hive_subkeys(h, nk_off, subs, USN_HIVE_MAX_SUBKEYS, &nsubs)) { free(subs); return 0; }
    for (usn_u32 s = 0; s < nsubs; ++s) {
        if (!usn_hive_free_key_tree(h, subs[s], depth + 1)) { free(subs); return 0; }
    }
    free(subs);
    if (!usn_hive_free_subkey_list(h, slist_off, 0)) return 0;
    usn_hive_free_cell(h, nk_off);
    return 1;
}

// Delete child_nk from parent_nk's subkey list and free the child's whole subtree.
static int usn_hive_delete_key(usn_hive* h, usn_u32 parent_nk, usn_u32 child_nk) {
    if (usn_hive_cell_size(h, parent_nk) == 0) return 0;
    usn_u8* pp = usn_hive_pos(h, parent_nk);
    if (memcmp(pp, "nk", 2) != 0) { usn_hive_seterr(h, "cell is not nk"); return 0; }
    usn_u32 list_off = usn_hive_rd32(pp + 0x1C);
    usn_u32 count = usn_hive_rd32(pp + 0x14);
    int r = usn_hive_subkey_remove_from_list(h, list_off, child_nk, 0);
    if (r != 1) {
        if (r == 0) usn_hive_seterr(h, "subkey not in parent list");
        return 0;
    }
    if (count > 0) usn_hive_wr32(pp + 0x14, count - 1u);
    return usn_hive_free_key_tree(h, child_nk, 0);
}

// Walk every hbin and zero the body of every free cell. Returns the count, or -1 on error.
static int usn_hive_zero_free_cells(usn_hive* h) {
    size_t hpos = USN_HIVE_HBIN_BASE;
    size_t end = USN_HIVE_HBIN_BASE + (size_t)h->bins_size;
    if (end > h->len) end = h->len;
    int zeroed = 0;
    while (hpos + 0x20u <= end) {
        if (memcmp(h->d + hpos, "hbin", 4) != 0) { usn_hive_seterr(h, "bad hbin signature"); return -1; }
        usn_u32 hbin_size = usn_hive_rd32(h->d + hpos + 8);
        if (hbin_size < 0x20u || hpos + hbin_size > end) { usn_hive_seterr(h, "bad hbin size"); return -1; }
        size_t c = hpos + 0x20u;
        size_t hend = hpos + hbin_size;
        while (c + 4u <= hend) {
            usn_i32 raw = usn_hive_rdi32(h->d + c);
            usn_u32 size = raw < 0 ? (usn_u32)(-(usn_i64)raw) : (usn_u32)raw;
            if (size < 8u || c + size > hend) { usn_hive_seterr(h, "corrupt cell chain"); return -1; }
            if (raw > 0) {
                memset(h->d + c + 4u, 0, size - 4u);
                zeroed++;
            }
            c += size;
        }
        hpos = hend;
    }
    return zeroed;
}

static void usn_hive_finalize(usn_hive* h) {
    usn_u32 s1 = usn_hive_rd32(h->d + 4);
    usn_u32 s2 = usn_hive_rd32(h->d + 8);
    usn_u32 next = (s1 > s2 ? s1 : s2) + 1u;
    usn_hive_wr32(h->d + 4, next);
    usn_hive_wr32(h->d + 8, next);
    usn_u32 x = 0;
    for (usn_u32 off = 0; off < 0x1FCu; off += 4u) x ^= usn_hive_rd32(h->d + off);
    if (x == 0) x = 0xFFFFFFFFu;
    else if (x == 0xFFFFFFFFu) x = 0xFFFFFFFEu;
    usn_hive_wr32(h->d + 0x1FC, x);
}

// ---------------------------------------------------------------------------------------------
// Policy: preset names/substrings (same lists as apply_preset_phantom and bam_hive_scrub.py)

static const WCHAR* const usn_hive_preset_names[] = {
    L"ReShade", L"ReShade64.dll", L"ReShade32.dll", L"ReShade.ini", L"ReShadePreset.ini",
    L"updater.node", L"scope_v3.json",
    L"JournalTrace.exe", L"JournalTrace++.exe", L"JournalTrace.exe.config",
    L"usnshield.sys", L"usnshield_ctl.exe", L"usnshield_probe.exe", L"usn-shield",
    L"KellerSS.exe", L"KellerSS.dll", L"Phantom.exe", L"Phantom.dll",
    L"Keller.xml", L"sysmon_raw_dump.xml", L"Sysmon.exe", L"Sysmon64.exe", L"SysmonDrv.sys",
    L"JNativeHook.dll", L"JNativeHook.jar"
};
static const WCHAR* const usn_hive_preset_substrs[] = {
    L"reshade", L"updater.node", L"scope_v3", L".dmp", L"crash", L"journaltrace",
    L"usnshield", L"usn-shield", L".evtx", L".pf",
    L".sys", L"drivers", L"tasks", L"prefetch", L"jnativehook", L"keller",
    L"phantom", L"sysmon", L"umbra", L"hook", L"inject", L"cheat", L"loader"
};

#define USN_HIVE_POLICY_NAMES_MAX  256u
#define USN_HIVE_POLICY_SUBSTRS_MAX 128u
#define USN_HIVE_POLICY_ENTRY_CAP  96u

// Policy rules are owned here as NUL-terminated copies so entries parsed from a comma-separated
// argument print correctly (the source slice is not NUL-terminated at the comma).
typedef struct usn_hive_policy {
    WCHAR name_text[USN_HIVE_POLICY_NAMES_MAX][USN_HIVE_POLICY_ENTRY_CAP];
    usn_u32 name_lens[USN_HIVE_POLICY_NAMES_MAX];
    usn_u32 name_count;
    WCHAR substr_text[USN_HIVE_POLICY_SUBSTRS_MAX][USN_HIVE_POLICY_ENTRY_CAP];
    usn_u32 substr_lens[USN_HIVE_POLICY_SUBSTRS_MAX];
    usn_u32 substr_count;
} usn_hive_policy;

static void usn_hive_policy_add_name(usn_hive_policy* p, const WCHAR* s, usn_u32 len) {
    if (p->name_count >= USN_HIVE_POLICY_NAMES_MAX || len == 0 || len >= USN_HIVE_POLICY_ENTRY_CAP) return;
    for (usn_u32 i = 0; i < p->name_count; ++i) {
        if (usn_hive_fold_cmp(p->name_text[i], p->name_lens[i], s, len)) return;
    }
    usn_u32 idx = p->name_count;
    for (usn_u32 i = 0; i < len; ++i) p->name_text[idx][i] = s[i];
    p->name_text[idx][len] = 0;
    p->name_lens[idx] = len;
    p->name_count++;
}

static void usn_hive_policy_add_substr(usn_hive_policy* p, const WCHAR* s, usn_u32 len) {
    if (p->substr_count >= USN_HIVE_POLICY_SUBSTRS_MAX || len == 0 || len >= USN_HIVE_POLICY_ENTRY_CAP) return;
    for (usn_u32 i = 0; i < p->substr_count; ++i) {
        if (usn_hive_fold_cmp(p->substr_text[i], p->substr_lens[i], s, len)) return;
    }
    usn_u32 idx = p->substr_count;
    for (usn_u32 i = 0; i < len; ++i) p->substr_text[idx][i] = s[i];
    p->substr_text[idx][len] = 0;
    p->substr_lens[idx] = len;
    p->substr_count++;
}

// Add comma-separated names from a wide string (caller keeps the string alive).
static void usn_hive_policy_add_csv(usn_hive_policy* p, const WCHAR* csv, int substr) {
    if (csv == NULL) return;
    const WCHAR* start = csv;
    while (*start != 0) {
        const WCHAR* end = start;
        while (*end != 0 && *end != L',') ++end;
        usn_u32 len = (usn_u32)(end - start);
        if (len > 0) {
            if (substr) usn_hive_policy_add_substr(p, start, len);
            else usn_hive_policy_add_name(p, start, len);
        }
        start = (*end == L',') ? end + 1 : end;
    }
}

static void usn_hive_policy_build(usn_hive_policy* p, const WCHAR* names_csv, const WCHAR* substrs_csv,
                                  int no_preset) {
    memset(p, 0, sizeof(*p));
    if (!no_preset) {
        for (size_t i = 0; i < sizeof(usn_hive_preset_names) / sizeof(usn_hive_preset_names[0]); ++i) {
            const WCHAR* s = usn_hive_preset_names[i];
            usn_hive_policy_add_name(p, s, (usn_u32)wcslen(s));
        }
        for (size_t i = 0; i < sizeof(usn_hive_preset_substrs) / sizeof(usn_hive_preset_substrs[0]); ++i) {
            const WCHAR* s = usn_hive_preset_substrs[i];
            usn_hive_policy_add_substr(p, s, (usn_u32)wcslen(s));
        }
    }
    usn_hive_policy_add_csv(p, names_csv, 0);
    usn_hive_policy_add_csv(p, substrs_csv, 1);
}

// Returns 1 for name match (why="name"), 2 for substring match, 0 no match.
static int usn_hive_value_matches(const usn_hive_policy* p, const WCHAR* value_name, usn_u32 chars,
                                  usn_u32* why_index) {
    usn_u32 base = 0;
    for (usn_u32 i = 0; i < chars; ++i) {
        if (value_name[i] == L'\\' || value_name[i] == L'/') base = i + 1u;
    }
    usn_u32 blen = chars - base;
    const WCHAR* bname = value_name + base;
    for (usn_u32 i = 0; i < p->name_count; ++i) {
        if (usn_hive_fold_cmp(bname, blen, p->name_text[i], p->name_lens[i])) {
            *why_index = i;
            return 1;
        }
    }
    for (usn_u32 i = 0; i < p->substr_count; ++i) {
        usn_u32 sl = p->substr_lens[i];
        if (sl == 0 || blen < sl) continue;
        for (usn_u32 off = 0; off + sl <= blen; ++off) {
            if (usn_hive_fold_cmp(bname + off, sl, p->substr_text[i], sl)) {
                *why_index = i;
                return 2;
            }
        }
    }
    return 0;
}

// Resolve "auto" -> Select\Current -> ControlSetXXX\Services\bam\State\UserSettings with fallbacks.
// Returns 1 when a key exists and *nk_out receives its nk offset.
static int usn_hive_resolve_bam_key(usn_hive* h, const WCHAR* key_arg, WCHAR* rel_out, usn_u32 rel_cap,
                                    usn_u32* nk_out) {
    *nk_out = USN_HIVE_NIL;
    if (key_arg != NULL && wcscmp(key_arg, L"auto") != 0 && key_arg[0] != 0) {
        usn_u32 nk = USN_HIVE_NIL;
        int r = usn_hive_find_key(h, key_arg, &nk);
        if (!r) return 0;
        if (nk == USN_HIVE_NIL) return 0;
        const WCHAR* src = key_arg;
        usn_u32 n = 0;
        while (src[n] != 0 && n + 1u < rel_cap) { rel_out[n] = src[n]; ++n; }
        rel_out[n] = 0;
        *nk_out = nk;
        return 1;
    }
    usn_u32 sel = USN_HIVE_NIL;
    int r = usn_hive_find_key(h, L"Select", &sel);
    if (r && sel != USN_HIVE_NIL) {
        usn_hive_value* vals = NULL;
        usn_u32 nvals = 0;
        if (usn_hive_key_values(h, sel, &vals, &nvals)) {
            int have_cur = 0;
            usn_u32 cur = 0;
            for (usn_u32 i = 0; i < nvals; ++i) {
                const WCHAR* cn = L"Current";
                if (usn_hive_fold_cmp(vals[i].name, vals[i].name_chars, cn, 7u)) {
                    usn_u32 dlen = 0;
                    usn_u8* d = usn_hive_value_data(h, &vals[i], &dlen);
                    if (d != NULL && dlen >= 4u) { cur = usn_hive_rd32(d); have_cur = 1; }
                    free(d);
                }
            }
            free(vals);
            if (have_cur) {
                WCHAR cand[128];
                WCHAR num[16];
                int ni = 0;
                usn_u32 v = cur;
                WCHAR digits[12];
                int d = 0;
                if (v == 0) digits[d++] = L'0';
                while (v > 0 && d < 12) { digits[d++] = (WCHAR)(L'0' + (v % 10u)); v /= 10u; }
                const WCHAR* prefix = L"ControlSet";
                for (usn_u32 k = 0; prefix[k] != 0; ++k) num[ni++] = prefix[k];
                for (int k = 0; k < 3 - d; ++k) num[ni++] = L'0';
                for (int k = d - 1; k >= 0; --k) num[ni++] = digits[k];
                num[ni] = 0;
                WCHAR suffix[] = L"\\Services\\bam\\State\\UserSettings";
                usn_u32 total = (usn_u32)ni + (usn_u32)wcslen(suffix);
                if (total + 1u < sizeof(cand) / sizeof(cand[0])) {
                    usn_u32 k = 0;
                    for (usn_u32 z = 0; z < (usn_u32)ni; ++z) cand[k++] = num[z];
                    for (usn_u32 z = 0; suffix[z] != 0; ++z) cand[k++] = suffix[z];
                    cand[k] = 0;
                    usn_u32 nk = USN_HIVE_NIL;
                    int fr = usn_hive_find_key(h, cand, &nk);
                    if (fr && nk != USN_HIVE_NIL) {
                        usn_u32 z = 0;
                        while (cand[z] != 0 && z + 1u < rel_cap) { rel_out[z] = cand[z]; ++z; }
                        rel_out[z] = 0;
                        *nk_out = nk;
                        return 1;
                    }
                    if (!fr) h->err[0] = 0; // key simply absent; keep trying fallbacks
                }
            }
        } else {
            h->err[0] = 0;
        }
    }
    static const WCHAR* const fallbacks[] = {
        L"ControlSet001\\Services\\bam\\State\\UserSettings",
        L"Services\\bam\\State\\UserSettings",
        L"bam\\State\\UserSettings",
        L"UserSettings"
    };
    for (size_t i = 0; i < sizeof(fallbacks) / sizeof(fallbacks[0]); ++i) {
        usn_u32 nk = USN_HIVE_NIL;
        int fr = usn_hive_find_key(h, fallbacks[i], &nk);
        if (!fr) return 0;
        if (nk != USN_HIVE_NIL) {
            usn_u32 z = 0;
            while (fallbacks[i][z] != 0 && z + 1u < rel_cap) { rel_out[z] = fallbacks[i][z]; ++z; }
            rel_out[z] = 0;
            *nk_out = nk;
            return 1;
        }
    }
    usn_hive_seterr(h, "BAM UserSettings key not found in hive");
    return 0;
}

// Count matching values under the BAM key without modifying anything.
static int usn_hive_count_matching(usn_hive* h, usn_u32 bam_nk, const usn_hive_policy* p, int* left_out) {
    *left_out = 0;
    usn_u32* sids = (usn_u32*)malloc(sizeof(usn_u32) * USN_HIVE_MAX_SUBKEYS);
    if (sids == NULL) { usn_hive_seterr(h, "out of memory"); return 0; }
    usn_u32 sid_count = 0;
    if (!usn_hive_subkeys(h, bam_nk, sids, USN_HIVE_MAX_SUBKEYS, &sid_count)) { free(sids); return 0; }
    int left = 0;
    for (usn_u32 s = 0; s < sid_count; ++s) {
        usn_hive_value* vals = NULL;
        usn_u32 nvals = 0;
        if (!usn_hive_key_values(h, sids[s], &vals, &nvals)) { free(sids); return 0; }
        for (usn_u32 i = 0; i < nvals; ++i) {
            usn_u32 why = 0;
            if (usn_hive_value_matches(p, vals[i].name, vals[i].name_chars, &why) != 0) left++;
        }
        free(vals);
    }
    free(sids);
    *left_out = left;
    return 1;
}

// Scan raw bytes for any removed basename: UTF-16LE case-insensitive (every even-aligned pair
// folded) and ASCII case-insensitive.
static int usn_hive_raw_basename_hits(const usn_u8* raw, size_t len, const WCHAR* base, usn_u32 chars) {
    if (chars == 0 || chars > 128u) return 0;
    int hits = 0;
    // UTF-16LE
    if (len >= (size_t)chars * 2u) {
        for (size_t off = 0; off + (size_t)chars * 2u <= len; off += 2u) {
            usn_u32 j = 0;
            while (j < chars) {
                usn_u16 cu = usn_hive_rd16(raw + off + (size_t)j * 2u);
                if (usn_fold_unit(cu) != usn_fold_unit((usn_u16)base[j])) break;
                ++j;
            }
            if (j == chars) { hits++; break; }
        }
    }
    // ASCII
    if (hits == 0 && len >= chars) {
        for (size_t off = 0; off + chars <= len; ++off) {
            usn_u32 j = 0;
            while (j < chars) {
                usn_u8 c = raw[off + j];
                if (c < 0x80) c = (usn_u8)usn_fold_unit((usn_u16)c);
                if (c != (usn_u8)(usn_fold_unit((usn_u16)base[j]) & 0xFF)) break;
                ++j;
            }
            if (j == chars) { hits++; break; }
        }
    }
    return hits;
}

static void usn_hive_ft_string(const usn_u8* d, usn_u32 len, WCHAR* out, size_t cap) {
    out[0] = 0;
    if (len < 8u) return;
    usn_u64 ft = usn_hive_rd64(d);
    if (ft == 0) { swprintf(out, cap, L"0"); return; }
    // FILETIME -> civil UTC date, days algorithm (no CRT time conversion needed).
    usn_u64 secs = ft / 10000000ULL;
    if (secs < 11644473600ULL) { swprintf(out, cap, L"FILETIME 0x%016llX", (unsigned long long)ft); return; }
    usn_u64 unix = secs - 11644473600ULL;
    usn_u64 days = unix / 86400ULL;
    usn_u32 rem = (usn_u32)(unix % 86400ULL);
    // Howard Hinnant civil_from_days
    usn_i64 z = (usn_i64)days + 719468;
    usn_i64 era = (z >= 0 ? z : z - 146096) / 146097;
    usn_u64 doe = (usn_u64)(z - era * 146097);
    usn_u64 yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    usn_i64 y = (usn_i64)yoe + era * 400;
    usn_u64 doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    usn_u64 mp = (5 * doy + 2) / 153;
    usn_u64 dd = doy - (153 * mp + 2) / 5 + 1;
    usn_u64 mm = mp < 10 ? mp + 3 : mp - 9;
    if (mm <= 2) y++;
    swprintf(out, cap, L"%04lld-%02u-%02u %02u:%02u:%02u UTC", (long long)y, (unsigned)mm, (unsigned)dd,
             rem / 3600u, (rem / 60u) % 60u, rem % 60u);
}

// Inspect a hive in memory. verbose prints the listing.
static int usn_hive_inspect_mem(usn_hive* h, const WCHAR* key_arg, int verbose) {
    WCHAR rel[256];
    usn_u32 bam_nk = USN_HIVE_NIL;
    if (!usn_hive_resolve_bam_key(h, key_arg, rel, 256u, &bam_nk)) return 0;
    if (bam_nk == USN_HIVE_NIL) { usn_hive_seterr(h, "BAM key not found"); return 0; }
    if (!verbose) return 1;
    printf("bam key   : \\");
    usn_hive_print_wide(rel);
    printf("\n");
    usn_u32* sids = (usn_u32*)malloc(sizeof(usn_u32) * USN_HIVE_MAX_SUBKEYS);
    if (sids == NULL) { usn_hive_seterr(h, "out of memory"); return 0; }
    usn_u32 sid_count = 0;
    if (!usn_hive_subkeys(h, bam_nk, sids, USN_HIVE_MAX_SUBKEYS, &sid_count)) { free(sids); return 0; }
    usn_u32 total = 0;
    for (usn_u32 s = 0; s < sid_count; ++s) {
        WCHAR sid[USN_HIVE_NAME_CAP];
        usn_hive_nk_name(h, sids[s], sid, USN_HIVE_NAME_CAP);
        usn_hive_value* vals = NULL;
        usn_u32 nvals = 0;
        if (!usn_hive_key_values(h, sids[s], &vals, &nvals)) { free(sids); return 0; }
        printf("  SID ");
        usn_hive_print_wide(sid);
        printf(": %u value(s)\n", (unsigned)nvals);
        for (usn_u32 i = 0; i < nvals; ++i) {
            total++;
            usn_u32 dlen = 0;
            usn_u8* d = usn_hive_value_data(h, &vals[i], &dlen);
            printf("    [%2u] ", (unsigned)vals[i].dtype);
            for (usn_u32 k = 0; k < vals[i].name_chars; ++k) putchar(vals[i].name[k] < 0x80 ? (int)vals[i].name[k] : '?');
            if (vals[i].dtype == 4 && d != NULL && dlen >= 4u) {
                printf(" dword=%u", (unsigned)usn_hive_rd32(d));
            } else if (vals[i].dtype == 1 && d != NULL && dlen >= 2u) {
                printf(" str=");
                usn_hive_print_wide((const WCHAR*)d);
            } else if (d != NULL && dlen >= 8u) {
                WCHAR ts[64];
                usn_hive_ft_string(d, dlen, ts, 64);
                printf(" ft=%ls", ts);
            }
            printf("\n");
            free(d);
        }
        free(vals);
    }
    free(sids);
    printf("total values: %u\n", (unsigned)total);
    return 1;
}

#ifndef USN_HIVE_NO_FILE_CLI
static int usn_hive_inspect_file(const WCHAR* hive_path, const WCHAR* key_arg, int verbose) {
    size_t len = 0;
    usn_u8* data = usn_hive_load(hive_path, &len);
    if (data == NULL) {
        printf("hive error: cannot read ");
        usn_hive_print_wide(hive_path);
        printf("\n");
        return 1;
    }
    usn_hive h;
    if (!usn_hive_open_mem(&h, data, len, 1)) {
        printf("hive error: %s\n", h.err);
        free(data);
        return 1;
    }
    if (verbose) {
        printf("hive      : ");
        usn_hive_print_wide(hive_path);
        printf(" (%zu bytes, bins %u)\n", len, (unsigned)h.bins_size);
    }
    int ok = usn_hive_inspect_mem(&h, key_arg, verbose);
    if (!ok) printf("hive error: %s\n", h.err[0] ? h.err : "BAM key not found");
    usn_hive_close(&h);
    return ok ? 0 : 1;
}

#endif // USN_HIVE_NO_FILE_CLI (usn_hive_inspect_file)

typedef struct usn_hive_removed_entry {
    WCHAR sid[USN_HIVE_NAME_CAP];
    WCHAR base[USN_HIVE_NAME_CAP];
    int why_kind; // 1 name, 2 substr
    WCHAR why[USN_HIVE_NAME_CAP];
} usn_hive_removed_entry;

// Scrub an in-memory hive (already opened). Fills result; returns 1 on success.
static int usn_hive_scrub_mem(usn_hive* h, const WCHAR* key_arg, const usn_hive_policy* policy,
                              int keep_free, int dry_run, int verbose, usn_hive_scrub_result* res,
                              usn_hive_removed_entry* removed_list, int removed_cap) {
    memset(res, 0, sizeof(*res));
    res->dry_run = dry_run;
    WCHAR rel[256];
    usn_u32 bam_nk = USN_HIVE_NIL;
    if (!usn_hive_resolve_bam_key(h, key_arg, rel, 256u, &bam_nk)) return 0;
    if (bam_nk == USN_HIVE_NIL) { usn_hive_seterr(h, "BAM key not found"); return 0; }
    if (verbose) {
        printf("bam key   : \\");
        usn_hive_print_wide(rel);
        printf("\npolicy    : %u names, %u substrings\n", (unsigned)policy->name_count,
               (unsigned)policy->substr_count);
    }
    usn_u32* sids = (usn_u32*)malloc(sizeof(usn_u32) * USN_HIVE_MAX_SUBKEYS);
    if (sids == NULL) { usn_hive_seterr(h, "out of memory"); return 0; }
    usn_u32 sid_count = 0;
    if (!usn_hive_subkeys(h, bam_nk, sids, USN_HIVE_MAX_SUBKEYS, &sid_count)) { free(sids); return 0; }

    for (usn_u32 s = 0; s < sid_count; ++s) {
        WCHAR sid_name[USN_HIVE_NAME_CAP];
        usn_hive_nk_name(h, sids[s], sid_name, USN_HIVE_NAME_CAP);
        // Snapshot value offsets first: deleting mutates the list as we go, so re-enumerate.
        for (;;) {
            usn_hive_value* vals = NULL;
            usn_u32 nvals = 0;
            if (!usn_hive_key_values(h, sids[s], &vals, &nvals)) { free(sids); return 0; }
            int did_delete = 0;
            for (usn_u32 i = 0; i < nvals; ++i) {
                usn_u32 why_idx = 0;
                int m = usn_hive_value_matches(policy, vals[i].name, vals[i].name_chars, &why_idx);
                if (m == 0) continue;
                res->matched++;
                const WCHAR* why_text = (m == 1) ? policy->name_text[why_idx] : policy->substr_text[why_idx];
                if (verbose) {
                    printf("  remove [%s: ", m == 1 ? "name" : "substr");
                    usn_hive_print_wide(why_text);
                    printf("] ");
                    usn_hive_print_wide(sid_name);
                    printf("\\");
                    usn_hive_print_wide(vals[i].name);
                    printf("\n");
                }
                if (removed_list != NULL && res->matched - 1 < removed_cap) {
                    usn_hive_removed_entry* e = &removed_list[res->matched - 1];
                    memset(e, 0, sizeof(*e));
                    wcsncpy(e->sid, sid_name, USN_HIVE_NAME_CAP - 1);
                    // basename of the value name
                    usn_u32 base = 0;
                    for (usn_u32 k = 0; k < vals[i].name_chars; ++k) {
                        if (vals[i].name[k] == L'\\' || vals[i].name[k] == L'/') base = k + 1u;
                    }
                    wcsncpy(e->base, vals[i].name + base, USN_HIVE_NAME_CAP - 1);
                    e->why_kind = m;
                    wcsncpy(e->why, why_text, USN_HIVE_NAME_CAP - 1);
                }
                if (!dry_run) {
                    if (!usn_hive_delete_value(h, sids[s], &vals[i])) { free(vals); free(sids); return 0; }
                    res->removed++;
                    did_delete = 1;
                } else {
                    res->removed++;
                }
                if (did_delete) break; // re-enumerate list after mutation
            }
            free(vals);
            if (!did_delete) {
                // Final pass with no deletions: every remaining value is a kept value.
                usn_hive_value* rest = NULL;
                usn_u32 nrest = 0;
                if (usn_hive_key_values(h, sids[s], &rest, &nrest)) res->kept += (int)nrest;
                free(rest);
                break;
            }
        }
    }
    free(sids);

    if (!dry_run) {
        if (!keep_free) {
            int z = usn_hive_zero_free_cells(h);
            if (z < 0) return 0;
            res->free_zeroed = z;
        }
        usn_hive_finalize(h);
        res->wrote = 1;
    }
    return 1;
}

// ---------------------------------------------------------------------------------------------
// Amcache.hve scrub: delete matching subkeys under Root\InventoryApplicationFile / InventoryApplication
// / File / Programs. Entry matches when its key name or any REG_SZ/REG_EXPAND_SZ/REG_MULTI_SZ value data
// matches the policy (basename folded name/substring rules).

static int usn_hive_amcache_value_matches(usn_hive* h, const usn_hive_value* v, const usn_hive_policy* p,
                                          usn_u32* why) {
    if (v->dtype != 1u && v->dtype != 2u && v->dtype != 7u) return 0;
    usn_u32 dlen = 0;
    usn_u8* d = usn_hive_value_data(h, v, &dlen);
    if (d == NULL || dlen < 2u) { free(d); return 0; }
    WCHAR tmp[2048];
    usn_u32 chars = dlen / 2u;
    if (chars > 2047u) chars = 2047u;
    usn_u32 n = 0;
    for (usn_u32 i = 0; i < chars; ++i) {
        WCHAR c = (WCHAR)usn_hive_rd16(d + (size_t)i * 2u);
        if (c == 0) break;
        tmp[n++] = c;
    }
    tmp[n] = 0;
    free(d);
    if (n == 0) return 0;
    return usn_hive_value_matches(p, tmp, n, why) != 0;
}

static int usn_hive_amcache_entry_matches(usn_hive* h, usn_u32 nk_off, const usn_hive_policy* p, usn_u32* why) {
    WCHAR kname[USN_HIVE_NAME_CAP];
    usn_u32 klen = usn_hive_nk_name(h, nk_off, kname, USN_HIVE_NAME_CAP);
    if (klen > 0 && usn_hive_value_matches(p, kname, klen, why) != 0) return 1;
    usn_hive_value* vals = NULL;
    usn_u32 nvals = 0;
    if (!usn_hive_key_values(h, nk_off, &vals, &nvals)) return 0;
    int hit = 0;
    for (usn_u32 i = 0; i < nvals; ++i) {
        if (usn_hive_amcache_value_matches(h, &vals[i], p, why)) { hit = 1; break; }
    }
    free(vals);
    return hit;
}

static const WCHAR* const usn_hive_amcache_roots[] = {
    L"Root\\InventoryApplicationFile",
    L"Root\\InventoryApplication",
    L"Root\\InventoryDriverBinary",
    L"Root\\InventoryShortcut",
    L"Root\\Programs",
    L"Root\\File"
};
// Levels below each root that hold entries: Root\File nests <volume>\<frn>.
static const int usn_hive_amcache_root_depths[] = { 1, 1, 1, 1, 1, 2 };
#define USN_HIVE_AMCACHE_ROOT_COUNT (sizeof(usn_hive_amcache_roots) / sizeof(usn_hive_amcache_roots[0]))

// Recursively scan children of parent_nk. depth = levels of entries below parent_nk (1 means the
// direct children are entries; 2 means entries sit one level deeper under a container key).
static int usn_hive_amcache_walk(usn_hive* h, usn_u32 parent_nk, const usn_hive_policy* policy,
                                 int dry_run, int verbose, int depth, int* matched, int* removed,
                                 int* kept) {
    usn_u32* subs = (usn_u32*)malloc(sizeof(usn_u32) * USN_HIVE_MAX_SUBKEYS);
    if (subs == NULL) { usn_hive_seterr(h, "out of memory"); return 0; }
    usn_u32 count = 0;
    if (!usn_hive_subkeys(h, parent_nk, subs, USN_HIVE_MAX_SUBKEYS, &count)) { free(subs); return 0; }
    int ok = 1;
    for (usn_u32 i = 0; i < count; ++i) {
        usn_u32 child = subs[i];
        usn_u32 why = 0;
        if (usn_hive_amcache_entry_matches(h, child, policy, &why)) {
            (*matched)++;
            if (verbose) {
                WCHAR cn[USN_HIVE_NAME_CAP];
                usn_hive_nk_name(h, child, cn, USN_HIVE_NAME_CAP);
                printf("  remove [amcache] ");
                usn_hive_print_wide(cn);
                printf("\n");
            }
            if (dry_run) {
                (*removed)++;
            } else if (usn_hive_delete_key(h, parent_nk, child)) {
                (*removed)++;
            } else {
                ok = 0;
                break;
            }
            continue;
        }
        if (depth > 1) {
            usn_u32 gcount = 0;
            usn_u32* gsubs = (usn_u32*)malloc(sizeof(usn_u32) * USN_HIVE_MAX_SUBKEYS);
            if (gsubs == NULL) { usn_hive_seterr(h, "out of memory"); ok = 0; break; }
            int has = usn_hive_subkeys(h, child, gsubs, USN_HIVE_MAX_SUBKEYS, &gcount);
            free(gsubs);
            if (!has) { ok = 0; break; }
            if (gcount > 0) {
                if (!usn_hive_amcache_walk(h, child, policy, dry_run, verbose, depth - 1, matched, removed, kept)) {
                    ok = 0;
                    break;
                }
                continue;
            }
        }
        (*kept)++;
    }
    free(subs);
    return ok;
}

static int usn_hive_amcache_scan_all(usn_hive* h, const usn_hive_policy* policy, int dry_run, int verbose,
                                     int* matched, int* removed, int* kept) {
    *matched = 0;
    *removed = 0;
    *kept = 0;
    for (size_t r = 0; r < USN_HIVE_AMCACHE_ROOT_COUNT; ++r) {
        usn_u32 root_nk = USN_HIVE_NIL;
        int fr = usn_hive_find_key(h, usn_hive_amcache_roots[r], &root_nk);
        if (!fr) {
            // find_key returns 0 both for "component absent" (nk NIL, no error) and for parse errors.
            if (root_nk == USN_HIVE_NIL && h->err[0] == 0) continue;
            return 0;
        }
        if (!usn_hive_amcache_walk(h, root_nk, policy, dry_run, verbose, usn_hive_amcache_root_depths[r],
                                   matched, removed, kept))
            return 0;
    }
    return 1;
}

// Scan (or scrub) Amcache entries in memory. Fills res; returns 1 on success.
static int usn_hive_scrub_amcache_mem(usn_hive* h, const usn_hive_policy* policy, int keep_free, int dry_run,
                                      int verbose, usn_hive_scrub_result* res) {
    memset(res, 0, sizeof(*res));
    res->dry_run = dry_run;
    int matched = 0, removed = 0, kept = 0;
    if (!usn_hive_amcache_scan_all(h, policy, dry_run, verbose, &matched, &removed, &kept)) return 0;
    res->matched = matched;
    res->removed = removed;
    res->kept = kept;
    if (!dry_run) {
        if (!keep_free) {
            int z = usn_hive_zero_free_cells(h);
            if (z < 0) return 0;
            res->free_zeroed = z;
        }
        usn_hive_finalize(h);
        res->wrote = 1;
    }
    return 1;
}

// Count matching Amcache entries without mutating. left_out receives the count.
static int usn_hive_count_amcache_matching(usn_hive* h, const usn_hive_policy* policy, int* left_out) {
    int matched = 0, removed = 0, kept = 0;
    if (!usn_hive_amcache_scan_all(h, policy, 1, 0, &matched, &removed, &kept)) {
        *left_out = -1;
        return 0;
    }
    *left_out = matched;
    return 1;
}

#ifndef USN_HIVE_NO_FILE_CLI
// Scrub an Amcache.hve file in place: load, scrub the four Root subtrees, write to a temp file and
// MoveFileEx replace the target (so a locked/live hive fails without corruption), remove LOG1/LOG2,
// then re-parse the result and return 0 ok / 2 matches remain / 1 error.
static int usn_hive_amcache_clean_file(const WCHAR* hive_path, const usn_hive_policy* policy, int keep_free,
                                       int dry_run, int backup, int verbose, usn_hive_scrub_result* res_out) {
    usn_hive_scrub_result local;
    if (res_out == NULL) res_out = &local;
    memset(res_out, 0, sizeof(*res_out));
    size_t len = 0;
    usn_u8* data = usn_hive_load(hive_path, &len);
    if (data == NULL) {
        printf("amcache   : cannot read "); usn_hive_print_wide(hive_path); printf("\n");
        return 1;
    }
    usn_hive h;
    if (!usn_hive_open_mem(&h, data, len, 1)) {
        printf("amcache   : %s\n", h.err);
        free(data);
        return 1;
    }
    usn_hive_scrub_result res;
    int ok = usn_hive_scrub_amcache_mem(&h, policy, keep_free, dry_run, verbose, &res);
    if (!ok) {
        printf("amcache   : %s\n", h.err[0] ? h.err : "scrub failed");
        usn_hive_close(&h);
        return 1;
    }
    if (verbose) {
        printf("amcache   : matched %d, removed %d, kept %d, zeroed %d, dry-run %d\n",
               res.matched, res.removed, res.kept, res.free_zeroed, res.dry_run);
    }
    *res_out = res;
    if (dry_run) { usn_hive_close(&h); return 0; }
    if (backup) {
        WCHAR bak[1024];
        if (swprintf(bak, sizeof(bak) / sizeof(bak[0]), L"%ls.bak", hive_path) > 0)
            usn_hive_write_file(bak, data, len);
    }
    WCHAR tmp[1024];
    if (swprintf(tmp, sizeof(tmp) / sizeof(tmp[0]), L"%ls.usnclean.tmp", hive_path) <= 0) {
        usn_hive_close(&h);
        return 1;
    }
    int wrote = usn_hive_write_file(tmp, data, len);
    usn_hive_close(&h);
    if (!wrote) {
        printf("amcache   : cannot write temp file\n");
        return 1;
    }
    if (!MoveFileExW(tmp, hive_path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DWORD e = GetLastError();
        DeleteFileW(tmp);
        printf("amcache   : replace failed (win32 %lu); hive in use? run offline/WinPE\n", (unsigned long)e);
        return 1;
    }
    WCHAR logs[1024];
    if (swprintf(logs, sizeof(logs) / sizeof(logs[0]), L"%ls.LOG1", hive_path) > 0) DeleteFileW(logs);
    if (swprintf(logs, sizeof(logs) / sizeof(logs[0]), L"%ls.LOG2", hive_path) > 0) DeleteFileW(logs);
    // Verify: reload and count remaining matches.
    size_t vlen = 0;
    usn_u8* vdata = usn_hive_load(hive_path, &vlen);
    if (vdata == NULL) { printf("verify    : cannot re-read amcache\n"); return 1; }
    usn_hive vh;
    if (!usn_hive_open_mem(&vh, vdata, vlen, 1)) { printf("verify    : %s\n", vh.err); free(vdata); return 1; }
    int left = -1;
    if (!usn_hive_count_amcache_matching(&vh, policy, &left)) {
        printf("verify    : %s\n", vh.err[0] ? vh.err : "count failed");
        usn_hive_close(&vh);
        return 1;
    }
    usn_hive_close(&vh);
    res_out->left_after = left;
    if (left != 0) { printf("verify    : %d matching amcache entries remain\n", left); return 2; }
    return 0;
}

// Full CLI operation: inspect + scrub + write + verify. verbose prints details.
static int usn_hive_scrub_file(const WCHAR* hive_path, const WCHAR* out_path, const WCHAR* key_arg,
                               const WCHAR* names_csv, const WCHAR* substrs_csv, int no_preset,
                               int keep_free, int dry_run, int backup, int verbose,
                               usn_hive_scrub_result* res_out) {
    usn_hive_scrub_result local;
    if (res_out == NULL) res_out = &local;
    memset(res_out, 0, sizeof(*res_out));
    size_t len = 0;
    usn_u8* data = usn_hive_load(hive_path, &len);
    if (data == NULL) {
        printf("hive error: cannot read ");
        usn_hive_print_wide(hive_path);
        printf("\n");
        return 1;
    }
    usn_hive h;
    if (!usn_hive_open_mem(&h, data, len, 1)) {
        printf("hive error: %s\n", h.err);
        free(data);
        return 1;
    }
    if (verbose) {
        printf("hive      : ");
        usn_hive_print_wide(hive_path);
        printf(" (%zu bytes, bins %u)\n", len, (unsigned)h.bins_size);
    }
    usn_hive_policy policy;
    usn_hive_policy_build(&policy, names_csv, substrs_csv, no_preset);

    enum { REMOVED_CAP = 512 };
    usn_hive_removed_entry* removed = (usn_hive_removed_entry*)calloc(REMOVED_CAP, sizeof(usn_hive_removed_entry));
    if (removed == NULL) {
        printf("hive error: out of memory\n");
        usn_hive_close(&h);
        return 1;
    }
    usn_hive_scrub_result res;
    int ok = usn_hive_scrub_mem(&h, key_arg, &policy, keep_free, dry_run, verbose, &res, removed, REMOVED_CAP);
    if (!ok) {
        printf("hive error: %s\n", h.err[0] ? h.err : "scrub failed");
        free(removed);
        usn_hive_close(&h);
        return 1;
    }
    if (verbose) {
        printf("matching values: %d, kept: %d\n", res.matched, res.kept);
        if (!dry_run && !keep_free) printf("free cells zeroed: %d\n", res.free_zeroed);
    }
    if (dry_run) {
        if (verbose) printf("dry run: nothing written\n");
        *res_out = res;
        free(removed);
        usn_hive_close(&h);
        return 0;
    }
    if (backup) {
        WCHAR bak[1024];
        size_t n = wcslen(hive_path);
        if (n + 5u < sizeof(bak) / sizeof(bak[0])) {
            memcpy(bak, hive_path, (n + 1u) * sizeof(WCHAR));
            wcscat(bak, L".bak");
            if (!usn_hive_write_file(bak, data, len)) {
                printf("hive error: cannot write backup\n");
                free(removed);
                usn_hive_close(&h);
                return 1;
            }
            if (verbose) {
                printf("backup    : ");
                usn_hive_print_wide(bak);
                printf("\n");
            }
        }
    }
    const WCHAR* out = (out_path != NULL && out_path[0] != 0) ? out_path : hive_path;
    int wrote = usn_hive_write_file(out, data, len);
    *res_out = res;
    usn_hive_close(&h);
    if (!wrote) {
        printf("hive error: cannot write ");
        usn_hive_print_wide(out);
        printf("\n");
        free(removed);
        return 1;
    }
    if (verbose) {
        printf("written   : ");
        usn_hive_print_wide(out);
        printf(" (%zu bytes, checksum updated)\n", len);
    }
    // Drop transaction logs next to the written hive: replaying an old .LOG1/.LOG2 would resurrect
    // the just-scrubbed cells when the kernel loads the hive. A --backup copy is written first and
    // keeps its own .bak name, so nothing needed for rollback is lost.
    {
        static const WCHAR* const log_ext[2] = { L".LOG1", L".LOG2" };
        for (int li = 0; li < 2; ++li) {
            WCHAR lp[1024];
            size_t ol = wcslen(out), el = wcslen(log_ext[li]);
            if (ol + el + 1u <= sizeof(lp) / sizeof(lp[0])) {
                memcpy(lp, out, (ol + 1u) * sizeof(WCHAR));
                wcscat(lp, log_ext[li]);
                if (DeleteFileW(lp)) {
                    if (verbose) {
                        printf("log       : removed ");
                        usn_hive_print_wide(lp);
                        printf("\n");
                    }
                }
            }
        }
    }

    // Verify by re-parsing the written file.
    size_t vlen = 0;
    usn_u8* vdata = usn_hive_load(out, &vlen);
    if (vdata == NULL) {
        printf("verify    : cannot re-read output\n");
        free(removed);
        return 1;
    }
    usn_hive vh;
    if (!usn_hive_open_mem(&vh, vdata, vlen, 0)) { // vdata is freed explicitly after the raw scan
        printf("verify    : %s\n", vh.err);
        free(vdata);
        free(removed);
        return 1;
    }
    int left = -1;
    WCHAR rel[256];
    usn_u32 vnk = USN_HIVE_NIL;
    if (usn_hive_resolve_bam_key(&vh, key_arg, rel, 256u, &vnk) && vnk != USN_HIVE_NIL) {
        usn_hive_count_matching(&vh, vnk, &policy, &left);
    }
    usn_hive_close(&vh);

    // Raw byte scan: every distinct removed basename must be gone from the whole file.
    int raw_hits = 0;
    const WCHAR* seen[REMOVED_CAP];
    usn_u32 seen_chars[REMOVED_CAP];
    int seen_count = 0;
    int scanned = res.matched < REMOVED_CAP ? res.matched : REMOVED_CAP;
    for (int i = 0; i < scanned; ++i) {
        const WCHAR* b = removed[i].base;
        usn_u32 bl = (usn_u32)wcslen(b);
        if (bl == 0) continue;
        int dup = 0;
        for (int k = 0; k < seen_count; ++k) {
            if (usn_hive_fold_cmp(seen[k], seen_chars[k], b, bl)) { dup = 1; break; }
        }
        if (dup) continue;
        seen[seen_count] = b;
        seen_chars[seen_count] = bl;
        seen_count++;
        if (usn_hive_raw_basename_hits(vdata, vlen, b, bl) != 0) {
            raw_hits++;
            if (verbose) {
                printf("verify    : raw bytes still contain ");
                usn_hive_print_wide(b);
                printf("\n");
            }
        }
    }
    free(vdata);
    free(removed);
    res_out->left_after = left;
    res_out->raw_hits = raw_hits;
    if (verbose) {
        printf("verify    : matching values after scrub = %d\n", left);
        if (res.matched > 0)
            printf("verify    : removed basenames still present as raw bytes = %d\n", raw_hits);
        else
            printf("verify    : no values matched policy; hive rewritten unchanged\n");
    }
    if (left != 0) return 2;
    if (raw_hits != 0) return 3;
    return 0;
}
#endif // USN_HIVE_NO_FILE_CLI

#endif
