// language: C, file: usnshield.c, output: usnshield.sys, target: Windows 10/11 x64 (WDK 10.0.26100, zig cc)
// Legacy NTFS volume filter:
//  - post-filters FSCTL_READ_USN_JOURNAL, FSCTL_READ_UNPRIVILEGED_USN_JOURNAL,
//    FSCTL_ENUM_USN_DATA, FSCTL_READ_FILE_USN_DATA and blocks FSCTL_GET_NTFS_FILE_RECORD for
//    hidden records in place through locked MDLs / the buffered system buffer. Every dropped
//    parseable USN_RECORD_V2/V3 is overwritten by a same-length, same-version cover record that
//    preserves the record's USN/timestamp and uses a harvested benign System32 FRN/parent/name.
//    Record offsets, NextUsn/NextFrn headers and journal state stay untouched: cursor translation,
//    input patching and journal metadata writes do not exist.
//  - denies user-mode opens of the raw $Extend\$UsnJrnl:$J stream and raw volume/disk I/O.
//  - attaches new volumes / VSS snapshots immediately on volume-interface arrival (PnP) plus a
//    100 ms rescan, then synchronously force-closes pre-existing raw handles.
//  - stays loaded once finalized: DriverUnload is NULL until ARM_UNLOAD is accepted, FINALIZE
//    disarms it permanently, unlinks the module from PsLoadedModuleList, removes the DriverObject
//    and control device names, and deletes the service registry key when one was supplied to
//    DriverEntry. The now-unnamed device objects are kept alive by kernel references for dispatch.
//  - Journal is never disabled, cleared, truncated or deleted.

#if !defined(NTDDI_VERSION) || (NTDDI_VERSION < 0x0A000008)
#undef NTDDI_VERSION
#define NTDDI_VERSION 0x0A000008
#endif

#include <ntifs.h>
#include <ntddk.h>
#include "config.h"
#include "usn_ioctl.h"

// FSCTL codes are defined in winioctl.h/ntifs.h on current WDKs; keep numeric fallbacks so older
// header drops still compile. All three are FILE_DEVICE_FILE_SYSTEM (0x0009), FILE_ANY_ACCESS.
#ifndef FSCTL_READ_UNPRIVILEGED_USN_JOURNAL
#define FSCTL_READ_UNPRIVILEGED_USN_JOURNAL 0x000903ABu
#endif
#ifndef FSCTL_READ_FILE_USN_DATA
#define FSCTL_READ_FILE_USN_DATA 0x000900EBu
#endif
#ifndef FSCTL_GET_NTFS_FILE_RECORD
#define FSCTL_GET_NTFS_FILE_RECORD 0x00090068u
#endif
#ifndef STATUS_JOURNAL_ENTRY_DELETED
#define STATUS_JOURNAL_ENTRY_DELETED ((NTSTATUS)0xC00002CFL)
#endif

typedef usn_u64 u64;

// Nonpaged 65536-entry invariant-upcase table built once at DriverEntry (PASSIVE_LEVEL). The FSCTL
// completion and DPC/work-item paths run at IRQL <= DISPATCH_LEVEL, where the NLS routine
// RtlUpcaseUnicodeChar (annotated <= PASSIVE_LEVEL) must not be called.
static WCHAR* g_upcase_table;
static usn_u16 usn_driver_fold_unit(usn_u16 c) {
    return (usn_u16)g_upcase_table[c];
}
#define USN_FOLD_UNIT(c) usn_driver_fold_unit(c)
#include "usn_filter_core.h"

#if !defined(_AMD64_) && !defined(_M_AMD64)
#error "usnshield.sys targets x64 only"
#endif

#if (USN_FRN_SLOTS & (USN_FRN_SLOTS - 1u)) != 0 || USN_FRN_SLOTS < 64u
#error "USN_FRN_SLOTS must be a power of two >= 64"
#endif
#if (USN_NAME_SLOTS & (USN_NAME_SLOTS - 1u)) != 0 || USN_NAME_SLOTS < 64u
#error "USN_NAME_SLOTS must be a power of two >= 64"
#endif
#if USN_SUBSTR_SLOTS == 0u || USN_SUBSTR_MAX == 0u || USN_SUBSTR_MAX > 128u
#error "USN_SUBSTR_SLOTS/USN_SUBSTR_MAX out of range"
#endif

// Compiler-lowered aggregate zero/copy helpers. optnone keeps LLVM from folding the loops back
// into self-calls to memset/memcpy; this lets the driver link without the kernel CRT library.
#if defined(__clang__) || defined(__GNUC__)
#define USN_LIBC_FN __attribute__((optnone))
#else
#define USN_LIBC_FN
#endif

USN_LIBC_FN void* __cdecl memset(void* dst, int val, size_t size) {
    volatile unsigned char* p = (volatile unsigned char*)dst;
    while (size > 0) { *p++ = (unsigned char)val; size--; }
    return dst;
}

USN_LIBC_FN void* __cdecl memcpy(void* dst, const void* src, size_t size) {
    volatile unsigned char* d = (volatile unsigned char*)dst;
    const unsigned char* s = (const unsigned char*)src;
    while (size > 0) { *d++ = *s++; size--; }
    return dst;
}

USN_LIBC_FN void* __cdecl memmove(void* dst, const void* src, size_t size) {
    volatile unsigned char* d = (volatile unsigned char*)dst;
    const unsigned char* s = (const unsigned char*)src;
    if (d < s) {
        while (size > 0) { *d++ = *s++; size--; }
    } else {
        d += size;
        s += size;
        while (size > 0) { *--d = *--s; size--; }
    }
    return dst;
}

#define USN_FILTER_MAGIC 0x55534E46u  // 'USNF'
#define USN_FILTER_KIND_VOLUME 1u
#define USN_FILTER_KIND_RAW_DISK 2u

typedef struct _USN_STATE {
    KSPIN_LOCK Lock;              // protects the tables, learning and counters below
    u64* Frns;                    // open-addressed FRN set (0 = empty slot)
    u64* Names;                   // open-addressed name-hash set (0 = empty slot)
    u64 FrnTableUsed;
    u64 NameTableUsed;
    u64 FrnsRegistered;
    u64 FrnsLearned;
    u64 NamesRegistered;
    u64 BuffersScanned;
    u64 RecordsSeen;
    u64 RecordsDropped;
    u64 TableRejected;
    u64 SubstrRegistered;
    WCHAR Substrs[USN_SUBSTR_SLOTS][USN_SUBSTR_MAX + 1u]; // upcased UTF-16 needles
    ULONG SubstrLen[USN_SUBSTR_SLOTS];
    volatile LONG SubstrUsed;
    volatile LONG PolicyFlags;
    volatile LONG PnpEvents;
    volatile LONG FilterEnabled;
    volatile LONG Finalized;
    volatile LONG UnloadArmed;
    volatile LONG VolumesAttached;
    volatile LONG DisksAttached;
    volatile LONG64 RawJournalBlocked;
    volatile LONG64 RawDiskBlocked;
    volatile LONG64 RawVolumeBlocked;
    volatile LONG64 VolumeAdminBlocked;
    volatile LONG64 HandlesClosed;
    volatile LONG64 HandleSweeps;
    volatile LONG64 CursorRemaps;      // kept permanently 0: in-place substitution never remaps cursors
    volatile LONG64 RecordsRenumbered; // kept permanently 0: USNs/offsets are never rewritten
    volatile LONG64 CoverBytesWritten;
    volatile LONG64 PolicyHidden;
    volatile LONG64 RecordsSkipped;
    volatile LONG64 UnprivReadsFiltered;
    volatile LONG64 FileUsnReadsFiltered;
    volatile LONG64 MftRecordsBlocked;
    PDEVICE_OBJECT CtlDevice;
} USN_STATE;

typedef struct _USN_FILTER_EXT {
    ULONG Magic;
    ULONG Kind;                    // USN_FILTER_KIND_VOLUME or USN_FILTER_KIND_RAW_DISK
    PDEVICE_OBJECT LowerDevice;   // device below this filter in the volume/disk stack
    PDEVICE_OBJECT TargetDevice;  // named volume/disk device the filter is attached above
} USN_FILTER_EXT, *PUSN_FILTER_EXT;

#define USN_SCRUB_KIND_READ     1u
#define USN_SCRUB_KIND_UNPRIV   2u
#define USN_SCRUB_KIND_ENUM     3u
#define USN_SCRUB_KIND_FILE_USN 4u

typedef struct _USN_SCRUB_CTX {
    PMDL Mdl;
    ULONG OutLength;
    ULONG HeaderLen;              // 8 for READ/READ_UNPRIV/ENUM streams, 0 for READ_FILE_USN_DATA
    ULONG Kind;
} USN_SCRUB_CTX, *PUSN_SCRUB_CTX;

typedef struct _USN_MFT_CTX {
    PVOID SystemBuffer;
    ULONG OutputLength;
} USN_MFT_CTX, *PUSN_MFT_CTX;

// System handle snapshot structures for the pre-existing raw handle sweep. Layout matches
// SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX / SYSTEM_HANDLE_INFORMATION_EX on x64.
typedef struct _USN_SYSTEM_HANDLE_ENTRY {
    PVOID Object;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR HandleValue;
    ULONG GrantedAccess;
    USHORT CreatorBackTraceIndex;
    USHORT ObjectTypeIndex;
    ULONG HandleAttributes;
    ULONG Reserved;
} USN_SYSTEM_HANDLE_ENTRY;

typedef struct _USN_SYSTEM_HANDLE_INFO {
    ULONG_PTR NumberOfHandles;
    ULONG_PTR Reserved;
    USN_SYSTEM_HANDLE_ENTRY Handles[1];
} USN_SYSTEM_HANDLE_INFO;

NTSTATUS NTAPI ZwQuerySystemInformation(ULONG SystemInformationClass, PVOID SystemInformation,
                                        ULONG SystemInformationLength, PULONG ReturnLength);

static USN_STATE g_state;
static KMUTEX g_volume_mutex;
static usn_cover_template* g_cover_templates;
static volatile LONG g_cover_template_count;
static volatile LONG g_sweep_pending;
static volatile LONG g_sweep_busy;
static PDRIVER_OBJECT g_driver_object;
static PDEVICE_OBJECT g_filter_devices[USN_MAX_FILTER_DEVICES];
static ULONG g_filter_count;
static volatile LONG g_unloading;

static VOID UsnDriverUnload(PDRIVER_OBJECT DriverObject);
static int usn_sweep_raw_handles(void);
static int usn_is_raw_journal_stream(PFILE_OBJECT fo);

#if USN_AUTO_RESCAN_MS > 0
static KTIMER g_rescan_timer;
static KDPC g_rescan_dpc;
static PIO_WORKITEM g_rescan_work;
static KEVENT g_rescan_done;
static volatile LONG g_rescan_busy;

static VOID UsnRescanWork(PDEVICE_OBJECT DeviceObject, PVOID Context);
static VOID UsnRescanDpc(PKDPC Dpc, PVOID Context, PVOID SystemArgument1, PVOID SystemArgument2);
#endif

#if USN_PNP_NOTIFY
static PVOID g_pnp_notification;
// GUID_DEVINTERFACE_VOLUME {53f5630d-b6bf-11d0-94f2-00a0c91efb8b}
static const GUID g_volume_interface_guid = {
    0x53f5630dUL, 0xb6bf, 0x11d0, { 0x94, 0xf2, 0x00, 0xa0, 0xc9, 0x1e, 0xfb, 0x8b }
};
static NTSTATUS UsnPnpNotify(PVOID NotificationStructure, PVOID Context);
#endif

// ---------------------------------------------------------------------------------------------
// Table helpers (callers hold g_state.Lock)

static inline u64 usn_mix64(u64 x) {
    x ^= x >> 30;
    x *= 0xBF58476D1CE4E5B9ULL;
    x ^= x >> 27;
    x *= 0x94D049BB133111EBULL;
    x ^= x >> 31;
    return x;
}

static inline u64 usn_name_key(u64 hash) {
    return hash == 0 ? 1ULL : hash;
}

static int frn_table_contains(const USN_STATE* st, u64 frn) {
    if (frn == 0 || st->FrnTableUsed == 0) return 0;
    ULONG mask = USN_FRN_SLOTS - 1u;
    ULONG idx = (ULONG)(usn_mix64(frn) & mask);
    for (ULONG probe = 0; probe < USN_FRN_SLOTS; ++probe) {
        u64 cur = st->Frns[idx];
        if (cur == 0) return 0;
        if (cur == frn) return 1;
        idx = (idx + 1u) & mask;
    }
    return 0;
}

// Returns 1 when the FRN was newly inserted, 0 when already present or the table is at its load cap.
static int frn_table_insert(USN_STATE* st, u64 frn, int registered) {
    if (frn == 0) return 0;
    ULONG mask = USN_FRN_SLOTS - 1u;
    ULONG idx = (ULONG)(usn_mix64(frn) & mask);
    for (ULONG probe = 0; probe < USN_FRN_SLOTS; ++probe) {
        u64 cur = st->Frns[idx];
        if (cur == frn) return 0;
        if (cur == 0) {
            if (st->FrnTableUsed * 4ULL >= (u64)USN_FRN_SLOTS * 3ULL) {
                st->TableRejected++;
                return 0;
            }
            st->Frns[idx] = frn;
            st->FrnTableUsed++;
            if (registered) st->FrnsRegistered++;
            else st->FrnsLearned++;
            return 1;
        }
        idx = (idx + 1u) & mask;
    }
    st->TableRejected++;
    return 0;
}

static int name_table_contains(const USN_STATE* st, u64 raw_hash) {
    if (st->NameTableUsed == 0) return 0;
    u64 key = usn_name_key(raw_hash);
    ULONG mask = USN_NAME_SLOTS - 1u;
    ULONG idx = (ULONG)(usn_mix64(key) & mask);
    for (ULONG probe = 0; probe < USN_NAME_SLOTS; ++probe) {
        u64 cur = st->Names[idx];
        if (cur == 0) return 0;
        if (cur == key) return 1;
        idx = (idx + 1u) & mask;
    }
    return 0;
}

static int name_table_insert(USN_STATE* st, u64 raw_hash, int registered) {
    u64 key = usn_name_key(raw_hash);
    ULONG mask = USN_NAME_SLOTS - 1u;
    ULONG idx = (ULONG)(usn_mix64(key) & mask);
    for (ULONG probe = 0; probe < USN_NAME_SLOTS; ++probe) {
        u64 cur = st->Names[idx];
        if (cur == key) return 0;
        if (cur == 0) {
            if (st->NameTableUsed * 4ULL >= (u64)USN_NAME_SLOTS * 3ULL) {
                st->TableRejected++;
                return 0;
            }
            st->Names[idx] = key;
            st->NameTableUsed++;
            if (registered) st->NamesRegistered++;
            return 1;
        }
        idx = (idx + 1u) & mask;
    }
    st->TableRejected++;
    return 0;
}

// Substring rule table (guarded by g_state.Lock). Needles are stored invariant-upcased; matching
// folds each candidate basename code unit with RtlUpcaseUnicodeChar as well.
static int substr_insert(USN_STATE* st, const usn_u16* text, ULONG chars) {
    if (chars == 0 || chars > USN_SUBSTR_MAX) return 0;
    WCHAR folded[USN_SUBSTR_MAX];
    for (ULONG i = 0; i < chars; ++i) folded[i] = (WCHAR)usn_fold_unit((usn_u16)text[i]);
    LONG used = st->SubstrUsed;
    for (LONG i = 0; i < used; ++i) {
        if (st->SubstrLen[i] != chars) continue;
        ULONG j = 0;
        while (j < chars && st->Substrs[i][j] == folded[j]) ++j;
        if (j == chars) return 0; // already present
    }
    if (used >= (LONG)USN_SUBSTR_SLOTS) {
        st->TableRejected++;
        return 0;
    }
    for (ULONG i = 0; i < chars; ++i) st->Substrs[used][i] = folded[i];
    st->Substrs[used][chars] = L'\0';
    st->SubstrLen[used] = chars;
    st->SubstrUsed = used + 1;
    st->SubstrRegistered++;
    return 1;
}

static int substr_match(const USN_STATE* st, const usn_u16* name, usn_u16 byte_length) {
    LONG used = st->SubstrUsed;
    for (LONG i = 0; i < used; ++i) {
        if (usn_name_contains_folded(name, byte_length, (const usn_u16*)st->Substrs[i],
                                     (usn_u32)st->SubstrLen[i])) {
            return 1;
        }
    }
    return 0;
}

// Drop predicate invoked by usn_scrub_records for every parseable record. Runs at <= DISPATCH_LEVEL:
// no allocations, no paged code. The spinlock covers one lookup/insert pair at a time.
static int usn_should_drop(void* context, const usn_record_view* v) {
    USN_STATE* st = (USN_STATE*)context;
    if ((st->PolicyFlags & USN_POLICY_HIDE_ALL) != 0) {
        InterlockedIncrement64(&st->PolicyHidden);
        return 1;
    }
    u64 name_hash = 0;
    if (v->file_name_length >= 2u) name_hash = usn_hash_name(v->file_name, v->file_name_length);
    int non_ascii = (st->PolicyFlags & USN_POLICY_DROP_UNICODE) != 0 &&
                    v->file_name_length >= 2u &&
                    usn_name_has_non_ascii(v->file_name, v->file_name_length);

    KIRQL irql;
    int drop = 0;
    KeAcquireSpinLock(&st->Lock, &irql);
    if (v->frn != 0 && frn_table_contains(st, v->frn)) {
        drop = 1;
    } else if (v->parent_frn != 0 && frn_table_contains(st, v->parent_frn)) {
        // Protected directory subtree: drop the child and learn its FRN so its descendants follow.
        frn_table_insert(st, v->frn, 0);
        drop = 1;
    } else if (name_hash != 0 && name_table_contains(st, name_hash)) {
        frn_table_insert(st, v->frn, 0);
        drop = 1;
    } else if (non_ascii ||
               (st->SubstrUsed != 0 && v->file_name_length >= 2u &&
                substr_match(st, v->file_name, v->file_name_length))) {
        // Unicode bypass names and substring markers: drop and learn the FRN so the same item's
        // other journal records (rename/close) are hidden too.
        frn_table_insert(st, v->frn, 0);
        drop = 1;
    }
    KeReleaseSpinLock(&st->Lock, irql);
    return drop;
}

// Read-only match for raw MFT FILE records (FSCTL_GET_NTFS_FILE_RECORD). Does not learn FRNs.
// USN_POLICY_HIDE_ALL is enforced earlier in UsnFilterMftRecord (all MFT reads denied); this
// predicate denies a post-completion record when it references a protected FRN, protected parent
// subtree, protected basename, non-ASCII basename under DROP_UNICODE, or a substring rule.
static int usn_mft_match(void* context, const usn_record_view* v) {
    USN_STATE* st = (USN_STATE*)context;
    u64 name_hash = 0;
    if (v->file_name_length >= 2u) name_hash = usn_hash_name(v->file_name, v->file_name_length);
    int non_ascii = (st->PolicyFlags & USN_POLICY_DROP_UNICODE) != 0 &&
                    v->file_name_length >= 2u &&
                    usn_name_has_non_ascii(v->file_name, v->file_name_length);
    KIRQL irql;
    int hit = 0;
    KeAcquireSpinLock(&st->Lock, &irql);
    if (v->frn != 0 && frn_table_contains(st, v->frn)) hit = 1;
    else if (v->parent_frn != 0 && frn_table_contains(st, v->parent_frn)) hit = 1;
    else if (name_hash != 0 && name_table_contains(st, name_hash)) hit = 1;
    else if (non_ascii ||
             (st->SubstrUsed != 0 && v->file_name_length >= 2u &&
              substr_match(st, v->file_name, v->file_name_length))) hit = 1;
    KeReleaseSpinLock(&st->Lock, irql);
    return hit;
}

static int usn_frn_is_hidden_direct(u64 frn) {
    if (frn == 0) return 0;
    KIRQL irql;
    KeAcquireSpinLock(&g_state.Lock, &irql);
    int hit = frn_table_contains(&g_state, frn);
    KeReleaseSpinLock(&g_state.Lock, irql);
    return hit;
}

static void usn_fill_stats(usn_stats* out) {
    KIRQL irql;
    KeAcquireSpinLock(&g_state.Lock, &irql);
    out->buffers_scanned = g_state.BuffersScanned;
    out->records_seen = g_state.RecordsSeen;
    out->records_dropped = g_state.RecordsDropped;
    out->frns_registered = g_state.FrnsRegistered;
    out->frns_learned = g_state.FrnsLearned;
    out->names_registered = g_state.NamesRegistered;
    out->raw_journal_blocked = (usn_u64)InterlockedCompareExchange64(&g_state.RawJournalBlocked, 0, 0);
    out->table_rejected = g_state.TableRejected;
    out->substr_registered = g_state.SubstrRegistered;
    out->raw_disk_blocked = (usn_u64)InterlockedCompareExchange64(&g_state.RawDiskBlocked, 0, 0);
    out->raw_volume_blocked = (usn_u64)InterlockedCompareExchange64(&g_state.RawVolumeBlocked, 0, 0);
    out->volume_admin_blocked = (usn_u64)InterlockedCompareExchange64(&g_state.VolumeAdminBlocked, 0, 0);
    out->handles_closed = (usn_u64)InterlockedCompareExchange64(&g_state.HandlesClosed, 0, 0);
    out->handle_sweeps = (usn_u64)InterlockedCompareExchange64(&g_state.HandleSweeps, 0, 0);
    out->cursor_remaps = (usn_u64)InterlockedCompareExchange64(&g_state.CursorRemaps, 0, 0);
    out->records_renumbered = (usn_u64)InterlockedCompareExchange64(&g_state.RecordsRenumbered, 0, 0);
    out->cover_bytes_written = (usn_u64)InterlockedCompareExchange64(&g_state.CoverBytesWritten, 0, 0);
    out->policy_hidden = (usn_u64)InterlockedCompareExchange64(&g_state.PolicyHidden, 0, 0);
    out->records_skipped = (usn_u64)InterlockedCompareExchange64(&g_state.RecordsSkipped, 0, 0);
    out->unpriv_reads_filtered = (usn_u64)InterlockedCompareExchange64(&g_state.UnprivReadsFiltered, 0, 0);
    out->file_usn_reads_filtered = (usn_u64)InterlockedCompareExchange64(&g_state.FileUsnReadsFiltered, 0, 0);
    out->mft_records_blocked = (usn_u64)InterlockedCompareExchange64(&g_state.MftRecordsBlocked, 0, 0);
    out->frn_table_used = (usn_u32)g_state.FrnTableUsed;
    out->name_table_used = (usn_u32)g_state.NameTableUsed;
    out->filter_enabled = (usn_u32)g_state.FilterEnabled;
    out->device_finalized = (usn_u32)g_state.Finalized;
    out->volumes_attached = (usn_u32)g_state.VolumesAttached;
    out->disks_attached = (usn_u32)g_state.DisksAttached;
    out->unload_armed = (usn_u32)g_state.UnloadArmed;
    out->pnp_events = (usn_u32)g_state.PnpEvents;
    out->substr_used = (usn_u32)g_state.SubstrUsed;
    out->policy_flags = (usn_u32)g_state.PolicyFlags;
    out->cover_templates = (usn_u32)InterlockedCompareExchange(&g_cover_template_count, 0, 0);
    out->reserved = 0;
    KeReleaseSpinLock(&g_state.Lock, irql);
}

static ULONG usn_copy_out_stats(PVOID out_buf, ULONG out_len) {
    if (!out_buf || out_len < sizeof(usn_stats)) return 0;
    usn_stats s;
    usn_fill_stats(&s);
    const usn_u8* src = (const usn_u8*)&s;
    usn_u8* dst = (usn_u8*)out_buf;
    for (ULONG i = 0; i < (ULONG)sizeof(usn_stats); ++i) dst[i] = src[i];
    return (ULONG)sizeof(usn_stats);
}

// Cover-record templates harvested once at PASSIVE_LEVEL from real benign System32 files. The
// names cover the common 6..24 character range; each template stores the opened file's real FRN,
// the System32 directory FRN as parent, and the ASCII basename. Nonpaged and immutable after the
// count is published, so the FSCTL completion path reads them at <= DISPATCH_LEVEL safely.
static const char* const g_template_candidates[] = {
    "at.exe", "bi.dll", "ci.dll", "es.dll", "fc.exe", "kd.dll", "mf.dll", "mi.dll", "sc.exe",
    "usk.rs", "WEB.rs", "WF.msc", "alg.exe", "ARP.EXE", "atl.dll", "bcd.dll", "BFE.DLL",
    "cca.dll", "cdd.dll", "cdp.dll", "cero.rs", "cic.dll", "cmd.exe", "csrr.rs", "dab.dll",
    "das.dll", "dps.dll", "dpx.dll", "drt.dll", "dwm.exe", "DXP.dll", "els.dll", "esrb.rs",
    "evr.dll", "fde.dll", "fms.dll", "ftp.exe", "hal.dll", "hid.dll", "hvc.exe", "ias.dll",
    "icu.dll", "iri.dll", "ISM.dll", "ISM.exe", "joy.cpl", "lpk.dll", "lsm.dll", "MCU.exe",
    "mmc.exe", "mpr.dll", "MRT.exe", "msg.exe", "msi.dll", "MSNP.ax", "MTF.dll", "nci.dll",
    "net.exe", "nsi.dll", "osk.exe", "P2P.dll", "pcbp.rs", "pcl.sep", "pdh.dll", "pegi.rs",
    "pid.dll", "pla.dll", "psr.exe", "qdv.dll", "reg.exe", "rtm.dll", "sas.dll", "sbe.dll",
    "sfc.dll", "sfc.exe", "slc.dll", "spp.dll", "SRH.dll", "srm.dll", "sti.dll", "sud.dll",
    "svf.dll", "sxs.dll", "tar.exe", "tbs.dll", "tdc.ocx", "tdh.dll", "tpm.msc", "umb.dll",
    "url.dll", "vac.dll", "VAN.dll", "vds.exe", "vid.dll", "wci.dll", "wdc.dll", "wdi.dll",
    "wer.dll", "wmi.dll", "wmp.dll", "Wpc.dll", "wpr.exe", "wpx.dll", "wsl.exe", "wvc.dll",
    "amsi.dll", "apds.dll", "avrt.dll", "boot.sdi", "calc.exe", "chcp.com", "clip.exe",
    "comp.exe", "curl.exe", "d2d1.dll", "d3d9.dll", "DAMM.dll", "dccw.exe", "DDDS.dll",
    "desk.cpl", "Dism.exe", "djctq.rs", "Dsui.dll", "dtsh.dll", "dxgi.dll", "fcon.dll",
    "find.exe", "fphc.dll", "help.exe", "hmkd.dll", "html.iec", "htui.dll", "icmp.dll",
    "ieui.dll", "IHDS.dll", "intl.cpl", "itss.dll", "laps.dll", "lz32.dll", "main.cpl",
    "mfds.dll", "mfps.dll", "mode.com", "more.com", "msdt.exe", "msra.exe", "ncpa.cpl",
    "ncsi.dll", "net1.exe", "neth.dll", "NPSM.dll", "nvml.dll", "onex.dll", "p9np.dll",
    "PING.EXE", "pots.dll", "qasf.dll", "qcap.dll", "qdvd.dll", "qmgr.dll", "rsop.msc",
    "rtpm.dll", "SDDS.dll", "Sens.dll", "setx.exe", "skci.dll", "slui.exe", "smss.exe",
    "sort.exe", "sppc.dll", "srms.dat", "ssdm.dll", "tree.com", "trie.dll", "tsmf.dll",
    "ubpm.dll", "uDWM.dll", "ufat.dll", "ulib.dll", "umpo.dll", "upfc.exe", "upnp.dll",
    "ureg.dll", "uudf.dll", "vmms.exe", "vmsp.exe", "vmwp.exe", "WfHC.dll", "wisp.dll",
    "wldp.dll", "wosc.dll", "wslg.exe", "wups.dll", "wusa.exe", "advapi32.dll", "kernel32.dll",
    "ntdll.dll", "user32.dll", "shell32.dll", "gdi32.dll", "ole32.dll", "msvcrt.dll",
    "sechost.dll", "rpcrt4.dll", "combase.dll", "bcrypt.dll", "winhttp.dll", "wininet.dll",
    "crypt32.dll", "msctf.dll", "iertutil.dll", "windows.storage.dll", "twinapi.appcore.dll",
    "Windows.UI.Xaml.dll", "Windows.UI.Core.dll", "profapi.dll", "wintrust.dll",
    "oleaut32.dll", "imm32.dll", "version.dll", "uxtheme.dll", "dwrite.dll", "d3d11.dll",
    "setupapi.dll", "cfgmgr32.dll", "devobj.dll", "drvstore.dll", "esent.dll", "fveapi.dll",
    "gpapi.dll", "ktmw32.dll", "mswsock.dll", "ncrypt.dll", "netapi32.dll", "ntasn1.dll",
    "psapi.dll", "samcli.dll", "samsrv.dll", "schedcli.dll", "secur32.dll", "sspicli.dll",
    "userenv.dll", "usp10.dll", "wevtapi.dll", "wkscli.dll", "ws2_32.dll", "wtsapi32.dll",
    "xmllite.dll", "ncobjapi.dll", "npmproxy.dll", "nlaapi.dll", "dnsapi.dll", "dhcpcsvc.dll",
    "FWPUCLNT.DLL", "winmm.dll", "winsta.dll", "msimg32.dll", "msacm32.dll", "avicap32.dll",
    "comctl32.dll", "msscript.ocx", "shlwapi.dll", "propsys.dll"
};

static int usn_query_file_index(const WCHAR* path, int directory, u64* index_out) {
    UNICODE_STRING name;
    RtlInitUnicodeString(&name, path);
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &name, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    IO_STATUS_BLOCK iosb;
    HANDLE handle = NULL;
    NTSTATUS status = ZwOpenFile(&handle, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &oa, &iosb,
                                 FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                 FILE_SYNCHRONOUS_IO_NONALERT |
                                     (directory ? FILE_DIRECTORY_FILE : FILE_NON_DIRECTORY_FILE));
    if (!NT_SUCCESS(status) || handle == NULL) return 0;
    FILE_INTERNAL_INFORMATION info;
    memset(&info, 0, sizeof(info));
    status = ZwQueryInformationFile(handle, &iosb, &info, sizeof(info), FileInternalInformation);
    ZwClose(handle);
    if (!NT_SUCCESS(status)) return 0;
    u64 index = (u64)info.IndexNumber.QuadPart;
    if (index == 0) return 0;
    *index_out = index;
    return 1;
}

// Caller holds g_volume_mutex at PASSIVE_LEVEL (rescan path). Populates the nonpaged template
// bank once; failures leave the bank empty and the core cover generator uses its fallback.
static void usn_harvest_cover_templates(void) {
#if USN_HARVEST_TEMPLATES
    if (g_cover_templates == NULL) return;
    if (InterlockedCompareExchange(&g_cover_template_count, 0, 0) != 0) return;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) return;
    static const WCHAR k_sys32[] = L"\\SystemRoot\\System32";
    u64 parent = 0;
    if (!usn_query_file_index(k_sys32, 1, &parent)) return;

    LONG count = 0;
    const LONG candidate_count = (LONG)(sizeof(g_template_candidates) / sizeof(g_template_candidates[0]));
    for (LONG i = 0; i < candidate_count && count < (LONG)USN_COVER_MAX_TEMPLATES; ++i) {
        const char* base = g_template_candidates[i];
        ULONG name_chars = 0;
        while (base[name_chars] != '\0') ++name_chars;
        if (name_chars == 0 || name_chars > USN_COVER_NAME_CHARS) continue;

        WCHAR path[160];
        ULONG plen = 0;
        while (k_sys32[plen] != L'\0') { path[plen] = k_sys32[plen]; ++plen; }
        path[plen++] = L'\\';
        for (ULONG k = 0; k < name_chars; ++k) path[plen++] = (WCHAR)(unsigned char)base[k];
        path[plen] = L'\0';

        u64 frn = 0;
        if (!usn_query_file_index(path, 0, &frn)) continue;
        usn_cover_template* t = &g_cover_templates[count];
        t->frn = frn;
        t->parent_frn = parent;
        t->attributes = 0x20u; // FILE_ATTRIBUTE_ARCHIVE (typical System32 file)
        t->name_chars = (usn_u16)name_chars;
        for (ULONG k = 0; k < name_chars; ++k) t->name[k] = (usn_u16)(unsigned char)base[k];
        count++;
    }
    if (count > 0) InterlockedExchange(&g_cover_template_count, count);
#else
    UNREFERENCED_PARAMETER(g_cover_templates);
#endif
}

// ---------------------------------------------------------------------------------------------
// Volume attach / detach

static void usn_build_volume_name(UNICODE_STRING* name, WCHAR* buf, const WCHAR* prefix, ULONG number) {
    ULONG len = 0;
    while (prefix[len] != L'\0') { buf[len] = prefix[len]; ++len; }
    WCHAR digits[12];
    ULONG d = 0;
    if (number == 0) digits[d++] = L'0';
    while (number > 0) { digits[d++] = (WCHAR)(L'0' + (number % 10u)); number /= 10u; }
    while (d > 0) buf[len++] = digits[--d];
    buf[len] = L'\0';
    name->Buffer = buf;
    name->Length = (USHORT)(len * sizeof(WCHAR));
    name->MaximumLength = (USHORT)((len + 1u) * sizeof(WCHAR));
}

static int usn_target_already_filtered(PDEVICE_OBJECT target) {
    for (ULONG i = 0; i < g_filter_count; ++i) {
        if (g_filter_devices[i] == target) return 1;
        PUSN_FILTER_EXT existing = (PUSN_FILTER_EXT)g_filter_devices[i]->DeviceExtension;
        if (existing != NULL && existing->TargetDevice == target) return 1;
    }
    return 0;
}

// Caller holds g_volume_mutex. Only attaches above a mounted file system volume device:
// attaching below a raw volume or snapshot device would leave the file system that mounts later on
// top of us, outside the filter path. A skipped device is retried on the next rescan.
static void usn_try_attach(PDRIVER_OBJECT drv, const WCHAR* prefix, ULONG number) {
    WCHAR name_buf[64];
    UNICODE_STRING name;
    usn_build_volume_name(&name, name_buf, prefix, number);

    PFILE_OBJECT file_obj = NULL;
    PDEVICE_OBJECT target = NULL;
    NTSTATUS status = IoGetDeviceObjectPointer(&name, FILE_READ_ATTRIBUTES, &file_obj, &target);
    if (!NT_SUCCESS(status) || target == NULL || file_obj == NULL) {
        if (file_obj != NULL) ObDereferenceObject(file_obj);
        return;
    }

    // NTFS volume devices (and already-attached FS filter devices that copy this type) are
    // FILE_DEVICE_DISK_FILE_SYSTEM. Our own filter device is FILE_DEVICE_UNKNOWN, so an already
    // filtered volume exits here before the dedupe loop.
    if (target->DeviceType != FILE_DEVICE_DISK_FILE_SYSTEM) {
        ObDereferenceObject(file_obj);
        return;
    }
    if (usn_target_already_filtered(target) || g_filter_count >= USN_MAX_FILTER_DEVICES) {
        ObDereferenceObject(file_obj);
        return;
    }

    PDEVICE_OBJECT filter_dev = NULL;
    status = IoCreateDevice(drv, sizeof(USN_FILTER_EXT), NULL, FILE_DEVICE_UNKNOWN, 0, FALSE, &filter_dev);
    if (!NT_SUCCESS(status) || filter_dev == NULL) {
        ObDereferenceObject(file_obj);
        return;
    }

    filter_dev->Flags |= (target->Flags & (DO_BUFFERED_IO | DO_DIRECT_IO | DO_POWER_PAGABLE));
    PDEVICE_OBJECT lower = IoAttachDeviceToDeviceStack(filter_dev, target);
    if (lower == NULL) {
        IoDeleteDevice(filter_dev);
        ObDereferenceObject(file_obj);
        return;
    }
    filter_dev->Flags &= ~DO_DEVICE_INITIALIZING;

    PUSN_FILTER_EXT ext = (PUSN_FILTER_EXT)filter_dev->DeviceExtension;
    ext->Magic = USN_FILTER_MAGIC;
    ext->Kind = USN_FILTER_KIND_VOLUME;
    ext->LowerDevice = lower;
    ext->TargetDevice = target;
    g_filter_devices[g_filter_count++] = filter_dev;
    InterlockedIncrement(&g_state.VolumesAttached);
    ObDereferenceObject(file_obj);
}

#if USN_LOCK_RAW_DISK
// Caller holds g_volume_mutex. Attach above the disk device stack for \Device\HarddiskN\DR0.
// Only user-mode IRP_MJ_CREATE is denied there, which blocks \\.\PhysicalDriveN raw opens while
// kernel-mode storage/volume traffic (including user file reads issued through NTFS) passes.
static void usn_try_attach_disk(PDRIVER_OBJECT drv, ULONG number) {
    static const WCHAR k_prefix[] = L"\\Device\\Harddisk";
    static const WCHAR k_suffix[] = L"\\DR0";
    WCHAR name_buf[64];
    ULONG len = 0;
    while (k_prefix[len] != L'\0') { name_buf[len] = k_prefix[len]; ++len; }
    WCHAR digits[12];
    ULONG d = 0;
    if (number == 0) digits[d++] = L'0';
    while (number > 0) { digits[d++] = (WCHAR)(L'0' + (number % 10u)); number /= 10u; }
    while (d > 0) name_buf[len++] = digits[--d];
    for (ULONG i = 0; i < (ULONG)(sizeof(k_suffix) / sizeof(k_suffix[0])); ++i) name_buf[len++] = k_suffix[i];
    UNICODE_STRING name;
    name.Buffer = name_buf;
    name.Length = (USHORT)((len - 1u) * sizeof(WCHAR));
    name.MaximumLength = (USHORT)(len * sizeof(WCHAR));

    PFILE_OBJECT file_obj = NULL;
    PDEVICE_OBJECT target = NULL;
    NTSTATUS status = IoGetDeviceObjectPointer(&name, FILE_READ_ATTRIBUTES, &file_obj, &target);
    if (!NT_SUCCESS(status) || target == NULL || file_obj == NULL) {
        if (file_obj != NULL) ObDereferenceObject(file_obj);
        return;
    }
    if (target->DeviceType != FILE_DEVICE_DISK) {
        ObDereferenceObject(file_obj);
        return;
    }
    if (usn_target_already_filtered(target) || g_filter_count >= USN_MAX_FILTER_DEVICES) {
        ObDereferenceObject(file_obj);
        return;
    }

    PDEVICE_OBJECT filter_dev = NULL;
    status = IoCreateDevice(drv, sizeof(USN_FILTER_EXT), NULL, FILE_DEVICE_UNKNOWN, 0, FALSE, &filter_dev);
    if (!NT_SUCCESS(status) || filter_dev == NULL) {
        ObDereferenceObject(file_obj);
        return;
    }
    filter_dev->Flags |= (target->Flags & (DO_BUFFERED_IO | DO_DIRECT_IO | DO_POWER_PAGABLE));
    PDEVICE_OBJECT lower = IoAttachDeviceToDeviceStack(filter_dev, target);
    if (lower == NULL) {
        IoDeleteDevice(filter_dev);
        ObDereferenceObject(file_obj);
        return;
    }
    filter_dev->Flags &= ~DO_DEVICE_INITIALIZING;
    PUSN_FILTER_EXT ext = (PUSN_FILTER_EXT)filter_dev->DeviceExtension;
    ext->Magic = USN_FILTER_MAGIC;
    ext->Kind = USN_FILTER_KIND_RAW_DISK;
    ext->LowerDevice = lower;
    ext->TargetDevice = target;
    g_filter_devices[g_filter_count++] = filter_dev;
    InterlockedIncrement(&g_state.DisksAttached);
    ObDereferenceObject(file_obj);
}
#endif

static ULONG usn_rescan_volumes(PDRIVER_OBJECT drv) {
    static const WCHAR k_volume_prefix[] = L"\\Device\\HarddiskVolume";
#if USN_ATTACH_SHADOW
    static const WCHAR k_shadow_prefix[] = L"\\Device\\HarddiskVolumeShadowCopy";
#endif
    KeWaitForSingleObject(&g_volume_mutex, Executive, KernelMode, FALSE, NULL);
    usn_harvest_cover_templates();
    ULONG before = g_filter_count;
    for (ULONG n = 1; n <= USN_VOLUME_SCAN_MAX; ++n) usn_try_attach(drv, k_volume_prefix, n);
#if USN_ATTACH_SHADOW
    for (ULONG n = 1; n <= USN_SHADOW_SCAN_MAX; ++n) usn_try_attach(drv, k_shadow_prefix, n);
#endif
#if USN_LOCK_RAW_DISK
    for (ULONG n = 0; n < USN_DISK_SCAN_MAX; ++n) usn_try_attach_disk(drv, n);
#endif
    ULONG count = g_filter_count;
    KeReleaseMutex(&g_volume_mutex, FALSE);
    // New filter devices widen which handles are raw targets; sweep synchronously here (always
    // PASSIVE on the rescan/PnP/refresh paths) so the sweep window is not deferred to a work item.
    if (count > before && !usn_sweep_raw_handles()) {
        InterlockedExchange(&g_sweep_pending, 1);
    }
    return (ULONG)InterlockedCompareExchange(&g_state.VolumesAttached, 0, 0);
}

#if USN_PNP_NOTIFY
// Volume device-interface arrival: NTFS just mounted (or a VSS snapshot was exposed). Rescan
// immediately instead of waiting for the timer tick; g_volume_mutex serializes with the timer.
static NTSTATUS UsnPnpNotify(PVOID NotificationStructure, PVOID Context) {
    UNREFERENCED_PARAMETER(NotificationStructure);
    UNREFERENCED_PARAMETER(Context);
    if (g_unloading != 0 || g_driver_object == NULL) return STATUS_SUCCESS;
    InterlockedIncrement(&g_state.PnpEvents);
    usn_rescan_volumes(g_driver_object);
    return STATUS_SUCCESS;
}
#endif

#if USN_AUTO_RESCAN_MS > 0
static VOID UsnRescanWork(PDEVICE_OBJECT DeviceObject, PVOID Context) {
    UNREFERENCED_PARAMETER(DeviceObject);
    UNREFERENCED_PARAMETER(Context);
    if (g_unloading == 0) {
        usn_rescan_volumes(g_driver_object);
        if (InterlockedExchange(&g_sweep_pending, 0) != 0) usn_sweep_raw_handles();
        if (g_unloading == 0) {
            LARGE_INTEGER due;
            due.QuadPart = -((LONGLONG)USN_AUTO_RESCAN_MS * 10000LL);
            KeSetTimer(&g_rescan_timer, due, &g_rescan_dpc);
            // Closes the race with unload: if unload already canceled the timer before this arm,
            // the re-check sees g_unloading and cancels the just-armed timer itself.
            if (g_unloading != 0) KeCancelTimer(&g_rescan_timer);
        }
    }
    InterlockedExchange(&g_rescan_busy, 0);
    KeSetEvent(&g_rescan_done, IO_NO_INCREMENT, FALSE);
}

static VOID UsnRescanDpc(PKDPC Dpc, PVOID Context, PVOID SystemArgument1, PVOID SystemArgument2) {
    UNREFERENCED_PARAMETER(Dpc);
    UNREFERENCED_PARAMETER(Context);
    UNREFERENCED_PARAMETER(SystemArgument1);
    UNREFERENCED_PARAMETER(SystemArgument2);
    if (g_unloading != 0) return;
    if (InterlockedIncrement(&g_rescan_busy) == 1) {
        IoQueueWorkItem(g_rescan_work, UsnRescanWork, DelayedWorkQueue, NULL);
    } else {
        InterlockedDecrement(&g_rescan_busy);
    }
}

static void usn_start_rescan(void) {
    g_rescan_work = IoAllocateWorkItem(g_state.CtlDevice);
    if (g_rescan_work == NULL) return;
    KeInitializeTimerEx(&g_rescan_timer, SynchronizationTimer);
    KeInitializeDpc(&g_rescan_dpc, UsnRescanDpc, NULL);
    KeInitializeEvent(&g_rescan_done, NotificationEvent, FALSE);
    g_unloading = 0;
    g_rescan_busy = 0;
    LARGE_INTEGER due;
    due.QuadPart = -((LONGLONG)USN_AUTO_RESCAN_MS * 10000LL);
    KeSetTimer(&g_rescan_timer, due, &g_rescan_dpc);
}

static void usn_stop_rescan(void) {
    if (g_rescan_work == NULL) return;
    InterlockedExchange(&g_unloading, 1);
    KeCancelTimer(&g_rescan_timer);
    KeFlushQueuedDpcs();
    while (InterlockedCompareExchange(&g_rescan_busy, 0, 0) != 0) {
        KeWaitForSingleObject(&g_rescan_done, Executive, KernelMode, FALSE, NULL);
    }
    IoFreeWorkItem(g_rescan_work);
    g_rescan_work = NULL;
}
#endif

// ---------------------------------------------------------------------------------------------
// Filter dispatch

static NTSTATUS UsnPassThrough(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    if (DeviceObject == g_state.CtlDevice) {
        Irp->IoStatus.Status = STATUS_INVALID_DEVICE_REQUEST;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_INVALID_DEVICE_REQUEST;
    }
    PUSN_FILTER_EXT ext = (PUSN_FILTER_EXT)DeviceObject->DeviceExtension;
    if (ext == NULL || ext->Magic != USN_FILTER_MAGIC || ext->LowerDevice == NULL) {
        Irp->IoStatus.Status = STATUS_INVALID_DEVICE_STATE;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_INVALID_DEVICE_STATE;
    }
    IoSkipCurrentIrpStackLocation(Irp);
    return IoCallDriver(ext->LowerDevice, Irp);
}

static int usn_is_target_fsctl(ULONG ctl) {
    if (ctl == FSCTL_READ_USN_JOURNAL) return 1;
#if USN_FILTER_UNPRIV_JOURNAL
    if (ctl == FSCTL_READ_UNPRIVILEGED_USN_JOURNAL) return 1;
#endif
#if USN_FILTER_ENUM
    if (ctl == FSCTL_ENUM_USN_DATA) return 1;
#endif
#if USN_FILTER_FILE_USN_DATA
    if (ctl == FSCTL_READ_FILE_USN_DATA) return 1;
#endif
#if USN_FILTER_MFT_RECORD
    if (ctl == FSCTL_GET_NTFS_FILE_RECORD) return 1;
#endif
    return 0;
}

// True when the FILE_OBJECT names the raw NTFS USN stream ($Extend\$UsnJrnl:$J), including opens
// relative to a parent handle (RelatedFileObject chain) and ADS-typed forms (:$J:$DATA).
// The parent chain is flattened into a bounded uppercase tail window; only fixed ASCII metadata
// names matter, so no locale tables are needed.
static int usn_is_raw_journal_stream(PFILE_OBJECT fo) {
    if (fo == NULL) return 0;
    PFILE_OBJECT chain[8];
    int n = 0;
    for (PFILE_OBJECT cur = fo; cur != NULL && n < 8; cur = cur->RelatedFileObject) chain[n++] = cur;

    WCHAR buf[384];
    ULONG len = 0;
    for (int i = n - 1; i >= 0; --i) {
        UNICODE_STRING* nm = &chain[i]->FileName;
        if (nm->Buffer == NULL || nm->Length == 0) continue;
        ULONG chars = (ULONG)(nm->Length / sizeof(WCHAR));
        if (len > 0) {
            WCHAR first = nm->Buffer[0];
            WCHAR prev = buf[len - 1];
            if (prev != L'\\' && prev != L':' && first != L'\\' && first != L':') {
                if (len + 1 >= (ULONG)(sizeof(buf) / sizeof(buf[0]))) {
                    ULONG drop = len / 2;
                    memmove(buf, buf + drop, (len - drop) * sizeof(WCHAR));
                    len -= drop;
                }
                buf[len++] = L'\\';
            }
        }
        for (ULONG k = 0; k < chars; ++k) {
            WCHAR c = nm->Buffer[k];
            if (c >= L'a' && c <= L'z') c = (WCHAR)(c - 0x20);
            if (len + 1 >= (ULONG)(sizeof(buf) / sizeof(buf[0]))) {
                ULONG drop = len / 2;
                memmove(buf, buf + drop, (len - drop) * sizeof(WCHAR));
                len -= drop;
            }
            buf[len++] = c;
        }
    }

    static const WCHAR needle[] = L"$USNJRNL:$J";
    const ULONG nlen = 11u;
    if (len < nlen) return 0;
    for (ULONG i = 0; i + nlen <= len; ++i) {
        ULONG j = 0;
        while (j < nlen && buf[i + j] == needle[j]) ++j;
        if (j == nlen) {
            if (i + nlen == len) return 1;
            WCHAR t = buf[i + nlen];
            if (t == L':' || t == L'\\' || t == L'$') return 1;
        }
    }
    return 0;
}

// True for a user-mode file object that represents raw volume/disk access or the raw USN stream.
// Used only by the attach-time handle sweep, which force-closes such handles opened before the
// filter was attached so they cannot bypass the create/read/FSCTL interception points.
static int usn_handle_is_raw_target(PFILE_OBJECT fo) {
    if (fo == NULL) return 0;
    if (usn_is_raw_journal_stream(fo)) return 1;
    if (fo->FileName.Length == 0 && fo->RelatedFileObject == NULL && fo->DeviceObject != NULL) {
        ULONG t = fo->DeviceObject->DeviceType;
        if (t == FILE_DEVICE_DISK || t == FILE_DEVICE_DISK_FILE_SYSTEM ||
            t == FILE_DEVICE_CD_ROM || t == FILE_DEVICE_CD_ROM_FILE_SYSTEM ||
            t == FILE_DEVICE_TAPE || t == FILE_DEVICE_TAPE_FILE_SYSTEM) {
            return 1;
        }
    }
    return 0;
}

// Enumerates the system handle table and closes pre-existing user-mode raw volume/disk/$J
// handles. Runs at PASSIVE_LEVEL after new filter devices attach (DriverEntry, PnP notification,
// rescan work item, refresh IOCTL). Kernel-mode handles and ordinary file handles are untouched.
// The handle is duplicated for inspection first; only a verified raw target is closed in the
// owning process. Returns 1 when the sweep ran, 0 when called at raised IRQL or already busy.
static int usn_sweep_raw_handles(void) {
#if USN_SWEEP_HANDLES
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) return 0;
    if (InterlockedCompareExchange(&g_sweep_busy, 1, 0) != 0) return 0;
    InterlockedIncrement64(&g_state.HandleSweeps);

    // Open a probe handle in the caller's handle table before snapshotting. ntdll.dll is the
    // primary probe because the control device name is removed at FINALIZE; the control path
    // stays as a fallback before seal. No OBJ_KERNEL_HANDLE: the handle has to show up under the
    // current process in SystemHandleInformation so its FILE_OBJECT type index can be read.
    HANDLE probe = NULL;
    const WCHAR* probe_paths[2] = { L"\\SystemRoot\\System32\\ntdll.dll", USN_DEVICE_NAME };
    for (int p = 0; p < 2 && probe == NULL; ++p) {
        UNICODE_STRING probe_name;
        RtlInitUnicodeString(&probe_name, probe_paths[p]);
        OBJECT_ATTRIBUTES probe_oa;
        InitializeObjectAttributes(&probe_oa, &probe_name, OBJ_CASE_INSENSITIVE, NULL, NULL);
        IO_STATUS_BLOCK probe_iosb;
        memset(&probe_iosb, 0, sizeof(probe_iosb));
        NTSTATUS pst = ZwOpenFile(&probe, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &probe_oa, &probe_iosb,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                  FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT);
        if (!NT_SUCCESS(pst)) probe = NULL;
    }
    if (probe == NULL) goto sweep_done;

    USN_SYSTEM_HANDLE_INFO* info = NULL;
    ULONG needed = 0;
    NTSTATUS qs = ZwQuerySystemInformation(64u, NULL, 0, &needed);
    UNREFERENCED_PARAMETER(qs);
    if (needed == 0) needed = 1u << 20;
    for (int attempt = 0; attempt < 4 && info == NULL; ++attempt) {
        ULONG size = needed + 0x10000u;
        if (size < needed) break;
        info = (USN_SYSTEM_HANDLE_INFO*)ExAllocatePool2(POOL_FLAG_PAGED, size, (ULONG)USN_POOL_TAG);
        if (info == NULL) break;
        ULONG ret = 0;
        NTSTATUS st = ZwQuerySystemInformation(64u, info, size, &ret);
        if (st == STATUS_INFO_LENGTH_MISMATCH) {
            ExFreePoolWithTag(info, (ULONG)USN_POOL_TAG);
            info = NULL;
            needed = ret + 0x10000u;
            continue;
        }
        if (!NT_SUCCESS(st)) {
            ExFreePoolWithTag(info, (ULONG)USN_POOL_TAG);
            info = NULL;
            break;
        }
    }
    if (info == NULL) {
        ZwClose(probe);
        goto sweep_done;
    }

    USHORT file_type_index = 0;
    {
        ULONG_PTR probe_pid = (ULONG_PTR)PsGetCurrentProcessId();
        ULONG_PTR probe_count = info->NumberOfHandles;
        for (ULONG_PTR i = 0; i < probe_count; ++i) {
            if (info->Handles[i].UniqueProcessId == probe_pid &&
                info->Handles[i].HandleValue == (ULONG_PTR)probe) {
                file_type_index = info->Handles[i].ObjectTypeIndex;
                break;
            }
        }
    }
    ZwClose(probe);
    if (file_type_index == 0) {
        ExFreePoolWithTag(info, (ULONG)USN_POOL_TAG);
        goto sweep_done;
    }

    ULONG_PTR self_pid = (ULONG_PTR)PsGetCurrentProcessId();
    ULONG_PTR cached_pid = 0;
    HANDLE cached_proc = NULL;
    ULONG_PTR count = info->NumberOfHandles;
    for (ULONG_PTR i = 0; i < count; ++i) {
        USN_SYSTEM_HANDLE_ENTRY* e = &info->Handles[i];
        if (e->ObjectTypeIndex != file_type_index) continue;
        ULONG_PTR pid = e->UniqueProcessId;
        if (pid == 0 || pid == 4 || pid == self_pid) continue;
        if (pid != cached_pid) {
            if (cached_proc != NULL) ZwClose(cached_proc);
            cached_proc = NULL;
            cached_pid = 0;
            CLIENT_ID cid;
            cid.UniqueProcess = (HANDLE)pid;
            cid.UniqueThread = NULL;
            OBJECT_ATTRIBUTES proc_oa;
            InitializeObjectAttributes(&proc_oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
            if (NT_SUCCESS(ZwOpenProcess(&cached_proc, PROCESS_DUP_HANDLE, &proc_oa, &cid))) {
                cached_pid = pid;
            }
        }
        if (cached_proc == NULL) continue;

        HANDLE dup = NULL;
        if (!NT_SUCCESS(ZwDuplicateObject(cached_proc, (HANDLE)e->HandleValue,
                                          NtCurrentProcess(), &dup, 0, 0, DUPLICATE_SAME_ACCESS)) ||
            dup == NULL) {
            continue;
        }
        PFILE_OBJECT fo = NULL;
        if (NT_SUCCESS(ObReferenceObjectByHandle(dup, 0, *IoFileObjectType, KernelMode,
                                                  (PVOID*)&fo, NULL)) && fo != NULL) {
            int should_close = usn_handle_is_raw_target(fo);
            ObDereferenceObject(fo);
            if (should_close) {
                HANDLE closed_dup = NULL;
                if (NT_SUCCESS(ZwDuplicateObject(cached_proc, (HANDLE)e->HandleValue,
                                                  NtCurrentProcess(), &closed_dup, 0, 0,
                                                  DUPLICATE_CLOSE_SOURCE | DUPLICATE_SAME_ACCESS))) {
                    if (closed_dup != NULL) ZwClose(closed_dup);
                    InterlockedIncrement64(&g_state.HandlesClosed);
                }
            }
        }
        ZwClose(dup);
    }
    if (cached_proc != NULL) ZwClose(cached_proc);
    ExFreePoolWithTag(info, (ULONG)USN_POOL_TAG);
sweep_done:
    InterlockedExchange(&g_sweep_busy, 0);
    return 1;
#else
    return 0;
#endif
}

// IRP_MJ_CREATE on a filtered device:
//  - volume filter: deny user-mode opens of the raw $UsnJrnl:$J stream. Raw volume handles
//    (\\.\C:) stay openable because journal readers issue FSCTL_QUERY/READ_USN_JOURNAL on them;
//    raw sector I/O on those handles is denied separately in UsnRawIo. Ordinary file/directory
//    opens pass through.
//  - raw disk filter: deny every user-mode open (PhysicalDriveN / raw disk handles).
static NTSTATUS UsnFsCreate(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    PUSN_FILTER_EXT ext = (PUSN_FILTER_EXT)DeviceObject->DeviceExtension;
    if (ext == NULL || ext->Magic != USN_FILTER_MAGIC || ext->LowerDevice == NULL) {
        Irp->IoStatus.Status = STATUS_INVALID_DEVICE_STATE;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_INVALID_DEVICE_STATE;
    }
    if (g_state.FilterEnabled != 0 && Irp->RequestorMode == UserMode) {
        PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
        PFILE_OBJECT fo = sp->FileObject;
        int deny = 0;
#if USN_LOCK_RAW_DISK
        if (ext->Kind == USN_FILTER_KIND_RAW_DISK) {
            InterlockedIncrement64(&g_state.RawDiskBlocked);
            deny = 1;
        }
#endif
#if USN_LOCK_RAW_JOURNAL
        if (!deny && ext->Kind == USN_FILTER_KIND_VOLUME && fo != NULL &&
            usn_is_raw_journal_stream(fo)) {
            InterlockedIncrement64(&g_state.RawJournalBlocked);
            deny = 1;
        }
#endif
        (void)fo;
        if (deny) {
            Irp->IoStatus.Status = STATUS_ACCESS_DENIED;
            Irp->IoStatus.Information = 0;
            IoCompleteRequest(Irp, IO_NO_INCREMENT);
            return STATUS_ACCESS_DENIED;
        }
    }
    IoSkipCurrentIrpStackLocation(Irp);
    return IoCallDriver(ext->LowerDevice, Irp);
}

static void usn_zero_tail(PUCHAR buf, ULONG from, ULONG to) {
    if (buf == NULL || from >= to) return;
    memset(buf + from, 0, (size_t)(to - from));
}

// Shared in-place scrub completion for the METHOD_NEITHER USN FSCTLs. The lower file system has
// already written `Information` bytes into the locked buffer; every dropped parseable record is
// overwritten at the same offset by a same-length cover record, headers are left untouched, and
// any bytes past Information are zeroed so stale data never rides along.
// Fail-closed rules:
//  - unparseable/unknown framed records or a framing error: journal/enum responses shrink to the
//    untouched 8-byte header with the tail zeroed (caller advances via the real NextUsn/NextFrn and
//    no record bytes leak); cover bytes written before the error are discarded.
//  - FSCTL_READ_FILE_USN_DATA is the single-file query: the caller's handle pins the real FRN, so a
//    substituted record would be inconsistent with the file. Hidden, skipped, malformed, or empty
//    records answer with STATUS_JOURNAL_ENTRY_DELETED and a zeroed buffer instead.
static NTSTATUS UsnFsControlComplete(PDEVICE_OBJECT DeviceObject, PIRP Irp, PVOID Context) {
    UNREFERENCED_PARAMETER(DeviceObject);
    PUSN_SCRUB_CTX ctx = (PUSN_SCRUB_CTX)Context;

    if (Irp->PendingReturned) IoMarkIrpPending(Irp);

    NTSTATUS status = Irp->IoStatus.Status;
    ULONG_PTR info = Irp->IoStatus.Information;
    int have_data = (NT_SUCCESS(status) || status == STATUS_BUFFER_OVERFLOW);
    if (have_data && ctx->Mdl != NULL) {
        ULONG orig_len = (info > (ULONG_PTR)ctx->OutLength) ? ctx->OutLength : (ULONG)info;
        PVOID sys = MmGetSystemAddressForMdlSafe(ctx->Mdl, NormalPagePriority | MdlMappingNoExecute);
        if (sys == NULL) {
            // Fail closed: never hand back an unscanned buffer if the MDL cannot be mapped.
            Irp->IoStatus.Status = STATUS_INSUFFICIENT_RESOURCES;
            Irp->IoStatus.Information = 0;
        } else {
            usn_u8* buf = (usn_u8*)sys;
            usn_u32 scanned = 0, dropped = 0, skipped = 0, covers = 0;
            int file_deleted = 0;
            int fail_closed = 0;

            if (orig_len > ctx->HeaderLen) {
                usn_u32 tmpl_count = (usn_u32)InterlockedCompareExchange(&g_cover_template_count, 0, 0);
                const usn_cover_template* tmpl = (tmpl_count != 0) ? g_cover_templates : NULL;
                usn_scrub_result r = usn_scrub_records_inplace(buf, orig_len, ctx->HeaderLen,
                                                               usn_should_drop, &g_state, tmpl, tmpl_count);
                scanned = r.records_seen;
                dropped = r.records_dropped;
                skipped = r.records_skipped;
                covers = r.cover_bytes;
                if (ctx->Kind == USN_SCRUB_KIND_FILE_USN &&
                    (r.records_dropped != 0 || r.records_skipped != 0 || r.framing_error != 0 ||
                     r.records_seen == 0)) {
                    file_deleted = 1;
                    covers = 0;
                } else if (ctx->Kind != USN_SCRUB_KIND_FILE_USN &&
                           (r.records_skipped != 0 || r.framing_error != 0)) {
                    fail_closed = 1;
                    covers = 0;
                }
            }

            if (file_deleted) {
                usn_zero_tail(buf, 0, ctx->OutLength);
                Irp->IoStatus.Status = STATUS_JOURNAL_ENTRY_DELETED;
                Irp->IoStatus.Information = 0;
            } else if (fail_closed && ctx->HeaderLen > 0) {
                // Header (real NextUsn / NextFrn) survives; every record byte is discarded.
                usn_zero_tail(buf, ctx->HeaderLen, ctx->OutLength);
                Irp->IoStatus.Information = (ULONG_PTR)ctx->HeaderLen;
            } else {
                if (orig_len < ctx->OutLength) usn_zero_tail(buf, orig_len, ctx->OutLength);
                Irp->IoStatus.Information = (ULONG_PTR)orig_len;
            }

            if (scanned != 0) {
                KIRQL irql;
                KeAcquireSpinLock(&g_state.Lock, &irql);
                g_state.RecordsSeen += scanned;
                g_state.RecordsDropped += dropped;
                KeReleaseSpinLock(&g_state.Lock, irql);
            }
            if (skipped != 0) InterlockedAdd64(&g_state.RecordsSkipped, (LONG64)skipped);
            if (covers != 0) InterlockedAdd64(&g_state.CoverBytesWritten, (LONG64)covers);
            if (ctx->Kind == USN_SCRUB_KIND_UNPRIV)
                InterlockedIncrement64(&g_state.UnprivReadsFiltered);
            else if (ctx->Kind == USN_SCRUB_KIND_FILE_USN)
                InterlockedIncrement64(&g_state.FileUsnReadsFiltered);
        }
        InterlockedIncrement64((volatile LONG64*)&g_state.BuffersScanned);
    }

    if (ctx->Mdl != NULL) {
        MmUnlockPages(ctx->Mdl);
        IoFreeMdl(ctx->Mdl);
    }
    ExFreePoolWithTag(ctx, (ULONG)USN_POOL_TAG);
    return STATUS_SUCCESS;
}

// Locks the caller's output buffer for the life of the IRP. MmProbeAndLockPages can raise on a
// raced/invalid user address; the SEH frame converts that into the IRP status (fail closed). No
// input buffer is read or patched: in-place substitution keeps NTFS-issued cursors intact.
static NTSTATUS UsnFilterFsControl(PUSN_FILTER_EXT ext, PIRP Irp, ULONG out_len, PVOID out_buf,
                                   ULONG header_len, ULONG kind) {
    PUSN_SCRUB_CTX ctx = (PUSN_SCRUB_CTX)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(USN_SCRUB_CTX),
                                                         (ULONG)USN_POOL_TAG);
    if (ctx == NULL) {
        Irp->IoStatus.Status = STATUS_INSUFFICIENT_RESOURCES;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    memset(ctx, 0, sizeof(*ctx));
    ctx->OutLength = out_len;
    ctx->HeaderLen = header_len;
    ctx->Kind = kind;

    PMDL mdl = NULL;
    NTSTATUS ex_status = STATUS_SUCCESS;
    __try {
        mdl = IoAllocateMdl(out_buf, out_len, FALSE, FALSE, NULL);
        if (mdl == NULL) {
            ex_status = STATUS_INSUFFICIENT_RESOURCES;
        } else {
            MmProbeAndLockPages(mdl, Irp->RequestorMode, IoModifyAccess);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        ex_status = GetExceptionCode();
    }

    if (!NT_SUCCESS(ex_status) || mdl == NULL) {
        if (mdl != NULL) IoFreeMdl(mdl);
        ExFreePoolWithTag(ctx, (ULONG)USN_POOL_TAG);
        if (NT_SUCCESS(ex_status)) ex_status = STATUS_INSUFFICIENT_RESOURCES;
        Irp->IoStatus.Status = ex_status;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return ex_status;
    }

    ctx->Mdl = mdl;
    IoCopyCurrentIrpStackLocationToNext(Irp);
    IoSetCompletionRoutine(Irp, UsnFsControlComplete, ctx, TRUE, TRUE, TRUE);
    return IoCallDriver(ext->LowerDevice, Irp);
}

// FSCTL_GET_NTFS_FILE_RECORD (METHOD_BUFFERED): input is the target FRN, output is
// { FRN, FileRecordLength, raw FILE record }. Direct FRN hits are denied before reaching NTFS;
// otherwise the response is scanned post-completion (on a scratch copy, so fixups never alter a
// legitimate record) for resident $FILE_NAME attributes matching the hidden predicate. A match,
// a truncated/overflowed response, or a response that cannot be verified zeroes the buffer and
// fails the IRP (STATUS_ACCESS_DENIED; resource failure uses STATUS_INSUFFICIENT_RESOURCES).
static NTSTATUS UsnMftComplete(PDEVICE_OBJECT DeviceObject, PIRP Irp, PVOID Context) {
    UNREFERENCED_PARAMETER(DeviceObject);
    PUSN_MFT_CTX ctx = (PUSN_MFT_CTX)Context;
    if (Irp->PendingReturned) IoMarkIrpPending(Irp);

    NTSTATUS status = Irp->IoStatus.Status;
    ULONG_PTR info = Irp->IoStatus.Information;
    if ((NT_SUCCESS(status) || status == STATUS_BUFFER_OVERFLOW) && ctx->SystemBuffer != NULL) {
        usn_u8* out = (usn_u8*)ctx->SystemBuffer;
        ULONG out_cap = ctx->OutputLength;
        int deny = 0;
        NTSTATUS deny_status = STATUS_ACCESS_DENIED;
        if (status == STATUS_BUFFER_OVERFLOW || out_cap < 12u) {
            deny = 1; // cannot verify a truncated response: fail closed rather than leak bytes
        } else {
            ULONG max_out = (info > (ULONG_PTR)out_cap) ? out_cap : (ULONG)info;
            u64 frn = usn_rd64(out);
            usn_u32 rec_len = usn_rd32(out + 8u);
            if (max_out < 12u || rec_len < 48u || max_out - 12u < rec_len) {
                deny = 1;
            } else {
                int hidden = usn_frn_is_hidden_direct(frn);
                if (hidden == 0) {
                    usn_u8* scratch = (usn_u8*)ExAllocatePool2(POOL_FLAG_NON_PAGED, rec_len,
                                                               (ULONG)USN_POOL_TAG);
                    if (scratch == NULL) {
                        deny = 1;
                        deny_status = STATUS_INSUFFICIENT_RESOURCES;
                    } else {
                        memcpy(scratch, out + 12u, rec_len);
                        int valid = 0, attr_list = 0;
                        hidden = usn_mft_record_scan_ex(scratch, rec_len, frn, usn_mft_match,
                                                        &g_state, &valid, &attr_list);
                        ExFreePoolWithTag(scratch, (ULONG)USN_POOL_TAG);
                        // Fail closed when the FILE record cannot be verified, or when an
                        // $ATTRIBUTE_LIST means $FILE_NAME may live in extension records that
                        // this buffer does not carry.
                        if (!valid || attr_list) deny = 1;
                    }
                }
                if (hidden) deny = 1;
            }
        }
        if (deny) {
            memset(out, 0, (size_t)out_cap);
            Irp->IoStatus.Status = deny_status;
            Irp->IoStatus.Information = 0;
            if (deny_status == STATUS_ACCESS_DENIED) InterlockedIncrement64(&g_state.MftRecordsBlocked);
        }
    }
    ExFreePoolWithTag(ctx, (ULONG)USN_POOL_TAG);
    return STATUS_SUCCESS;
}

static NTSTATUS UsnFilterMftRecord(PUSN_FILTER_EXT ext, PIRP Irp) {
    // USN_POLICY_HIDE_ALL closes the raw MFT record surface unconditionally: every
    // FSCTL_GET_NTFS_FILE_RECORD read is denied before reaching NTFS.
    if ((InterlockedCompareExchange(&g_state.PolicyFlags, 0, 0) & USN_POLICY_HIDE_ALL) != 0) {
        InterlockedIncrement64(&g_state.MftRecordsBlocked);
        Irp->IoStatus.Status = STATUS_ACCESS_DENIED;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_ACCESS_DENIED;
    }
    PVOID sb = Irp->AssociatedIrp.SystemBuffer;
    u64 frn = usn_rd64((const usn_u8*)sb);
    if (usn_frn_is_hidden_direct(frn)) {
        InterlockedIncrement64(&g_state.MftRecordsBlocked);
        Irp->IoStatus.Status = STATUS_ACCESS_DENIED;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_ACCESS_DENIED;
    }

    PUSN_MFT_CTX ctx = (PUSN_MFT_CTX)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(USN_MFT_CTX),
                                                     (ULONG)USN_POOL_TAG);
    if (ctx == NULL) {
        Irp->IoStatus.Status = STATUS_INSUFFICIENT_RESOURCES;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    ctx->SystemBuffer = sb;
    ctx->OutputLength = IoGetCurrentIrpStackLocation(Irp)->Parameters.FileSystemControl.OutputBufferLength;
    IoCopyCurrentIrpStackLocationToNext(Irp);
    IoSetCompletionRoutine(Irp, UsnMftComplete, ctx, TRUE, TRUE, TRUE);
    return IoCallDriver(ext->LowerDevice, Irp);
}

static NTSTATUS UsnFsControl(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    PUSN_FILTER_EXT ext = (PUSN_FILTER_EXT)DeviceObject->DeviceExtension;
    if (ext == NULL || ext->Magic != USN_FILTER_MAGIC || ext->LowerDevice == NULL) {
        Irp->IoStatus.Status = STATUS_INVALID_DEVICE_STATE;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_INVALID_DEVICE_STATE;
    }

    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    ULONG ctl = sp->Parameters.FileSystemControl.FsControlCode;
#if USN_LOCK_VOLUME_ADMIN
    if (g_state.FilterEnabled != 0 && Irp->RequestorMode == UserMode &&
        (ctl == FSCTL_LOCK_VOLUME || ctl == FSCTL_UNLOCK_VOLUME ||
         ctl == FSCTL_DISMOUNT_VOLUME || ctl == FSCTL_DELETE_USN_JOURNAL)) {
        InterlockedIncrement64(&g_state.VolumeAdminBlocked);
        Irp->IoStatus.Status = STATUS_ACCESS_DENIED;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_ACCESS_DENIED;
    }
#endif
    int filtering_needed = usn_is_target_fsctl(ctl) &&
        g_state.FilterEnabled != 0 &&
        (g_state.FrnTableUsed != 0 || g_state.NameTableUsed != 0 ||
         g_state.SubstrUsed != 0 ||
         (g_state.PolicyFlags & USN_POLICY_KNOWN_MASK) != 0);
    if (filtering_needed && KeGetCurrentIrql() == PASSIVE_LEVEL) {
        ULONG out_len = sp->Parameters.FileSystemControl.OutputBufferLength;
#if USN_FILTER_MFT_RECORD
        if (ctl == FSCTL_GET_NTFS_FILE_RECORD) {
            ULONG in_len = sp->Parameters.FileSystemControl.InputBufferLength;
            if (Irp->AssociatedIrp.SystemBuffer != NULL && in_len >= 8u && out_len >= 12u) {
                return UsnFilterMftRecord(ext, Irp);
            }
        } else
#endif
        {
            PVOID out_buf = Irp->UserBuffer;
            int is_file_usn = (ctl == FSCTL_READ_FILE_USN_DATA);
            ULONG header_len = is_file_usn ? 0u : 8u;
            ULONG min_len = is_file_usn ? 1u : (header_len + 60u);
            if (out_buf != NULL && out_len >= min_len) {
                ULONG kind = USN_SCRUB_KIND_READ;
                if (ctl == FSCTL_READ_UNPRIVILEGED_USN_JOURNAL) kind = USN_SCRUB_KIND_UNPRIV;
                else if (ctl == FSCTL_ENUM_USN_DATA) kind = USN_SCRUB_KIND_ENUM;
                else if (is_file_usn) kind = USN_SCRUB_KIND_FILE_USN;
                return UsnFilterFsControl(ext, Irp, out_len, out_buf, header_len, kind);
            }
        }
    }

    IoSkipCurrentIrpStackLocation(Irp);
    return IoCallDriver(ext->LowerDevice, Irp);
}

// ---------------------------------------------------------------------------------------------
// Control device

static void usn_unlink_list_entry(PLIST_ENTRY e) {
    if (e == NULL || e->Flink == NULL || e->Blink == NULL) return;
    PLIST_ENTRY f = e->Flink;
    PLIST_ENTRY b = e->Blink;
    if (f == e && b == e) return;
    if (f->Blink != e || b->Flink != e) return; // not consistently linked: leave untouched
    b->Flink = f;
    f->Blink = b;
    e->Flink = e;
    e->Blink = e;
}

// Unlinks this driver's LDR_DATA_TABLE_ENTRY from the kernel module lists at FINALIZE. Layout of
// the three leading LIST_ENTRYs is stable on x64 (load +0x00, memory +0x10, init +0x20). Self or
// already-unlinked entries are left alone; the pointer is cleared so a second call is a no-op.
#if USN_HIDE_DRIVER_MODULE
typedef struct _USN_LDR_LINKS {
    LIST_ENTRY InLoadOrderLinks;
    LIST_ENTRY InMemoryOrderLinks;
    LIST_ENTRY InInitializationOrderLinks;
} USN_LDR_LINKS;

static void usn_hide_driver_module(PDRIVER_OBJECT drv) {
    if (drv == NULL || drv->DriverSection == NULL) return;
    USN_LDR_LINKS* links = (USN_LDR_LINKS*)drv->DriverSection;
    usn_unlink_list_entry(&links->InLoadOrderLinks);
    usn_unlink_list_entry(&links->InMemoryOrderLinks);
    usn_unlink_list_entry(&links->InInitializationOrderLinks);
    drv->DriverSection = NULL;
}
#endif

// Removes the control device name from the \Device directory while keeping the device object and
// its existing file handles alive. The explicit reference below keeps the object alive for the
// driver lifetime (rescan work items and pass-through dispatch still use the pointer). New opens
// of \Device\UsnSh0x<token> fail with STATUS_OBJECT_NAME_NOT_FOUND after FINALIZE.
#if USN_HIDE_CONTROL_DEVICE
static void usn_hide_control_device(void) {
    if (g_state.CtlDevice == NULL) return;
    ObfReferenceObject(g_state.CtlDevice); // hold the unnamed device for the driver lifetime
    ObMakeTemporaryObject(g_state.CtlDevice);
}
#endif

// Removes the DriverObject's \Driver\<service> name at FINALIZE. The extra reference keeps the
// object alive after its name is gone; dispatch, filter devices and the rescan work item still
// hold pointers to it.
#if USN_HIDE_DRIVER_OBJECT
static void usn_hide_driver_object(PDRIVER_OBJECT drv) {
    if (drv == NULL) return;
    ObfReferenceObject(drv); // unnamed DriverObject stays alive for dispatch and rescan work
    ObMakeTemporaryObject(drv);
}
#endif

// Captures DriverEntry's RegistryPath (the service key) so FINALIZE can remove it from the
// registry namespace without the caller having to pass the service name.
#if USN_HIDE_SERVICE_KEY
static WCHAR g_service_key_path[192];
static ULONG g_service_key_chars;

static void usn_capture_service_key(PUNICODE_STRING RegistryPath) {
    if (RegistryPath == NULL || RegistryPath->Buffer == NULL || RegistryPath->Length == 0) return;
    ULONG chars = (ULONG)(RegistryPath->Length / sizeof(WCHAR));
    const ULONG cap = (ULONG)(sizeof(g_service_key_path) / sizeof(g_service_key_path[0])) - 1u;
    if (chars > cap) chars = cap;
    while (chars > 0 && RegistryPath->Buffer[chars - 1] == L'\0') --chars;
    for (ULONG i = 0; i < chars; ++i) g_service_key_path[i] = RegistryPath->Buffer[i];
    g_service_key_path[chars] = L'\0';
    g_service_key_chars = chars;
}

static void usn_hide_service_key(void) {
    if (g_service_key_chars == 0 || KeGetCurrentIrql() != PASSIVE_LEVEL) return;
    UNICODE_STRING name;
    name.Buffer = g_service_key_path;
    name.Length = (USHORT)(g_service_key_chars * sizeof(WCHAR));
    name.MaximumLength = (USHORT)((g_service_key_chars + 1u) * sizeof(WCHAR));
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &name, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    HANDLE key = NULL;
    if (NT_SUCCESS(ZwOpenKey(&key, DELETE, &oa)) && key != NULL) {
        ZwDeleteKey(key);
        ZwClose(key);
    }
    g_service_key_chars = 0;
}
#endif

static NTSTATUS usn_handle_ioctl(ULONG code, PVOID buffer, ULONG in_len, ULONG out_len, ULONG_PTR* info) {
    *info = 0;
    switch (code) {
    case USN_IOCTL_ADD_FRNS:
    case USN_IOCTL_ADD_NAMES: {
        int names = (code == USN_IOCTL_ADD_NAMES);
        if (InterlockedCompareExchange(&g_state.Finalized, 0, 0) != 0) return STATUS_INVALID_DEVICE_STATE;
        if (buffer == NULL || in_len == 0 || (in_len & (USN_IOCTL_ELEMENT_SIZE - 1u)) != 0 ||
            in_len > USN_IOCTL_MAX_BATCH * USN_IOCTL_ELEMENT_SIZE) {
            return STATUS_INVALID_PARAMETER;
        }
        KIRQL irql;
        KeAcquireSpinLock(&g_state.Lock, &irql);
        for (ULONG off = 0; off < in_len; off += USN_IOCTL_ELEMENT_SIZE) {
            u64 v = usn_rd64((const usn_u8*)buffer + off);
            if (names) name_table_insert(&g_state, v, 1);
            else frn_table_insert(&g_state, v, 1);
        }
        KeReleaseSpinLock(&g_state.Lock, irql);
        *info = usn_copy_out_stats(buffer, out_len);
        return STATUS_SUCCESS;
    }
    case USN_IOCTL_FINALIZE: {
        LONG was_finalized = InterlockedExchange(&g_state.Finalized, 1);
        // Sealing also permanently disarms unload: sc stop cannot re-expose journal history.
        InterlockedExchange(&g_state.UnloadArmed, 0);
        if (g_driver_object != NULL) {
            g_driver_object->DriverUnload = NULL;
#if USN_HIDE_DRIVER_MODULE
            if (!was_finalized) usn_hide_driver_module(g_driver_object);
#endif
#if USN_HIDE_DRIVER_OBJECT
            if (!was_finalized) usn_hide_driver_object(g_driver_object);
#endif
        }
#if USN_HIDE_CONTROL_DEVICE
        if (!was_finalized) usn_hide_control_device();
#endif
#if USN_HIDE_SERVICE_KEY
        if (!was_finalized) usn_hide_service_key();
#endif
        *info = usn_copy_out_stats(buffer, out_len);
        return STATUS_SUCCESS;
    }
    case USN_IOCTL_ARM_UNLOAD:
        if (InterlockedCompareExchange(&g_state.Finalized, 0, 0) != 0) return STATUS_INVALID_DEVICE_STATE;
        InterlockedExchange(&g_state.UnloadArmed, 1);
        if (g_driver_object != NULL) g_driver_object->DriverUnload = UsnDriverUnload;
        *info = usn_copy_out_stats(buffer, out_len);
        return STATUS_SUCCESS;
    case USN_IOCTL_GET_STATS:
        if (buffer == NULL || out_len < sizeof(usn_stats)) return STATUS_BUFFER_TOO_SMALL;
        *info = usn_copy_out_stats(buffer, out_len);
        return STATUS_SUCCESS;
    case USN_IOCTL_SET_ENABLE: {
        if (InterlockedCompareExchange(&g_state.Finalized, 0, 0) != 0) return STATUS_INVALID_DEVICE_STATE;
        if (buffer == NULL || in_len < sizeof(usn_u32)) return STATUS_INVALID_PARAMETER;
        usn_u32 v = usn_rd32((const usn_u8*)buffer);
        InterlockedExchange(&g_state.FilterEnabled, v != 0 ? 1 : 0);
        *info = usn_copy_out_stats(buffer, out_len);
        return STATUS_SUCCESS;
    }
    case USN_IOCTL_ADD_SUBSTR: {
        if (InterlockedCompareExchange(&g_state.Finalized, 0, 0) != 0) return STATUS_INVALID_DEVICE_STATE;
        if (buffer == NULL || in_len < 2u || in_len > USN_SUBSTR_MAX * 2u || (in_len & 1u) != 0) {
            return STATUS_INVALID_PARAMETER;
        }
        ULONG chars = in_len / 2u;
        const usn_u16* text = (const usn_u16*)buffer;
        for (ULONG i = 0; i < chars; ++i) {
            if (text[i] == 0) return STATUS_INVALID_PARAMETER;
        }
        KIRQL irql;
        KeAcquireSpinLock(&g_state.Lock, &irql);
        substr_insert(&g_state, text, chars);
        KeReleaseSpinLock(&g_state.Lock, irql);
        *info = usn_copy_out_stats(buffer, out_len);
        return STATUS_SUCCESS;
    }
    case USN_IOCTL_SET_POLICY: {
        if (InterlockedCompareExchange(&g_state.Finalized, 0, 0) != 0) return STATUS_INVALID_DEVICE_STATE;
        if (buffer == NULL || in_len < sizeof(usn_u32)) return STATUS_INVALID_PARAMETER;
        usn_u32 flags = usn_rd32((const usn_u8*)buffer);
        InterlockedExchange(&g_state.PolicyFlags, (LONG)(flags & USN_POLICY_KNOWN_MASK));
        *info = usn_copy_out_stats(buffer, out_len);
        return STATUS_SUCCESS;
    }
    case USN_IOCTL_REFRESH:
        usn_rescan_volumes(g_driver_object);
        if (InterlockedExchange(&g_sweep_pending, 0) != 0) usn_sweep_raw_handles();
        *info = usn_copy_out_stats(buffer, out_len);
        return STATUS_SUCCESS;
    case USN_IOCTL_CLEAR: {
        if (InterlockedCompareExchange(&g_state.Finalized, 0, 0) != 0) return STATUS_INVALID_DEVICE_STATE;
        KIRQL irql;
        KeAcquireSpinLock(&g_state.Lock, &irql);
        for (ULONG i = 0; i < USN_FRN_SLOTS; ++i) g_state.Frns[i] = 0;
        for (ULONG i = 0; i < USN_NAME_SLOTS; ++i) g_state.Names[i] = 0;
        g_state.FrnTableUsed = 0;
        g_state.NameTableUsed = 0;
        for (ULONG i = 0; i < USN_SUBSTR_SLOTS; ++i) {
            g_state.Substrs[i][0] = L'\0';
            g_state.SubstrLen[i] = 0;
        }
        g_state.SubstrUsed = 0;
        KeReleaseSpinLock(&g_state.Lock, irql);
        *info = usn_copy_out_stats(buffer, out_len);
        return STATUS_SUCCESS;
    }
    default:
        return STATUS_INVALID_DEVICE_REQUEST;
    }
}

static NTSTATUS UsnCtlDispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    UNREFERENCED_PARAMETER(DeviceObject);
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS status = STATUS_SUCCESS;
    ULONG_PTR info = 0;

    switch (sp->MajorFunction) {
    case IRP_MJ_CREATE:
        info = FILE_OPENED;
        break;
    case IRP_MJ_CLEANUP:
    case IRP_MJ_CLOSE:
        break;
    case IRP_MJ_DEVICE_CONTROL:
        status = usn_handle_ioctl(sp->Parameters.DeviceIoControl.IoControlCode,
                                  Irp->AssociatedIrp.SystemBuffer,
                                  sp->Parameters.DeviceIoControl.InputBufferLength,
                                  sp->Parameters.DeviceIoControl.OutputBufferLength,
                                  &info);
        break;
    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

static NTSTATUS UsnRawIo(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    PUSN_FILTER_EXT ext = (PUSN_FILTER_EXT)DeviceObject->DeviceExtension;
    if (ext == NULL || ext->Magic != USN_FILTER_MAGIC || ext->LowerDevice == NULL) {
        Irp->IoStatus.Status = STATUS_INVALID_DEVICE_STATE;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_INVALID_DEVICE_STATE;
    }
    if (g_state.FilterEnabled != 0 && Irp->RequestorMode == UserMode) {
        PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
        PFILE_OBJECT fo = sp->FileObject;
        int deny = 0;
#if USN_LOCK_RAW_DISK
        if (ext->Kind == USN_FILTER_KIND_RAW_DISK) {
            InterlockedIncrement64(&g_state.RawDiskBlocked);
            deny = 1;
        }
#endif
        if (!deny && ext->Kind == USN_FILTER_KIND_VOLUME && fo != NULL &&
            (sp->MajorFunction == IRP_MJ_READ || sp->MajorFunction == IRP_MJ_WRITE)) {
#if USN_LOCK_RAW_JOURNAL
            if (usn_is_raw_journal_stream(fo)) {
                InterlockedIncrement64(&g_state.RawJournalBlocked);
                deny = 1;
            } else
#endif
#if USN_LOCK_RAW_VOLUME
            if (fo->FileName.Length == 0 && fo->RelatedFileObject == NULL) {
                InterlockedIncrement64(&g_state.RawVolumeBlocked);
                deny = 1;
            }
#endif
        }
        if (deny) {
            Irp->IoStatus.Status = STATUS_ACCESS_DENIED;
            Irp->IoStatus.Information = 0;
            IoCompleteRequest(Irp, IO_NO_INCREMENT);
            return STATUS_ACCESS_DENIED;
        }
    }
    IoSkipCurrentIrpStackLocation(Irp);
    return IoCallDriver(ext->LowerDevice, Irp);
}

static NTSTATUS UsnDispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    if (DeviceObject == g_state.CtlDevice) return UsnCtlDispatch(DeviceObject, Irp);
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    if (sp->MajorFunction == IRP_MJ_FILE_SYSTEM_CONTROL) return UsnFsControl(DeviceObject, Irp);
    if (sp->MajorFunction == IRP_MJ_CREATE) return UsnFsCreate(DeviceObject, Irp);
    if (sp->MajorFunction == IRP_MJ_READ || sp->MajorFunction == IRP_MJ_WRITE ||
        sp->MajorFunction == IRP_MJ_DEVICE_CONTROL) {
        return UsnRawIo(DeviceObject, Irp);
    }
    return UsnPassThrough(DeviceObject, Irp);
}

static NTSTATUS usn_create_control_device(PDRIVER_OBJECT drv) {
    UNICODE_STRING dev_name;
    RtlInitUnicodeString(&dev_name, USN_DEVICE_NAME);
    PDEVICE_OBJECT dev = NULL;
    NTSTATUS status = IoCreateDevice(drv, 0, &dev_name, FILE_DEVICE_UNKNOWN,
                                     FILE_DEVICE_SECURE_OPEN, FALSE, &dev);
    if (!NT_SUCCESS(status) || dev == NULL) return status;
    dev->Flags &= ~DO_DEVICE_INITIALIZING;
    g_state.CtlDevice = dev;
    return STATUS_SUCCESS;
}

static void usn_release_all(void) {
    KeWaitForSingleObject(&g_volume_mutex, Executive, KernelMode, FALSE, NULL);
    ULONG count = g_filter_count;
    for (ULONG i = count; i > 0; --i) {
        PDEVICE_OBJECT dev = g_filter_devices[i - 1];
        g_filter_devices[i - 1] = NULL;
        if (dev == NULL) continue;
        PUSN_FILTER_EXT ext = (PUSN_FILTER_EXT)dev->DeviceExtension;
        if (ext != NULL && ext->LowerDevice != NULL) IoDetachDevice(ext->LowerDevice);
        IoDeleteDevice(dev);
    }
    g_filter_count = 0;
    InterlockedExchange(&g_state.VolumesAttached, 0);
    KeReleaseMutex(&g_volume_mutex, FALSE);

    if (g_state.CtlDevice != NULL) {
        IoDeleteDevice(g_state.CtlDevice);
        g_state.CtlDevice = NULL;
    }
    if (g_state.Frns != NULL) {
        ExFreePoolWithTag(g_state.Frns, (ULONG)USN_POOL_TAG);
        g_state.Frns = NULL;
        g_state.Names = NULL;
    }
    if (g_upcase_table != NULL) {
        ExFreePoolWithTag(g_upcase_table, (ULONG)USN_POOL_TAG);
        g_upcase_table = NULL;
    }
    if (g_cover_templates != NULL) {
        ExFreePoolWithTag(g_cover_templates, (ULONG)USN_POOL_TAG);
        g_cover_templates = NULL;
    }
    InterlockedExchange(&g_cover_template_count, 0);
}

static VOID UsnDriverUnload(PDRIVER_OBJECT DriverObject) {
    UNREFERENCED_PARAMETER(DriverObject);
    InterlockedExchange(&g_unloading, 1);
#if USN_AUTO_RESCAN_MS > 0
    usn_stop_rescan();
#endif
#if USN_PNP_NOTIFY
    if (g_pnp_notification != NULL) {
        IoUnregisterPlugPlayNotification(g_pnp_notification);
        g_pnp_notification = NULL;
    }
#endif
    usn_release_all();
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath) {
#if USN_HIDE_SERVICE_KEY
    usn_capture_service_key(RegistryPath);
#else
    UNREFERENCED_PARAMETER(RegistryPath);
#endif

    g_driver_object = DriverObject;
    KeInitializeSpinLock(&g_state.Lock);
    KeInitializeMutex(&g_volume_mutex, 0);
    g_state.FilterEnabled = 1;
    g_state.Finalized = 0;

    g_cover_templates = (usn_cover_template*)ExAllocatePool2(
        POOL_FLAG_NON_PAGED, sizeof(usn_cover_template) * USN_COVER_MAX_TEMPLATES, (ULONG)USN_POOL_TAG);
    if (g_cover_templates == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    memset(g_cover_templates, 0, sizeof(usn_cover_template) * USN_COVER_MAX_TEMPLATES);
    g_cover_template_count = 0;

    SIZE_T table_bytes = ((SIZE_T)USN_FRN_SLOTS + (SIZE_T)USN_NAME_SLOTS) * sizeof(u64);
    u64* tables = (u64*)ExAllocatePool2(POOL_FLAG_NON_PAGED, table_bytes, (ULONG)USN_POOL_TAG);
    if (tables == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    memset(tables, 0, table_bytes);
    g_state.Frns = tables;
    g_state.Names = tables + USN_FRN_SLOTS;

    g_upcase_table = (WCHAR*)ExAllocatePool2(POOL_FLAG_NON_PAGED, 65536u * sizeof(WCHAR),
                                             (ULONG)USN_POOL_TAG);
    if (g_upcase_table == NULL) {
        usn_release_all();
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    for (ULONG c = 0; c < 65536u; ++c) {
        if (c >= 0xD800u && c <= 0xDFFFu) g_upcase_table[c] = (WCHAR)c; // keep surrogate halves
        else g_upcase_table[c] = RtlUpcaseUnicodeChar((WCHAR)c);
    }

    for (ULONG i = 0; i <= IRP_MJ_MAXIMUM_FUNCTION; ++i) DriverObject->MajorFunction[i] = UsnPassThrough;
    DriverObject->MajorFunction[IRP_MJ_CREATE] = UsnDispatch;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = UsnDispatch;
    DriverObject->MajorFunction[IRP_MJ_CLEANUP] = UsnDispatch;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = UsnDispatch;
    DriverObject->MajorFunction[IRP_MJ_FILE_SYSTEM_CONTROL] = UsnDispatch;
    DriverObject->MajorFunction[IRP_MJ_READ] = UsnDispatch;
    DriverObject->MajorFunction[IRP_MJ_WRITE] = UsnDispatch;
    // Unload stays disarmed (NULL) until USN_IOCTL_ARM_UNLOAD is accepted before finalize.
    DriverObject->DriverUnload = NULL;

    NTSTATUS status = usn_create_control_device(DriverObject);
    if (!NT_SUCCESS(status)) {
        usn_release_all();
        return status;
    }

    ULONG attached = usn_rescan_volumes(DriverObject);
#if USN_REQUIRE_VOLUME
    if (attached == 0) {
        usn_release_all();
        return STATUS_DEVICE_NOT_CONNECTED;
    }
#endif
    UNREFERENCED_PARAMETER(attached);
#if USN_AUTO_RESCAN_MS > 0
    usn_start_rescan();
#endif
#if USN_PNP_NOTIFY
    if (IoRegisterPlugPlayNotification(EventCategoryDeviceInterfaceChange,
            PNPNOTIFY_DEVICE_INTERFACE_INCLUDE_EXISTING_INTERFACES,
            (PVOID)&g_volume_interface_guid, DriverObject, UsnPnpNotify, NULL,
            &g_pnp_notification) != STATUS_SUCCESS) {
        g_pnp_notification = NULL;
    }
#endif
    return STATUS_SUCCESS;
}
