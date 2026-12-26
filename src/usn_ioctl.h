// language: C, file: usn_ioctl.h, target: shared ABI between usnshield.sys and usnshield_ctl.exe
#ifndef USN_IOCTL_H
#define USN_IOCTL_H

#include "usn_types.h"

#define USN_CTL_DEVICE_TYPE   0x22u
#define USN_CTL_METHOD_BUFFERED 0u
#define USN_CTL_ACCESS_READ   1u
#define USN_CTL_ACCESS_WRITE  2u
#define USN_CTL_ACCESS_BOTH   3u

#define USN_CTL_CODE(function, method, access) \
    (((USN_CTL_DEVICE_TYPE) << 16) | ((access) << 14) | ((function) << 2) | (method))

// Vendor-defined function range 0x800..0xFFF, all METHOD_BUFFERED.
// Input/output buffer layout per command:
//   ADD_FRNS / ADD_NAMES : in  = packed little-endian u64 array (FRNs or FNV-1a name hashes)
//                          out = optional struct usn_stats
//   FINALIZE             : in  = none; out = optional struct usn_stats
//   GET_STATS            : in  = none; out = struct usn_stats (required)
//   SET_ENABLE           : in  = u32 (0/1); out = optional struct usn_stats
//   REFRESH              : in  = none; out = optional struct usn_stats
//   CLEAR                : in  = none; out = optional struct usn_stats
//   ARM_UNLOAD           : in  = none; out = optional struct usn_stats
//                          (rejected after FINALIZE; the only way to make the driver unloadable)
//   ADD_SUBSTR           : in  = UTF-16LE text (2..USN_SUBSTR_MAX*2 bytes, no NUL); out = optional stats
//   SET_POLICY           : in  = u32 USN_POLICY_* flags; out = optional stats
//   ADD_PATH             : in  = UTF-16LE device path prefix (4..USN_PATH_MAX*2 bytes, no NUL);
//                          out = optional stats; BAM guard vetoes every value name starting with it
//   SCAN_BAM             : in  = none; out = usn_residue_report (live BAM values matching policy)
//   QUEUE_DELETE         : in  = UTF-16LE absolute NT path (\Device\... or \??\..., up to
//                          USN_PATH_MAX chars, no NUL); out = optional stats; driver retries deletion
//                          from the rescan worker until it succeeds (post-exit reaping of the loader
//                          temp copy / controller; no PendingFileRenameOperations entry)
#define USN_IOCTL_ADD_FRNS    USN_CTL_CODE(0x800u, USN_CTL_METHOD_BUFFERED, USN_CTL_ACCESS_BOTH)
#define USN_IOCTL_ADD_NAMES   USN_CTL_CODE(0x801u, USN_CTL_METHOD_BUFFERED, USN_CTL_ACCESS_BOTH)
#define USN_IOCTL_FINALIZE    USN_CTL_CODE(0x802u, USN_CTL_METHOD_BUFFERED, USN_CTL_ACCESS_WRITE)
#define USN_IOCTL_GET_STATS   USN_CTL_CODE(0x803u, USN_CTL_METHOD_BUFFERED, USN_CTL_ACCESS_READ)
#define USN_IOCTL_SET_ENABLE  USN_CTL_CODE(0x804u, USN_CTL_METHOD_BUFFERED, USN_CTL_ACCESS_BOTH)
#define USN_IOCTL_REFRESH     USN_CTL_CODE(0x805u, USN_CTL_METHOD_BUFFERED, USN_CTL_ACCESS_BOTH)
#define USN_IOCTL_CLEAR       USN_CTL_CODE(0x806u, USN_CTL_METHOD_BUFFERED, USN_CTL_ACCESS_BOTH)
#define USN_IOCTL_ARM_UNLOAD  USN_CTL_CODE(0x807u, USN_CTL_METHOD_BUFFERED, USN_CTL_ACCESS_BOTH)
#define USN_IOCTL_ADD_SUBSTR  USN_CTL_CODE(0x808u, USN_CTL_METHOD_BUFFERED, USN_CTL_ACCESS_BOTH)
#define USN_IOCTL_SET_POLICY  USN_CTL_CODE(0x809u, USN_CTL_METHOD_BUFFERED, USN_CTL_ACCESS_BOTH)
#define USN_IOCTL_ADD_PATH    USN_CTL_CODE(0x80Au, USN_CTL_METHOD_BUFFERED, USN_CTL_ACCESS_BOTH)
#define USN_IOCTL_SCAN_BAM    USN_CTL_CODE(0x80Bu, USN_CTL_METHOD_BUFFERED, USN_CTL_ACCESS_READ)
#define USN_IOCTL_QUEUE_DELETE USN_CTL_CODE(0x80Cu, USN_CTL_METHOD_BUFFERED, USN_CTL_ACCESS_WRITE)

#define USN_RESIDUE_MAX      16u
#define USN_RESIDUE_PATH_MAX 260u
typedef struct usn_residue_report {
    usn_u32 total_values;
    usn_u32 matched_values;
    usn_u32 returned;
    usn_u32 reserved;
    usn_u16 paths[USN_RESIDUE_MAX][USN_RESIDUE_PATH_MAX + 1u];
} usn_residue_report;

#define USN_POLICY_DROP_UNICODE 0x00000001u
#define USN_POLICY_HIDE_ALL     0x00000002u
#define USN_POLICY_KNOWN_MASK   (USN_POLICY_DROP_UNICODE | USN_POLICY_HIDE_ALL)

#define USN_IOCTL_ELEMENT_SIZE 8u
#define USN_IOCTL_MAX_BATCH    512u

typedef struct usn_stats {
    usn_u64 buffers_scanned;
    usn_u64 records_seen;
    usn_u64 records_dropped;
    usn_u64 frns_registered;
    usn_u64 frns_learned;
    usn_u64 names_registered;
    usn_u64 raw_journal_blocked;
    usn_u64 table_rejected;
    usn_u64 substr_registered;
    usn_u64 raw_disk_blocked;
    usn_u64 raw_volume_blocked;
    usn_u64 volume_admin_blocked;
    usn_u64 handles_closed;
    usn_u64 handle_sweeps;
    usn_u64 cursor_remaps;
    usn_u64 records_renumbered;
    usn_u64 cover_bytes_written;
    usn_u64 policy_hidden;
    usn_u64 records_skipped;
    usn_u64 unpriv_reads_filtered;
    usn_u64 file_usn_reads_filtered;
    usn_u64 mft_records_blocked;
    usn_u64 bam_writes_blocked;
    usn_u32 frn_table_used;
    usn_u32 name_table_used;
    usn_u32 filter_enabled;
    usn_u32 device_finalized;
    usn_u32 volumes_attached;
    usn_u32 disks_attached;
    usn_u32 unload_armed;
    usn_u32 pnp_events;
    usn_u32 substr_used;
    usn_u32 policy_flags;
    usn_u32 cover_templates;
    usn_u32 path_rules_used;
    usn_u64 bam_auto_paths_registered;
    usn_u32 auto_paths_used;
    usn_u32 lineaged_pids;
} usn_stats;

#endif
