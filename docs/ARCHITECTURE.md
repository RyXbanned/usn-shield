# Architecture

USN Shield consists of a kernel-mode NTFS filter driver (`usnshield.sys`) and user-mode tools that
configure and validate it. The driver is loaded as a legacy kernel service and attaches filter devices
to NTFS volume stacks, VSS shadow-copy volume stacks, and raw disk stacks.

## Design principles

- **Non-destructive journal handling.** The USN journal is never disabled, stopped, cleared, truncated,
  deleted, or renumbered. `FSCTL_QUERY_USN_JOURNAL` passes through untouched, so `JournalID`, `NextUsn`,
  and allocation state remain real.
- **In-place record substitution.** Every dropped journal record is overwritten at the same byte offset
  with a valid cover record of identical `RecordLength`, major version (V2/V3), USN, and timestamp. The
  8-byte next-USN header is never modified. Cursor continuity is therefore preserved without synthetic
  rings, eviction, input patching, or cursor translation.
- **Fail-closed on malformed input.** Unparseable frames, truncation, or unverifiable MFT records never
  leak unprocessed bytes back to the caller.
- **No user-mode hooks.** All USN/MFT filtering is performed below user mode in the file-system filter
  stack. The driver installs no `DeviceIoControl` hooks, IAT patches, or trampolines.

## Attachment and lifecycle

- `DriverEntry` scans `\Device\HarddiskVolume1..128` and attaches a filter device above the top of each
  NTFS stack (`FILE_DEVICE_DISK_FILE_SYSTEM`).
- VSS shadow copies (`\Device\HarddiskVolumeShadowCopy1..64`) are attached the same way
  (`USN_ATTACH_SHADOW`, default on). Snapshot devices that are not yet mounted are skipped and retried.
- Raw disk devices (`\Device\Harddisk0..31\DR0`) receive a raw disk filter (`USN_LOCK_RAW_DISK`).
- `IoRegisterPlugPlayNotification` on `GUID_DEVINTERFACE_VOLUME` triggers a rescan when a volume
  interface arrives. A 100 ms timer (`USN_AUTO_RESCAN_MS`) plus an `IoQueueWorkItem` worker rescan as a
  safety net. `USN_IOCTL_REFRESH` runs a synchronous rescan.
- `USN_REQUIRE_VOLUME` defaults to `0`, so the driver can load before volumes are present and attach as
  they appear.
- `DriverObject->DriverUnload` is `NULL` until `USN_IOCTL_ARM_UNLOAD`. `FINALIZE` clears it permanently,
  so the driver cannot be stopped to re-expose journal history after policy is sealed.

## Journal filtering path

Filtered FSCTLs on volume filter devices (`IRP_MJ_FILE_SYSTEM_CONTROL`):

| FSCTL | Code | Behavior |
|---|---|---|
| `FSCTL_READ_USN_JOURNAL` | `0x000900BB` | Record area scrubbed in place |
| `FSCTL_READ_UNPRIVILEGED_USN_JOURNAL` | `0x000903AB` | Record area scrubbed in place (`USN_FILTER_UNPRIV_JOURNAL`) |
| `FSCTL_ENUM_USN_DATA` | `0x000900B3` | Record area scrubbed in place (`USN_FILTER_ENUM`) |
| `FSCTL_READ_FILE_USN_DATA` | `0x000900EB` | Headerless record replaced; dropped read returns `STATUS_JOURNAL_ENTRY_DELETED` (`USN_FILTER_FILE_USN_DATA`) |
| `FSCTL_GET_NTFS_FILE_RECORD` | `0x00090068` | MFT record filtered or denied (`USN_FILTER_MFT_RECORD`) |

Everything else passes through untouched.

### Output processing

The four USN queries are `METHOD_NEITHER`; output lives at `Irp->UserBuffer`. The driver allocates a
nonpaged context, locks the output buffer with an MDL (`IoAllocateMdl` + `MmProbeAndLockPages` inside
`__try/__except`), attaches a completion routine via `IoSetCompletionRoutine(..., TRUE, TRUE, TRUE)`,
and processes the buffer after the lower driver completes the IRP.

- The returned length is clamped to the buffer length.
- `usn_scrub_records_inplace` walks the record area, parses `USN_RECORD_V2` / `USN_RECORD_V3` frames,
  and offers each record to the policy predicate.
- Every dropped parseable record is overwritten by `usn_cover_write` at the same offset.
- Any bytes past the returned length are zeroed.

### Fail-closed behavior

| Condition | Journal / unprivileged / enum response | `READ_FILE_USN_DATA` response |
|---|---|---|
| Malformed or skipped record, framing error | Record area discarded; only the untouched 8-byte next-USN/next-FRN header is returned (`Information = 8`), tail zeroed | Entire output zeroed, `Information = 0`, `STATUS_JOURNAL_ENTRY_DELETED` (`0xC00002CF`) |
| Dropped record | All records covered | Output zeroed, `STATUS_JOURNAL_ENTRY_DELETED` |
| Clean, no drops | Returned unchanged | Returned unchanged |

### Cover records

Cover records are valid V2/V3 frames that preserve the original record's `RecordLength`, major version,
USN, and timestamp. Reason is `USN_REASON_CLOSE` with optional benign bits. Names, FRNs, and parent FRNs
come from a nonpaged template bank harvested from `\SystemRoot\System32` at rescan time
(`USN_HARVEST_TEMPLATES`, up to 128 templates). If no template fits, the generator falls back to seeded
ASCII system-file names while preserving exact length.

### Policy

A parseable record is dropped when any condition holds:

1. `USN_POLICY_HIDE_ALL` is set — every parseable record is dropped.
2. Its FRN is registered.
3. Its parent FRN is registered (directory subtree); the record's FRN is learned.
4. The case-folded FNV-1a 64 hash of its UTF-16LE basename is registered; the FRN is learned.
5. `USN_POLICY_DROP_UNICODE` is set and the basename contains any code unit `>= 0x80`.
6. The basename contains a registered substring (case-folded, up to 32 rules of 64 UTF-16 chars).

Name hashing folds each UTF-16 code unit through the Windows NLS invariant upcase table (built once in
`DriverEntry`), so case-insensitive NTFS semantics apply consistently in kernel and user mode.

### Tables

| Table | Size | Cap |
|---|---|---|
| FRN | 32768 slots, open-addressed | 24576 entries (75%) |
| Name hash | 16384 slots, open-addressed | 12288 entries (75%) |
| Substring rules | 32 rules × 64 UTF-16 chars | rejects new rules |
| BAM path prefixes | 16 rules × up to 260 UTF-16 chars | rejects new rules |
| Lineage auto-path | 128 exact device paths | rejects new entries |
| Tainted PIDs | 1024 live PIDs | recycled on process exit |
| Cover templates | up to 128 harvested templates | — |

When a table reaches capacity, new insertions are ignored and `table_rejected` increments while existing
entries keep matching. `status` prints a warning at the cap.

## MFT record path

`FSCTL_GET_NTFS_FILE_RECORD` returns `{FRN, FileRecordLength, raw FILE record}`.

- Under `USN_POLICY_HIDE_ALL`, every MFT record read on a filtered volume is denied before reaching NTFS
  with `STATUS_ACCESS_DENIED` and counted in `mft_records_blocked`.
- Otherwise, direct FRN hits are denied before reaching NTFS. Other requests are forwarded with a
  completion routine; the returned record is copied to a nonpaged scratch buffer before update-sequence
  fixups are applied so a valid response is never mutated in place.
- The fixed-up attribute chain is validated (must terminate at `0xFFFFFFFF` within the used length) and
  walked for resident `$FILE_NAME` attributes matched against the same policy predicate.
- Unverifiable records and records carrying `$ATTRIBUTE_LIST` (type `0x20`, resident or not) fail closed
  with `STATUS_ACCESS_DENIED`, because file names may live in extension records not present in the
  returned buffer.

## Raw access control

| Surface | Default | Behavior |
|---|---|---|
| User-mode open of `$Extend\$UsnJrnl:$J` | `USN_LOCK_RAW_JOURNAL=1` | `IRP_MJ_CREATE` denied (`STATUS_ACCESS_DENIED`), including relative and `:$J:$DATA` forms |
| Raw volume handle read/write (`\\.\C:`) | `USN_LOCK_RAW_VOLUME=1` | User-mode `IRP_MJ_READ` / `IRP_MJ_WRITE` denied; FSCTLs for journal queries still work |
| Raw disk `\\.\PhysicalDriveN` | `USN_LOCK_RAW_DISK=1` | Every user-mode create, read, write, and device control denied |
| Volume-admin FSCTLs | `USN_LOCK_VOLUME_ADMIN=1` | User-mode `FSCTL_LOCK_VOLUME`, `FSCTL_UNLOCK_VOLUME`, `FSCTL_DISMOUNT_VOLUME`, `FSCTL_DELETE_USN_JOURNAL` denied |
| Pre-existing raw handles | `USN_SWEEP_HANDLES=1` | Handle sweep closes user-mode raw volume/disk/journal handles opened before attach |

Kernel-mode I/O and normal NTFS file I/O are unaffected. Shadow-copy volume devices that carry the
filter receive the same checks.

## BAM registry guard

When `USN_BAM_GUARD` is enabled, `DriverEntry` registers a registry callback:

```c
CmRegisterCallbackEx(usn_registry_callback, L"385100", DriverObject, NULL, &g_bam_cookie, NULL);
```

The callback acts only on `RegNtPreSetValueKey` and only for keys whose path contains
`\SERVICES\BAM\STATE\USERSETTINGS\`. It vetoes the write (`STATUS_ACCESS_DENIED`) when the value name
matches:

1. one of up to 16 registered device-path prefixes (`add-dir`), or
2. one of up to 128 lineage auto-paths, or
3. a registered basename hash, or
4. a registered substring rule.

### Lineage guard

`PsSetLoadImageNotifyRoutine` observes image loads. For each user-mode PE image that is not a DLL
(checked via the PE header):

- Normalize `\??\X:\...`, `\SystemRoot\...`, and `\Device\...` paths to folded
  `\DEVICE\HARDDISKVOLUME<N>\...` form.
- Taint the process if its image path matches a prefix or auto-path, its basename matches the
  name/substring tables, or its parent PID is already tainted.
- Record the exact image path in the auto-path table and the PID in the tainted set.

A process-exit notify routine removes dead PIDs. Because BAM writes its `UserSettings` value at process
exit, after the image-load notification, renamed copies and children can be vetoed without a directory
rule.

`USN_IOCTL_SCAN_BAM` reads live BAM values and reports those matching the policy tables. Pre-existing
entries are not deleted by the driver.

## Footprint concealment and unload lock

At the first `FINALIZE`:

- The driver's `LDR_DATA_TABLE_ENTRY` is unlinked from `PsLoadedModuleList`, and its name strings are
  zeroed (`USN_HIDE_DRIVER_MODULE`, `USN_SCRUB_LDR_NAMES`).
- The `DriverName` buffer is zeroed and `ObMakeTemporaryObject` removes `\Driver\<service>`
  (`USN_HIDE_DRIVER_OBJECT`).
- The control device name is removed with `ObMakeTemporaryObject` after taking a reference
  (`USN_HIDE_CONTROL_DEVICE`). Existing handles keep working; new opens fail with
  `STATUS_OBJECT_NAME_NOT_FOUND`.
- The installed service registry key is deleted and its captured path buffer zeroed
  (`USN_HIDE_SERVICE_KEY`).

After `FINALIZE`, mutating commands return `STATUS_INVALID_DEVICE_STATE` (`0xC0000184`):
`ADD_FRNS`, `ADD_NAMES`, `ADD_SUBSTR`, `ADD_PATH`, `SET_POLICY`, `SET_ENABLE`, `CLEAR`, and
`ARM_UNLOAD`. `GET_STATS`, `REFRESH`, and repeated `FINALIZE` still succeed.

`SET_ENABLE 0` suspends scrubbing, raw-access denial, and handle sweeps while keeping filter devices
attached. Policy tables and flags survive.

## Control device and IOCTL ABI

- Device: `\Device\UsnSh0x<USN_DEVICE_TOKEN>` (`USN_DEVICE_TOKEN` generated per build by `build.ps1`).
  No DOS symbolic link is created; user-mode tools open the NT path with `NtOpenFile`.
- Device type `0x22`, `METHOD_BUFFERED`, vendor function range `0x800..`.

| Command | Code | Access | Input / Output |
|---|---|---|---|
| `ADD_FRNS` | `0x0022E000` | R/W | Packed LE u64 FRNs (1..512) → optional `usn_stats` |
| `ADD_NAMES` | `0x0022E004` | R/W | Packed LE u64 hashes (1..512) → optional `usn_stats` |
| `FINALIZE` | `0x0022A008` | W | None → optional `usn_stats` |
| `GET_STATS` | `0x0022600C` | R | None → `usn_stats` |
| `SET_ENABLE` | `0x0022E010` | R/W | u32 0/1 → optional `usn_stats` |
| `REFRESH` | `0x0022E014` | R/W | None → optional `usn_stats` |
| `CLEAR` | `0x0022E018` | R/W | None → optional `usn_stats` |
| `ARM_UNLOAD` | `0x0022E01C` | R/W | None → optional `usn_stats` |
| `ADD_SUBSTR` | `0x0022E020` | R/W | UTF-16LE text (2..128 bytes, no NUL) → optional `usn_stats` |
| `SET_POLICY` | `0x0022E024` | R/W | u32 policy flags → optional `usn_stats` |
| `ADD_PATH` | `0x0022E028` | R/W | UTF-16LE device-path prefix → optional `usn_stats` |
| `SCAN_BAM` | `0x0022E02C` | R | None → `usn_residue_report` |
| `QUEUE_DELETE` | `0x0022E030` | W | UTF-16LE NT path → optional `usn_stats`; driver retries delete |

`usn_stats` exposes cumulative counters for scanned buffers, seen/dropped/skipped records, table usage,
raw-access denials, handle sweeps, cover bytes, BAM writes vetoed, auto-path registrations, and state
flags. See `src/usn_ioctl.h`.

## Source map

| File | Role |
|---|---|
| `src/config.h` | Compile-time defaults and feature switches |
| `src/usn_types.h` | Fixed-width types |
| `src/usn_ioctl.h` | Shared IOCTL ABI and `usn_stats` |
| `src/usn_filter_core.h` | V2/V3 parser, in-place cover scrubber, MFT record scanner, hashing helpers |
| `src/usn_artifact_clean.h` | Host-side artifact discovery and cleanup helpers |
| `src/usn_hive_scrub.h` | Offline regf parser, BAM/Amcache scrubbers |
| `src/usn_client.h` | User-mode NT open/IOCTL helpers |
| `src/usnshield.c` | Kernel driver |
| `src/usnshield_ctl.c` | Controller CLI and maintenance commands |
| `src/usnshield_probe.c` | Elevated live self-test probe |
| `src/usn_cycle.c` | Journal-wrap utility |
| `src/test_core.c` | Host unit tests |
| `tools/fix_dllchars.py` | Post-link PE characteristic/checksum edits |
| `tools/strip_debug.py` | Post-link debug directory removal |
| `tools/gen_bam_hive.py` | Synthetic BAM hive generator for tests |
