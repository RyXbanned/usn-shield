# Limitations and boundaries

This page records what the driver and tools do not cover, the current validation status, and the
residual footprint. Treat it as the authoritative scope statement.

## Validation status

| Check | Status |
|---|---|
| Host unit tests (`test_core.exe`) | 192 checks, 0 failures |
| Build reproducibility (`build.ps1`) | Reproducible on the development host with WDK 10.0.26100 + zig 0.17.1 |
| Elevated driver load, live probe, and target run | Not yet executed in this repository pass; requires an elevated session on the target machine with test signing or a signed build (`-Sign`) |
| Signing | Unsigned by default; `usnshield.sys` is `NotSigned` unless built with `-Sign` |

An unsigned kernel driver loads only when test signing or driver signature enforcement is disabled.
That boot state is visible to external observers and is not hidden by this project.

## Scope boundaries

- **Journal state is never touched.** `FSCTL_QUERY_USN_JOURNAL`, `$Max`, `$UsnJrnl` allocation, and
  VSS coordination are untouched. The journal is never disabled, stopped, cleared, truncated,
  deleted, or renumbered.
- **On-disk journal clusters.** The filter substitutes records in returned buffers and denies raw
  user-mode access while attached. It cannot rewrite at-rest `$Extend\$UsnJrnl:$J` clusters without
  corrupting the active journal; existing journal records remain on disk until overwritten by normal
  journal wrap. Offline volume access (another OS, boot media, or a raw disk path outside the
  filtered stack) can read them.
- **Filtering surface.** Only the USN/MFT FSCTLs described in [ARCHITECTURE.md](ARCHITECTURE.md),
  raw-volume/raw-journal/raw-disk access, volume-admin FSCTLs, and BAM `UserSettings` writes are
  handled. Event logs, Prefetch/Amcache/SRUM state, process memory, ETW/Sysmon telemetry,
  kernel-mode callers, and data recorded before the driver attaches are outside what a volume filter
  can change.
- **Attachment windows.** Volume and snapshot attachment is triggered by PnP notifications and a
  100 ms rescan. Files created or journal records written before attach are already in the journal;
  hides apply to reads after attach. Pre-existing user-mode raw handles are swept on attach and
  rescan, but a raw handle opened and used between sweeps is a race that is narrowed, not
  mathematically eliminated.
- **Kernel telemetry.** The load event itself, ETW/Sysmon driver-load records, pool allocations,
  and any snapshot taken before `FINALIZE` are outside the driver. Service-key deletion and module
  unlinking reduce the post-load footprint; they do not erase history.
- **Handle-sweep dependency.** The sweep identifies the file-object type index by opening a
  system file and locating that handle in the system handle table snapshot. If neither probe file
  can be opened, the sweep is deferred and `sweep_pending` is reported.

## Policy and capacity limits

- Cover records are valid V2/V3 frames with the original record's length, version, USN, and
  timestamp. Names, FRNs, and parent FRNs come from real system-file templates harvested at rescan
  time, with an ASCII fallback when no template fits. Low-bit FRN sequence/parity encoding is not
  synthesized for fallback records.
- Malformed or unparseable records fail closed: journal responses return only the untouched 8-byte
  header with the tail zeroed; `READ_FILE_USN_DATA` returns `STATUS_JOURNAL_ENTRY_DELETED`; MFT
  records that cannot be verified, or that carry an `$ATTRIBUTE_LIST`, are denied.
- Under `USN_POLICY_HIDE_ALL`, every `FSCTL_GET_NTFS_FILE_RECORD` on a filtered volume is denied and
  every parseable journal record is replaced with a cover record.
- Table capacity: 32,768 FRN slots (24,576 usable), 16,384 name slots (12,288 usable), 32 substring
  rules of 64 UTF-16 characters, 16 BAM path prefixes of 260 UTF-16 characters, and 128 lineage
  auto-paths. At capacity, new entries are dropped and `table_rejected` increments while existing
  entries keep matching.
- Message length assumptions: the self-test probe checks the JournalTrace parameter set
  (`ReasonMask=0x803FFF53`, 131072-byte buffer). Other consumers use the same FSCTLs and receive the
  same filtered data.

## Footprint notes

- Per-build device token, pool tag, and service name are randomized by `build.ps1`.
- The staged driver copy under `%ProgramData%\Microsoft\Windows\Caches\<16hex>.sys` is pinned while
  the image is loaded (`STATUS_CANNOT_DELETE`) and is swept on the next `install`/`deploy`/`reap`.
- `FINALIZE` unlinks the module, removes the `\Driver\<service>` and control-device names, and
  deletes the service key. It is permanent for the current load: unload is refused until reboot, and
  new control-device opens fail with `STATUS_OBJECT_NAME_NOT_FOUND`.
- In-place substitution keeps real offsets, `NextUsn`, and cursor continuity. There is no ring, no
  eviction, no per-PID cursor mapping, and no user-mode hook; consumers observe the true NTFS
  cursor.
