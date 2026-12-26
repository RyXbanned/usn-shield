# USN Shield — Phantom Veil

Kernel-enforced USN journal redaction for the Free Fire PC host anticheat stack (KellerSS Phantom v2.9.0). `usnshield.sys` is a legacy NTFS volume/disk filter that post-filters `FSCTL_READ_USN_JOURNAL`, `FSCTL_READ_UNPRIVILEGED_USN_JOURNAL`, `FSCTL_ENUM_USN_DATA`, and `FSCTL_READ_FILE_USN_DATA` in place, blocks `FSCTL_GET_NTFS_FILE_RECORD` for hidden files, denies user-mode raw journal/volume/disk access, and overwrites every dropped record with a same-length benign cover record. The journal itself is never disabled, stopped, cleared, truncated, deleted, or renumbered, and the filter never hooks user mode or `DeviceIoControl`.

- Status: builds clean, host unit tests 100/100. Live elevated load/probe validation is the remaining step on dj's machine (no elevation in the build shell).
- Toolchain: WDK 10.0.26100 headers/libs, zig 0.17.1, Python 3.12 with `pefile`.
- Outputs (per build, in `build/`): `usnshield.sys`, `usnshield_ctl.exe`, `usnshield_probe.exe`, `test_core.exe`.

## 1. Targets reversed

### JournalTrace.exe

Decompiled C# is saved at `re/JournalTrace.decompiled.cs` (140,987 bytes; assembly metadata `JournalTrace 1.0.0.0`, original filename `JournalTrace.exe`, `.NET` `mscoree.dll` launcher, SHA-256 `46873781a5c80ea676f0ed8024b31423f22918d9f4723aba49b22c8e597ec0e6`).

What it does, directly from the decompiled source:

- Opens `\\.\C:` (drive selected at runtime) with `CreateFile` access `0xC0000000` (`GENERIC_READ | GENERIC_WRITE`), share mode `3` (`FILE_SHARE_READ | FILE_SHARE_WRITE`), `OPEN_EXISTING`.
- Calls `FSCTL_QUERY_USN_JOURNAL` (`0x000900F4`) to read the current `USN_JOURNAL_DATA` state.
- Calls `FSCTL_READ_USN_JOURNAL` (`0x000900BB`) with a `131072`-byte heap buffer and `READ_USN_JOURNAL_DATA`:
  - `StartUsn = previousUsnState.FirstUsn`
  - `ReasonMask = 0x803FFF53` (all file/dir/stream/create/delete/rename/close reasons except a few)
  - `ReturnOnlyOnClose = 0`
  - `Timeout = 0`
  - `BytesToWaitFor = 0`
- Loops reading chunks, walking each `USN_RECORD_V2` (`RecordLength` at +0, major +4, minor +6, FRN +8, parent FRN +16, USN +24, reason +40, attributes +52, name length +56, name offset +58), updating the next start USN from the first 8 bytes of each output buffer, until the returned next USN reaches `NextUsn`; breaks on `ERROR_HANDLE_EOF` (38).

Implication: the tool only ever sees journal contents through `FSCTL_READ_USN_JOURNAL` on a volume handle. It has no raw `$UsnJrnl:$J` or raw-disk path. Redacting matching records from those FSCTL output buffers removes them from JournalTrace's view while `FSCTL_QUERY_USN_JOURNAL` stays a normal, active journal.

Filtering is in place: every dropped parseable record is overwritten at the identical byte offset by a cover record of the same `RecordLength`, major version (V2 or V3), USN, and timestamp. The 8-byte next-USN header is never modified, so JournalTrace receives NTFS's real `NextUsn` and its loop terminates exactly as it would on an untouched journal. There is no synthetic cursor, no input-buffer patching, and no cursor-to-offset translation.

### JournalTrace++.exe

Static-only analysis; full notes at `re/JournalTrace++_static.md`. The binary was not executed (packed, requires elevation, side effects unconfirmed).

- Path: `C:\Users\m\Desktop\Detect-Tools-Downloads\JournalTrace++.exe`
- Size 26,025,680 bytes (`0x18D1ED0`), SHA-256 `6e0350b2711165d444219ff17d9fac0e11104e642c64665020979682ce796e38`.
- x64 PE32+, image base `0x140000000`, entry point RVA `0x1872476` (inside `.detect2`), console subsystem.
- Sections: `.text`, `.rdata`, `.data`, `.pdata`, `.fptable`, `.detect0` (`0xC7476C`), `.detect1`, `.detect2` (`0xBCA8A8`, ~24.8 MB total high-entropy payload), `.rsrc`. Packer/VM sections renamed to `.detectN`; `VMProtect` is not plaintext.
- Authenticode **Valid**: `CN=detect, O=detect, L=Taunton, C=GB`, issuer SSL.com Code Signing Intermediate CA RSA R1, valid 2026-10-15 → 2028-01-16, countersigned by SSL.com Timestamping Unit 2026 E1. No version resource.
- Manifest: `requireAdministrator`, Common Controls 6.0, `SegmentHeap`.
- Visible imports are one-symbol stubs per DLL (`COMCTL32`, `ADVAPI32!RegCloseKey`, `SHLWAPI!StrStrIW`, `KERNEL32`, `USER32`, `GDI32`, `SHELL32!ShellExecuteW`, `ole32!CoInitializeEx`).
- Delay imports carry the real signal:
  - `wevtapi.dll`: `EvtQuery`, `EvtClose`, `EvtNext`, `EvtRender`
  - `VSSAPI.DLL`: `CreateVssBackupComponentsInternal`, `VssFreeSnapshotPropertiesInternal`
  - `UxTheme.dll`: `SetWindowTheme`

Inferred runtime behavior (static inference): elevated forensic checker that creates a VSS snapshot (exposed as `\Device\HarddiskVolumeShadowCopyN`), queries event channels (System/Security/Application) for process/service/driver/task correlation, inspects registry/tasks, and reports findings via a task dialog. Once the snapshot's NTFS volume is mounted, its USN FSCTLs traverse the same volume stack and are filtered by `usnshield.sys` (PnP notification plus the 100 ms rescan attach above `HarddiskVolumeShadowCopy*` devices of type `FILE_DEVICE_DISK_FILE_SYSTEM`; raw `$UsnJrnl:$J` opens on the snapshot are denied the same way). Exact XPath/findings logic sits inside the packed `.detectN` payload and requires an elevated debugger run on dj's side.

### Phantom v2.9.0 USN surface

Strings extracted from the Phantom dump (`phantom_analysis\dump\appstrings.txt`) grouped by concern:

| Category | Strings / checks | USN Shield effect |
|---|---|---|
| Journal state | `USNJournal desativado no disco`, `esta stoppado no disco`, `foi limpo no disco`, `USN Journal Limpo/Truncado`, `Detectando bypass no USNJournal` | Journal is left active and intact; `FSCTL_QUERY_USN_JOURNAL` is unfiltered, so these checks see a normal journal. No `FSCTL_DELETE_USN_JOURNAL`, no truncation, no volume dismount. |
| Journal contents | crash-file deletions (`.dmp`, `crash`), Unicode filenames, ReShade files, tasks/`updater.node`, `scope_v3.json`, mapped-driver events, task events | Matching records are covered in place with benign system-file templates by FRN, parent-FRN subtree, basename hash, folded substring rule, `USN_POLICY_DROP_UNICODE`, or unconditionally with `USN_POLICY_HIDE_ALL`. Length, offsets, USN, timestamp, and `NextUsn` stay unchanged. `preset phantom` registers the known artifacts plus hide-all. |
| Raw access | `Possivel Hook Journal`, raw `$UsnJrnl:$J` reads, `\\.\PhysicalDriveN` opens, volume lock/dismount/delete-journal FSCTLs | User-mode opens of `$Extend\$UsnJrnl:$J` are denied; raw volume READ/WRITE is denied; volume-admin FSCTLs are denied; raw disk opens/I/O are denied; pre-existing user-mode raw handles are swept at attach/rescan. |
| Usermode hooks | `Inline Hook (JMP)`, `IAT Hook`, `Trampoline Hook (MOV RAX)`, `Function Patch (RET)`, `Hook UsnJournal` over `DeviceIoControl` / `wevtapi!EvtQuery`, `Possivel Hook Journal` | No hooks are installed anywhere. Filtering is below usermode in the FSCTL stack (volume/disk filter devices, no `DeviceIoControl` hook), so hook-integrity checks find clean code. |
| Driver/artifact checks | `Drivers Mapeados`, `EVTX Deletado`, Prefetch checks, task-event checks, cheat process checks | Running driver is unlinked from `PsLoadedModuleList`, and its `\Driver`, control-device, and service-key names are removed at `finalize`. File/USN side is covered by `preset phantom` + `add-path -r`; non-USN surfaces (Event Log/Sysmon, pre-existing ETW/gadget reports, on-disk Prefetch/EVTX state) are loader/Umbra stack scope. |

## 2. Architecture

### Volume, VSS and disk attachment

- `DriverEntry` opens `\Device\HarddiskVolume1..128` with `IoGetDeviceObjectPointer`, accepts only `DeviceType == FILE_DEVICE_DISK_FILE_SYSTEM`, and attaches a filter device above the top of each stack via `IoAttachDeviceToDeviceStack`.
- `\Device\HarddiskVolumeShadowCopy1..64` are scanned the same way (controlled by `USN_ATTACH_SHADOW`, default 1). Raw/unmounted snapshot devices fail the type check and are retried on later rescans, so a snapshot that NTFS mounts later still gets filtered above NTFS.
- `\Device\Harddisk0..31\DR0` receive a raw disk filter above the `FILE_DEVICE_DISK` stack (`USN_LOCK_RAW_DISK`, default 1, `USN_DISK_SCAN_MAX` 32). It denies every user-mode `IRP_MJ_CREATE` and raw READ/WRITE/DEVICE_CONTROL, so `\\.\PhysicalDriveN` handles cannot be opened or used. Kernel-mode I/O and all file I/O through NTFS pass untouched.
- A `KTIMER` + `KDPC` + `IoAllocateWorkItem(g_state.CtlDevice)` worker rescans every `USN_AUTO_RESCAN_MS` (default 100 ms; `0` disables) for late-mounted volumes and new VSS snapshots. Dedupe checks both the filter pointer and `ext->TargetDevice`, so repeated rescans never double-attach. `USN_IOCTL_REFRESH` triggers a synchronous rescan on demand.
- `IoRegisterPlugPlayNotification(EventCategoryDeviceInterfaceChange, PNPNOTIFY_DEVICE_INTERFACE_INCLUDE_EXISTING_INTERFACES, GUID_DEVINTERFACE_VOLUME, ...)` rescan-triggers on every volume device-interface arrival (new NTFS mount or exposed VSS snapshot), closing the timer tick window; the timer remains as a safety net.
- On the first attach after a rescan and on every PnP arrival, `usn_sweep_raw_handles` enumerates system handles, learns the `FILE_OBJECT` type index from a probe handle it opens and finds in the same snapshot (prefers `\SystemRoot\System32\ntdll.dll`, falls back to the control device before seal; the probe handle lives in the caller's handle table, not the kernel handle table), duplicates each other-process file handle for inspection, and force-closes user-mode raw volume/disk/`$UsnJrnl:$J` handles opened before the filter was attached (`USN_SWEEP_HANDLES`, default 1). Ordinary file handles and the driver's own handles are untouched.
- `USN_REQUIRE_VOLUME` defaults to `0`, so the driver can load at `start= system`/`boot` or through a manual mapper before NTFS volumes or the user init complete; PnP notifications and the 100 ms timer attach volumes as they appear.
- At rescan time with `USN_HARVEST_TEMPLATES` (default 1) the driver queries `\SystemRoot\System32` and up to 128 existing candidate files (`at.exe`, `cmd.exe`, `kernel32.dll`, etc.) via `ZwOpenFile` + `ZwQueryInformationFile(FileInternalInformation)`. The harvested `(FRN, System32 parent FRN, basename, attributes)` tuples populate a nonpaged cover-template bank used for all cover records; if the bank is empty or no template fits a short slot, the core generator falls back to synthetic ASCII system-file seeds with exact length preserved.
- **Unload is locked by default.** `DriverObject->DriverUnload` starts as `NULL`; only `USN_IOCTL_ARM_UNLOAD` installs `UsnDriverUnload`, and `FINALIZE` clears it permanently (`ARM_UNLOAD` after finalize returns `STATUS_INVALID_DEVICE_STATE`). Unloading therefore cannot be used by `sc stop` to re-expose journal history once sealed. When unload is explicitly armed, the unload path sets `g_unloading`, cancels the timer, `KeFlushQueuedDpcs`, waits for the rescan worker via a `KEVENT`, unregisters the PnP notification, then detaches and deletes every filter device in reverse order and removes the control device.
- **Footprint concealment at `FINALIZE`** (first finalize only, compile-time switches in `config.h`):
  - `USN_HIDE_DRIVER_MODULE` (1): unlinks the driver's `LDR_DATA_TABLE_ENTRY` from `InLoadOrderLinks`, `InMemoryOrderLinks`, and `InInitializationOrderLinks`, then clears `DriverObject->DriverSection`. `PsLoadedModuleList` walks no longer show the module.
  - `USN_HIDE_DRIVER_OBJECT` (1): takes an extra reference on the `DRIVER_OBJECT` and calls `ObMakeTemporaryObject`, removing its `\Driver\<service>` name while dispatch and the rescan work item keep working.
  - `USN_HIDE_CONTROL_DEVICE` (1): keeps the control device alive with `ObfReferenceObject` and calls `ObMakeTemporaryObject`, removing `\Device\UsnSh0x<token>` from the device namespace. Already-open handles keep working (so `usnshield_ctl monitor` started before finalize can still read stats); new opens fail with `STATUS_OBJECT_NAME_NOT_FOUND`.
  - `USN_HIDE_SERVICE_KEY` (1): captures `RegistryPath` in `DriverEntry` and runs `ZwOpenKey(DELETE)` + `ZwDeleteKey` on the driver's service key at `FINALIZE`, so registry/SCM enumerations no longer find the installed service. Best effort if the key cannot be opened/deleted.
  - The control device is kept forever (never deleted while loaded), since `DriverUnload` is permanently `NULL` after finalize.

### FSCTL filter path

1. `IRP_MJ_FILE_SYSTEM_CONTROL` on a filter device matches `FSCTL_READ_USN_JOURNAL` (`0x000900BB`), `FSCTL_READ_UNPRIVILEGED_USN_JOURNAL` (`0x000903AB`, `USN_FILTER_UNPRIV_JOURNAL`), `FSCTL_ENUM_USN_DATA` (`0x000900B3`, `USN_FILTER_ENUM`), `FSCTL_READ_FILE_USN_DATA` (`0x000900EB`, `USN_FILTER_FILE_USN_DATA`), and `FSCTL_GET_NTFS_FILE_RECORD` (`0x00090068`, `USN_FILTER_MFT_RECORD`). Everything else passes through with `IoSkipCurrentIrpStackLocation` + `IoCallDriver`.
2. When `USN_LOCK_VOLUME_ADMIN` is 1 (default), user-mode `FSCTL_LOCK_VOLUME`, `FSCTL_UNLOCK_VOLUME`, `FSCTL_DISMOUNT_VOLUME`, and `FSCTL_DELETE_USN_JOURNAL` on filtered volumes are failed immediately with `STATUS_ACCESS_DENIED` and counted in `volume_admin_blocked`. Kernel-mode traffic is unaffected.
3. Filtering engages only when `FilterEnabled != 0`, the IRQL is `PASSIVE_LEVEL`, and at least one of the FRN table, name table, substring table, or a policy bit (`DROP_UNICODE`, `HIDE_ALL`) is active. Otherwise the IRP skips through untouched (fail-open to a normal journal read, never to corrupt output).
4. Four USN FSCTLs are `METHOD_NEITHER`: output lives at `Irp->UserBuffer` with length `OutputBufferLength`. Minimum lengths: `1` byte for `READ_FILE_USN_DATA` (headerless), `68` bytes (8-byte header + 60-byte V2 record) for `READ_USN_JOURNAL`, `READ_UNPRIVILEGED_USN_JOURNAL`, and `ENUM_USN_DATA`.
5. An `USN_SCRUB_CTX` is allocated from nonpaged pool (build-random pool tag), capturing output length, header length (`8` for journal/enum, `0` for file USN), and kind. No caller input buffer is read or patched. `IoAllocateMdl(out_buf, out_len, ...)` + `MmProbeAndLockPages(..., IoModifyAccess)` run inside `__try/__except`; a raced/invalid user buffer fails the IRP with the exception status, `Information = 0`. A completion routine (`IoSetCompletionRoutine(..., TRUE, TRUE, TRUE)`) is registered.
6. In `UsnFsControlComplete`: `IoMarkIrpPending` if `PendingReturned`; only successful responses (or `STATUS_BUFFER_OVERFLOW`) with a mapped MDL are processed. The MDL is mapped with `MmGetSystemAddressForMdlSafe`; if mapping fails, the IRP fails closed with `STATUS_INSUFFICIENT_RESOURCES` and `Information = 0`.
   - The returned length is clamped to `OutLength`. For non-empty record areas past the header, `usn_scrub_records_inplace` walks records from the header offset. Each parseable V2/V3 record is offered to the policy predicate; a dropped record is overwritten at the same offset by `usn_cover_write` (same length, same major version, same USN, same timestamp, V3 high-64 FRN fields zeroed, `USN_REASON_CLOSE` plus optional benign DATA_EXTEND/BASIC_INFO_CHANGE/DATA_TRUNCATION bits, harvested System32 FRN/parent/basename or ASCII fallback). Record offsets, all surviving records, and the next-USN/next-FRN header are untouched on a clean buffer.
   - Unparseable frames (bad `RecordLength`, bad name bounds, unknown major such as V4) are counted in `records_skipped`; leftover bytes that are not whole frames set `framing_error`. In the core both are left in place, but the completion path **fails closed**: for `READ_USN_JOURNAL` / `READ_UNPRIVILEGED_USN_JOURNAL` / `ENUM_USN_DATA` any skipped record or framing error discards the whole record area — the untouched 8-byte next-USN/next-FRN header is returned with `Information = 8` and every byte past it zeroed, so malformed or later records cannot leak.
   - `FSCTL_READ_FILE_USN_DATA` (single-file query, headerless): the caller's handle pins the real FRN. If a record was dropped, skipped, truncated (`framing_error`), or none was seen, the entire output buffer is zeroed, `Information = 0`, and the IRP fails with `STATUS_JOURNAL_ENTRY_DELETED` (`0xC00002CF`, Win32 `ERROR_JOURNAL_ENTRY_DELETED` 1181) instead of returning a cover record inconsistent with the open file. Visible files' records return unchanged.
   - For successful non-deleted responses, any bytes from the returned length to `OutputLength` are zeroed, `Information` is set to the returned length, and `BuffersScanned`, `RecordsSeen`, `RecordsDropped`, `RecordsSkipped`, `CoverBytesWritten`, and the per-kind filter counters are updated. The MDL is unlocked/freed and the context freed.
7. `FSCTL_GET_NTFS_FILE_RECORD` (`METHOD_BUFFERED`, input = target FRN, output = `{FRN, FileRecordLength, raw FILE record}`):
   - With `USN_POLICY_HIDE_ALL` set, every MFT record read on a filtered volume is denied before reaching NTFS (`STATUS_ACCESS_DENIED`, buffer zeroed, `Information = 0`, `mft_records_blocked` incremented); the raw MFT surface is closed unconditionally along with the journal.
   - Otherwise direct hits against the registered FRN table are denied before reaching NTFS. The IRP is forwarded with a completion routine: the returned record is copied to a nonpaged scratch buffer (so USA fixups never alter a legitimate response), fixups are applied on the scratch copy, and the attribute chain is walked for resident `$FILE_NAME` attributes (type `0x30`) matched against the read-only predicate `usn_mft_match` (direct FRN, parent FRN, basename hash, `DROP_UNICODE` non-ASCII, registered substrings; no learning).
   - Fail-closed cases: truncated/overflowed responses, unverifiable records (bad `FILE` magic/USA fixups, malformed or unterminated attribute chain), and any record carrying an `$ATTRIBUTE_LIST` attribute (type `0x20`, resident or not — `$FILE_NAME` may live in extension records this buffer does not carry) are denied with `STATUS_ACCESS_DENIED` and counted. Allocation failure returns `STATUS_INSUFFICIENT_RESOURCES`. A match denies with `STATUS_ACCESS_DENIED`; only verified, list-free, non-matching records return unchanged.

### Raw-access denial (`IRP_MJ_CREATE`, READ/WRITE/DEVICE_CONTROL)

- Volume filter `IRP_MJ_CREATE`: when `USN_LOCK_RAW_JOURNAL` is 1 (default) and `FilterEnabled != 0`, user-mode opens (`Irp->RequestorMode == UserMode`) whose `FILE_OBJECT` name chain resolves to the raw NTFS stream `$Extend\$UsnJrnl:$J` fail immediately with `STATUS_ACCESS_DENIED` (`0xC0000022`) and increment `raw_journal_blocked`. Kernel-mode opens pass untouched.
- Detection flattens up to 8 `FileObject->RelatedFileObject` links into a 384-`WCHAR` uppercase tail window. It matches `$USNJRNL:$J` followed by end-of-name, `:`, `\`, or `$`, so direct paths, relative opens from a `$Extend`/`$UsnJrnl` handle, and `:$J:$DATA` ADS forms are caught.
- Volume filter raw volume handles (`\\.\C:`, `FileObject->FileName.Length == 0 && RelatedFileObject == NULL`): the handle remains openable because journal readers issue `FSCTL_QUERY/READ_USN_JOURNAL` on it, but user-mode `IRP_MJ_READ`/`IRP_MJ_WRITE` on such a handle is denied with `STATUS_ACCESS_DENIED` and counted in `raw_volume_blocked` (`USN_LOCK_RAW_VOLUME`, default 1). Raw `$J` READ/WRITE handles are denied/counted in `raw_journal_blocked`.
- Raw disk filter (`\Device\HarddiskN\DR0`): every user-mode `IRP_MJ_CREATE`, `IRP_MJ_READ`, `IRP_MJ_WRITE`, and `IRP_MJ_DEVICE_CONTROL` is denied and counted in `raw_disk_blocked` (`USN_LOCK_RAW_DISK`, default 1). Kernel-mode disk I/O and NTFS file I/O pass.
- `FSCTL_READ_USN_JOURNAL` / `READ_UNPRIVILEGED_USN_JOURNAL` / `ENUM_USN_DATA` / `READ_FILE_USN_DATA` callers are unaffected by the raw checks; they still get scrubbed output. VSS shadow-copy volume devices that carry the filter get the same create/read/write/admin denial.
- Compile-time switches: `USN_LOCK_RAW_JOURNAL=0`, `USN_LOCK_RAW_VOLUME=0`, `USN_LOCK_RAW_DISK=0`, `USN_LOCK_VOLUME_ADMIN=0`, `USN_SWEEP_HANDLES=0` restore pass-through behavior for that surface.

### Buffer scrubbing (`src/usn_filter_core.h`)

- The first 8 bytes (next USN for journal/enum reads, next FRN for `ENUM_USN_DATA`) or the headerless start for `READ_FILE_USN_DATA` are never modified.
- Records are parsed as `USN_RECORD_V2` (60-byte header, FRN +8, parent +16, USN +24, reason +40, attrs +52, name length +56, name offset +58) or `USN_RECORD_V3` (76-byte header, FRN +8, parent +24, USN +40, reason +56, attrs +68, name length +72, name offset +74). Alignment: `RecordLength` must be ≥ 60, multiple of 4, and within the buffer; name length even and within offset+length; otherwise the record is unparseable.
- `usn_scrub_records_inplace(buffer, length, header_len, should_drop, ctx, templates, template_count)` walks the buffer and for each dropped parseable record calls `usn_cover_write` at the same offset. It returns `records_seen`, `records_dropped`, `records_kept`, `records_skipped`, `framing_error`, `cover_bytes`, and `next_usn`. Zero dropped records with a clean frame chain leaves bytes identical; the core never resizes, while the completion path fail-closes malformed buffers to the header-only response or `STATUS_JOURNAL_ENTRY_DELETED` as described above.
- `usn_cover_write` produces a valid `USN_RECORD_V2` or `USN_RECORD_V3` of exact original length: V2 header 60, V3 header 76; version copied; USN and timestamp copied from the original; V3 `FileReferenceNumber`/`ParentFileReferenceNumber` high-64 fields zero; reason `USN_REASON_CLOSE` with optional benign bits selected by `selector & 3`; SourceInfo/SecurityId zero; attributes from template (0x20) or fallback. Name is the longest template basename fitting `reclen - header_len` (within 3-character alignment slack, rotated by selector) or an ASCII fallback seed truncated to fit. If no name fits, FRN/parent are still generated; length stays exact.
- Selector per buffer: `((u64)next_usn >> 3) ^ length`; headerless reads use `next_usn = 0`. Leaf names come from the System32 template bank; the fallback bank uses `at.exe`, `bi.dll`, `ntdll.dll`, `user32.dll`, `kernel32.dll`, `advapi32.dll`, `shell32.dll`, `aadauthhelper.dll`, `ActionCenter.dll`, `@bitlockertoastimage.png`, `@BackgroundAccessToastIcon.png`.
- `usn_mft_apply_fixups` applies NTFS update-sequence fixups to a `FILE` record; `usn_mft_record_scan_ex` / `usn_mft_record_hidden` validate the fixed-up attribute chain (must terminate at `0xFFFFFFFF` within the used length), flag `$ATTRIBUTE_LIST` presence, match the record FRN with an empty-name view, and walk attributes (first attribute offset +20, used size +24, type +0, length +4, non-resident flag +8, resident value length +16, value offset +20) for resident `$FILE_NAME` (type 0x30) names (parent FRN at value+0, attrs +0x38, name length byte +0x40, UTF-16 name +0x42) against a callback. Incomplete/overflowing attribute frames make the record unverifiable, which the driver denies.
- `ReasonMask`/reason bits are ignored for policy: a record is dropped regardless of why the change happened.

### Policy

A parseable record is dropped when any of:

1. `USN_POLICY_HIDE_ALL` (`0x2`) is set: every parseable record is dropped (`policy_hidden` counts these drops; `records_dropped` also counts them).
2. `frn` is present in the FRN table (exact 64-bit match).
3. `parent_frn` is present in the FRN table (protected directory subtree); the dropped record's own `frn` is learned into the table so descendants follow.
4. `file_name_length >= 2` and the case-folded FNV-1a 64 hash of the UTF-16LE basename is in the name table; the record's `frn` is learned into the table as well.
5. `USN_POLICY_DROP_UNICODE` (`0x1`) is set and the basename contains any UTF-16 code unit `>= 0x80` (Phantom's `Unicode Bypass` / `[UsnJournal] Detectando arquivos com Unicode` heuristics); the record's `frn` is learned.
6. The basename contains any registered substring rule (invariant-upcase comparison, e.g. `.dmp`, `crash`, `reshade`, `.evtx`, `.pf`); the record's `frn` is learned. This covers arbitrary/random basenames carrying known markers that an exact basename hash cannot enumerate.

Hash details: offset `14695981039346656037`, prime `1099511628211`, bytes hashed low then high per UTF-16 code unit. Each unit is folded through the Windows NLS invariant upcase table so `'a'..'z'`, Latin-1, Cyrillic, and other BMP cased letters hash identically to their uppercase forms, matching NTFS case-insensitive name semantics. Kernel code builds a 65536-entry nonpaged upcase table once in `DriverEntry` with `RtlUpcaseUnicodeChar` (PASSIVE_LEVEL; surrogates kept unchanged) and folds by table lookup on the completion path (`<= DISPATCH_LEVEL`, where the NLS routine is illegal); usermode tools call ntdll `RtlUpcaseUnicodeChar` directly. `usnshield_ctl hash <name>`, `add-name`, `add-path`, `add-substr`, and `preset` use the identical mapping.

State lives in one static nonpaged `USN_STATE` struct guarded by a `KSPIN_LOCK` (plus the nonpaged 128 KB upcase table, a separate volume mutex):

- FRN open-addressed table: 32768 slots, `h = mix64(frn) & mask`, linear probing, 75% load cap (24576 usable entries). Key `0` is not storable.
- Name open-addressed table: 16384 slots, raw hash `0` remapped to `1` so an empty slot stays `0`; same probe and cap (12288 usable entries).
- Substring rule table: 32 rules × 64 UTF-16 characters, stored uppercase; matching folds candidate units on the fly.
- Cover-template bank: nonpaged, up to 128 harvested System32 templates; a live count published via interlocked exchange. No cursor ring, no per-request mapping state, no input patch/restore slots.
- Inserting into a full FRN/name table stops adding new keys (existing entries keep working) and increments `table_rejected`; `usn_stats` exposes used counts and the controller prints `WARNING` lines when any table reaches its cap. A full substring table rejects new rules and increments `table_rejected`.
- Registration (`ADD_FRNS`/`ADD_NAMES`/`ADD_SUBSTR`) increments `frns_registered`/`names_registered`/`substr_registered`; learned keys from drops increment `frns_learned`. `CLEAR` empties the FRN/name/substring tables and their `*_used` counters (not policy flags or cumulative counters).

### Control device and IOCTLs

- Device name: `\Device\UsnSh0x<USN_DEVICE_TOKEN>`, compiled in from `config.h` (`USN_DEVICE_ID`/`USN_DEVICE_NAME`). `build.ps1` generates a random 32-bit token per build and passes `-DUSN_DEVICE_TOKEN=0x...` to driver, controller, and probe, so every build has a distinct device name. No DOS symbolic link is created; controller and probe open the NT path with `NtOpenFile` / `NtDeviceIoControlFile` (`src/usn_client.h`).
- Created with `IoCreateDevice(..., FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN, FALSE, ...)`; pool tags for the state/tables/scrub contexts/templates are also randomized per build via `-DUSN_POOL_TAG=0x...u`.
- IOCTLs are vendor range `0x800..0x809`, device type `0x22`, `METHOD_BUFFERED`:

| Command | Function | Access | Code | Input → Output |
|---|---|---|---|---|
| `ADD_FRNS` | `0x800` | R/W | `0x0022E000` | packed LE u64 FRNs (1..512) → optional `usn_stats` |
| `ADD_NAMES` | `0x801` | R/W | `0x0022E004` | packed LE u64 hashes (1..512) → optional `usn_stats` |
| `FINALIZE` | `0x802` | W | `0x0022A008` | none → optional `usn_stats` (also removes module/DriverObject/control-device/service-key names) |
| `GET_STATS` | `0x803` | R | `0x0022600C` | none → `usn_stats` (required) |
| `SET_ENABLE` | `0x804` | R/W | `0x0022E010` | u32 0/1 → optional `usn_stats` |
| `REFRESH` | `0x805` | R/W | `0x0022E014` | none → optional `usn_stats` (runs rescan + sweep before replying) |
| `CLEAR` | `0x806` | R/W | `0x0022E018` | none → optional `usn_stats` |
| `ARM_UNLOAD` | `0x807` | R/W | `0x0022E01C` | none → optional `usn_stats` (only way to make the driver unloadable; rejected after `FINALIZE`) |
| `ADD_SUBSTR` | `0x808` | R/W | `0x0022E020` | UTF-16LE text (2..128 bytes, no NUL, ≤ `USN_SUBSTR_MAX` chars) → optional `usn_stats` |
| `SET_POLICY` | `0x809` | R/W | `0x0022E024` | u32 flags (`DROP_UNICODE=1`, `HIDE_ALL=2`) → optional `usn_stats` |

`usn_stats` fields: `buffers_scanned`, `records_seen`, `records_dropped`, `frns_registered`, `frns_learned`, `names_registered`, `raw_journal_blocked`, `table_rejected`, `substr_registered`, `raw_disk_blocked`, `raw_volume_blocked`, `volume_admin_blocked`, `handles_closed`, `handle_sweeps`, `cursor_remaps` (always 0), `records_renumbered` (always 0), `cover_bytes_written`, `policy_hidden`, `records_skipped`, `unpriv_reads_filtered`, `file_usn_reads_filtered`, `mft_records_blocked` (all `usn_u64`); `frn_table_used`, `name_table_used`, `filter_enabled`, `device_finalized`, `volumes_attached`, `disks_attached`, `unload_armed`, `pnp_events`, `substr_used`, `policy_flags`, `cover_templates`, `reserved` (all `usn_u32`).

- `FINALIZE` sets a sticky flag and clears `UnloadArmed`/`DriverObject->DriverUnload` permanently for that load. On the first finalize it also unlinks the driver module, removes the DriverObject and control-device names, and deletes the service registry key (see footprint concealment above). Afterward `ADD_FRNS`, `ADD_NAMES`, `ADD_SUBSTR`, `SET_POLICY`, `SET_ENABLE`, `CLEAR`, and `ARM_UNLOAD` return `STATUS_INVALID_DEVICE_STATE` (`0xC0000184`); `GET_STATS`, `REFRESH`, and repeated `FINALIZE` still succeed. Only unloading/reloading the driver (impossible after finalize without reboot) resets it.
- `SET_ENABLE 0` suspends scrubbing, raw-stream/volume/disk/admin denial and handle sweeps while keeping loaded filters; `SET_ENABLE 1` re-enables them. Policy tables and flags survive.
- `ADD_SUBSTR` deduplicates existing rules; `SET_POLICY` masks to `USN_POLICY_KNOWN_MASK` (`DROP_UNICODE|HIDE_ALL`); `CLEAR` keeps policy flags and cumulative counters.

### Source layout

| File | Role |
|---|---|
| `src/config.h` | Token/pool-tag/table/substr/scan/rescan/raw-lock/sweep/PnP/cover/hide/FSCTL compile-time knobs |
| `src/usn_types.h` | Fixed-width types, no CRT/kernel header dependency |
| `src/usn_ioctl.h` | Shared IOCTL ABI, `usn_stats`, policy flags |
| `src/usn_filter_core.h` | Pure V2/V3 parser, in-place cover scrubber, cover-record writer, MFT fixup/record scanner, FNV-1a hash, non-ASCII/folded-substring helpers |
| `src/usn_client.h` | Usermode `NtOpenFile`/`NtDeviceIoControlFile` helpers for every IOCTL |
| `src/usnshield.c` | Kernel driver: volume/VSS/disk attach, FSCTL scrub/denial, MFT deny, raw-access denial, handle sweep, PnP/rescan, template harvest, control device, footprint concealment, locked unload |
| `src/usnshield_ctl.c` | Controller CLI (incl. `add-path -r`, `add-substr`, `policy`, `preset phantom`) |
| `src/usnshield_probe.c` | Elevated live self-test (redaction across journal/file-USN/MFT surfaces, raw-access denial, hide-all cover check) |
| `src/test_core.c` | Host unit tests for parser/scrubber/cover/MFT/hash/name helpers |
| `tools/fix_dllchars.py` | Post-link: FORCE_INTEGRITY on, TERMINAL_SERVER_AWARE off, certificate dir cleared, checksum recomputed |
| `tools/strip_debug.py` | Post-link: zeros debug directory + CodeView payloads (RSDS/PDB), recomputes checksum |
| `build.ps1` | Full build, strip, optional sign, host tests |
| `re/JournalTrace.decompiled.cs` | Decompiled JournalTrace source |
| `re/JournalTrace++_static.md` | Static analysis of JournalTrace++ |

## 3. Build

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1
```

Requirements: WDK 10.0.26100 headers and `ntoskrnl.lib`/`hal.lib`/`BufferOverflowK.lib` (standard Windows Kits install or extracted copy; `-WdkInclude`, `-SdkInclude`, `-WdkLib` override), zig 0.17.1 (`-Zig` override or on PATH), Python with `pefile` (`-Python`). Optional `-DeviceToken 0xA1B2C3D4`, `-PoolTag 0x486E7355u`, `-RescanMs 100`, `-OutDir`, and `-Sign -PfxPath <p12> -PfxPassword <pw>` (signtool from the Windows Kits bin path or `-SignTool`).

The script:

1. Compiles `usnshield.c` with zig `cc -target x86_64-windows-msvc -nostdlib -std=c17 -O2` (kernel flags: `-fno-sanitize=all -fno-stack-protector -mno-red-zone -fms-extensions -fms-compatibility`, WDK km/shared/ucrt includes, `-DUSN_DEVICE_TOKEN`, `-DUSN_POOL_TAG`, `-DUSN_AUTO_RESCAN_MS`), links with `-nostdlib -nostartfiles -g0 -Wl,/subsystem:native -Wl,--entry=DriverEntry` and the three WDK libs.
2. Runs `fix_dllchars.py usnshield.sys` (sets `IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY` 0x80, clears terminal-server 0x8000 and security directory) and `strip_debug.py usnshield.sys` (zeroes CodeView/debug directory, clears RSDS/PDB, updates PE checksum).
3. If `-Sign`: signtool SHA-256 signs the driver.
4. Compiles `usnshield_ctl.exe`, `usnshield_probe.exe` (`zig cc -target x86_64-windows-gnu -O2 -municode`), and `test_core.exe`, strips debug info from all three, and runs `test_core.exe` (100 checks).
5. Removes the intermediate `.obj` and any PDBs from `build/`, prints the chosen token, pool tag, rescan interval, and the artifact table with SHA-256.

Driver imports after link: 50 `ntoskrnl.exe` functions (`ExAllocatePool2`, `ExFreePoolWithTag`, `IoAllocateMdl`, `IoAllocateWorkItem`, `IoAttachDeviceToDeviceStack`, `IoCreateDevice`, `IoDeleteDevice`, `IoDetachDevice`, `IoFileObjectType`, `IoFreeMdl`, `IoFreeWorkItem`, `IoGetDeviceObjectPointer`, `IoQueueWorkItem`, `IoRegisterPlugPlayNotification`, `IoUnregisterPlugPlayNotification`, `IofCallDriver`, `IofCompleteRequest`, `KeAcquireSpinLockRaiseToDpc`, `KeCancelTimer`, `KeFlushQueuedDpcs`, `KeGetCurrentIrql`, `KeInitializeDpc`, `KeInitializeEvent`, `KeInitializeMutex`, `KeInitializeSpinLock`, `KeInitializeTimerEx`, `KeReleaseMutex`, `KeReleaseSpinLock`, `KeSetEvent`, `KeSetTimer`, `KeWaitForSingleObject`, `MmMapLockedPagesSpecifyCache`, `MmProbeAndLockPages`, `MmUnlockPages`, `ObMakeTemporaryObject`, `ObReferenceObjectByHandle`, `ObfDereferenceObject`, `ObfReferenceObject`, `PsGetCurrentProcessId`, `RtlInitUnicodeString`, `RtlUpcaseUnicodeChar`, `ZwClose`, `ZwDeleteKey`, `ZwDuplicateObject`, `ZwOpenFile`, `ZwOpenKey`, `ZwOpenProcess`, `ZwQueryInformationFile`, `ZwQuerySystemInformation`, `__C_specific_handler`). No `IoCreateDeviceSecure`/`wdmsec`, no WPP, no debug prints. The device name appears only as a UTF-16LE literal; the file carries no plaintext PDB/RSDS, no security directory, and no debug directory.

## 4. Usage

All commands require an elevated prompt. Driver and tools must come from the same build directory because the device token is compiled into each.

### Load early (closes pre-existing handle and attachment windows)

Use a boot/system-start service installed before Phantom runs, or your loader:

```powershell
sc.exe create usnshield type= kernel start= system binPath= "C:\Users\m\Documents\Default Project\usn-shield\build\usnshield.sys"
sc.exe start usnshield
```

- `DriverEntry` succeeds even with zero volumes attached (`USN_REQUIRE_VOLUME 0`); PnP volume-interface notifications plus the 100 ms rescan attach every NTFS volume/VSS snapshot as it appears and attach raw-disk filters.
- `DriverObject->DriverUnload` is `NULL` from load until `arm-unload` is issued. `sc.exe stop usnshield` will not detach the filters or re-expose history while locked; to unload before finalizing, run `usnshield_ctl.exe arm-unload` first. After `finalize`, unload stays refused until reboot.
- Default compile-time switches (all in `src/config.h`): `USN_ATTACH_SHADOW 1`, `USN_LOCK_RAW_JOURNAL 1`, `USN_LOCK_RAW_VOLUME 1`, `USN_LOCK_RAW_DISK 1`, `USN_LOCK_VOLUME_ADMIN 1`, `USN_SWEEP_HANDLES 1`, `USN_PNP_NOTIFY 1`, `USN_AUTO_RESCAN_MS 100`, `USN_HARVEST_TEMPLATES 1`, `USN_HIDE_DRIVER_MODULE 1`, `USN_HIDE_CONTROL_DEVICE 1`, `USN_HIDE_DRIVER_OBJECT 1`, `USN_HIDE_SERVICE_KEY 1`, `USN_FILTER_ENUM 1`, `USN_FILTER_UNPRIV_JOURNAL 1`, `USN_FILTER_FILE_USN_DATA 1`, `USN_FILTER_MFT_RECORD 1`.

### Controller

```powershell
.\build\usnshield_ctl.exe device                 # print compiled \Device\UsnSh0x... path
.\build\usnshield_ctl.exe status                 # stats + table usage + attached volumes/disks
.\build\usnshield_ctl.exe hash ReShade64.dll     # offline FNV-1a hash (also accepts full paths: uses basename)
.\build\usnshield_ctl.exe add-path "C:\ff\cheat.dll"
.\build\usnshield_ctl.exe add-path -r "C:\ff\cheatdir"   # register every descendant FRN + file basenames
```

`add-path` behavior: for a regular file, registers its FRN and its basename hash; for a directory without `-r`, registers only the directory FRN (the subtree is hidden through parent-FRN propagation as records appear); with `-r`, walks the directory tree (depth ≤ 32, ≤ 200000 entries) and registers every descendant FRN plus every file basename hash, so wrapped/trimmed parent records cannot expose nested artifacts. Multiple paths/values are accepted per call; invalid entries are reported and skipped while valid ones are still submitted (exit code 1 if anything failed).

| Command | Effect |
|---|---|
| `add-name <basename>...` | Register basename hash(es); any file with that name is hidden from journal reads (full Unicode upcase fold) |
| `add-frn <hex>...` | Register FRN(s) (`0x...` or bare hex) |
| `add-hash <hex>...` | Register precomputed FNV-1a hash(es) |
| `add-substr <text>...` | Register substring rule(s) (1..64 UTF-16 chars); matching basenames are hidden and their FRNs learned |
| `policy` | Show policy flags (`drop-unicode`, `hide-all`) |
| `policy drop-unicode on\|off` / `policy hide-all on\|off` / `policy set <hex>` | Toggle Unicode-basename dropping / unconditional hide-all / set raw flag bits |
| `preset phantom` | Register ReShade/`updater.node`/`scope_v3.json`/JournalTrace/KellerSS/Phantom/Sysmon/`usnshield*` basenames (25), `reshade`, `updater.node`, `scope_v3`, `.dmp`, `crash`, `journaltrace`, `usnshield`, `usn-shield`, `.evtx`, `.pf`, `.sys`, `drivers`, `tasks`, `prefetch`, `jnativehook`, `keller`, `phantom`, `sysmon`, `umbra`, `hook`, `inject`, `cheat`, `loader` substrings (23), system subtree FRNs (Tasks, Prefetch, drivers, DriverStore, WER; 6 present), and enables `drop-unicode` + `hide-all` |
| `refresh` | Rescan volume/shadow-copy/disk devices now and close pre-existing raw handles |
| `enable` / `disable` | Toggle scrubbing, raw-access denial, and sweeps without losing policy |
| `finalize` | Seal policy + unload lock permanently for this load, unlink the driver module, remove the DriverObject/control-device names, and delete the service registry key; later mutations return `0xC0000184` |
| `arm-unload` | Re-enable `DriverObject->DriverUnload` before finalize so the driver can be stopped |
| `monitor [ms] [count]` | Open the control device once and poll `GET_STATS` every `ms` (default 1000, minimum 50); `count` 0 = until Ctrl-C. The open handle survives `finalize`, so it is the way to read counters after the device name is removed |
| `clear` | Empty FRN/name/substring tables (only before finalize; keeps policy flags/counters) |

### Live self-test probe

```powershell
.\build\usnshield_probe.exe C
```

Creates uniquely named markers under `%PUBLIC%` (so the volume is the system volume): a hidden-by-name file, a hidden-by-directory-FRN directory with a nested file, and a visible directory with a visible nested file. It queries the journal, takes a baseline scan range, captures baselines for every new surface, registers the hidden file's basename hash (`ADD_NAMES`) and the hidden directory's FRN (`ADD_FRNS`), then requires:

- baseline `FSCTL_READ_USN_JOURNAL` shows all marker records, and the baseline `FSCTL_READ_UNPRIVILEGED_USN_JOURNAL` scan matches the same marker hits;
- baseline `FSCTL_READ_FILE_USN_DATA` on the hidden file returns the real FRN/name record, and baseline `FSCTL_GET_NTFS_FILE_RECORD` returns the hidden file's real `FILE` MFT record;
- zero hidden-marker hits in a `READ_USN_JOURNAL` scan over the baseline range with the exact JournalTrace parameters (`ReasonMask=0x803FFF53`, 131072 buffer), while visible controls survive;
- zero hidden-marker hits in a full `FSCTL_ENUM_USN_DATA` walk (`MFT_ENUM_DATA_V0`, StartFRN 0, LowUsn 0, HighUsn `0x7FFF...`, 262144 buffer, advancing by the first 8 bytes), with visible controls surviving;
- the same redaction and visible-control survival for `FSCTL_READ_UNPRIVILEGED_USN_JOURNAL`;
- `FSCTL_READ_FILE_USN_DATA` on the registered hidden file fails with Win32 `ERROR_JOURNAL_ENTRY_DELETED` (1181), while the visible control file still returns its real record;
- `FSCTL_GET_NTFS_FILE_RECORD` for the registered hidden file fails with `ERROR_ACCESS_DENIED`, while an unregistered directory still returns a valid `FILE` record;
- the new counters (`unpriv_reads_filtered`, `file_usn_reads_filtered`, `mft_records_blocked`) advance;
- journal still queryable with matching journal ID;
- user-mode `FSCTL_LOCK_VOLUME` (`0x00090018`) on the raw volume handle denied with `ERROR_ACCESS_DENIED` and `volume_admin_blocked` advanced;
- raw volume `ReadFile` denied with `ERROR_ACCESS_DENIED` and `raw_volume_blocked` advanced;
- raw `\\.\C:\$Extend\$UsnJrnl:$J` open denied with `ERROR_ACCESS_DENIED` and `raw_journal_blocked` advanced;
- raw `\\.\PhysicalDrive0` open denied with `ERROR_ACCESS_DENIED` and `raw_disk_blocked` advanced;
- with `USN_POLICY_HIDE_ALL` temporarily enabled: the normal and unprivileged journal walks complete, every marker and control hit is zero, and benign cover records are returned (`records > 0`); both hidden and visible `READ_FILE_USN_DATA` reads and both hidden and visible `FSCTL_GET_NTFS_FILE_RECORD` reads are denied (`ERROR_JOURNAL_ENTRY_DELETED` / `ERROR_ACCESS_DENIED`); the original policy is restored before exit;
- every marker artifact removed on exit (including partial-creation cleanup).

The probe deliberately leaves its registered marker name hash and hidden-directory FRN in the driver and never calls `clear` or `finalize`. Exit code 0 means all checks passed. Since the driver also filters `ENUM_USN_DATA`, the hidden directory FRN is removed from enumeration output too.

### Recommended sequence for Phantom

1. Elevated/early: install `usnshield.sys` as `start= system` (or load through the loader before Phantom/any cheat tooling starts) and confirm `usnshield_ctl.exe status` shows `volumes_attached ≥ 1` and `disks_attached ≥ 1`.
2. Register cheat/artifact paths recursively (`add-path -r <dir>` / `add-path <file>`) and run `preset phantom` to cover the known Phantom v2.9 USN signatures (`[UsnJournal] Detectando arquivos com Unicode`, ReShade files, `updater.node`, `scope_v3.json`, crash/`.dmp` files, EVTX/Prefetch records, driver/task markers, JournalTrace itself) plus hide-all cover records.
3. Run `usnshield_probe.exe C` to validate live redaction across journal/file-USN/MFT surfaces, raw-access denial, and hide-all cover coherence.
4. `usnshield_ctl.exe status` and check table usage; if any table is near its WARNING cap, split or trim registrations (raise `USN_FRN_SLOTS`/`USN_NAME_SLOTS` in a rebuild if needed).
5. Start `usnshield_ctl.exe monitor 2000` in a second elevated window (it opens the control device and keeps the handle). Then run `usnshield_ctl.exe finalize` in the first window: it locks tables, policy, and unload permanently, unlinks the module, removes the DriverObject/control-device names, and deletes the service key; scanning continues in already-open devices and the monitor keeps reading stats through its open handle. Any later `status`/`refresh` in a new `ctl` process will fail to open the device (object not found) until the driver is reloaded.
6. Start Phantom while the driver stays loaded. Read the monitor output afterward to confirm `records_dropped`, `policy_hidden`, `cover_bytes_written`, `records_skipped`, `unpriv_reads_filtered`, `file_usn_reads_filtered`, `mft_records_blocked`, `raw_journal_blocked`, `raw_volume_blocked`, `raw_disk_blocked`, `volume_admin_blocked`, `handles_closed`, and `pnp_events` moved.
7. After Phantom exits, `arm-unload` will be refused (finalized); reboot or use the loader's removal path only when the test session is over.

## 5. Boundaries and operational notes

Status of the residual boundaries after this hardening pass:

1. **Packed `JournalTrace++` / known raw paths / Event Log correlation.** User-mode opens of `$Extend\$UsnJrnl:$J` (including relative and `:$J:$DATA` forms) fail with `STATUS_ACCESS_DENIED` on every filtered volume and VSS shadow-copy volume; raw volume READ/WRITE, volume-admin FSCTLs, and raw disk opens/I/O are denied and pre-existing user-mode raw handles are swept at attach/rescan. Packed runtime logic (`EvtQuery`/VSS) remains statically inferred until an elevated debugger run confirms it; Event-Log/USN timestamp correlation beyond the scrubbed journal contents is not alterable from a volume FS filter (loader/Umbra scope). Any raw path not covered by these hooks (e.g. a differently named device, kernel-mode client, or offline mount) is outside the filter.
2. **Driver footprint.** Per-build device token, pool tag, and PnP/timer objects are randomized or anonymous; no DOS symlink; unload is locked by default and permanently locked by `FINALIZE`. At finalize the driver unlinks itself from `PsLoadedModuleList` (`DriverSection` cleared), removes the `\Driver\<service>` and `\Device\UsnSh0x<token>` names, and deletes the installed service registry key. Residual footprint: the running driver's code/data pages, pool allocations, filter device objects (unnamed) in the device tree, open handles, a pre-existing ETW/AV/EDR telemetry record, event logs, and any snapshot taken before finalize still exist; `Drivers Mapeados`-style checks that ran before finalize or that rely on kernel callbacks/ETW rather than querying the live module list are outside this driver's reach. The service key delete is best-effort and may fail if the SCM or another handle blocks it.
3. **Journal on disk.** The journal stays active and intact (never disabled/truncated/deleted) and `FSCTL_QUERY_USN_JOURNAL` reports real metadata. User-mode raw volume/disk reads are denied while the driver is loaded and filters are attached, and pre-existing raw handles are closed. However, a volume/disk filter cannot rewrite at-rest journal clusters without corrupting the active `$UsnJrnl`; direct media access outside the filtered stack (offline disk, another kernel client, boot-time raw access before load) still sees historical records on disk. At-rest protection requires full-disk encryption or loader/Umbra scope.
4. **Attachment and handle windows.** Volume-interface PnP notifications (including existing interfaces at load) plus a 100 ms rescan attach late NTFS volumes and VSS snapshots quickly; unmounted/raw snapshot devices are skipped and retried. User-mode raw handles opened before the filter attached are force-closed by the sweep on the next rescan/PnP event; a process that opens and uses a raw handle in the narrow window before the sweep can still bypass until closed. Load at boot/system start or before Phantom/user tooling opens volume handles. `REFRESH` forces immediate attachment + sweep for diagnostics. A process with kernel-mode access is never filtered.
5. **Handle-sweep probe dependency.** The sweep learns the `FILE_OBJECT` object-type index by opening `\SystemRoot\System32\ntdll.dll` (fallback: the control device before finalize) and finding that handle in the same `SystemHandleInformation` snapshot. If neither path can be opened (unlikely on a live system volume) the sweep skips the pass and sets `sweep_pending` for the next rescan; handle closure is not attempted without a verified type index.
6. **Policy scope.** `add-path -r` pre-registers entire subtrees so journal-wrap/trimmed parent records cannot expose nested files; name hashing folds all BMP cased characters through `RtlUpcaseUnicodeChar`; tables are 32768 FRN / 16384 name slots (75% caps with `table_rejected` + `WARNING` output); substring rules catch random basenames containing known markers; `drop-unicode` hides non-ASCII basenames; `hide-all` covers every parseable journal record with benign cover records AND denies every `FSCTL_GET_NTFS_FILE_RECORD` read on filtered volumes. For rule-only mode, truly arbitrary unregistered filenames outside any protected directory remain visible by design — a blocklist cannot guess unknown random names; enable hide-all (preset phantom does) to close every journal and raw MFT record read. Under rule-only mode, MFT reads deny matches by registered FRN, parent subtree, basename hash, non-ASCII basename (under DROP_UNICODE), or substring rule, and also fail closed on unverifiable records or any `$ATTRIBUTE_LIST` (names may sit in extension records). Hide-all cannot conceal raw-at-rest history or non-USN surfaces.
7. **Other Phantom surfaces.** `preset phantom` covers the USN/file-record side of ReShade, `updater.node`, `scope_v3.json`, crash dumps, EVTX/Prefetch file events, Unicode basenames, task/driver/tool artifact names, and `usnshield*` artifacts; tasks' XML and Event Log task traces, driver lists captured before finalize or via kernel telemetry, Sysmon hooks, Prefetch/EVTX on-disk state, `Detectando eventos referentes a Tarefas`, `Detectando arquivos de Crash deletados` outside journal records, and the cheat process itself are outside a USN volume filter. The driver installs zero hooks (no SSDT/IAT/inline/`DeviceIoControl` hooks), so hook-integrity checks pass.

### Additional boundaries

- **Journal state is never touched.** `FSCTL_QUERY_USN_JOURNAL`, `$Max`, `$UsnJrnl` allocation, and VSS coordination stay normal. Journal history on disk still contains every record until the volume is recreated/overwritten or the media is protected offline.
- **No cursor state.** In-place substitution keeps `StartUsn`, record offsets, and `NextUsn` real, so there is no ring, no eviction, no per-PID mapping, and no input-buffer patch/restore. `cursor_remaps` and `records_renumbered` remain 0 by construction. Any consumer that sees a real cursor sees the true NTFS cursor.
- **Cover-record fidelity.** Cover records are valid V2/V3 frames with exact original length, version, USN, and timestamp, using real System32 FRN/parent/basename templates when the bank is populated (or ASCII fallback seeds otherwise). FRN parity bits (hard-link/sequence encoding in the low bits) are not synthesized: template FRNs are exact values from `FileInternalInformation`, fallback FRNs use a `0x30` high-word tag with sequential low bits. Their names may repeat across the same cover span when the fallback bank is used on the same volume without System32; with real templates the selector rotates through the bank.
- **Table capacity.** FRN 32768 slots and name 16384 slots at 75% max load (24576/12288 usable); substring 32 rules × 64 chars. Once full, new registrations/learned keys are ignored while existing entries keep matching; `status` reports used counts and prints a `WARNING` at the cap.
- **Malformed records fail closed.** In the core, anything not parseable as plausible V2/V3 (unknown major version, truncated, misaligned) stays byte-for-byte and increments `records_skipped`; leftover non-frame bytes set `framing_error`. The driver then fails closed: journal/unprivileged/enum responses discard the whole record area and return only the untouched 8-byte next-USN/next-FRN header (tail zeroed); `READ_FILE_USN_DATA` and `GET_NTFS_FILE_RECORD` responses return `STATUS_JOURNAL_ENTRY_DELETED` / `STATUS_ACCESS_DENIED` with zeroed output. No unparsed record bytes are returned.
- **Post-finalize control access.** After `FINALIZE` removes the control device name, only a process that already holds an open control handle (for example `usnshield_ctl monitor` started beforehand) can issue `GET_STATS`/`REFRESH`; new `ctl` invocations fail with object-not-found. This is intentional for footprint concealment — keep a monitor window open or read status before finalizing. Auto-rescan/PnP attachment continues without any control handle.
- **Filtering scope.** Only the five USN/MFT FSCTLs above, volume-admin FSCTLs, raw-volume/raw-`$J`/raw-disk access, and user-mode creates of `$UsnJrnl:$J` are acted on. `FSCTL_QUERY_USN_JOURNAL` is intentionally unfiltered so journal-state checks and the probe baseline behave normally. Compile-time switches: `USN_ATTACH_SHADOW=0` (skip snapshots), `USN_FILTER_ENUM=0`, `USN_FILTER_UNPRIV_JOURNAL=0`, `USN_FILTER_FILE_USN_DATA=0`, `USN_FILTER_MFT_RECORD=0`, `USN_HARVEST_TEMPLATES=0`, `USN_HIDE_DRIVER_MODULE=0`, `USN_HIDE_DRIVER_OBJECT=0`, `USN_HIDE_CONTROL_DEVICE=0`, `USN_HIDE_SERVICE_KEY=0`, `USN_LOCK_RAW_JOURNAL=0`, `USN_LOCK_RAW_VOLUME=0`, `USN_LOCK_RAW_DISK=0`, `USN_LOCK_VOLUME_ADMIN=0`, `USN_SWEEP_HANDLES=0`, `USN_PNP_NOTIFY=0`, `USN_REQUIRE_VOLUME=1`, `USN_AUTO_RESCAN_MS=0`.
- **MFT fixup/scan dependency.** `FSCTL_GET_NTFS_FILE_RECORD` verification relies on the standard x64 NTFS `FILE` record header (`FILE` magic, USA offset/count, first attribute offset +20, used size +24, attribute chain ending in `0xFFFFFFFF` within used size) and resident `$FILE_NAME` layout (`+0x38` attrs, `+0x40` name length byte, `+0x42` UTF-16 name). Any record whose fixups/header/attribute chain cannot be verified is denied (`STATUS_ACCESS_DENIED`), and any record carrying `$ATTRIBUTE_LIST` is denied fail-closed because `$FILE_NAME` can live in extension records that the returned buffer does not carry. Non-resident `$FILE_NAME` (not normal for NTFS) is not scanned; such a record still passes only if it has no attribute list and matches no direct FRN rule. Hide-all denies every record before any of this matters.
- **Live validation ceiling.** Host checks cover parser/scrubber/cover/MFT logic only. The driver was compiled and stripped locally; it has not been loaded, probed, or run against Phantom in this non-elevated shell. The new FSCTLs and finalize concealment have not been runtime-tested; absolute "no detections, no traces" is not claimed until elevated live probe and Phantom runs confirm runtime behavior and external loader/Umbra surfaces are covered.
- **FAT32/exFAT** volumes have no USN journal and are not attached.

## 6. Host verification

`test_core.exe` runs offline (no driver) and checks 100 assertions across: FNV-1a vectors and ASCII/wide/case-fold equality (including Cyrillic and Latin-1 upcase folding), non-ASCII basename detection, invariant-upcase substring matching, V2 and V3 parsing across all header fields, in-place mixed V2/V3 cover substitution, header preservation, length/offset preservation, zero-drop identity, V3 name offset ≥ 76, malformed/trailing byte and framing-error flags, invalid `RecordLength` stopping, minimum sizes and headerless reads, unknown-major (V4) passthrough, raw MFT `FILE` record fixups/scan, clean-record verification, `$ATTRIBUTE_LIST` flagging, and unterminated attribute-chain rejection.

```powershell
.\build\test_core.exe
```

Current host result: `checks: 100  failed: 0`.
