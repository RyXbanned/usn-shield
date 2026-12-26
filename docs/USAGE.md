# Usage

All driver commands require an elevated prompt. The driver, controller, probe, and cycle tool from
the same build share a compiled control-device token and do not interoperate across builds.

## Build

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1
```

Requirements:

- Windows 10/11 x64
- WDK 10.0.26100 headers and kernel libraries (`ntoskrnl.lib`, `hal.lib`, `BufferOverflowK.lib`)
- zig 0.17.1
- Python 3 with `pefile`

`build.ps1` resolves the standard Windows Kits installation first. Override any path with the
matching parameter or environment variable:

| Parameter | Environment variable | Default |
|---|---|---|
| `-Zig` | `USN_ZIG` | `zig` on `PATH` |
| `-WdkInclude` | `USN_WDK_INCLUDE` | `%ProgramFiles(x86)%\Windows Kits\10\Include\10.0.26100.0` |
| `-SdkInclude` | `USN_SDK_INCLUDE` | `-WdkInclude` when it contains `ucrt\` |
| `-WdkLib` | `USN_WDK_LIB` | `%ProgramFiles(x86)%\Windows Kits\10\Lib\10.0.26100.0\km\x64` |
| `-Python` | `USN_PYTHON` | `python` on `PATH` |

Optional switches:

| Switch | Effect |
|---|---|
| `-OutDir <dir>` | Output directory (default `.\build`) |
| `-DeviceToken 0xA1B2C3D4` | Fixed control-device token instead of a random one |
| `-PoolTag 0x486E7355u` | Fixed pool tag instead of a random one |
| `-RescanMs 100` | Auto-rescan interval in milliseconds |
| `-Sign -PfxPath <p12> -PfxPassword <pw>` | SHA-256 Authenticode-sign `usnshield.sys` with `signtool` |

The build compiles the driver against WDK 10.0.26100 with `zig cc`, applies the post-link PE edits
(`tools/fix_dllchars.py`, `tools/strip_debug.py`), builds `usnshield_ctl.exe`,
`usnshield_probe.exe`, `usn_cycle.exe`, and `test_core.exe`, runs the unit tests, removes
intermediate files, and prints the chosen token, pool tag, rescan interval, and artifact SHA-256
hashes.

## Install and launch

`install` stages `usnshield.sys` to `%ProgramData%\Microsoft\Windows\Caches\<16 hex>.sys`, creates
the `HKLM\SYSTEM\CurrentControlSet\Services\UsnSh<8 hex>` service key (`Type 1`, `Start 3`,
`ErrorControl 1`), enables `SeLoadDriverPrivilege`, loads the driver with `NtLoadDriver`, waits for
the control device, and deletes the original `usnshield.sys` from the source directory. The driver
deletes its service key in `DriverEntry`.

One-shot launch (`deploy`) performs the full sequence: install if not running, register the target
directory, any `--dir` directories, and `%TEMP%` with `--temp` as BAM prefix and USN tree rules,
register the target basename, apply the built-in preset unless `--no-preset`, report live BAM
residue against the policy tables, finalize, close the control handle, optionally remove VSS
snapshots (`--shadows`), launch the target, wait for exit, and optionally run
`clean-artifacts --apply` (`--clean`).

```powershell
.\build\usnshield_ctl.exe deploy --temp -- "C:\path\to\target.exe" --ghost
```

Manual sequence:

```powershell
.\build\usnshield_ctl.exe install
.\build\usnshield_ctl.exe add-dir "C:\path\to\targetdir"
.\build\usnshield_ctl.exe add-name target.exe
.\build\usnshield_ctl.exe status
.\build\usnshield_probe.exe C
.\build\usnshield_ctl.exe monitor 2000           # keep open in a second window before finalize
.\build\usnshield_ctl.exe finalize
```

Alternatively, register the service with `sc.exe`:

```powershell
sc.exe create usnshield type= kernel start= system binPath= "C:\path\to\usnshield.sys"
sc.exe start usnshield
```

`DriverObject->DriverUnload` is `NULL` from load until `arm-unload`. `sc.exe stop usnshield` does not
detach filters while the unload lock is active; run `arm-unload` first if stopping before
`finalize`. After `finalize`, unload is refused until reboot.

Default compile-time switches (`src/config.h`): `USN_ATTACH_SHADOW=1`, `USN_LOCK_RAW_JOURNAL=1`,
`USN_LOCK_RAW_VOLUME=1`, `USN_LOCK_RAW_DISK=1`, `USN_LOCK_VOLUME_ADMIN=1`, `USN_SWEEP_HANDLES=1`,
`USN_PNP_NOTIFY=1`, `USN_AUTO_RESCAN_MS=100`, `USN_HARVEST_TEMPLATES=1`,
`USN_HIDE_DRIVER_MODULE=1`, `USN_HIDE_CONTROL_DEVICE=1`, `USN_HIDE_DRIVER_OBJECT=1`,
`USN_HIDE_SERVICE_KEY=1`, `USN_SCRUB_LDR_NAMES=1`, `USN_BAM_GUARD=1`, `USN_BAM_ALTITUDE="385100"`,
`USN_FILTER_UNPRIV_JOURNAL=1`, `USN_FILTER_FILE_USN_DATA=1`, `USN_FILTER_MFT_RECORD=1`,
`USN_REQUIRE_VOLUME=0`.

## Controller reference

| Command | Effect |
|---|---|
| `hash <name>...` | Print FNV-1a 64 basename hashes (offline; full paths use the basename) |
| `device` | Print the compiled `\Device\UsnSh0x...` path |
| `status` / `stats` | Show state, cumulative counters, table usage, and attached volumes, shadow copies, and disks |
| `add-path [-r] <path>...` | Register a file's FRN and basename hash; a directory registers its FRN, with `-r` walking the tree (depth 32, up to 200,000 entries) for every descendant FRN and file basename hash |
| `add-name <basename>...` | Register basename hash(es) |
| `add-frn <hex>...` | Register raw 64-bit file reference numbers |
| `add-hash <hex>...` | Register precomputed FNV-1a name hashes |
| `add-substr <text>...` | Register basename substring rules (1–64 UTF-16 characters) |
| `add-dir <dir>...` | Resolve a directory to its device-path prefix, register a BAM path-prefix rule, and register the whole tree for USN filtering |
| `policy [drop-unicode on\|off] [hide-all on\|off] [set <hex>]` | Show or update policy flags |
| `preset phantom` | Register the built-in game-artifact ruleset (basenames, substrings, hide-all) |
| `refresh` | Rescan volume/shadow-copy/disk devices and sweep pre-existing raw handles |
| `enable` / `disable` | Toggle USN scrubbing, raw-access denial, and handle sweeps without clearing policy |
| `scan-bam` / `residue` | Read live `bam\State\UserSettings\*` values and list entries matching the policy tables |
| `install` | Sweep stale staged copies, stage and load the driver, delete the source `usnshield.sys` |
| `deploy [--dir <d>]... [--temp] [--shadows] [--clean] [--no-preset] [--no-wait] [--] <exe> [args...]` | One-shot launch sequence described above |
| `reap [--wait-pid <pid>] [--self] [-- <path>...]` | Delete leftover files through the driver's delete queue (retries until unlocked); without the driver, retries `DeleteFileW` for up to 15 s |
| `arm-unload` | Re-enable `DriverUnload` before finalize |
| `finalize` | Permanently lock policy and unload, unlink the module and control-device names, delete the service key |
| `monitor [ms] [count]` | Open one control handle, poll `GET_STATS` every `ms` (default 1000, minimum 50); `count 0` runs until Ctrl-C |
| `clear` | Empty policy tables and lineage state (rejected after finalize) |

`preset phantom` registers the known USN-side artifacts of game anti-cheat forensics: ReShade files,
`updater.node`, `scope_v3.json`, crash dumps, EVTX/Prefetch markers, driver/task markers, and
related tooling names. Inspect the rule list in `src/usnshield_ctl.c` before use; use `add-name`,
`add-substr`, `add-path`, and `add-frn` to define a custom policy instead.

## Live self-test probe

```powershell
.\build\usnshield_probe.exe C
```

The probe creates uniquely named markers under `%PUBLIC%` on the system volume: a file hidden by
basename hash, a hidden-by-directory-FRN directory with a nested file, and a visible directory with
a visible nested file. It records a baseline across all USN and MFT surfaces, registers the hidden
file's basename hash and the hidden directory's FRN, then verifies:

- baseline journal, unprivileged journal, `READ_FILE_USN_DATA`, and `GET_NTFS_FILE_RECORD` show the
  markers and controls;
- after registration, the marker records disappear from `READ_USN_JOURNAL` with the exact
  JournalTrace parameters (`ReasonMask=0x803FFF53`, 131072-byte buffer), full `ENUM_USN_DATA` walks,
  and `READ_UNPRIVILEGED_USN_JOURNAL`, while visible controls survive;
- `READ_FILE_USN_DATA` on the registered file fails with Win32 `ERROR_JOURNAL_ENTRY_DELETED` (1181);
- `GET_NTFS_FILE_RECORD` for the registered file fails with `ERROR_ACCESS_DENIED` while an
  unregistered directory still returns a valid `FILE` record;
- raw `FSCTL_LOCK_VOLUME`, raw-volume `ReadFile`, open of `$Extend\$UsnJrnl:$J`, and open of
  `\\.\PhysicalDrive0` are denied with `ERROR_ACCESS_DENIED` and advance their counters;
- with `USN_POLICY_HIDE_ALL` temporarily enabled, journals return benign cover records, both
  `READ_FILE_USN_DATA` and MFT reads are denied, and the original policy is restored;
- the journal remains queryable with the same journal ID throughout.

The probe leaves its registered basename hash and hidden-directory FRN in the driver and never calls
`clear` or `finalize`. Exit code 0 means every check passed. All markers are removed on exit.

## Maintenance tools

`clean-artifacts [--apply] [--backup] [--no-preset] [--names a,b] [--substrs c,d] [--all-prefetch]
[--quiet] [--purge-dir <dir>]... [target...]` — dry-run sweep unless `--apply`. Targets: `prefetch`,
`amcache`, `appcompat`, `srum`, `userassist`, `muicache`, `recents`, `jumplists`, `staged`, `all`
(default). Requires elevation for machine-wide hives and Prefetch. Amcache scrub writes an offline
copy and drops `<hive>.LOG1`/`.LOG2` so pending log replay cannot restore scrubbed cells.

`inspect-hive --hive <file> [--key auto|<rel>]` — read-only offline `regf` inspection of
`Services\bam\State\UserSettings` (no driver, no elevation).

`scrub-hive --hive <file> [--out <file>] [--key auto|<rel>] [--names a,b] [--substrs c,d]
[--no-preset] [--keep-free] [--dry-run] [--backup]` — offline BAM value scrubber. Deletes matching
values, zeroes freed cells, rebuilds checksums, re-parses the output, and verifies no raw basename
bytes remain (exit 0 ok, 2 matches remain, 3 raw hits remain, 1 error). Run on a copy or offline
hive; in-place writes drop `<hive>.LOG1`/`.LOG2`.

`baseline-bam [--apply] [--name <value name>]` — reports whether the current user's live BAM
`UserSettings\<SID>` key contains a value older than the last logon. Never deletes BAM values. With
`--apply`, seeds one benign old `REG_BINARY` FILETIME if none exists.

`usn_cycle.exe [--drive C] [--dir <churn dir>] [--timeout <sec>] [--max-files <n>] [--quiet]` —
churns files in the given directory until the target volume's journal wraps (oldest USN passes
`FirstUsn + MaximumSize`), reporting journal ID, `FirstUsn`, `NextUsn`, `LowestValidUsn`, `Max`, and
size. Used to age out old journal records; it never modifies the journal directly.

## Operational notes

- The controller, probe, and cycle tool require administrator rights; `hash` is offline.
- Run `monitor` in a second window before `finalize` if you need counters afterward: `finalize`
  removes the control-device name, so new opens fail with object-not-found while the existing
  handle keeps working.
- `deploy --clean` runs artifact cleanup after the target exits; the target's own files are not
  removed unless `clean-artifacts` includes them in its policy.
- Rebuild or re-sign the driver after changing any compile-time switch; the shared device token is
  compiled into all four binaries by the same build.
