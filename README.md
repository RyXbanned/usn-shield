# USN Shield — Phantom Veil

Windows kernel-mode NTFS USN journal filter, raw-access control, BAM registry guard, and host toolkit.

USN Shield is a legacy NTFS volume/disk filter driver (`usnshield.sys`) with a user-mode controller and
verification tools. It filters the USN journal and MFT record surfaces in place, denies user-mode raw
access to journal/volume/disk data, and optionally prevents BAM from recording selected executables.
The journal itself is never disabled, stopped, cleared, truncated, deleted, or renumbered, and the driver
installs no user-mode hooks.

> **Status:** builds clean; host test suite passes 192/192 checks. Live elevated load and probe
> validation is the remaining step on the target machine. See [docs/LIMITATIONS.md](docs/LIMITATIONS.md).

## Capabilities

- **In-place USN redaction** — post-filters `FSCTL_READ_USN_JOURNAL`,
  `FSCTL_READ_UNPRIVILEGED_USN_JOURNAL`, `FSCTL_ENUM_USN_DATA`, and `FSCTL_READ_FILE_USN_DATA`.
  Dropped records are overwritten at the same byte offset by valid cover records of identical length,
  version, USN, and timestamp. The next-USN header, offsets, and cursor continuity are preserved.
- **MFT record filtering** — `FSCTL_GET_NTFS_FILE_RECORD` checks apply to a scratch copy (NTFS update
  sequence fixups never alter a valid response). Unverifiable records and records carrying an
  `$ATTRIBUTE_LIST` fail closed. Under `hide-all`, every MFT record read on filtered volumes is denied.
- **Raw-access denial** — user-mode opens of `$Extend\$UsnJrnl:$J`, raw volume reads/writes,
  `\\.\PhysicalDriveN` opens and I/O, and volume-admin FSCTLs (lock, unlock, dismount, delete journal)
  are denied. Pre-existing user-mode raw handles are swept on attach and rescan.
- **BAM registry guard** — a `CmRegisterCallbackEx` callback at altitude `385100` vetoes `RegSetValue`
  writes to `Services\bam\State\UserSettings\<SID>` for registered basenames, substrings, directory
  prefixes, and processes tainted by the load-image lineage guard.
- **Footprint concealment** — `FINALIZE` locks policy and unload state permanently, unlinks the driver
  module and scrubs its name strings, removes the `\Driver\<service>` and control-device names, and
  deletes the service registry key.
- **Operations toolkit** — controller CLI, live self-test probe, offline registry hive inspector and
  scrubber, execution-artifact cleaner, journal-wrap utility, and a 192-check host unit test suite.

## At a glance

| Item | Value |
|---|---|
| Target | Windows 10/11 x64, NTFS volumes |
| Driver | `usnshield.sys` — legacy NTFS volume filter + raw disk filter (unsigned unless built with `-Sign`) |
| Tools | `usnshield_ctl.exe`, `usnshield_probe.exe`, `usn_cycle.exe`, `test_core.exe` |
| Build | `build.ps1` (PowerShell), zig 0.17.1, WDK 10.0.26100 headers/libs, Python 3 + `pefile` |
| Host tests | 192 checks, 0 failures |
| License | [MIT](LICENSE) |

## Repository layout

```
build.ps1                    Build, post-link strip, optional signing, host tests
src/
  config.h                   Compile-time switches and defaults
  usn_types.h                Fixed-width types
  usn_ioctl.h                IOCTL ABI, usn_stats, policy flags
  usn_filter_core.h          Pure V2/V3 parser, cover scrubber, MFT scanner, hashing helpers
  usn_artifact_clean.h       Host-side artifact discovery and cleanup helpers
  usn_hive_scrub.h           Offline regf parser/scrubber (BAM, Amcache)
  usn_client.h               User-mode NtOpenFile / NtDeviceIoControlFile helpers
  usnshield.c                Kernel driver
  usnshield_ctl.c            Controller CLI and maintenance tools
  usnshield_probe.c          Elevated live self-test probe
  usn_cycle.c                Journal-wrap utility
  test_core.c                Host unit tests
tools/
  fix_dllchars.py            Post-link PE characteristics/security-directory edits
  strip_debug.py             Post-link debug directory stripping
  gen_bam_hive.py            Generates a synthetic BAM hive for tests
docs/
  ARCHITECTURE.md            Driver internals and data flow
  USAGE.md                   Build, install, controller reference, maintenance tools
  LIMITATIONS.md             Boundaries, residual footprint, validation status
```

## Build

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1
```

The script compiles the driver against WDK 10.0.26100 with `zig cc`, applies the post-link PE edits,
compiles the user-mode tools, strips debug information, and runs `test_core.exe`.

Toolchain paths resolve automatically from a standard Windows Kits installation. Otherwise pass
`-Zig`, `-WdkInclude`, `-SdkInclude`, `-WdkLib`, `-Python`, or set the matching environment variables
`USN_ZIG`, `USN_WDK_INCLUDE`, `USN_SDK_INCLUDE`, `USN_WDK_LIB`. Every build generates a random control
device token and pool tag unless `-DeviceToken` / `-PoolTag` are given; driver and tools from different
builds do not interoperate.

## Quick start

All driver commands require an elevated prompt. See [docs/USAGE.md](docs/USAGE.md) for the full
reference.

```powershell
# Install/load and launch the target with the default policy applied:
.\build\usnshield_ctl.exe deploy --temp -- "C:\path\to\target.exe" --ghost

# Or drive manually:
.\build\usnshield_ctl.exe install
.\build\usnshield_ctl.exe add-dir "C:\path\to\targetdir"
.\build\usnshield_ctl.exe preset phantom
.\build\usnshield_ctl.exe status
.\build\usnshield_ctl.exe monitor 2000      # keep open before finalize to read post-finalize counters
.\build\usnshield_ctl.exe finalize

# Live self-test (elevated):
.\build\usnshield_probe.exe C

# Host tests (no driver, no elevation):
.\build\test_core.exe
```

## Documentation

- [Architecture](docs/ARCHITECTURE.md) — attachment model, FSCTL/MFT paths, policy, BAM guard,
  concealment, IOCTL ABI.
- [Usage](docs/USAGE.md) — build flags, load sequence, controller reference, maintenance tools.
- [Limitations](docs/LIMITATIONS.md) — scope boundaries, residual footprint, validation status.

## Scope

The filter acts on the USN/MFT FSCTLs, raw journal/volume/disk access, volume-admin FSCTLs, and BAM
`UserSettings` writes described above. Non-USN surfaces (event logs, Prefetch/Amcache/SRUM state,
process memory, kernel telemetry recorded before finalize, or at-rest journal clusters) are outside
what a volume filter can change. See [docs/LIMITATIONS.md](docs/LIMITATIONS.md) for the full list.

## License

MIT — see [LICENSE](LICENSE).
