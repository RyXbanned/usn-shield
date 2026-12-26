<#
.SYNOPSIS
    Builds USN Shield: usnshield.sys (kernel NTFS volume/disk filter), usnshield_ctl.exe,
    usnshield_probe.exe, usn_cycle.exe and the host unit test test_core.exe.

.DESCRIPTION
    Compiles the driver with zig cc against WDK 10.0.26100 headers and import libraries, links it,
    applies the post-link edits (DllCharacteristics FORCE_INTEGRITY, certificate directory cleared,
    CodeView/debug directory zeroed, PE checksum recomputed), builds the usermode tools with zig cc
    (x86_64-windows-gnu) and runs test_core.exe.

    Every build generates a random device token and pool tag unless -DeviceToken / -PoolTag are passed.
    The driver, controller and probe must come from the same build: they share \Device\UsnSh0x<token>.
    The chosen values are printed at the end.

.PARAMETER OutDir
    Output directory. Defaults to .\build next to this script.

.PARAMETER Zig
    Path to zig.exe (0.17.1). Defaults to `zig` on PATH; can also be set with the USN_ZIG
    environment variable.

.PARAMETER WdkInclude
    WDK include root containing km\, shared\ (and km\crt\). Defaults to the installed Windows Kits
    10.0.26100 include directory, then the USN_WDK_INCLUDE environment variable.

.PARAMETER SdkInclude
    SDK/UCRT include root containing shared\ and ucrt\. Defaults to WdkInclude when it also contains
    ucrt\, otherwise the USN_SDK_INCLUDE environment variable.

.PARAMETER WdkLib
    WDK kernel import libraries (ntoskrnl.lib, hal.lib, BufferOverflowK.lib). Defaults to the
    installed Windows Kits 10.0.26100 km\x64 directory, then the USN_WDK_LIB environment variable.

.PARAMETER Python
    Python interpreter with pefile installed. Defaults to `python` on PATH.

.PARAMETER DeviceToken
    Numeric 32-bit token for the control device name, e.g. 0xA1B2C3D4. Default: random.

.PARAMETER PoolTag
    Numeric 32-bit pool tag, e.g. 0x486E7355u. Default: random.

.PARAMETER RescanMs
    Background volume/snapshot rescan interval in ms (0 disables). Default: 100.

.PARAMETER Sign
    Test-sign usnshield.sys with -PfxPath / -PfxPassword.

.EXAMPLE
    .\build.ps1
#>
[CmdletBinding()]
param(
    [string]$OutDir = '',
    [string]$Zig = '',
    [string]$WdkInclude = '',
    [string]$SdkInclude = '',
    [string]$WdkLib = '',
    [string]$Python = 'python',
    [string]$DeviceToken = '',
    [string]$PoolTag = '',
    [int]$RescanMs = 100,
    [switch]$Sign,
    [string]$SignTool = (Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe'),
    [string]$PfxPath = '',
    [string]$PfxPassword = ''
)

$ErrorActionPreference = 'Stop'
if (-not $OutDir) { $OutDir = Join-Path $PSScriptRoot 'build' }

function Resolve-Executable([string]$Name) {
    if (Test-Path -LiteralPath $Name) {
        return (Resolve-Path -LiteralPath $Name).Path
    }
    $cmd = Get-Command $Name -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    throw "Executable not found: $Name"
}

function New-RandomU32Hex {
    $bytes = New-Object byte[] 4
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($bytes)
    $rng.Dispose()
    return ('0x{0:X8}' -f [BitConverter]::ToUInt32($bytes, 0))
}

if (-not $Zig) {
    $cmd = Get-Command 'zig' -ErrorAction SilentlyContinue
    if ($cmd) { $Zig = $cmd.Source }
    elseif ($env:USN_ZIG -and (Test-Path -LiteralPath $env:USN_ZIG)) { $Zig = $env:USN_ZIG }
    else { throw 'zig.exe not found; pass -Zig or set USN_ZIG' }
}
$Zig = Resolve-Executable $Zig
$Python = Resolve-Executable $Python

if (-not $WdkInclude) {
    $std = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\Include\10.0.26100.0'
    if (Test-Path -LiteralPath $std) { $WdkInclude = $std }
    elseif ($env:USN_WDK_INCLUDE -and (Test-Path -LiteralPath $env:USN_WDK_INCLUDE)) { $WdkInclude = $env:USN_WDK_INCLUDE }
    else { throw 'WDK include root not found; pass -WdkInclude or set USN_WDK_INCLUDE' }
}
if (-not $SdkInclude) {
    if (Test-Path -LiteralPath (Join-Path $WdkInclude 'ucrt')) {
        $SdkInclude = $WdkInclude
    } elseif ($env:USN_SDK_INCLUDE -and (Test-Path -LiteralPath $env:USN_SDK_INCLUDE)) {
        $SdkInclude = $env:USN_SDK_INCLUDE
    } else {
        throw 'SDK/UCRT include root not found; pass -SdkInclude or set USN_SDK_INCLUDE'
    }
}
if (-not $WdkLib) {
    $stdLib = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\Lib\10.0.26100.0\km\x64'
    if (Test-Path -LiteralPath $stdLib) { $WdkLib = $stdLib }
    elseif ($env:USN_WDK_LIB -and (Test-Path -LiteralPath $env:USN_WDK_LIB)) { $WdkLib = $env:USN_WDK_LIB }
    else { throw 'WDK km\x64 library directory not found; pass -WdkLib or set USN_WDK_LIB' }
}
$WdkInclude = (Resolve-Path -LiteralPath $WdkInclude).Path
$SdkInclude = (Resolve-Path -LiteralPath $SdkInclude).Path
$WdkLib = (Resolve-Path -LiteralPath $WdkLib).Path

foreach ($dir in (Join-Path $WdkInclude 'km'), (Join-Path $WdkInclude 'shared'),
                  (Join-Path $SdkInclude 'shared'), (Join-Path $SdkInclude 'ucrt')) {
    if (-not (Test-Path -LiteralPath $dir)) { throw "Required include directory not found: $dir" }
}
$libs = @(
    (Join-Path $WdkLib 'ntoskrnl.lib'),
    (Join-Path $WdkLib 'hal.lib'),
    (Join-Path $WdkLib 'BufferOverflowK.lib')
)
foreach ($lib in $libs) {
    if (-not (Test-Path -LiteralPath $lib)) { throw "Required WDK import library not found: $lib" }
}
& $Python -c 'import pefile' 2>$null
if ($LASTEXITCODE -ne 0) { throw "Python at $Python cannot import pefile. Install it with: $Python -m pip install pefile" }

if (-not $DeviceToken) { $DeviceToken = New-RandomU32Hex }
if ($DeviceToken -notmatch '^0x[0-9A-Fa-f]{1,8}$') { throw '-DeviceToken must look like 0xA1B2C3D4' }
if (-not $PoolTag) { $PoolTag = (New-RandomU32Hex) + 'u' }
if ($PoolTag -match '^0x[0-9A-Fa-f]{1,8}$') { $PoolTag += 'u' }
if ($PoolTag -notmatch '^0x[0-9A-Fa-f]{1,8}[uU]$') { throw '-PoolTag must look like 0x486E7355u' }
if ($RescanMs -lt 0) { throw '-RescanMs must be >= 0' }

$source = Join-Path $PSScriptRoot 'src'
$toolDir = Join-Path $PSScriptRoot 'tools'
$driverSource = Join-Path $source 'usnshield.c'
$ctlSource = Join-Path $source 'usnshield_ctl.c'
$probeSource = Join-Path $source 'usnshield_probe.c'
$testSource = Join-Path $source 'test_core.c'
$cycleSource = Join-Path $source 'usn_cycle.c'
$fixScript = Join-Path $toolDir 'fix_dllchars.py'
$stripScript = Join-Path $toolDir 'strip_debug.py'
foreach ($f in $driverSource, $ctlSource, $probeSource, $testSource, $cycleSource, $fixScript, $stripScript) {
    if (-not (Test-Path -LiteralPath $f)) { throw "Missing source file: $f" }
}

if ($Sign) {
    if (-not $PfxPath -or -not (Test-Path -LiteralPath $PfxPath)) { throw '-Sign requires -PfxPath pointing to an existing PFX file' }
    if (-not (Test-Path -LiteralPath $SignTool)) { throw "signtool.exe not found: $SignTool" }
    $PfxPath = (Resolve-Path -LiteralPath $PfxPath).Path
    $SignTool = (Resolve-Path -LiteralPath $SignTool).Path
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$OutDir = (Resolve-Path -LiteralPath $OutDir).Path

$common = @(
    '-target', 'x86_64-windows-msvc', '-nostdlib', '-c', '-std=c17', '-O2',
    '-fno-sanitize=all', '-fno-stack-protector', '-mno-red-zone',
    '-Wall', '-Wextra', '-Wno-unused-parameter',
    '-D_AMD64_=1', '-DM_AMD64=100', '-DM_X64=100', '-DAMD64', '-D_WIN64',
    '-DNTDDI_VERSION=0x0A000008', '-D_WIN32_WINNT=0x0A00',
    ('-DUSN_DEVICE_TOKEN=' + $DeviceToken),
    ('-DUSN_POOL_TAG=' + $PoolTag),
    ('-DUSN_AUTO_RESCAN_MS=' + $RescanMs),
    '-fms-extensions', '-fms-compatibility',
    '-isystem', (Join-Path $WdkInclude 'km'),
    '-isystem', (Join-Path $WdkInclude 'km\crt'),
    '-isystem', (Join-Path $WdkInclude 'shared'),
    '-isystem', (Join-Path $SdkInclude 'shared'),
    '-isystem', (Join-Path $SdkInclude 'ucrt')
)
$linkCommon = @(
    '-target', 'x86_64-windows-msvc', '-nostdlib', '-nostartfiles', '-g0',
    '-Wl,/subsystem:native', '-Wl,--entry=DriverEntry'
)

function Invoke-Zig([string[]]$Arguments, [string]$What) {
    & $Zig @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$What failed (zig exit code $LASTEXITCODE)" }
}

$driverObj = Join-Path $OutDir 'usnshield.obj'
$driverSys = Join-Path $OutDir 'usnshield.sys'
$ctlExe = Join-Path $OutDir 'usnshield_ctl.exe'
$probeExe = Join-Path $OutDir 'usnshield_probe.exe'
$testExe = Join-Path $OutDir 'test_core.exe'
$cycleExe = Join-Path $OutDir 'usn_cycle.exe'

Write-Host 'compile  usnshield.sys'
Invoke-Zig (@('cc') + $common + @('-o', $driverObj, $driverSource)) 'compile usnshield.sys'
Write-Host 'link     usnshield.sys'
Invoke-Zig (@('cc') + $linkCommon + @('-o', $driverSys, $driverObj) + $libs) 'link usnshield.sys'

& $Python $fixScript $driverSys
if ($LASTEXITCODE -ne 0) { throw 'fix_dllchars.py failed' }
& $Python $stripScript $driverSys
if ($LASTEXITCODE -ne 0) { throw 'strip_debug.py failed' }
if ($Sign) {
    & $SignTool sign /fd sha256 /f $PfxPath /p $PfxPassword $driverSys | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'signtool failed for usnshield.sys' }
    Write-Host 'signed   usnshield.sys'
}

$userCommon = @('-target', 'x86_64-windows-gnu', '-O2', '-Wall', '-Wextra', '-Wno-unused-parameter',
                '-Wno-unknown-pragmas', ('-DUSN_DEVICE_TOKEN=' + $DeviceToken))
Write-Host 'compile  usnshield_ctl.exe'
Invoke-Zig (@('cc') + $userCommon + @('-municode', '-o', $ctlExe, $ctlSource)) 'compile controller'
Write-Host 'compile  usnshield_probe.exe'
Invoke-Zig (@('cc') + $userCommon + @('-municode', '-o', $probeExe, $probeSource)) 'compile probe'
Write-Host 'compile  test_core.exe'
Invoke-Zig (@('cc') + $userCommon + @('-o', $testExe, $testSource)) 'compile test_core'
Write-Host 'compile  usn_cycle.exe'
Invoke-Zig (@('cc') + $userCommon + @('-municode', '-o', $cycleExe, $cycleSource)) 'compile usn_cycle'

foreach ($exe in $ctlExe, $probeExe, $testExe, $cycleExe) {
    & $Python $stripScript $exe
    if ($LASTEXITCODE -ne 0) { throw "strip_debug.py failed for $exe" }
}

Write-Host ''
Write-Host 'run      test_core.exe'
& $testExe
if ($LASTEXITCODE -ne 0) { throw 'host tests failed' }

Remove-Item -Force -ErrorAction SilentlyContinue -LiteralPath $driverObj, (Join-Path $OutDir 'usnshield.pdb')
Get-ChildItem -LiteralPath $OutDir -Filter '*.pdb' -File | Remove-Item -Force -ErrorAction SilentlyContinue

Write-Host ''
Write-Host ('control device : \Device\UsnSh' + $DeviceToken)
Write-Host ('pool tag       : ' + $PoolTag)
Write-Host ('auto rescan    : ' + $RescanMs + ' ms')
Write-Host ''
Get-ChildItem -LiteralPath $OutDir -File |
    Where-Object { $_.Extension -in '.sys', '.exe' } |
    Sort-Object Name |
    Select-Object Name, Length, @{ Name = 'SHA256'; Expression = { (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLower() } } |
    Format-Table -AutoSize
