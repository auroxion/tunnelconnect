# Build the Windows app and its installer for TunnelConnect.
#
# For anyone who has never seen this repository:
#
#   powershell -ExecutionPolicy Bypass -File scripts\build-windows.ps1
#
# What you need first:
#   - Windows 10 or 11, 64-bit.
#   - Python 3.10 or newer installed. `uv` can install it for you (step 1).
#   - uv, the Python package manager: https://docs.astral.sh/uv/getting-started/installation/
#     (winget install --id=astral-sh.uv -e)
#   - An internet connection the first time: the build downloads the Python
#     packages and the two core binaries, and checks their hashes.
#   - Inno Setup, which compiles the installer: https://jrsoftware.org/isdl.php
#     (winget install --id=JRSoftware.InnoSetup -e, or choco install innosetup)
#   - About 1 GB of free disk space.
#
# What you get, in the folder you ran it from:
#   dist\TunnelConnect\                             the built app and its cores
#   TunnelConnect-<version>-windows-x64-setup.exe   the installer, built from it
#
# The installer is the deliverable; the folder is what it is built from, and what
# the selftest and the smoke run check before anything is packaged. There is no
# zip of the folder any more.
#
# Nothing is installed system-wide and no administrator rights are needed to
# build. The built app asks for them at start, because full-device routing needs
# the elevated helper.

$ErrorActionPreference = "Stop"

function Fail($message, $fix) {
    Write-Host ""
    Write-Host "BUILD FAILED: $message" -ForegroundColor Red
    if ($fix) { Write-Host "Fix: $fix" -ForegroundColor Yellow }
    exit 1
}

$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

function Invoke-App([string]$appArguments, [int]$timeoutMs = 180000) {
    # PowerShell does not wait for a windowless executable started the ordinary
    # way, so a check written as `TunnelConnect.exe --selftest` followed by
    # $LASTEXITCODE reads whatever the previous command left behind, and the
    # next line runs while the app is still starting. ProcessStartInfo gives a
    # real handle: the call blocks until the app exits, the exit code is real,
    # and a hang is killed instead of hanging the build.
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = Join-Path $root "dist\TunnelConnect\TunnelConnect.exe"
    $info.Arguments = $appArguments
    $info.UseShellExecute = $false
    $info.WorkingDirectory = $root
    $process = [System.Diagnostics.Process]::Start($info)
    if (-not $process.WaitForExit($timeoutMs)) {
        $process.Kill()
        return -1
    }
    return $process.ExitCode
}
Write-Host "Building TunnelConnect from $root"

if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
    Fail "uv is not installed or not on PATH." "Install it with: winget install --id=astral-sh.uv -e, then open a new terminal"
}

$pythonVersion = if ($env:PYTHON_VERSION) { $env:PYTHON_VERSION } else { "3.10" }
Write-Host "Python: $pythonVersion (the version the lockfile is resolved for)"

Write-Host "`n[1/5] Installing the locked dependencies..."
uv sync --frozen --group build --extra ehi --no-editable --python $pythonVersion --reinstall-package tunnelconnect
if ($LASTEXITCODE -ne 0) { Fail "could not install the Python dependencies." "Check the network, then run: uv sync --frozen --group build --no-editable --python $pythonVersion" }

Write-Host "`n[2/5] Downloading and verifying the core binaries (xray, sing-box)..."
.\.venv\Scripts\python.exe scripts\fetch-cores.py --platform windows-x64
if ($LASTEXITCODE -ne 0) { Fail "the core binaries could not be fetched or did not match their hashes." "Check the network; the pins and hashes are in packaging\cores.json" }

Write-Host "`n[3/5] Building the app folder..."
.\.venv\Scripts\python.exe -m PyInstaller --noconfirm --distpath dist --workpath build packaging\pyinstaller\tunnelconnect.spec
if ($LASTEXITCODE -ne 0) { Fail "PyInstaller failed." "The error above names the missing module or file" }

Write-Host "`n[4/5] Checking the build carries its cores, icons and Qt, and that the window builds..."
# All three guards run before anything is packaged, and all three are waited for:
# --selftest inspects the bundle and never builds the window, --smoke builds
# everything a launch builds and exits, and formats proves the codec's command
# line came along. A build that fails any of them must not reach the installer.
$selftestExit = Invoke-App "--selftest"
if ($selftestExit -ne 0) { Fail "the build is missing something it must carry (exit $selftestExit; see the lines above)." "Delete dist and build, then run this script again" }

$smokeExit = Invoke-App "--smoke"
if ($smokeExit -ne 0) { Fail "the built app could not build its window (exit $smokeExit; see the lines above)." "Delete dist and build, then run this script again" }

$formatsExit = Invoke-App "formats"
if ($formatsExit -ne 0) { Fail "the built app did not answer its codec command line (exit $formatsExit), so a terminal cannot use it." "Run: .\dist\TunnelConnect\TunnelConnect.exe formats" }

# The session directory the elevated helper reads is made private with a DACL
# through ctypes. A green compile says nothing about that, so the build creates
# one, sets it, reads it back from the filesystem and checks the ACEs, the owner
# and that inheritance is off. It also proves a junction is refused.
$aclExit = Invoke-App "--session-acl-selftest"
if ($aclExit -ne 0) { Fail "the session directory could not be made private (exit $aclExit; the checks above name which one failed)." "The Windows ACL calls are in src\tunnelconnect\winsession.py" }

# The version lives in one place: the package itself.
$version = (Select-String -Path src\tunnelconnect\__init__.py -Pattern '^__version__ = "(.+)"').Matches[0].Groups[1].Value

Write-Host "`n[5/5] Building the Windows installer..."
# The installer is the deliverable, so a missing compiler fails the build now
# instead of leaving a warning and no artefact.
$iscc = Get-Command iscc -ErrorAction SilentlyContinue
if (-not $iscc) {
    Fail "Inno Setup (iscc) is not installed or not on PATH, and it is what builds the Windows installer." "Install it with: winget install --id=JRSoftware.InnoSetup -e (or choco install innosetup), then open a new terminal"
}
$installerName = "TunnelConnect-$version-windows-x64-setup.exe"
if (Test-Path $installerName) { Remove-Item $installerName }
& iscc /DMyAppVersion=$version packaging\windows\installer.iss
if ($LASTEXITCODE -ne 0) { Fail "Inno Setup failed to build the installer." "Check the output above" }

Write-Host ""
Write-Host "Done." -ForegroundColor Green
Write-Host "  Folder:    $root\dist\TunnelConnect"
Write-Host "  Installer: $root\$installerName"
Write-Host "Run TunnelConnect.exe inside the folder, or install with the setup above."
Write-Host "Windows will ask for administrator rights once, at start: that is the"
Write-Host "elevated helper, and the window itself stays unelevated so a config file"
Write-Host "can be dragged onto it."
