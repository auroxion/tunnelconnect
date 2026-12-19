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
Write-Host "Building TunnelConnect from $root"

if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
    Fail "uv is not installed or not on PATH." "Install it with: winget install --id=astral-sh.uv -e, then open a new terminal"
}

$pythonVersion = if ($env:PYTHON_VERSION) { $env:PYTHON_VERSION } else { "3.10" }
Write-Host "Python: $pythonVersion (the version the lockfile is resolved for)"

Write-Host "`n[1/5] Installing the locked dependencies..."
uv sync --frozen --group build --no-editable --python $pythonVersion --reinstall-package tunnelconnect
if ($LASTEXITCODE -ne 0) { Fail "could not install the Python dependencies." "Check the network, then run: uv sync --frozen --group build --no-editable --python $pythonVersion" }

Write-Host "`n[2/5] Downloading and verifying the core binaries (xray, sing-box)..."
.\.venv\Scripts\python.exe scripts\fetch-cores.py --platform windows-x64
if ($LASTEXITCODE -ne 0) { Fail "the core binaries could not be fetched or did not match their hashes." "Check the network; the pins and hashes are in packaging\cores.json" }

Write-Host "`n[3/5] Building the app folder..."
.\.venv\Scripts\python.exe -m PyInstaller --noconfirm --distpath dist --workpath build packaging\pyinstaller\tunnelconnect.spec
if ($LASTEXITCODE -ne 0) { Fail "PyInstaller failed." "The error above names the missing module or file" }

Write-Host "`n[4/5] Checking the build carries its cores, icons and Qt, and that the window builds..."
.\dist\TunnelConnect\TunnelConnect.exe --selftest
if ($LASTEXITCODE -ne 0) { Fail "the build is missing something it must carry (see the lines above)." "Delete dist and build, then run this script again" }
# Both guards run before anything is packaged: --selftest inspects the bundle and
# never builds the window, while --smoke builds everything a launch builds and
# exits. A build that fails either must not reach the installer.
.\dist\TunnelConnect\TunnelConnect.exe --smoke
if ($LASTEXITCODE -ne 0) { Fail "the built app could not build its window (see the lines above)." "Delete dist and build, then run this script again" }

# The codec's command line travels with the same executable, so a terminal can
# ask a release what a config holds. Start-Process is used because PowerShell
# does not wait for a windowless executable on its own, and the wait is bounded
# so a router that fell through to the window could never hang the build.
$codecCheck = Start-Process -FilePath ".\dist\TunnelConnect\TunnelConnect.exe" -ArgumentList "formats" -NoNewWindow -PassThru
if (-not $codecCheck.WaitForExit(120000)) {
    $codecCheck.Kill()
    Fail "the built app did not return from its codec command line, so it probably opened a window for it." "Run: .\dist\TunnelConnect\TunnelConnect.exe formats"
}
if ($codecCheck.ExitCode -ne 0) { Fail "the built app's codec command line failed with exit $($codecCheck.ExitCode)." "Run: .\dist\TunnelConnect\TunnelConnect.exe formats" }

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
