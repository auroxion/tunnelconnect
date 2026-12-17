# Build the Windows portable folder for TunnelConnect.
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
#   - About 1 GB of free disk space.
#
# What you get, in the folder you ran it from:
#   dist\TunnelConnect\                        the portable folder
#   TunnelConnect-<version>-windows-x64.zip    the same folder, zipped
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

Write-Host "`n[1/4] Installing the locked dependencies..."
uv sync --frozen --group build --no-editable --python $pythonVersion --reinstall-package tunnelconnect
if ($LASTEXITCODE -ne 0) { Fail "could not install the Python dependencies." "Check the network, then run: uv sync --frozen --group build --no-editable --python $pythonVersion" }

Write-Host "`n[2/4] Downloading and verifying the core binaries (xray, sing-box)..."
.\.venv\Scripts\python.exe scripts\fetch-cores.py --platform windows-x64
if ($LASTEXITCODE -ne 0) { Fail "the core binaries could not be fetched or did not match their hashes." "Check the network; the pins and hashes are in packaging\cores.json" }

Write-Host "`n[3/4] Building the portable folder..."
.\.venv\Scripts\python.exe -m PyInstaller --noconfirm --distpath dist --workpath build packaging\pyinstaller\tunnelconnect.spec
if ($LASTEXITCODE -ne 0) { Fail "PyInstaller failed." "The error above names the missing module or file" }

Write-Host "`n[4/4] Checking the build carries its cores, icons and Qt..."
.\dist\TunnelConnect\TunnelConnect.exe --selftest
if ($LASTEXITCODE -ne 0) { Fail "the build is missing something it must carry (see the lines above)." "Delete dist and build, then run this script again" }

$version = (Select-String -Path pyproject.toml -Pattern '^version = "(.+)"$').Matches[0].Groups[1].Value
$name = "TunnelConnect-$version-windows-x64.zip"
if (Test-Path $name) { Remove-Item $name -Force -ErrorAction SilentlyContinue }

# Ensure no running instance holds files open, then retry the zip (file locks can be transient)
Get-Process -Name "TunnelConnect" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 2

$attempt = 0
$maxAttempts = 5
while ($attempt -lt $maxAttempts) {
    $attempt++
    try {
        Compress-Archive -Path dist\TunnelConnect -DestinationPath $name
        break
    } catch {
        if ($attempt -eq $maxAttempts) { Fail "could not zip the portable folder after $maxAttempts attempts." "Close any running TunnelConnect processes and try again" }
        Write-Host "Zip attempt $attempt failed, retrying in 2s..." -ForegroundColor Yellow
        Start-Sleep -Seconds 2
    }
}

Write-Host ""
Write-Host "Done." -ForegroundColor Green
Write-Host "  Folder: $root\dist\TunnelConnect"
Write-Host "  Zip:    $root\$name"
Write-Host "Run TunnelConnect.exe inside the folder. Windows will ask for administrator"
Write-Host "rights once, at start: that is the elevated helper, and the window itself"
Write-Host "stays unelevated so a config file can be dragged onto it."

Write-Host "`n[5/5] Building the Windows installer..."
$iscc = Get-Command iscc -ErrorAction SilentlyContinue
if (-not $iscc) {
    Write-Host "WARNING: Inno Setup (iscc) not found; skipping installer." -ForegroundColor Yellow
    Write-Host "Install it with: choco install innosetup"
} else {
    $installerName = "TunnelConnect-$version-windows-x64-setup.exe"
    if (Test-Path $installerName) { Remove-Item $installerName }
    & iscc /DMyAppVersion=$version packaging\windows\installer.iss
    if ($LASTEXITCODE -ne 0) { Fail "Inno Setup failed to build the installer." "Check the output above" }
    Write-Host ""
    Write-Host "  Installer: $root\$installerName" -ForegroundColor Green
}
