# Windows packaging

Full-device routing needs administrator rights. Only the **helper** is
elevated, once, when the app starts.

The window is deliberately left unelevated. Windows UIPI refuses a drag from an
unelevated process (Explorer) into an elevated window, and dropping a config on
the window is an acceptance step. So:

| executable | manifest | when UAC appears |
| ---------- | -------- | ---------------- |
| `TunnelConnect.exe` (the window) | none, i.e. `asInvoker` | never |
| `TunnelConnectHelper.exe` | `helper.manifest`, `requireAdministrator` | at app start, once per session |

## Build

    scripts\build-windows.ps1

That runs the release build: `uv sync --frozen --group build --no-editable`, the
verified cores from `packaging/cores.json`, then PyInstaller with
`packaging/pyinstaller/tunnelconnect.spec`, which builds both executables from
`packaging/entry/window.py` and `packaging/entry/helper.py` and applies
`helper.manifest` to the helper only. The two entry scripts exist because both
programs are normally started as modules, and a frozen build needs a file to
point at.

Ship both in the same directory: the window looks for
`TunnelConnectHelper.exe` next to itself. Running from source instead, the
window starts `python <path to privileged.py> --session-dir <dir>` through
`ShellExecuteW(..., "runas")`, so the prompt still comes at start.

## What the helper is given

Both elevation routes hand the child a fresh environment, so nothing is assumed
to survive:

- the helper file is passed by absolute path, and it puts its own package root
  on `sys.path`;
- the session directory is passed with `--session-dir`;
- the working directory is that same session directory;
- on Windows the session directory lives under `%ProgramData%\TunnelConnect`,
  because an elevated helper running as another administrator account cannot
  write the user's `%TEMP%`.

## Declining

If the prompt is declined, `ShellExecuteW` returns 5 (or 1223). The window still
opens: the status block reads **Limited**, says it cannot cover every
application until the app is restarted and the prompt accepted, and pressing the
disc refuses with `Failed · needs elevation`. Nothing is attempted, and connect
never prompts again on its own.

## Prerequisites

None on the target machine: the release carries `sing-box.exe`, `xray.exe` and
`wintun.dll` in `cores/`, which the app puts first on `PATH` at start. A build
from source still needs `sing-box.exe` on PATH with `wintun.dll` next to it, and
the connect failure line names whichever is missing.
