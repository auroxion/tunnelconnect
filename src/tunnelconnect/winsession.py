"""A session directory on Windows that only its own user can write.

The window hands the elevated helper a directory to work in, and the helper
reads the job in it as administrator. On Windows the ownership check the POSIX
path uses does not exist, and an inherited permission is what actually decides
who can write: a directory another user owns, with an inheritable entry on it,
stays writable by them no matter who owns the child. So this does not check
permissions, it sets them: the directory gets an explicit protected DACL that
inherits nothing, naming the invoking user, SYSTEM and Administrators, and the
owner is set to that user.

It is the helper that does this, before it reads anything, because only the
elevated side can take ownership of a directory someone else created. The
parent is secured as well as the session directory: a parent another user owns
could otherwise have its child deleted and replaced.

Everything here is Windows-only. ``ensure_private_directory`` raises
:class:`SessionDirectoryError` on any other platform, so a wrong call is loud
rather than silently doing nothing.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

#: What a directory this module made must look like, read back afterwards.
USER_ACCESS = 0x1301BF        # Modify: read, write, execute, delete
FULL_ACCESS = 0x1F01FF        # Full control
SYSTEM_SID = "S-1-5-18"
ADMINISTRATORS_SID = "S-1-5-32-544"
USERS_SID = "S-1-5-32-545"
#: Traverse a directory and read its attributes, nothing else. The root of the
#: tree carries this for Users so another account on the machine can walk to its
#: own session directory. It grants no write and no listing.
TRAVERSE_ACCESS = 0x000000A0
#: The one directory under ProgramData that every session hangs from.
APP_DIRECTORY_NAME = "TunnelConnect"

# Windows API constants, spelled out so the selftest can assert them without a
# Windows interpreter.
FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
SE_FILE_OBJECT = 1
OWNER_SECURITY_INFORMATION = 0x00000001
DACL_SECURITY_INFORMATION = 0x00000004
PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000
SE_DACL_PROTECTED = 0x1000
ACL_REVISION = 2
OBJECT_INHERIT_ACE = 0x1
CONTAINER_INHERIT_ACE = 0x2
ACCESS_ALLOWED_ACE_TYPE = 0x0
AclSizeInformation = 2
TOKEN_QUERY = 0x0008
TOKEN_ADJUST_PRIVILEGES = 0x0020
SE_PRIVILEGE_ENABLED = 0x00000002
ERROR_ACCESS_DENIED = 5
ERROR_NOT_ALL_ASSIGNED = 1300
ERROR_ALREADY_EXISTS = 183


class SessionDirectoryError(RuntimeError):
    """The directory could not be made private, or did not come out private."""


def on_windows() -> bool:
    """Whether the Windows calls apply here. A function so a test can say so."""
    return sys.platform == "win32"


def app_directory() -> Path:
    r"""``%ProgramData%\TunnelConnect``: the directory every session hangs from.

    It is made by the elevated helper with its own DACL, because only that side
    can take ownership of one that already exists.
    """
    base = os.environ.get("PROGRAMDATA") or r"C:\ProgramData"
    return Path(base) / APP_DIRECTORY_NAME


def levels(path: Path, root: Path | None = None) -> list[Path]:
    """Every directory from ``root`` down to ``path``, outermost first.

    The helper is handed the leaf, and on a machine that never ran an earlier
    build neither directory above it exists, so the whole chain has to be made
    and secured from the top down. ProgramData itself is never touched: it is
    the one level this does not own.
    """
    root = Path(root) if root is not None else app_directory()
    try:
        parts = path.relative_to(root).parts
    except ValueError:
        # Not under the app directory: the path and the one above it, which is
        # all there is to secure.
        return [path.parent, path]
    chain = [root]
    for part in parts:
        chain.append(chain[-1] / part)
    return chain


def _require_windows() -> None:
    if not on_windows():
        raise SessionDirectoryError("the Windows session directory is Windows only")


# -- the calls ---------------------------------------------------------------


def _api():
    """The kernel32/advapi32 entry points, with their types declared."""
    import ctypes
    from ctypes import wintypes

    class ACL(ctypes.Structure):
        _fields_ = [
            ("AclRevision", ctypes.c_ubyte),
            ("Sbz1", ctypes.c_ubyte),
            ("AclSize", wintypes.WORD),
            ("AceCount", wintypes.WORD),
            ("Sbz2", wintypes.WORD),
        ]

    class ACE_HEADER(ctypes.Structure):
        _fields_ = [("AceType", ctypes.c_ubyte), ("AceFlags", ctypes.c_ubyte), ("AceSize", wintypes.WORD)]

    class ACCESS_ALLOWED_ACE(ctypes.Structure):
        _fields_ = [
            ("Header", ACE_HEADER),
            ("Mask", wintypes.DWORD),
            ("SidStart", wintypes.DWORD),
        ]

    class ACL_SIZE_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("AceCount", wintypes.DWORD),
            ("AclBytesInUse", wintypes.DWORD),
            ("AclBytesFree", wintypes.DWORD),
        ]

    class LUID(ctypes.Structure):
        _fields_ = [("LowPart", wintypes.DWORD), ("HighPart", wintypes.LONG)]

    class LUID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("Luid", LUID), ("Attributes", wintypes.DWORD)]

    class TOKEN_PRIVILEGES(ctypes.Structure):
        _fields_ = [("PrivilegeCount", wintypes.DWORD), ("Privileges", LUID_AND_ATTRIBUTES * 1)]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

    advapi32.ConvertStringSidToSidW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)]
    advapi32.ConvertStringSidToSidW.restype = wintypes.BOOL
    advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
    advapi32.GetLengthSid.argtypes = [ctypes.c_void_p]
    advapi32.GetLengthSid.restype = wintypes.DWORD
    advapi32.InitializeAcl.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD]
    advapi32.InitializeAcl.restype = wintypes.BOOL
    advapi32.AddAccessAllowedAceEx.argtypes = [
        ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p
    ]
    advapi32.AddAccessAllowedAceEx.restype = wintypes.BOOL
    advapi32.GetNamedSecurityInfoW.argtypes = [
        wintypes.LPWSTR, ctypes.c_int, wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.GetNamedSecurityInfoW.restype = wintypes.DWORD
    advapi32.SetNamedSecurityInfoW.argtypes = [
        wintypes.LPWSTR, ctypes.c_int, wintypes.DWORD,
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
    ]
    advapi32.SetNamedSecurityInfoW.restype = wintypes.DWORD
    advapi32.GetSecurityDescriptorControl.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(wintypes.WORD), ctypes.POINTER(wintypes.DWORD)
    ]
    advapi32.GetSecurityDescriptorControl.restype = wintypes.BOOL
    advapi32.GetAclInformation.argtypes = [ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.c_int]
    advapi32.GetAclInformation.restype = wintypes.BOOL
    advapi32.GetAce.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p)]
    advapi32.GetAce.restype = wintypes.BOOL
    advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)
    ]
    advapi32.GetTokenInformation.restype = wintypes.BOOL
    advapi32.LookupPrivilegeValueW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.POINTER(LUID)]
    advapi32.LookupPrivilegeValueW.restype = wintypes.BOOL
    advapi32.AdjustTokenPrivileges.argtypes = [
        wintypes.HANDLE, wintypes.BOOL, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p
    ]
    advapi32.AdjustTokenPrivileges.restype = wintypes.BOOL
    kernel32.GetFileAttributesW.argtypes = [wintypes.LPCWSTR]
    kernel32.GetFileAttributesW.restype = wintypes.DWORD
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
    kernel32.LocalFree.restype = wintypes.HLOCAL

    return {
        "ctypes": ctypes, "wintypes": wintypes, "kernel32": kernel32, "advapi32": advapi32,
        "ACL": ACL, "ACCESS_ALLOWED_ACE": ACCESS_ALLOWED_ACE,
        "ACL_SIZE_INFORMATION": ACL_SIZE_INFORMATION,
        "LUID": LUID, "LUID_AND_ATTRIBUTES": LUID_AND_ATTRIBUTES,
        "TOKEN_PRIVILEGES": TOKEN_PRIVILEGES,
    }


def _sid(api, text: str):
    sid = api["ctypes"].c_void_p()
    if not api["advapi32"].ConvertStringSidToSidW(text, api["ctypes"].byref(sid)):
        raise SessionDirectoryError(f"cannot read the SID {text!r}")
    return sid


def _sid_text(api, sid) -> str:
    out = api["wintypes"].LPWSTR()
    if not api["advapi32"].ConvertSidToStringSidW(sid, api["ctypes"].byref(out)):
        raise SessionDirectoryError("cannot read a SID as text")
    try:
        return str(out.value)
    finally:
        api["kernel32"].LocalFree(out)


def current_user_sid() -> str:
    """The SID of the user this process runs as, as text."""
    _require_windows()
    api = _api()
    ctypes = api["ctypes"]
    token = api["wintypes"].HANDLE()
    if not api["advapi32"].OpenProcessToken(
        api["kernel32"].GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(token)
    ):
        raise SessionDirectoryError("cannot open this process's token")
    try:
        size = api["wintypes"].DWORD(0)
        api["advapi32"].GetTokenInformation(token, 1, None, 0, ctypes.byref(size))  # TokenUser
        if not size.value:
            raise SessionDirectoryError("cannot size the token's user information")
        buffer = ctypes.create_string_buffer(size.value)
        if not api["advapi32"].GetTokenInformation(token, 1, buffer, size, ctypes.byref(size)):
            raise SessionDirectoryError("cannot read the token's user information")
        # TOKEN_USER is one SID_AND_ATTRIBUTES: a pointer then a DWORD.
        sid = ctypes.c_void_p.from_buffer(buffer).value
        return _sid_text(api, sid)
    finally:
        api["kernel32"].CloseHandle(token)


def _enable(privilege: str) -> bool:
    """Turn on one of this process's privileges. False when it does not have it."""
    api = _api()
    ctypes = api["ctypes"]
    token = api["wintypes"].HANDLE()
    if not api["advapi32"].OpenProcessToken(
        api["kernel32"].GetCurrentProcess(), TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, ctypes.byref(token)
    ):
        return False
    try:
        # An instance, not the field descriptor: LUID_AND_ATTRIBUTES.Luid is a
        # CField, and byref() on it raises TypeError, which is how this used to
        # die before enabling anything.
        luid = api["LUID"]()
        if not api["advapi32"].LookupPrivilegeValueW(None, privilege, ctypes.byref(luid)):
            return False
        privileges = api["TOKEN_PRIVILEGES"]()
        privileges.PrivilegeCount = 1
        privileges.Privileges[0].Luid = luid
        privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED
        api["ctypes"].set_last_error(0)
        if not api["advapi32"].AdjustTokenPrivileges(
            token, False, ctypes.byref(privileges), 0, None, None
        ):
            return False
        # It reports success even when the token was not granted the privilege.
        return ctypes.get_last_error() != ERROR_NOT_ALL_ASSIGNED
    finally:
        api["kernel32"].CloseHandle(token)


def _refuse_reparse(path: Path) -> None:
    """Refuse a directory that is really a link to somewhere else."""
    api = _api()
    attributes = api["kernel32"].GetFileAttributesW(str(path))
    if attributes == 0xFFFFFFFF:  # INVALID_FILE_ATTRIBUTES: it does not exist yet
        return
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT:
        raise SessionDirectoryError(f"{path} is a reparse point (a junction or a link), not a directory")


def _private_acl(api, owner_sid: str, *, shared: bool = False):
    """A protected ACL: the user may modify, SYSTEM and Administrators may do anything.

    ``shared`` adds traverse-only for Users. Only the root of the tree gets it,
    so a second account on the machine can walk through to its own session
    directory without being able to write there or list what is in it.
    """
    ctypes = api["ctypes"]
    size = 1024
    buffer = ctypes.create_string_buffer(size)
    acl = ctypes.cast(buffer, ctypes.c_void_p)
    if not api["advapi32"].InitializeAcl(acl, size, ACL_REVISION):
        raise SessionDirectoryError("cannot build an ACL")
    flags = OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE
    entries = [(owner_sid, USER_ACCESS), (SYSTEM_SID, FULL_ACCESS), (ADMINISTRATORS_SID, FULL_ACCESS)]
    if shared:
        entries.append((USERS_SID, TRAVERSE_ACCESS))
    for sid_text, mask in entries:
        sid = _sid(api, sid_text)
        try:
            if not api["advapi32"].AddAccessAllowedAceEx(acl, ACL_REVISION, flags, mask, sid):
                raise SessionDirectoryError(f"cannot add {sid_text} to the ACL")
        finally:
            api["kernel32"].LocalFree(sid)
    return acl, buffer


def _apply(path: Path, owner_sid: str, *, shared: bool = False) -> None:
    """Set the owner, then the protected DACL, taking ownership if it is not ours.

    The owner is set on its own, without the DACL flag: DACL_SECURITY_INFORMATION
    with no ACL in hand assigns a NULL DACL, which grants everyone full access.
    It would be replaced microseconds later, but a directory left that way when
    the next call fails is open for the rest of the session, so it is never set.
    """
    api = _api()
    ctypes = api["ctypes"]
    owner = _sid(api, owner_sid)
    try:
        code = api["advapi32"].SetNamedSecurityInfoW(
            str(path), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, owner, None, None, None,
        )
        if code == ERROR_ACCESS_DENIED:
            # Not ours yet. The elevated helper can take it.
            _enable("SeTakeOwnershipPrivilege")
            _enable("SeRestorePrivilege")
            code = api["advapi32"].SetNamedSecurityInfoW(
                str(path), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, owner, None, None, None
            )
        if code != 0:
            raise SessionDirectoryError(f"cannot set the owner of {path} (error {code})")
        acl, _buffer = _private_acl(api, owner_sid, shared=shared)
        code = api["advapi32"].SetNamedSecurityInfoW(
            str(path), SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            None, None, acl, None,
        )
        if code != 0:
            raise SessionDirectoryError(f"cannot set the ACL on {path} (error {code})")
    finally:
        api["kernel32"].LocalFree(owner)


def describe(path: Path) -> dict:
    """What the directory's security actually is: owner, inheritance, every ACE.

    This is the read-back the selftest asserts on, so it reports what the
    filesystem says rather than what was asked for.
    """
    _require_windows()
    api = _api()
    ctypes = api["ctypes"]
    owner = ctypes.c_void_p()
    dacl = ctypes.c_void_p()
    descriptor = ctypes.c_void_p()
    code = api["advapi32"].GetNamedSecurityInfoW(
        str(path), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        ctypes.byref(owner), None, ctypes.byref(dacl), None, ctypes.byref(descriptor),
    )
    if code != 0:
        raise SessionDirectoryError(f"cannot read the security of {path} (error {code})")
    try:
        control = api["wintypes"].WORD()
        revision = api["wintypes"].DWORD()
        api["advapi32"].GetSecurityDescriptorControl(descriptor, ctypes.byref(control), ctypes.byref(revision))
        entries: list[tuple[str, int]] = []
        if dacl.value:
            info = api["ACL_SIZE_INFORMATION"]()
            if api["advapi32"].GetAclInformation(
                dacl, ctypes.byref(info), ctypes.sizeof(info), AclSizeInformation
            ):
                for index in range(info.AceCount):
                    ace = ctypes.c_void_p()
                    if not api["advapi32"].GetAce(dacl, index, ctypes.byref(ace)):
                        continue
                    entry = ctypes.cast(ace, ctypes.POINTER(api["ACCESS_ALLOWED_ACE"])).contents
                    if entry.Header.AceType != ACCESS_ALLOWED_ACE_TYPE:
                        entries.append(("(not an allow entry)", int(entry.Mask)))
                        continue
                    sid = ctypes.c_void_p(ace.value + api["ACCESS_ALLOWED_ACE"].SidStart.offset)
                    entries.append((_sid_text(api, sid), int(entry.Mask)))
        return {
            "owner": _sid_text(api, owner),
            "inheritance_blocked": bool(control.value & SE_DACL_PROTECTED),
            "entries": entries,
        }
    finally:
        api["kernel32"].LocalFree(descriptor)


def expected_entries(owner_sid: str, *, shared: bool = False) -> list[tuple[str, int]]:
    """The ACE set a private session directory must have, in the order it is set."""
    entries = [(owner_sid, USER_ACCESS), (SYSTEM_SID, FULL_ACCESS), (ADMINISTRATORS_SID, FULL_ACCESS)]
    if shared:
        entries.append((USERS_SID, TRAVERSE_ACCESS))
    return entries


def ensure_private_directory(path: Path, *, owner_sid: str | None = None,
                             root: Path | None = None) -> str:
    """Make ``path`` and every directory above it private to ``owner_sid``, then prove it.

    Creates what is missing from ``root`` down - on a machine that never ran an
    earlier build that is the app directory, the per-user directory and the
    session directory - takes ownership of what is already there, replaces the
    permissions with a protected DACL, reads the result back and refuses
    anything that is not what was asked for. A reparse point is refused before
    it is touched, so a junction cannot redirect the write.

    The outermost directory is the shared one: it carries traverse-only for
    Users so a second account can reach its own session directory, and nothing
    more. Every directory below it is private to ``owner_sid`` alone.
    """
    _require_windows()
    owner = owner_sid or current_user_sid()
    chain = levels(path, root)
    for index, target in enumerate(chain):
        shared = index == 0
        _refuse_reparse(target)
        try:
            target.mkdir()
        except FileExistsError:
            pass
        except OSError as exc:
            raise SessionDirectoryError(f"cannot create {target}: {exc}") from exc
        _refuse_reparse(target)
        if not target.is_dir():
            raise SessionDirectoryError(f"{target} is not a directory")
        _apply(target, owner, shared=shared)
        problem = check(target, owner, shared=shared)
        if problem:
            raise SessionDirectoryError(problem)
    return f"{path} is private to {owner}"


def check(path: Path, owner_sid: str, *, shared: bool = False) -> str:
    """Why ``path`` is not private to ``owner_sid``, or "" when it is."""
    try:
        found = describe(path)
    except SessionDirectoryError as exc:
        return str(exc)
    if found["owner"] != owner_sid:
        return f"{path} is owned by {found['owner']}, not by {owner_sid}"
    if not found["inheritance_blocked"]:
        return f"{path} still inherits permissions from its parent"
    if sorted(found["entries"]) != sorted(expected_entries(owner_sid, shared=shared)):
        return f"{path} has {found['entries']}, expected {expected_entries(owner_sid, shared=shared)}"
    return ""


def remove_directory(path: Path) -> None:
    """Delete a session directory and its files. Never raises."""
    import shutil

    try:
        shutil.rmtree(path, ignore_errors=True)
    except OSError:
        pass


# -- the selftest the Windows build runs -------------------------------------


def selftest() -> int:
    """Create, secure, read back, and prove the refusal. Windows only.

    Runs in the build, on a real Windows machine, because that is the only place
    these calls exist. Prints one line per check as JSON and returns 0 only when
    every check passed.
    """
    import json
    import tempfile

    if not on_windows():
        print(json.dumps({"ok": False, "detail": "not Windows: the session directory calls do not exist here"}))
        return 2

    checks: list[dict] = []
    ok = True

    def record(name: str, passed: bool, detail: str = "") -> None:
        nonlocal ok
        ok = ok and passed
        checks.append({"check": name, "ok": passed, "detail": detail})

    root = Path(tempfile.mkdtemp(prefix="tunnelconnect-acl-"))
    try:
        owner = current_user_sid()
        # Shaped like production: an existing root, then the app directory, the
        # per-user directory and the session directory, none of which exist yet.
        # The old one-level shape is what let the fresh-install break through.
        app = root / APP_DIRECTORY_NAME
        target = app / owner / f"TunnelConnect-session-{os.getpid()}-0123456789abcdef"
        try:
            detail = ensure_private_directory(target, owner_sid=owner, root=app)
            record("created and secured on a machine with no earlier build", True, detail)
        except SessionDirectoryError as exc:
            record("created and secured on a machine with no earlier build", False, str(exc))
            raise SystemExit(_report(checks, ok))

        for name, path, shared in (("app", app, True), ("per-user", target.parent, False),
                                   ("session", target, False)):
            found = describe(path)
            record(f"{name} owner is the invoking user", found["owner"] == owner, found["owner"])
            record(f"{name} inherits nothing", found["inheritance_blocked"], str(found["inheritance_blocked"]))
            record(
                f"{name} ACEs are exactly the expected set",
                sorted(found["entries"]) == sorted(expected_entries(owner, shared=shared)),
                str(found["entries"]),
            )

        # The shared root grants Users nothing but traversal, and grants it at all
        # so a second account can walk through to its own session directory.
        app_entries = dict(describe(app)["entries"])
        record(
            "the shared root grants Users traverse only",
            app_entries.get(USERS_SID) == TRAVERSE_ACCESS,
            str(app_entries.get(USERS_SID)),
        )

        # The privilege path the take-ownership branch needs. byref() on a field
        # descriptor raised TypeError here instead of enabling anything.
        for privilege in ("SeChangeNotifyPrivilege", "SeTakeOwnershipPrivilege"):
            try:
                enabled = _enable(privilege)
            except Exception as exc:  # noqa: BLE001 - a selftest step, never a crash
                record(f"{privilege} can be enabled", False, f"{type(exc).__name__}: {exc}")
                continue
            record(f"{privilege} can be enabled", enabled, str(enabled))

        # A directory that already exists with inherited permissions is claimed,
        # not refused: that is the case on an existing install.
        claimed = app / owner / "TunnelConnect-session-claimed"
        claimed.mkdir()
        try:
            ensure_private_directory(claimed, owner_sid=owner, root=app)
            found = describe(claimed)
            record(
                "an existing directory is claimed and re-secured",
                found["owner"] == owner and found["inheritance_blocked"],
                str(found),
            )
        except SessionDirectoryError as exc:
            record("an existing directory is claimed and re-secured", False, str(exc))

        # A junction is refused rather than followed.
        real = root / "real"
        real.mkdir()
        link = app / owner / "TunnelConnect-session-link"
        made = _make_junction(link, real)
        if made:
            try:
                ensure_private_directory(link, owner_sid=owner, root=app)
                record("a junction is refused", False, "it was accepted")
            except SessionDirectoryError as exc:
                record("a junction is refused", True, str(exc))
        else:
            record("a junction is refused", False, "could not create a junction to test with")
    finally:
        remove_directory(root)
    return _report(checks, ok)


def _make_junction(link: Path, target: Path) -> bool:
    """Create a directory junction. Needs no privilege on Windows.

    Through ``winproc`` like every other child this app starts, so the console
    the command would otherwise open never appears.
    """
    from tunnelconnect import winproc

    try:
        result = winproc.run(
            ["cmd", "/c", "mklink", "/J", str(link), str(target)],
            capture_output=True, text=True, timeout=30, check=False,
        )
        return result.returncode == 0 and link.exists()
    except (OSError, Exception):  # noqa: BLE001 - a selftest step, never a crash
        return False


def _report(checks: list[dict], ok: bool) -> int:
    import json

    for check in checks:
        print(json.dumps(check))
    print(json.dumps({"ok": ok, "checks": len(checks)}))
    return 0 if ok else 1
