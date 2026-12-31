"""Who made this program? Checks the Authenticode signature with Windows itself.

This is the "research" step: a program with a valid signature from a real
publisher is treated as known software. Results are cached per file.
"""
import ctypes
import os
from ctypes import wintypes as wt

from .core import Trust, UNKNOWN, load_json, save_json


class _GUID(ctypes.Structure):
    _fields_ = [("d1", wt.DWORD), ("d2", wt.WORD), ("d3", wt.WORD), ("d4", ctypes.c_ubyte * 8)]


class _FileInfo(ctypes.Structure):
    _fields_ = [("cbStruct", wt.DWORD), ("pcwszFilePath", wt.LPCWSTR),
                ("hFile", wt.HANDLE), ("pgKnownSubject", ctypes.c_void_p)]


class _Data(ctypes.Structure):
    _fields_ = [("cbStruct", wt.DWORD), ("pPolicyCallbackData", ctypes.c_void_p),
                ("pSIPClientData", ctypes.c_void_p), ("dwUIChoice", wt.DWORD),
                ("fdwRevocationChecks", wt.DWORD), ("dwUnionChoice", wt.DWORD),
                ("pFile", ctypes.POINTER(_FileInfo)), ("dwStateAction", wt.DWORD),
                ("hWVTStateData", wt.HANDLE), ("pwszURLReference", wt.LPCWSTR),
                ("dwProvFlags", wt.DWORD), ("dwUIContext", wt.DWORD),
                ("pSignatureSettings", ctypes.c_void_p)]


_VERIFY_V2 = _GUID(0x00AAC56B, 0xCD44, 0x11D0,
                   (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE))
_wintrust = ctypes.WinDLL("wintrust")
_crypt32 = ctypes.WinDLL("crypt32")
_wintrust.WinVerifyTrust.argtypes = [wt.HANDLE, ctypes.POINTER(_GUID), ctypes.c_void_p]
_wintrust.WinVerifyTrust.restype = wt.LONG
_wintrust.WTHelperProvDataFromStateData.argtypes = [wt.HANDLE]
_wintrust.WTHelperProvDataFromStateData.restype = ctypes.c_void_p
_wintrust.WTHelperGetProvSignerFromChain.argtypes = [ctypes.c_void_p, wt.DWORD, wt.BOOL, wt.DWORD]
_wintrust.WTHelperGetProvSignerFromChain.restype = ctypes.c_void_p
_wintrust.WTHelperGetProvCertFromChain.argtypes = [ctypes.c_void_p, wt.DWORD]
_wintrust.WTHelperGetProvCertFromChain.restype = ctypes.c_void_p
_crypt32.CertGetNameStringW.argtypes = [ctypes.c_void_p, wt.DWORD, wt.DWORD, ctypes.c_void_p,
                                        wt.LPWSTR, wt.DWORD]

# shortcut: files here are trusted by location instead of by Windows catalog
# signature. Both folders need admin rights to write. Upgrade to the CryptCAT
# catalog API if a location check is ever not enough.
_SYSTEM_DIRS = [os.path.normcase(os.environ.get("SystemRoot", r"C:\Windows")) + os.sep,
                os.path.normcase(os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"),
                                              "WindowsApps")) + os.sep]


def verify(path):
    """(signed, publisher) for a file. No network access, no revocation lookup."""
    info = _FileInfo(ctypes.sizeof(_FileInfo), path, None, None)
    data = _Data(cbStruct=ctypes.sizeof(_Data), dwUIChoice=2, fdwRevocationChecks=0,
                 dwUnionChoice=1, pFile=ctypes.pointer(info), dwStateAction=1,
                 dwProvFlags=0x1000 | 0x10)  # cache-only URL retrieval, no revocation check
    no_window = wt.HANDLE(-1)
    ok = _wintrust.WinVerifyTrust(no_window, ctypes.byref(_VERIFY_V2), ctypes.byref(data)) == 0
    publisher = ""
    try:
        prov = _wintrust.WTHelperProvDataFromStateData(data.hWVTStateData) if ok else None
        signer = _wintrust.WTHelperGetProvSignerFromChain(prov, 0, False, 0) if prov else None
        cert = _wintrust.WTHelperGetProvCertFromChain(signer, 0) if signer else None
        if cert:
            ctx = ctypes.c_void_p.from_address(cert + 8).value  # CRYPT_PROVIDER_CERT.pCert on x64
            buf = ctypes.create_unicode_buffer(256)
            if ctx and _crypt32.CertGetNameStringW(ctx, 4, 0, None, buf, 256) > 1:
                publisher = buf.value
    finally:
        data.dwStateAction = 2  # release the verification state
        _wintrust.WinVerifyTrust(no_window, ctypes.byref(_VERIFY_V2), ctypes.byref(data))
    return ok, publisher


class TrustCache:
    """Remembers what was learned about each program, across restarts."""

    def __init__(self, path=None):
        self.path = path
        self._cache = {k: Trust(*v) for k, v in load_json(path, {}).items()} if path else {}
        self._dirty = False

    def save(self):
        if self.path and self._dirty:
            self._dirty = False
            try:
                save_json(self.path, self._cache)
            except OSError:
                pass

    def get(self, exe):
        if not exe:
            return UNKNOWN
        try:
            st = os.stat(exe)
        except OSError:
            return UNKNOWN
        key = f"{exe.lower()}|{st.st_mtime_ns}|{st.st_size}"  # a replaced file is checked again
        t = self._cache.get(key)
        if t is None:
            system = any(os.path.normcase(exe).startswith(d) for d in _SYSTEM_DIRS)
            try:
                signed, publisher = verify(exe)
            except OSError:
                signed, publisher = False, ""
            if system and not publisher:
                publisher = "Windows"
            t = self._cache[key] = Trust(signed, publisher, system)
            self._dirty = True
        return t
