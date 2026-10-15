"""Call the official public idmap helper against the synthetic proxy fixture."""

import ctypes
import json
import os
from pathlib import Path


def main():
    if (os.environ.get("ADBIND_LQ00_CONTAINER") != "synthetic-reference"
            or not Path("/.dockerenv").is_file()
            or not Path("/lq00/reference.py").is_file()):
        raise SystemExit("refusing idmap probe outside the disposable reference container")
    candidates = ["/usr/lib64/libsss_nss_idmap.so.0",
                  "/usr/lib/x86_64-linux-gnu/libsss_nss_idmap.so.0"]
    paths = [path for path in candidates if Path(path).is_file()]
    if len(paths) != 1:
        raise RuntimeError(f"require one official idmap helper library: {paths}")
    library = ctypes.CDLL(paths[0])
    function = library.sss_nss_getsidbyname
    function.argtypes = [ctypes.c_char_p, ctypes.POINTER(ctypes.c_void_p),
                         ctypes.POINTER(ctypes.c_int)]
    function.restype = ctypes.c_int
    sid = ctypes.c_void_p()
    kind = ctypes.c_int()
    code = function(b"lqfixture", ctypes.byref(sid), ctypes.byref(kind))
    if code == 0:
        libc = ctypes.CDLL(None)
        libc.free.argtypes = [ctypes.c_void_p]
        libc.free(sid)
        raise RuntimeError("proxy/files unexpectedly claims a SID mapping")
    print(json.dumps({"errno": code}))


if __name__ == "__main__":
    main()
