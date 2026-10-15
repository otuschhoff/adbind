"""Independent stock-client controls, not a reference daemon or adbind codec."""

import json
from pathlib import Path
import socket
import struct
import subprocess
import threading


def receive(connection, length):
    result = bytearray()
    while len(result) < length:
        part = connection.recv(length - len(result))
        if not part:
            if not result:
                return None
            raise RuntimeError("client truncated an oracle request")
        result.extend(part)
    return bytes(result)


def winbind_reply(layout, request, mode):
    commands = layout["commands"]
    offsets = layout["offsets"]
    response = bytearray(layout["sizes"]["struct winbindd_response"])
    command = struct.unpack_from("<I", request, 4)[0]
    extra = b""
    result = 2
    if command == commands["INTERFACE_VERSION"]:
        struct.pack_into("<I", response, offsets["struct winbindd_response.data"],
                         layout["interface"] + (mode == "bad-version"))
    elif command in (commands["GETPWNAM"], commands["GETPWUID"]):
        if mode == "notfound":
            result = 0
        else:
            base = offsets["struct winbindd_response.data"]
            for field, value in [
                ("pw_name", "LQHOST\\lqfixture"), ("pw_passwd", "*"),
                ("pw_gecos", "Fixture"), ("pw_dir", "/home/lqfixture"), ("pw_shell", "/bin/sh"),
            ]:
                start = base + offsets["WINBINDD_PW." + field]
                data = value.encode("ascii") + b"\0"
                response[start:start+len(data)] = data
            for field in ("pw_uid", "pw_gid"):
                struct.pack_into("<I", response, base + offsets["WINBINDD_PW." + field], 20001)
    elif command in (commands["GETGRNAM"], commands["GETGRGID"]):
        base = offsets["struct winbindd_response.data"]
        for field, value in [("gr_name", "LQHOST\\lqextra"), ("gr_passwd", "*")]:
            start = base + offsets["WINBINDD_GR." + field]
            data = value.encode("ascii") + b"\0"
            response[start:start+len(data)] = data
        struct.pack_into("<I", response, base + offsets["WINBINDD_GR.gr_gid"], 20002)
        struct.pack_into("<I", response, base + offsets["WINBINDD_GR.num_gr_mem"], 1)
        extra = b"LQHOST\\lqfixture\0"
    else:
        result = 0
    struct.pack_into("<II", response, 0, len(response) + len(extra), result)
    return bytes(response) + extra


def sssd_reply(request, mode):
    command = struct.unpack_from("<I", request, 4)[0]
    status = 0
    if command == 1:
        body = struct.pack("<I", 0 if mode == "bad-version" else 1)
    else:
        body = struct.pack("<II", 0, 0)
        if mode.startswith("errno-"):
            status = int(mode.split("-")[1])
            body = b""
        elif mode == "bad-command":
            command = 0xFFFF
        elif mode == "multiple-results":
            body = struct.pack("<II", 2, 0)
        elif mode == "short-record":
            body = struct.pack("<II", 1, 0)
    return struct.pack("<IIII", 16 + len(body), command, status, 0) + body


def measure(module, path, mode, layout, size="65536"):
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(path)
    inode = Path(path).stat().st_ino
    listener.listen(4)
    listener.settimeout(0.1)
    stop = threading.Event()
    failures = []
    requests = []

    def serve():
        try:
            while not stop.is_set():
                try:
                    connection, _ = listener.accept()
                except socket.timeout:
                    continue
                with connection:
                    connection.settimeout(5)
                    while True:
                        try:
                            header = receive(connection, 4)
                        except ConnectionResetError:
                            if mode not in ("bad-command", "errno-2", "errno-5", "errno-11"):
                                raise
                            break
                        if header is None:
                            break
                        length = struct.unpack("<I", header)[0]
                        if not 16 <= length <= 65536:
                            raise RuntimeError("unbounded oracle client frame")
                        tail = receive(connection, length - 4)
                        if tail is None:
                            raise RuntimeError("missing oracle request body")
                        request = header + tail
                        if module == "winbind":
                            extra = struct.unpack_from("<I", request, length - 8)[0]
                            if extra != 0:
                                raise RuntimeError("unexpected oracle request sideband")
                        requests.append(struct.unpack_from("<I", request, 4)[0])
                        reply = (sssd_reply(request, mode) if module == "sss"
                                 else winbind_reply(layout, request, mode))
                        # Deliberately split headers and bodies; official clients must reassemble.
                        try:
                            connection.sendall(reply[:3])
                            connection.sendall(reply[3:16])
                            if len(reply) > 16:
                                connection.sendall(reply[16:])
                        except BrokenPipeError:
                            if mode not in ("bad-command", "errno-2", "errno-5", "errno-11"):
                                raise
                            break
        except Exception as error:
            failures.append(error)
        finally:
            listener.close()

    thread = threading.Thread(target=serve)
    thread.start()
    try:
        result = subprocess.run(
            ["/tmp/nss_client", module, "grnam" if mode == "group" else "pwnam",
             "lqfixture", size], check=True, capture_output=True, text=True, timeout=15,
            env={"PATH": "/usr/bin:/bin", "SSS_NSS_USE_MEMCACHE": "NO"})
        value = json.loads(result.stdout)
    finally:
        stop.set()
        thread.join(timeout=6)
        if thread.is_alive():
            raise RuntimeError("oracle server did not drain")
        if Path(path).stat().st_ino != inode:
            raise RuntimeError("oracle socket replaced before cleanup")
        Path(path).unlink()
    if failures:
        raise RuntimeError(f"oracle server failed: {module}/{mode}") from failures[0]
    return {"module": module, "case": mode, "buffer": int(size),
            "result": value, "commands": requests}


def collect(layout, paths):
    results = []
    for module, path in paths.items():
        target = Path(path)
        if target.exists():
            raise RuntimeError("reference daemon did not remove its owned socket")
        target.parent.mkdir(parents=True, exist_ok=True)
        for mode in (["notfound", "errno-2", "errno-5", "errno-11", "bad-command",
                      "multiple-results", "short-record", "bad-version"] if module == "sss"
                     else ["notfound", "bad-version", "passwd", "group"]):
            results.append(measure(module, path, mode, layout,
                                   "1" if mode in ("passwd", "group") else "65536"))
        absent = subprocess.run(
            ["/tmp/nss_client", module, "pwnam", "lqfixture", "65536"],
            check=True, capture_output=True, text=True, timeout=15,
            env={"PATH": "/usr/bin:/bin", "SSS_NSS_USE_MEMCACHE": "NO"})
        results.append({"module": module, "case": "unavailable", "buffer": 65536,
                        "result": json.loads(absent.stdout), "commands": []})
    return results
