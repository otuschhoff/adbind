"""Collect synthetic stock-client evidence inside a disposable Docker container."""

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from client_errors import collect


def run(arguments, **kwargs):
    result = subprocess.run(arguments, text=True, capture_output=True, timeout=30, **kwargs)
    if result.returncode != 0:
        raise RuntimeError(f"{arguments}: exit {result.returncode}\n{result.stdout}\n{result.stderr}")
    return result.stdout.strip()


def write(path, value, mode=0o644):
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(value)
    target.chmod(mode)
    os.chown(target, 0, 0)


def trace_summary(path):
    # Retain only framing metadata, never pointers, PIDs, padding or raw reads.
    sockets = {}
    buffers = {}
    exchanges = []
    for line in path.read_text().splitlines():
        close = re.search(r'close\((\d+)\)', line)
        if close and re.search(r'= 0$', line):
            fd = int(close[1])
            sockets.pop(fd, None)
            if buffers.pop((fd, "read"), b"") or buffers.pop((fd, "write"), b""):
                raise RuntimeError("truncated reference socket exchange")
        connect = re.search(r'connect\((\d+), .*sun_path="([^"]+)"', line)
        if connect and re.search(r'= 0$', line):
            sockets[int(connect[1])] = bytes.fromhex(
                connect[2].replace("\\x", "")).decode("ascii")
        io = re.search(r'(write|read|send|recv|sendto|recvfrom|sendmsg|recvmsg|writev)\((\d+),', line)
        count = re.search(r'= (\d+)$', line)
        if not io or not count or int(io[2]) not in sockets or "MSG_PEEK" in line:
            continue
        data = b"".join(bytes.fromhex(s.replace("\\x", "")) for s in
                        re.findall(r'"((?:\\x[0-9a-f]{2})*)"', line))
        if len(data) < int(count[1]):
            raise RuntimeError("truncated strace buffer; increase capture size")
        direction = "read" if io[1] in ("read", "recv", "recvfrom", "recvmsg") else "write"
        key = (int(io[2]), direction)
        pending = buffers.get(key, b"") + data[:int(count[1])]
        socket = sockets[key[0]]
        sssd = socket.endswith("/nss")
        while len(pending) >= 16:
            length = int.from_bytes(pending[:4], "little")
            size = length
            if not sssd and direction == "write":
                if size not in (2128, 2136):
                    raise RuntimeError(f"unknown native request size: {size}")
                if len(pending) < size:
                    break
                size += int.from_bytes(pending[length-8:length-4], "little")
            if not 16 <= size <= 1 << 20:
                raise RuntimeError(f"invalid reference frame size: {size}")
            if len(pending) < size:
                break
            item = {"direction": direction, "socket": socket, "length": length,
                    "word1": int.from_bytes(pending[4:8], "little")}
            if sssd:
                item["status"] = int.from_bytes(pending[8:12], "little")
                item["frame"] = pending[:size].hex()
            exchanges.append(item)
            pending = pending[size:]
        buffers[key] = pending
    if any(buffers.values()):
        raise RuntimeError("unfinished reference socket exchange")
    return exchanges


def main():
    if (os.environ.get("ADBIND_LQ00_CONTAINER") != "synthetic-reference"
            or not Path("/.dockerenv").is_file()
            or not Path("/lq00/nss_client.c").is_file()
            or not Path("/evidence").is_dir()):
        raise SystemExit("refusing reference setup outside the explicit disposable container")
    output = Path("/evidence")
    if os.environ.get("LD_PRELOAD") or os.environ.get("LD_LIBRARY_PATH"):
        raise RuntimeError("interposed client libraries cannot qualify a stock profile")
    cflags = ["-m32"] if os.environ["ADBIND_LQ00_CLIENT_ABI"] == "i386" else []
    run([sys.executable, "/lq00/probe.py", "--header", "/header",
         "--sha256", os.environ["ADBIND_LQ00_HEADER_SHA256"],
         "--cc", "gcc", "--cflag=-fuse-ld=bfd",
         *["--cflag=" + flag for flag in cflags], "--output", str(output / "layout.json")])
    run([sys.executable, "/lq00/probe.py", "--kind", "sssd", "--header", "/sssd-header",
         "--sha256", os.environ["ADBIND_LQ00_SSSD_HEADER_SHA256"],
         "--support-header", "/sssd-support-header", "--support-sha256",
         os.environ["ADBIND_LQ00_SUPPORT_SHA256"],
         "--cc", "gcc", "--cflag=-fuse-ld=bfd",
         *["--cflag=" + flag for flag in cflags], "--output", str(output / "sssd-layout.json")])
    for path in ["/var/lib/samba", "/var/cache/samba", "/var/log/samba",
                 "/var/lib/sss", "/var/log/sssd"]:
        directory = Path(path)
        directory.mkdir(parents=True, exist_ok=True)
        if any(directory.iterdir()):
            raise RuntimeError(f"reference state must be an empty container tmpfs: {path}")
    for path in ["/var/lib/samba/private", "/var/lib/samba/lock",
                 "/var/lib/sss/db", "/var/lib/sss/mc",
                 "/var/lib/sss/pipes/private", "/run/samba", "/run/sssd"]:
        Path(path).mkdir(parents=True, exist_ok=True)
        os.chown(path, 0, 0)
    for path in ["/etc", "/etc/samba", "/etc/sssd"]:
        Path(path).mkdir(exist_ok=True)
        os.chown(path, 0, 0)
    write("/etc/passwd",
          "root:x:0:0:root:/root:/bin/sh\n"
          "nobody:x:65534:65534:Nobody:/:/bin/false\n"
          "sssd:x:0:0:SSSD:/:/bin/false\n"
          "lqfixture:x:20001:20001:Fixture:/home/lqfixture:/bin/sh\n")
    write("/etc/group",
          "root:x:0:\nnogroup:x:65534:\nsssd:x:0:\n"
          "lqfixture:x:20001:\nlqextra:x:20002:lqfixture\n")
    write("/etc/nsswitch.conf", "passwd: files\ngroup: files\nhosts: files\n")
    write("/etc/hosts", "127.0.0.1 localhost lqhost\n")
    write("/etc/krb5.conf", "[libdefaults]\ndefault_realm = EXAMPLE.INVALID\ndns_lookup_kdc = false\n")
    write("/etc/samba/smb.conf", """[global]
workgroup = LQFIXTURE
netbios name = LQHOST
server role = standalone server
security = user
passdb backend = tdbsam
idmap config * : backend = tdb
idmap config * : range = 30000-40000
winbind enum users = yes
winbind enum groups = yes
log level = 0
""")
    write("/etc/sssd/sssd.conf", """[sssd]
services = nss
domains = fixture
[nss]
memcache_timeout = 0
[domain/fixture]
id_provider = proxy
proxy_lib_name = files
auth_provider = none
cache_credentials = false
enumerate = true
""", 0o600)
    run(["net", "setlocalsid", "S-1-5-21-749-139-949"])
    run(["smbpasswd", "-s", "-a", "lqfixture"], input="fixture-only\nfixture-only\n")
    run(["ldconfig"])
    run(["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-fuse-ld=bfd", *cflags,
         "/lq00/nss_client.c", "-ldl", "-o", "/tmp/nss_client"])
    children = []
    logs = []
    try:
        for name, arguments in [
            ("winbind", ["/usr/sbin/winbindd", "-F", "--no-process-group", "--debug-stdout"]),
            ("sssd", ["/usr/sbin/sssd", "-i", "--logger=stderr"]),
        ]:
            log = (output / (name + ".log")).open("w")
            logs.append(log)
            children.append(subprocess.Popen(arguments, stdout=log, stderr=subprocess.STDOUT))
        deadline = time.monotonic() + 20
        while True:
            if any(p.poll() is not None for p in children):
                raise RuntimeError("reference daemon exited; inspect scoped logs")
            ping = subprocess.run(["wbinfo", "--ping"], capture_output=True, timeout=5)
            if ping.returncode == 0 and Path("/var/lib/sss/pipes/nss").is_socket():
                nss = subprocess.run(["getent", "-s", "sss", "passwd", "lqfixture"],
                                     env={**os.environ, "SSS_NSS_USE_MEMCACHE": "NO"},
                                     capture_output=True, text=True, timeout=5)
                if nss.returncode == 0 and nss.stdout.startswith("lqfixture:*:20001:20001:"):
                    break
            if time.monotonic() >= deadline:
                raise RuntimeError("reference daemon readiness deadline exceeded")
            time.sleep(0.1)
        result = {
            "sssd": run(["/usr/sbin/sssd", "--version"]),
            "samba": run(["wbinfo", "--version"]),
            "libc": run(["getconf", "GNU_LIBC_VERSION"]),
            "compiler": run(["gcc", "--version"]).splitlines()[0],
            "architecture": run(["uname", "-m"]),
            "client_abi": os.environ["ADBIND_LQ00_CLIENT_ABI"],
            "network": "none",
            "provider": "synthetic local SAM + SSSD proxy/files; no AD",
            "layout": json.loads((output / "layout.json").read_text()),
            "sssd_layout": json.loads((output / "sssd-layout.json").read_text()),
            "harness_sha256": {
                name: hashlib.sha256((Path("/lq00") / name).read_bytes()).hexdigest()
                for name in ["collect.py", "reference.py", "client_errors.py", "probe.py", "idmap_client.py",
                             "nss_client.c", "winbind_layout.c", "sssd_layout.c", "sssd_probe_config.h"]
            },
            "calls": [],
        }
        arch = "i386-linux-gnu" if cflags else "x86_64-linux-gnu"
        result["binaries"] = {}
        for name, candidates in {
            "wbinfo": ["/usr/bin/wbinfo"],
            "winbindd": ["/usr/sbin/winbindd"],
            "sssd": ["/usr/sbin/sssd"],
            "nss_winbind": [f"/usr/lib/{arch}/libnss_winbind.so.2", "/usr/lib64/libnss_winbind.so.2"],
            "nss_sss": [f"/usr/lib/{arch}/libnss_sss.so.2", "/usr/lib64/libnss_sss.so.2"],
            "libc": [f"/usr/lib/{arch}/libc.so.6", "/usr/lib64/libc.so.6"],
            "idmap_helper": ["/usr/lib/x86_64-linux-gnu/libsss_nss_idmap.so.0",
                             "/usr/lib64/libsss_nss_idmap.so.0"],
        }.items():
            paths = [Path(path) for path in candidates if Path(path).is_file()]
            if len(paths) != 1:
                raise RuntimeError(f"ambiguous/missing stock binary {name}: {paths}")
            content = paths[0].read_bytes()
            elf_class = 1 if cflags and name in ("nss_winbind", "nss_sss", "libc") else 2
            if content[:4] != b"\x7fELF" or content[4] != elf_class:
                raise RuntimeError(f"unexpected exercised module ABI: {name}")
            result["binaries"][name] = {
                "path": str(paths[0]), "sha256": hashlib.sha256(content).hexdigest(),
                "elf_class": elf_class}
        commands = [
            ("wbinfo-ping", ["wbinfo", "--ping"]),
            ("wbinfo-name-sid", ["wbinfo", "--name-to-sid", "LQHOST\\lqfixture"]),
            ("wbinfo-sid-name", ["wbinfo", "--sid-to-name", "S-1-5-21-749-139-949-1000"]),
            ("getent-passwd", ["getent", "-s", "sss", "passwd", "lqfixture"]),
            ("getent-group", ["getent", "-s", "sss", "group", "lqextra"]),
            ("idmap-name-sid", [sys.executable, "/lq00/idmap_client.py"]),
        ]
        for module in ["sss", "winbind"]:
            username = "lqfixture" if module == "sss" else "LQHOST\\lqfixture"
            group = "lqextra" if module == "sss" else "LQHOST\\lqfixture"
            for operation, key, size in [
                ("pwnam", username, "65536"), ("pwnam", username, "1"),
                ("pwnam", "lq_absent", "65536"), ("pwuid", "20001", "65536"),
                ("grnam", group, "65536"), ("grnam", group, "1"),
                ("grnam", "lq_absent", "65536"), ("grgid", "20002", "65536"),
                ("initgroups", username, "65536"),
                ("pwent", "-", "1"), ("grent", "-", "1"),
            ]:
                commands.append((f"{module}-{operation}-{key}-{size}",
                                 ["/tmp/nss_client", module, operation, key, size]))
        for index, (name, arguments) in enumerate(commands):
            trace = output / f"client-{index}.trace"
            value = run(["strace", "-xx", "-s", "65536", "-e",
                         "trace=connect,write,read,writev,send,recv,sendto,recvfrom,sendmsg,recvmsg,close",
                         "-o", str(trace), *arguments],
                        env={**os.environ, "SSS_NSS_USE_MEMCACHE": "NO"})
            result["calls"].append({
                "name": name, "arguments": arguments, "result":
                json.loads(value) if arguments[0] in ("/tmp/nss_client", sys.executable) else value,
                "exchanges": trace_summary(trace),
            })
        winbind_paths = {item["socket"] for call in result["calls"] if call["name"] == "wbinfo-ping"
                         for item in call["exchanges"]}
        if len(winbind_paths) != 1:
            raise RuntimeError(f"ambiguous winbind client socket inventory: {winbind_paths}")
        paths = {"sss": "/var/lib/sss/pipes/nss", "winbind": winbind_paths.pop()}
        inodes = {path: Path(path).lstat().st_ino for path in paths.values()}
    finally:
        for child in children:
            if child.poll() is None:
                child.terminate()
        for child in children:
            child.wait(timeout=15)
        for log in logs:
            log.close()
    for path, inode in inodes.items():
        if Path(path).exists():
            if Path(path).lstat().st_ino != inode:
                raise RuntimeError("reference socket replaced before owned cleanup")
            Path(path).unlink()
    result["client_controls"] = collect(result["layout"], paths)
    (output / "reference.json").write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
