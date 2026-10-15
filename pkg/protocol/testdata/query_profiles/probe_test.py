import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

from reference import trace_summary
from freeze import snapshot


ROOT = Path(__file__).resolve().parent


class SnapshotTests(unittest.TestCase):
    def test_freezer_cli_never_overwrites_a_snapshot(self):
        source = ROOT / "debian12-amd64.json"
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "snapshot.json"
            command = [sys.executable, str(ROOT / "freeze.py"), "--evidence", str(source),
                       "--provenance", str(source), "--output", str(output)]
            result = subprocess.run(command, check=True, capture_output=True, text=True, timeout=10)
            self.assertEqual(output.read_bytes(), source.read_bytes())
            self.assertEqual(result.stdout.strip(), hashlib.sha256(source.read_bytes()).hexdigest())
            failed = subprocess.run(command, capture_output=True, text=True, timeout=10)
            self.assertNotEqual(failed.returncode, 0)
            self.assertIn("FileExistsError", failed.stderr)
            self.assertEqual(output.read_bytes(), source.read_bytes())

    def test_all_snapshots_are_reproducible_without_local_paths(self):
        for profile in json.loads((ROOT / "catalog.json").read_text())["profiles"]:
            with self.subTest(profile=profile["id"]):
                payload = (ROOT / profile["artifact"]).read_bytes()
                original = json.loads(payload)
                evidence = {key: value for key, value in original.items()
                            if key not in ("package_archives", "package_archive_scope", "base_image")}
                self.assertEqual(snapshot(evidence, original), payload)

    def test_drift_and_incomplete_evidence_are_rejected(self):
        original = json.loads((ROOT / "debian12-amd64.json").read_text())
        for key, value in [
            ("image_id", "sha256:" + "0" * 64), ("harness_sha256", {}),
            ("network", "host"), ("calls", []), ("client_controls", []),
        ]:
            with self.subTest(field=key), self.assertRaises(ValueError):
                snapshot({**original, key: value}, original)
        for key in ("package_archives", "package_archive_scope", "base_image"):
            with self.subTest(field=key), self.assertRaises(ValueError):
                snapshot(original, {**original, key: None})


def quoted(data):
    return '"' + "".join(f"\\x{byte:02x}" for byte in data) + '"'


def packet(command=17, body=b"fixture\0"):
    return struct.pack("<IIII", 16 + len(body), command, 0, 0) + body


def connect(fd=3, path=b"/var/lib/sss/pipes/nss"):
    return f'connect({fd}, {{sa_family=AF_UNIX, sun_path={quoted(path)}}}, 110) = 0\n'


def io(data, operation="write", fd=3, count=None):
    return f'{operation}({fd}, {quoted(data)}, {len(data)}) = {len(data) if count is None else count}\n'


class TraceTests(unittest.TestCase):
    def parse(self, text):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "trace"
            path.write_text(text)
            return trace_summary(path)

    def test_split_coalesced_and_short_io(self):
        first, second = packet(), packet(33, b"group\0")
        result = self.parse(connect() + io(first[:3], "sendto") +
                            io(first[3:], "sendmsg") + io(second + second, "writev") +
                            io(first[:16], "read") + io(first[16:], "recvfrom") +
                            "close(3) = 0\n")
        self.assertEqual([item["word1"] for item in result], [17, 33, 33, 17])
        self.assertEqual(result[0]["frame"], first.hex())
        self.assertEqual(result[-1]["frame"], first.hex())
        result = self.parse(connect() + io(first + b"ignored", count=len(first)))
        self.assertEqual(result[0]["frame"], first.hex())

    def test_closed_descriptor_is_not_a_socket(self):
        self.assertEqual(self.parse(connect() + "close(3) = 0\n" + io(packet())), [])

    def test_i386_socketcall_names_are_not_lost(self):
        result = self.parse(connect() + io(packet(), "send") + io(packet(), "recv"))
        self.assertEqual([item["direction"] for item in result], ["write", "read"])

    def test_peek_does_not_consume(self):
        peek = io(packet(), "recvfrom").replace(") =", ", MSG_PEEK) =")
        result = self.parse(connect() + peek + io(packet(), "read"))
        self.assertEqual(len(result), 1)

    def test_truncation_and_invalid_lengths(self):
        for text in [
            connect() + io(packet()[:4], count=24),
            connect() + io(packet()[:3]) + "close(3) = 0\n",
            connect() + io(packet()[:3]),
            connect() + io(struct.pack("<IIII", 1 << 21, 17, 0, 0)),
            connect(path=b"/run/samba/winbindd/pipe") + io(packet()),
        ]:
            with self.subTest(text=text), self.assertRaises(RuntimeError):
                self.parse(text)

    def test_native_length_excludes_sideband(self):
        frame = bytearray(2128)
        struct.pack_into("<II", frame, 0, len(frame), 25)
        struct.pack_into("<I", frame, 2120, 4)
        result = self.parse(connect(path=b"/run/samba/winbindd/pipe") +
                            io(frame) + io(b"sid\0"))
        self.assertEqual(result[0]["length"], 2128)
        self.assertNotIn("frame", result[0])


class ProbeTests(unittest.TestCase):
    def test_disabled_source_enum_is_not_a_capability(self):
        header = b"""
#define SSS_NSS_HEADER_SIZE 16
#define SSS_NSS_PROTOCOL_VERSION 1
enum sss_cli_command {
 SSS_GET_VERSION=1, SSS_NSS_GETPWNAM=17,
#if 0
 SSS_NSS_GETSPNAM=49,
#endif
};
"""
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            source, support, output = work / "sss_cli.h", work / "safealign.h", work / "result"
            source.write_bytes(header)
            support.write_bytes(b"")
            command = [
                sys.executable, str(ROOT / "probe.py"), "--kind", "sssd",
                "--header", str(source), "--sha256", hashlib.sha256(header).hexdigest(),
                "--support-header", str(support), "--support-sha256",
                hashlib.sha256(b"").hexdigest(), "--output", str(output),
            ]
            subprocess.run(command, check=True, capture_output=True, timeout=60)
            result = json.loads(output.read_text())
            self.assertEqual(result["commands"], {"GETPWNAM": 17, "GET_VERSION": 1})
            output.unlink()
            source.write_bytes(header + b"\n")
            failed = subprocess.run(command, capture_output=True, text=True, timeout=10)
            self.assertNotEqual(failed.returncode, 0)
            self.assertIn("SHA-256 mismatch", failed.stderr)
            self.assertFalse(output.exists())

    def test_reference_refuses_host_execution(self):
        result = subprocess.run([sys.executable, str(ROOT / "reference.py")],
                                capture_output=True, text=True, timeout=10, env={})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("refusing reference setup", result.stderr)

    def test_collector_refuses_mutable_image_before_mkdir(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "must-not-exist"
            result = subprocess.run([
                sys.executable, str(ROOT / "collect.py"), "--image", "ubuntu:latest",
                "--output", str(output), "--header", __file__, "--header-sha256", "0" * 64,
                "--sssd-header", __file__, "--sssd-header-sha256", "0" * 64,
                "--sssd-support-header", __file__, "--sssd-support-sha256", "0" * 64,
            ], capture_output=True, text=True, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("immutable", result.stderr)
            self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
