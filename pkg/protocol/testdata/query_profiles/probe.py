"""Compile an independent ABI oracle; never download or use adbind's codec."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--header", required=True, type=Path)
    parser.add_argument("--kind", choices=["winbind", "sssd"], default="winbind")
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--support-header", type=Path)
    parser.add_argument("--support-sha256")
    parser.add_argument("--cc", default="cc")
    parser.add_argument("--cflag", action="append", default=[])
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    data = args.header.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != args.sha256:
        parser.error(f"header SHA-256 mismatch: got {digest}")
    support = None
    if args.kind == "sssd":
        if args.support_header is None or args.support_sha256 is None:
            parser.error("SSSD requires pinned shared/safealign.h and its SHA-256")
        support = args.support_header.read_bytes()
        if hashlib.sha256(support).hexdigest() != args.support_sha256:
            parser.error("supplementary header SHA-256 mismatch")
    text = re.sub(r"/\*.*?\*/", "", data.decode(), flags=re.S)
    with tempfile.TemporaryDirectory(prefix="adbind-layout-") as directory:
        work = Path(directory)
        source = Path(__file__).with_name(
            "winbind_layout.c" if args.kind == "winbind" else "sssd_layout.c").resolve()
        shutil.copyfile(args.header, work / (
            "winbind_struct_protocol.h" if args.kind == "winbind" else "sss_cli.h"))
        if support is not None:
            (work / "shared").mkdir()
            (work / "shared" / "safealign.h").write_bytes(support)
            shutil.copyfile(Path(__file__).with_name("sssd_probe_config.h"), work / "config.h")
        # Preprocess original headers so #if 0 symbols never become capabilities.
        (work / "commands.inc").write_text("")
        (work / "flags.inc").write_text("")
        preprocessing = subprocess.run(
            [args.cc, "-std=c11", *args.cflag, "-I", str(work), "-E", "-P", str(source)],
            capture_output=True, text=True, timeout=30)
        if preprocessing.returncode != 0:
            raise RuntimeError(f"header preprocessing failed:\n{preprocessing.stderr}")
        preprocessed = preprocessing.stdout
        tag = "winbindd_cmd" if args.kind == "winbind" else "sss_cli_command"
        enum = re.search(r"enum " + tag + r"\s*\{([^}]+)\}", preprocessed)
        if enum is None:
            parser.error(f"missing active {tag} enum")
        prefix = "WINBINDD_" if args.kind == "winbind" else "SSS_NSS_"
        names = re.findall(r"\b" + prefix + r"[A-Z0-9_]+\b", enum.group(1))
        if not names or len(names) != len(set(names)):
            parser.error("unexpected active command declarations")
        if args.kind == "winbind":
            if names.pop() != "WINBINDD_NUM_CMDS":
                parser.error("missing final winbind command sentinel")
        (work / "commands.inc").write_text("".join(
            f'printf("\\\"{name.removeprefix(prefix)}\\\":%d,", {name});\n'
            for name in names
        ))
        flags = re.findall(r"^#define\s+(WBFLAG_[A-Z0-9_]+)\s+", text, re.M)
        if args.kind == "winbind" and (not flags or len(flags) != len(set(flags))):
            parser.error("unexpected request flag declarations")
        (work / "flags.inc").write_text("".join(
            f'printf("{"," if index else ""}\\\"{name}\\\":%u", (unsigned){name});\n'
            for index, name in enumerate(flags)
        ))
        command = [args.cc, "-std=c11", "-Wall", "-Wextra", "-Werror",
                   *args.cflag, "-I", str(work), str(source), "-o", str(work / "probe")]
        subprocess.run(command, check=True, timeout=60)
        output = subprocess.run([str(work / "probe")], check=True,
                                capture_output=True, text=True, timeout=10)
        result = json.loads(output.stdout)
    result["header_sha256"] = digest
    if support is not None:
        result["support_header_sha256"] = args.support_sha256
        result["config_scope"] = "constants-only; not a client/daemon build configuration"
    result["compiler"] = subprocess.run(
        [args.cc, "--version"], check=True, capture_output=True, text=True,
        timeout=10).stdout.splitlines()[0]
    result["flags"] = ["-std=c11", "-Wall", "-Wextra", "-Werror", *args.cflag]
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
