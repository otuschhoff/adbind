"""Run the independent reference probe in an explicitly supplied disposable image."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True, help="immutable local image sha256 ID")
    parser.add_argument("--output", required=True, type=Path, help="new, dedicated evidence directory")
    parser.add_argument("--header", required=True, type=Path, help="pinned winbind source header")
    parser.add_argument("--header-sha256", required=True)
    parser.add_argument("--sssd-header", required=True, type=Path)
    parser.add_argument("--sssd-header-sha256", required=True)
    parser.add_argument("--sssd-support-header", required=True, type=Path)
    parser.add_argument("--sssd-support-sha256", required=True)
    parser.add_argument("--client-abi", choices=["amd64", "i386"], default="amd64")
    parser.add_argument("--sudo", action="store_true", help="use explicitly authorized passwordless sudo")
    args = parser.parse_args()
    if re.fullmatch(r"sha256:[0-9a-f]{64}", args.image) is None:
        parser.error("require an immutable local image ID, not a mutable tag")
    for digest in [args.header_sha256, args.sssd_header_sha256, args.sssd_support_sha256]:
        if re.fullmatch(r"[0-9a-f]{64}", digest) is None:
            parser.error("invalid source-header SHA-256")
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    docker = ["sudo", "-n", "docker"] if args.sudo else ["docker"]
    source = Path(__file__).resolve().parent
    command = [
        *docker, "run", "--rm", "--network", "none", "--hostname", "lqhost",
        "--cap-drop", "NET_RAW", "--security-opt", "no-new-privileges",
        "--cidfile", str(output / "container.id"),
        "--env", "ADBIND_LQ00_CONTAINER=synthetic-reference",
        "--env", f"ADBIND_LQ00_HEADER_SHA256={args.header_sha256}",
        "--env", f"ADBIND_LQ00_SSSD_HEADER_SHA256={args.sssd_header_sha256}",
        "--env", f"ADBIND_LQ00_SUPPORT_SHA256={args.sssd_support_sha256}",
        "--env", f"ADBIND_LQ00_CLIENT_ABI={args.client_abi}",
        "--mount", f"type=bind,src={source},dst=/lq00,readonly",
        "--mount", f"type=bind,src={args.header.resolve(strict=True)},dst=/header,readonly",
        "--mount", f"type=bind,src={args.sssd_header.resolve(strict=True)},dst=/sssd-header,readonly",
        "--mount", f"type=bind,src={args.sssd_support_header.resolve(strict=True)},dst=/sssd-support-header,readonly",
        "--mount", f"type=bind,src={output},dst=/evidence",
    ]
    for directory in ["/var/lib/samba", "/var/cache/samba", "/var/log/samba",
                      "/var/lib/sss", "/var/log/sssd", "/run"]:
        command.extend(["--tmpfs", directory])
    command.extend([args.image, "/usr/bin/python3", "/lq00/reference.py"])
    try:
        subprocess.run(command, check=True, timeout=180)
    except (subprocess.TimeoutExpired, KeyboardInterrupt):
        cid_file = output / "container.id"
        if cid_file.exists():
            cid = cid_file.read_text().strip()
            if re.fullmatch(r"[0-9a-f]{64}", cid) is None:
                raise RuntimeError("invalid scoped container ID")
            subprocess.run([*docker, "stop", "--time", "5", cid], check=True, timeout=15)
        raise
    result = json.loads((output / "reference.json").read_text())
    result["image_id"] = args.image
    result["harness_uid"] = os.getuid()
    (output / "collected.json").write_text(json.dumps(result, indent=2) + "\n")
    print(f"Collected {len(result['calls'])} independent client calls: {output}")


if __name__ == "__main__":
    main()
