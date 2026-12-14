import hashlib
import os
import platform
import subprocess
import tempfile
import zipfile
from pathlib import Path

VERSION = "26.11.9"
SHA256 = {
    "linux-64": "b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82",
    "linux-arm64-v8a": "64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be",
    "macos-64": "488963e676e06f5e48547f9dd38116aaca8de4234959b4272ae8f284e658dfd0",
    "macos-arm64-v8a": "233f0c66681cd0726f81a6b2b6ed6a5710869e312047b522e46ed53035bebd26",
}


def main():
    system = {"Linux": "linux", "Darwin": "macos"}.get(platform.system())
    arch = {"x86_64": "64", "aarch64": "arm64-v8a", "arm64": "arm64-v8a"}.get(
        platform.machine()
    )
    suffix = f"{system}-{arch}"
    if suffix not in SHA256:
        raise SystemExit("unsupported platform")
    url = f"https://github.com/XTLS/Xray-core/releases/download/v{VERSION}/Xray-{suffix}.zip"
    target = Path(".bin/xray")
    target.parent.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        archive = Path(tmp, "release.zip")
        subprocess.run(
            [
                "curl",
                "--proto",
                "=https",
                "-fsSL",
                "--max-time",
                "120",
                "--retry",
                "2",
                "-o",
                archive,
                url,
            ],
            check=True,
        )
        if hashlib.sha256(archive.read_bytes()).hexdigest() != SHA256[suffix]:
            raise SystemExit("unexpected sha256")
        binary = Path(tmp, "xray")
        with zipfile.ZipFile(archive) as release:
            binary.write_bytes(release.read("xray"))
        binary.chmod(0o700)
        os.replace(binary, target)


if __name__ == "__main__":
    main()
