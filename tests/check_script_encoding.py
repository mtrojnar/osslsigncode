#!/usr/bin/python3
"""Check the text that is hashed when signing scripts in various encodings."""

import argparse
import hashlib
import subprocess
import tempfile
from pathlib import Path

DASH = "\u2013".encode()  # three bytes


def ansi(data: bytes) -> str:
    """Decode Windows-1252 like Windows, which keeps the undefined characters."""
    return "".join(chr(c) if c in b"\x81\x8d\x8f\x90\x9d" else bytes([c]).decode("cp1252")
                   for c in data)


# The encodings were checked with Set-AuthenticodeSignature on Windows Server 2022
# and 2025 with code page 1252.  Without a byte order mark, UTF-8 is only detected
# if the first 32 bytes are valid, and not all of them are ASCII characters.
SCRIPTS = {
    "ansi": (b"# \xe9", ansi),
    "ansi_all": (b"# " + bytes(range(0x80, 0x100)), ansi),
    "utf8_first": (b"# " + DASH, bytes.decode),
    "utf8_last_detected": (b"#".ljust(29) + DASH, bytes.decode),
    "utf8_first_undetected": (b"#".ljust(30) + DASH, ansi),
    "utf8_late": (b"#".ljust(5000) + DASH, ansi),
    "utf8_cut": (b"# " + DASH.ljust(28) + DASH, ansi),
    "utf8_bom": (b"\xef\xbb\xbf" + b"#".ljust(5000) + DASH, bytes.decode),
    "utf8_bom_cut": (b"\xef\xbb\xbf" + b"#".ljust(27) + DASH, bytes.decode),
}


def check(exe: Path, certs: Path, work: Path) -> None:
    """Sign the scripts, look for the expected digest, and verify the signature."""
    def run(*args) -> None:
        subprocess.run([exe, *args], check=True)

    for name, (script, decode) in SCRIPTS.items():
        script += b"\r\nexit\r\n"
        src, signed, der = work / f"{name}.ps1", work / f"{name}_signed.ps1", work / f"{name}.der"
        src.write_bytes(script)
        run("sign", "-pkcs12", certs / "cert.p12", "-readpass", certs / "password.txt",
            "-time", "1556668800", "-h", "sha256", "-in", src, "-out", signed)
        run("extract-signature", "-in", signed, "-out", der)
        if hashlib.sha256(decode(script).encode("utf-16-le")).digest() not in der.read_bytes():
            raise ValueError(f"Unexpected digest: {name}")
        run("verify", "-CAfile", certs / "CACert.pem", "-CRLfile", certs / "CACertCRL.pem",
            "-time", "1567296000", "-in", signed)


def main() -> None:
    """Run the test with CTest's generated signing credentials."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    parser.add_argument("certs", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as work:
        check(args.exe, args.certs, Path(work))


if __name__ == "__main__":
    main()
