#!/usr/bin/python3
"""Exercise UEFI signing and attachment on a PE with a gap in its raw sections."""

import argparse
import struct
import subprocess
import tempfile
from pathlib import Path


def make_gapped_image(src: Path, dst: Path) -> None:
    """Move the last raw section by one file-alignment unit and add an odd overlay."""
    data = bytearray(src.read_bytes())
    pe = struct.unpack_from("<I", data, 60)[0]
    sections = struct.unpack_from("<H", data, pe + 6)[0]
    optional_size = struct.unpack_from("<H", data, pe + 20)[0]
    gap = struct.unpack_from("<I", data, pe + 24 + 36)[0]  # FileAlignment
    table = pe + 24 + optional_size
    last = max(range(sections), key=lambda i: struct.unpack_from("<I", data, table + 40 * i + 20)[0])
    pointer = table + 40 * last + 20  # PointerToRawData
    offset = struct.unpack_from("<I", data, pointer)[0]
    struct.pack_into("<I", data, pointer, offset + gap)
    symbols = struct.unpack_from("<I", data, pe + 12)[0]  # PointerToSymbolTable
    if symbols >= offset:
        struct.pack_into("<I", data, pe + 12, symbols + gap)
    data[offset:offset] = bytes(gap)
    dst.write_bytes(data + b"\x01")


def check(exe: Path, src: Path, certs: Path, work: Path) -> None:
    """Sign and attach a detached signature, then verify both outputs."""
    image = work / "gapped.exe"
    make_gapped_image(src, image)

    def run(*args) -> None:
        subprocess.run([exe, *args], check=True)

    uefi = ["--pe-digest", "uefi"]
    md = ["-h", "sha384"]
    key = ["-pkcs12", certs / "cert.p12", "-readpass", certs / "password.txt", "-time", "1556668800"]
    trust = ["-CAfile", certs / "CACert.pem", "-CRLfile", certs / "CACertCRL.pem", "-time", "1567296000"]
    uefi_data, windows_data = work / "uefi.der", work / "windows.der"
    run("extract-data", *md, *uefi, "-in", image, "-out", uefi_data)
    run("extract-data", *md, "-in", image, "-out", windows_data)
    if uefi_data.read_bytes() == windows_data.read_bytes():
        raise ValueError("The gapped PE must have different UEFI and Windows digests")

    signed = work / "signed.exe"
    run("sign", *key, *md, *uefi, "-in", image, "-out", signed)
    run("verify", *trust, *uefi, "-in", signed)

    signature, attached = work / "signature.der", work / "attached.exe"
    run("sign", *key, *md, "-in", uefi_data, "-out", signature)
    run("attach-signature", *md, *uefi, "-sigin", signature, "-in", image, "-out", attached)
    run("verify", *trust, *uefi, "-in", attached)

    skipped = work / "attached_skip_verify.exe"
    result = subprocess.run(
        [exe, "attach-signature", *uefi, "-skip-verify", "-sigin", signature,
         "-in", image, "-out", skipped],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False)
    print(result.stdout, end="", flush=True)
    result.check_returncode()
    if "Number of verified signatures:" in result.stdout:
        raise ValueError("UEFI attachment with -skip-verify read back the output file")
    run("verify", *trust, *uefi, "-in", skipped)


def main() -> None:
    """Run the test with CTest's generated signing credentials."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    parser.add_argument("src", type=Path)
    parser.add_argument("certs", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as work:
        check(args.exe, args.src, args.certs, Path(work))


if __name__ == "__main__":
    main()
