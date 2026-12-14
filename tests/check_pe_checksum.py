#!/usr/bin/python3
"""Check the CheckSum field of a PE file against an independent computation."""

import struct
import sys


def pe_checksum(data: bytes) -> int:
    """Compute the PE checksum of an even-length file.

    Add the 16-bit little-endian words of the file, without the CheckSum field,
    with an end-around carry, then add the length of the file.
    Odd lengths are not supported: osslsigncode ignores the trailing byte,
    while CheckSumMappedFile() adds it."""
    if len(data) % 2:
        raise ValueError("odd file length {} is not supported".format(len(data)))
    pe_offset = struct.unpack_from("<I", data, 60)[0]
    field = pe_offset + 24 + 64  # OptionalHeader.CheckSum
    excluded = range(field, field + 4)  # at any alignment
    total = 0
    for pos in range(0, len(data) - 1, 2):
        low = 0 if pos in excluded else data[pos]
        high = 0 if pos + 1 in excluded else data[pos + 1]
        total += low | (high << 8)
        total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return total + len(data)


def check(path: str) -> int:
    """Return 0 when the stored checksum is correct."""
    with open(path, "rb") as file:
        data = file.read()
    pe_offset = struct.unpack_from("<I", data, 60)[0]
    stored = struct.unpack_from("<I", data, pe_offset + 24 + 64)[0]
    try:
        expected = pe_checksum(data)
    except ValueError as err:
        print("{}: {}".format(path, err), file=sys.stderr)
        return 1
    if stored != expected:
        print("{}: checksum 0x{:08X}, expected 0x{:08X}".format(path, stored, expected),
              file=sys.stderr)
        return 1
    return 0


def move_pe_header_to_odd_offset(data: bytearray) -> None:
    """Move the PE header and the section table one byte down, to an odd e_lfanew.
    The byte freed after the section table is zeroed; section data is not moved."""
    pe_offset = struct.unpack_from("<I", data, 60)[0]
    if pe_offset % 2 == 0:
        sections = struct.unpack_from("<H", data, pe_offset + 6)[0]
        optional_size = struct.unpack_from("<H", data, pe_offset + 20)[0]
        end = pe_offset + 24 + optional_size + 40 * sections
        data[pe_offset - 1:end - 1] = data[pe_offset:end]
        data[end - 1] = 0
        struct.pack_into("<I", data, 60, pe_offset - 1)


def make(src: str, dst: str, size: int, fill: int, odd: bool) -> None:
    """Append size bytes with the value fill to a PE file, as an overlay."""
    with open(src, "rb") as file:
        data = bytearray(file.read())
    if odd:
        move_pe_header_to_odd_offset(data)
    with open(dst, "wb") as file:
        file.write(data + bytes([fill]) * size)


def main() -> None:
    """Parse the command line."""
    if len(sys.argv) == 3 and sys.argv[1] == "check":
        sys.exit(check(sys.argv[2]))
    if len(sys.argv) in (6, 7) and sys.argv[1] == "make":
        odd = len(sys.argv) == 7 and sys.argv[6] == "odd"
        make(sys.argv[2], sys.argv[3], int(sys.argv[4]), int(sys.argv[5]), odd)
        return
    print("Usage:\n\t{0} check FILE\n\t{0} make IN OUT SIZE FILL [odd]".format(sys.argv[0]),
          file=sys.stderr)
    sys.exit(1)


if __name__ == "__main__":
    main()


# pylint: disable=pointless-string-statement
"""Local Variables:
    c-basic-offset: 4
    tab-width: 4
    indent-tabs-mode: no
End:
    vim: set ts=4 expandtab:
"""
