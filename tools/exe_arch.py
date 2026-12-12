#!/usr/bin/env python3
"""Print the CPU architecture(s) a program file was built for, read from its header.

    python3 tools/exe_arch.py hello            ->  ELF x86-64
    python3 tools/exe_arch.py hello.exe        ->  PE ARM64
    python3 tools/exe_arch.py hello-universal  ->  Mach-O universal: x86-64 ARM64

With --expect ARCH[,ARCH] it exits 1 unless the file holds exactly those architectures.
Used by CI to check that --target really produced code for the requested CPU.
"""
import struct
import sys

ELF = {0x3E: "x86-64", 0xB7: "ARM64", 0xF3: "RISC-V", 0x28: "ARM32", 0x03: "x86"}
PE = {0x8664: "x86-64", 0xAA64: "ARM64", 0x14C: "x86", 0x1C4: "ARM32"}
MACHO = {0x01000007: "x86-64", 0x0100000C: "ARM64"}


def arches(path):
    with open(path, "rb") as f:
        data = f.read(4096)
    if data[:4] == b"\x7fELF":
        little = data[5] == 1
        (m,) = struct.unpack("<H" if little else ">H", data[18:20])
        return "ELF", [ELF.get(m, hex(m))]
    if data[:2] == b"MZ":
        (off,) = struct.unpack("<I", data[0x3C:0x40])
        with open(path, "rb") as f:
            f.seek(off)
            hdr = f.read(6)
        if hdr[:4] != b"PE\0\0":
            raise SystemExit(f"{path}: not a PE file")
        (m,) = struct.unpack("<H", hdr[4:6])
        return "PE", [PE.get(m, hex(m))]
    magic = data[:4]
    if magic in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"):
        (cpu,) = struct.unpack("<I", data[4:8])
        return "Mach-O", [MACHO.get(cpu, hex(cpu))]
    if magic == b"\xca\xfe\xba\xbe":
        (n,) = struct.unpack(">I", data[4:8])
        cpus = [struct.unpack(">I", data[8 + 20 * i: 12 + 20 * i])[0] for i in range(n)]
        return "Mach-O universal", [MACHO.get(c, hex(c)) for c in cpus]
    raise SystemExit(f"{path}: not a program file this tool knows (ELF, PE or Mach-O)")


def main():
    argv = sys.argv[1:]
    expect = None
    if "--expect" in argv:
        i = argv.index("--expect")
        expect = sorted(argv[i + 1].split(","))
        del argv[i:i + 2]
    if len(argv) != 1:
        raise SystemExit(__doc__)
    kind, found = arches(argv[0])
    print(f"{kind} {' '.join(found)}")
    if expect is not None and sorted(found) != expect:
        print(f"expected {', '.join(expect)}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
