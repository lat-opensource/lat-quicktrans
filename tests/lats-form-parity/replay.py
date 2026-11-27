#!/usr/bin/env python3
"""Generate the original instruction windows and run Linux x86 test images."""
import argparse
import csv
import functools
import struct
import subprocess
import tempfile
from pathlib import Path

SOURCE = Path(__file__).resolve().parent
BASE = 0x100000
ENTRY = BASE + 195
BOOT = BASE + 0x2000


def assemble(source, directory):
    output = directory / "assembled.bin"
    asm = directory / "input.asm"
    asm.write_text(source)
    subprocess.run(["nasm", "-f", "bin", "-I", str(SOURCE) + "/",
                    "-o", output, asm], cwd=directory, check=True)
    return output.read_bytes()


def elf(bits, body, bootstrap):
    """Map the original code, snapshot, table and stack at fixed addresses."""
    size = BOOT - BASE + len(bootstrap)
    ident = b"\x7fELF" + bytes((2 if bits == 64 else 1, 1, 1)) + bytes(9)
    if bits == 64:
        hdr = struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, BOOT, 64, 0, 0,
                          64, 56, 1, 0, 0, 0)
        ph = struct.pack("<IIQQQQQQ", 1, 7, 0, BASE, BASE, size, 0x200000, 4096)
    else:
        hdr = struct.pack("<HHIIIIIHHHHHH", 2, 3, 1, BOOT, 52, 0, 0,
                          52, 32, 1, 0, 0, 0)
        ph = struct.pack("<IIIIIIII", 1, 0, BASE, BASE, size, 0x200000, 7, 4096)
    code = (ident + hdr + ph).ljust(ENTRY - BASE, b"\0") + body
    return code.ljust(BOOT - BASE, b"\0") + bootstrap


def build(rows, output, temp):
    @functools.lru_cache(None)
    def bootstrap(bits, segmented):
        return assemble(f'bits {bits}\norg {BOOT}\n%define SEGMENTED {int(segmented)}\n'
                        '%include "bootstrap.asm"\n', temp)

    for row in rows:
        suite = row["suite"]
        bits = int(suite[-2:])
        setup = row["setup"].replace("-", "_")
        target = bytes.fromhex(row["encoding"])
        (temp / "instruction.inc").write_text("db " + ",".join(map(str, target)))
        source = (SOURCE / f"case{bits}.asm").read_text().replace(
            '"setup.inc"', f'"setup{bits}.inc"')
        source = f"%define SETUP {setup}\n" + source
        native = assemble(source, temp)
        guest = assemble("%define GUEST\n" + source, temp)
        stem = output / suite / row["case"]
        stem.parent.mkdir(parents=True, exist_ok=True)
        stem.with_suffix(".guest").write_bytes(guest)
        image = stem.with_suffix(".elf")
        image.write_bytes(elf(bits, native, bootstrap(bits, suite not in ("u32", "m64"))))
        image.chmod(0o755)


def flags(op):
    # BSF/BSR, bit tests, BMI and logical operations leave some flags undefined.
    if op in ("bsf", "bsr"):
        return 0x440
    if op in ("bt", "bts", "btr", "btc"):
        return 0x401
    if op in ("andn", "bzhi"):
        return 0xcc1
    if op in ("mul", "imul"):
        return 0xc01
    if op in ("tzcnt", "lzcnt"):
        return 0x441
    if op == "bextr":
        return 0xc41
    if op in ("and", "or", "test", "xor"):
        return 0xcc5
    if op in ("shl", "shr", "sar", "shld", "shrd"):
        return 0x4c5
    return 0xcd5


def compare(ref, got, op):
    if len(ref) != 1056 or len(got) != 1056:
        return False
    flagdiff = int.from_bytes(ref[128:136], "little") ^ int.from_bytes(got[128:136], "little")
    if flagdiff & flags(op):
        return False
    if any(ref[a:b] != got[a:b] for a, b in ((0, 128), (136, 536), (544, 549))):
        return False
    top = (ref[547] >> 3) & 7
    for slot in range(8):
        if ref[548] & (1 << ((top + slot) % 8)):
            at = 576 + slot * 16
            if ref[at:at + 10] != got[at:at + 10]:
                return False
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["build", "reference", "check"])
    parser.add_argument("images", type=Path)
    parser.add_argument("references", type=Path, nargs="?")
    args = parser.parse_args()
    with (SOURCE / "cases.tsv").open() as table:
        rows = list(csv.DictReader(table, delimiter="\t"))
    if args.action == "build":
        with tempfile.TemporaryDirectory() as temp:
            build(rows, args.images.resolve(), Path(temp))
        return
    if args.references is None:
        parser.error("reference and check require a reference directory")
    failed = 0
    for row in rows:
        key = Path(row["suite"]) / row["case"]
        image = (args.images / key).with_suffix(".elf").resolve()
        ref = (args.references / key).with_suffix(".ref")
        result = subprocess.run([image], capture_output=True, timeout=15)
        if result.returncode or len(result.stdout) != 1056:
            print(f"{key}: exit {result.returncode}, {len(result.stdout)} snapshot bytes")
            failed += 1
        elif args.action == "reference":
            ref.parent.mkdir(parents=True, exist_ok=True)
            ref.write_bytes(result.stdout)
        elif not compare(ref.read_bytes(), result.stdout, row["mnemonic"]):
            print(f"{key}: {row['encoding']} state mismatch")
            failed += 1
    print(f"{len(rows)} cases, {failed} failed")
    raise SystemExit(bool(failed))


if __name__ == "__main__":
    main()
