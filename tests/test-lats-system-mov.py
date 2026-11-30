"""Check a lats-system-mov.S kernel against its LATX_QUICKTRANS_TB_TRACE log.

Run once in ordinary guest state and once in nested guest state with CR read
intercepts disabled. For both runs, use LATX_QUICKTRANS=all, LATX_QUICKTRANS_STRICT=all and
LATX_QUICKTRANS_TB_TRACE=1. Check isa-debug-exit status 3, then run
python3 tests/test-lats-system-mov.py kernel.elf trace.log on an x86 binutils host.
"""
import argparse
from pathlib import Path
import re
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kernel", type=Path)
    parser.add_argument("trace", type=Path)
    args = parser.parse_args()
    symbols = subprocess.check_output(["nm", "-n", args.kernel], text=True)
    bounds = {name: int(addr, 16) for addr, name in
              re.findall(r"^(\w+) \w (mov_begin|mov_end)$", symbols, re.M)}
    first, last = bounds["mov_begin"], bounds["mov_end"]
    # Include the conditional jump after the final CR read; it consumes CF.
    asm = subprocess.check_output(
        ["objdump", "-d", "--no-show-raw-insn", f"--start-address={first}",
         f"--stop-address={last + 15}", args.kernel], text=True)
    count = sum(int(pc, 16) <= last for pc in
                re.findall(r"^\s*([0-9a-f]+):\s+[a-z]", asm, re.M))
    if count < 10:
        raise SystemExit("Cannot identify the nine moves and following branch")
    hits = [(int(pc, 16), int(n)) for pc, n in re.findall(
        r"\[QT\] system hit pc=0x([0-9a-f]+) cpl=0 icount=(\d+)", args.trace.read_text())]
    if (first, count) not in hits or any(first < pc <= last for pc, _ in hits):
        raise SystemExit(f"Expected one {count}-instruction block starting at {first:#x}")
    print(f"Passed: {count} instructions in the block starting at {first:#x}")


if __name__ == "__main__":
    main()
