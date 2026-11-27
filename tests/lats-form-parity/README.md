# LATS instruction form regressions

The manifest preserves the bytes and initial state for 1,143 x86 inputs,
including two initial states for the same encoding. Each test places its
instruction at the original address and records a 1,056-byte state snapshot.
The segmented suites use FS.base = 0x109000 and GS.base = 0x109040.

Build on a machine with Python 3 and NASM. Generate the references on native
x86-64 Linux with 32-bit compatibility and modify_ldt enabled.

    python3 replay.py build /tmp/qt-images
    python3 replay.py reference /tmp/qt-images /tmp/qt-refs

For a Linux guest, copy the images and references to the guest and run

    python3 replay.py check /tmp/qt-images /tmp/qt-refs

The CPU translation mode is selected when starting LATS. Run separate old-path
and Quicktrans guests with one vCPU and with two vCPUs and MTTCG. For Quicktrans,
set both LATX_QUICKTRANS and LATX_QUICKTRANS_STRICT to all and disable AOT and TU.
For an old-path reference use LATX_QUICKTRANS=off and LATX_QUICKTRANS_STRICT=off.

Build also produces raw .guest files alongside the ELF images for the LATS
system-mode fixture. Load the raw body at 0x1000c3 in guest RAM. The state
snapshot starts at 0x108000. The 64-bit fixture reads the debug port stream.
The 32-bit fixture runs at CPL3 and collects the snapshot immediately before
the debug port sequence. The ELF runner uses Linux system calls for output.

Comparison covers general registers, defined flags selected for the instruction,
XMM registers, MXCSR, the 128-byte data region, x87 control/status/tag state,
and each occupied x87 stack slot. Padding and x87 instruction pointers are
excluded. A short snapshot or a nonzero ELF exit fails the case.
