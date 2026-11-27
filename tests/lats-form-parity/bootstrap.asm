; The test body starts at its original guest PC. Supply nonzero segment bases
; only for the suites with explicit segment data.
%if SEGMENTED
%if __BITS__ == 64
    mov eax, 158                ; arch_prctl(ARCH_SET_FS, data)
    mov edi, 0x1002
    mov esi, 0x109000
    syscall
    test eax, eax
    jnz failed
    mov eax, 158
    mov edi, 0x1001             ; ARCH_SET_GS
    mov esi, 0x109040
    syscall
    test eax, eax
    jnz failed
%else
    mov ecx, descriptor
    mov esi, 2
.install:
    mov eax, 123                ; modify_ldt(1, user_desc, 16)
    mov ebx, 1
    mov edx, 16
    int 0x80
    test eax, eax
    jnz failed
    add ecx, 16
    dec esi
    jnz .install
    mov ax, 0x0f
    mov fs, ax
    mov ax, 0x17
    mov gs, ax
%endif
%endif
    jmp 0x1000c3
failed:
%if __BITS__ == 64
    mov eax, 60
    mov edi, 1
    syscall
%else
    mov eax, 1
    mov ebx, 1
    int 0x80
descriptor:
    dd 1, 0x109000, 0xfffff, 0x51
    dd 2, 0x109040, 0xfffff, 0x51
%endif
