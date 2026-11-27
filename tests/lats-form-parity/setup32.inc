%ifidn SETUP, indexed_pair
    mov dword [0x109010],0x13579bdf
    mov dword [0x109014],0x2468abcd
    mov dword [0x109050],0x98fedcba
    mov dword [0x109054],0x86421357
    mov ebx,0x10004
    mov ebp,0x10004
    mov esi,0x1000c
    mov edi,0x1000c
%elifidn SETUP, indexed_single
    mov dword [0x109010],0x13579bdf
    mov dword [0x109014],0x2468abcd
    mov dword [0x109050],0x98fedcba
    mov dword [0x109054],0x86421357
    mov ebx,0x10010
    mov ebp,0x10010
    mov esi,0x10010
    mov edi,0x10010
%elifidn SETUP, offset16
    mov ebp,0x11220005
    mov edi,0x22440007
%elifidn SETUP, zero_base
    mov ebp,0x0
%elifidn SETUP, low_xlat
    mov ebx,0x5
    mov al,0x3
%elifidn SETUP, high_xlat
    mov ebx,0x12340005
    mov al,0x3
%elifidn SETUP, flat_xlat
    mov ebx,0x109000
    mov al,0x2
%elifidn SETUP, base
%else
%error Unknown setup
%endif
