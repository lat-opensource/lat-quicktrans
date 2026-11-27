%ifidn SETUP, frame
    mov esp,0x109068
    mov ebp,0x109050
%elifidn SETUP, flat_xlat
    mov ebx,0x109000
    mov al,0x2
%elifidn SETUP, base
%elifidn SETUP, zero_base
    mov ebp,0x0
%elifidn SETUP, high_base
    mov rbp,0x100000000
%elifidn SETUP, low_xlat
    mov ebx,0x5
    mov al,0x3
%elifidn SETUP, high_xlat
    mov rbx,0x100000005
    mov al,0x3
%else
%error Unknown setup
%endif
