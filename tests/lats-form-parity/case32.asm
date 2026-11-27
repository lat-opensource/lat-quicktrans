bits 32
org 0x1000c3
%define data 0x109000
%define obs 0x108000
%define dst 0x109040
default abs
mov esp,0x200000
fninit
fld1
fld1
mov eax,0x1f80
mov [data+32],eax
ldmxcsr [data+32]
mov dword [data+0],1065353216
mov dword [data+4],1073741824
mov dword [data+8],0
mov dword [data+12],1072693248
mov dword [data+16],1074790400
mov dword [data+20],1072693248
mov dword [data+24],1073741824
mov dword [data+28],1074790400
movdqu xmm0,[data+0]
movdqu xmm1,[data+16]
movdqu xmm2,[data+0]
movdqu xmm3,[data+16]
movdqu xmm4,[data+0]
movdqu xmm5,[data+16]
movdqu xmm6,[data+0]
movdqu xmm7,[data+16]
mov eax,0x1032
mov ebx,7
mov ecx,3
xor edx,edx
mov esi,data
mov edi,dst
mov ebp,data

%include "setup.inc"
push 0x203
popfd
jmp near target
target:
%include "instruction.inc"
jmp short next
next:
mov [obs+0],eax
mov [obs+8],ebx
mov [obs+16],ecx
mov [obs+24],edx
mov [obs+32],esi
mov [obs+40],edi
mov [obs+48],ebp
mov [obs+56],esp
pushfd
pop dword [obs+128]
cld
movdqu [obs+144],xmm0
movdqu [obs+160],xmm1
movdqu [obs+176],xmm2
movdqu [obs+192],xmm3
movdqu [obs+208],xmm4
movdqu [obs+224],xmm5
movdqu [obs+240],xmm6
movdqu [obs+256],xmm7
stmxcsr [obs+400]
mov esi,data
mov edi,obs+408
mov ecx,32
rep movsd
fxsave [obs+544]

%ifdef GUEST
mov esi,obs
mov ecx,1056
mov edx,0xe9
rep outsb
mov eax,7
out 0xf4,eax
hlt
%else
mov eax,4
mov ebx,1
mov ecx,obs
mov edx,1056
int 0x80
mov eax,1
xor ebx,ebx
int 0x80
%endif
