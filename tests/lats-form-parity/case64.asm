bits 64
org 0x1000c3
%define data 0x109000
%define obs 0x108000
%define dst 0x109040
default abs
mov rsp,0x200000
fninit
fld1
fld1
mov eax,0x1f80
mov [data+32],eax
ldmxcsr [data+32]
mov rax,0x400000003f800000
mov [data],rax
mov rax,0x3ff0000000000000
mov [data+8],rax
mov rax,0x4010000040000000
mov [data+16],rax
mov rax,0x405000003f800000
mov [data+24],rax
movdqu xmm0,[data+0]
movdqu xmm1,[data+16]
movdqu xmm2,[data+0]
movdqu xmm3,[data+16]
movdqu xmm4,[data+0]
movdqu xmm5,[data+16]
movdqu xmm6,[data+0]
movdqu xmm7,[data+16]
movdqu xmm8,[data+0]
movdqu xmm9,[data+16]
movdqu xmm10,[data+0]
movdqu xmm11,[data+16]
movdqu xmm12,[data+0]
movdqu xmm13,[data+16]
movdqu xmm14,[data+0]
movdqu xmm15,[data+16]
mov eax,0x1032
mov ebx,7
mov ecx,3
xor edx,edx
mov esi,data
mov edi,dst
mov ebp,data
mov r8d,8
mov r9d,9
mov r10d,10
mov r11d,11
mov r12d,12
mov r13d,13
mov r14d,14
mov r15d,15

%include "setup.inc"
push 0x203
popfq
jmp near target
target:
%include "instruction.inc"

jmp near observed
observed:
mov [obs+0],rax
mov [obs+8],rbx
mov [obs+16],rcx
mov [obs+24],rdx
mov [obs+32],rsi
mov [obs+40],rdi
mov [obs+48],rbp
mov [obs+56],rsp
mov [obs+64],r8
mov [obs+72],r9
mov [obs+80],r10
mov [obs+88],r11
mov [obs+96],r12
mov [obs+104],r13
mov [obs+112],r14
mov [obs+120],r15
pushfq
pop qword [obs+128]
cld
movdqu [obs+144],xmm0
movdqu [obs+160],xmm1
movdqu [obs+176],xmm2
movdqu [obs+192],xmm3
movdqu [obs+208],xmm4
movdqu [obs+224],xmm5
movdqu [obs+240],xmm6
movdqu [obs+256],xmm7
movdqu [obs+272],xmm8
movdqu [obs+288],xmm9
movdqu [obs+304],xmm10
movdqu [obs+320],xmm11
movdqu [obs+336],xmm12
movdqu [obs+352],xmm13
movdqu [obs+368],xmm14
movdqu [obs+384],xmm15
stmxcsr [obs+400]
mov rsi,data
mov rdi,obs+408
mov ecx,16
rep movsq
fxsave64 [obs+544]

%ifdef GUEST
mov esi,obs
mov ecx,1056
mov edx,0xe9
rep outsb
mov eax,7
out 0xf4,eax
hlt
%else
mov eax,1
mov edi,1
mov esi,obs
mov edx,1056
syscall
mov eax,60
xor edi,edi
syscall
%endif
