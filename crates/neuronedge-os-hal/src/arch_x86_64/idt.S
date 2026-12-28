.section .bss.idt,"aw",@nobits
.balign 4096
hal_idt: .skip 4096
hal_tss: .skip 104
.balign 16
.skip 16384
hal_ist_top:
.section .rodata.idt,"a"
hal_idtr: .word 4095
.quad hal_idt
msg: .asciz "NEURONEDGE_OS_HAL_FAULT vector="
rip_msg: .asciz " rip=0x"
err_msg: .asciz " err=0x"
cr_msg: .asciz " cr2=0x"
.section .text.idt,"ax"
.code64
.global hal_install_idt
hal_install_idt:
 lea rax,[rip+hal_ist_top]
 mov [rip+hal_tss+36],rax
 mov word ptr [rip+hal_tss+102],104
 lea rdi,[rip+hal_tss_desc]
 lea rax,[rip+hal_tss]
 mov word ptr [rdi],103
 mov [rdi+2],ax
 shr rax,16
 mov [rdi+4],al
 mov byte ptr [rdi+5],0x89
 mov [rdi+7],ah
 mov ax,24
 ltr ax
.macro gate n ist
 lea rdi,[rip+hal_idt+16*\n]
 lea rax,[rip+fault\n]
 mov [rdi],ax
 mov word ptr [rdi+2],8
 mov byte ptr [rdi+4],\ist
 mov byte ptr [rdi+5],0x8e
 shr rax,16
 mov [rdi+6],ax
 shr rax,16
 mov [rdi+8],eax
.endm
 gate 0 0
 gate 6 0
 gate 7 0
 gate 8 1
 gate 13 0
 gate 14 1
 lidt [rip+hal_idtr]
 ret
fault0: push 0
 push 0
 jmp fatal
fault6: push 0
 push 6
 jmp fatal
fault7: push 0
 push 7
 jmp fatal
fault8: push 8
 jmp fatal
fault13: push 13
 jmp fatal
fault14: push 14
fatal:
 cli
 cld
 lock inc dword ptr [rip+{depth}]
 mov rax,cr0
 or rax,8
 mov cr0,rax
 mov r12,cr2
 lea rsi,[rip+msg]
 call puts_hal
 mov eax,[rsp]
 cmp eax,10
 jb 1f
 mov al,49
 call put_hal
 mov eax,[rsp]
 sub al,10
1:
 add al,48
 call put_hal
 lea rsi,[rip+rip_msg]
 call puts_hal
 mov r8,[rsp+16]
 call hex_hal
 lea rsi,[rip+err_msg]
 call puts_hal
 mov r8,[rsp+8]
 call hex_hal
 lea rsi,[rip+cr_msg]
 call puts_hal
 mov r8,r12
 call hex_hal
 mov al,10
 call put_hal
 mov edi,3
// Terminal only. Abandon the fault/panic frame, even when it was on the
// private stack. No return address or Rust reference survives this jump.
.global hal_terminal_exit
hal_terminal_exit:
 cli
 cld
 mov ebx,edi
 lea rsp,[rip+hal_ist_top]
 lea rax,[rip+hal_vault_root]
 mov cr3,rax
 xor eax,eax
 lea rdi,[rip+__vault_page]
 mov ecx,512
 rep stosq
 lea rdi,[rip+__vault_stack_bottom]
 mov ecx,2048
 rep stosq
 // A nonzero readback must never report an ordinary exit.
 lea rdi,[rip+__vault_page]
 mov ecx,512
 repe scasq
 jne .Lwipe_failed
 lea rdi,[rip+__vault_stack_bottom]
 mov ecx,2048
 repe scasq
 je .Lwiped
.Lwipe_failed:
 mov ebx,127
.Lwiped:
 lea rax,[rip+hal_network_root]
 mov cr3,rax
 // No ISR resumes. Enable the boot x87/SSE state solely for terminal scrub.
 clts
 call {scrub}
 mov rax,cr0
 or rax,8
 mov cr0,rax
 mov eax,ebx
 xor ebx,ebx
 xor ecx,ecx
 xor edx,edx
 xor esi,esi
 xor edi,edi
 xor ebp,ebp
 xor r8d,r8d
 xor r9d,r9d
 xor r10d,r10d
 xor r11d,r11d
 xor r12d,r12d
 xor r13d,r13d
 xor r14d,r14d
 xor r15d,r15d
 out 0xf4,eax
 mov al,0xfe
 out 0x64,al
2: hlt
 jmp 2b
puts_hal:
 lodsb
 test al,al
 jz 3f
 call put_hal
 jmp puts_hal
3: ret
hex_hal:
 mov r9d,16
4:
 rol r8,4
 mov eax,r8d
 and al,15
 cmp al,10
 jb 5f
 add al,39
5: add al,48
 call put_hal
 dec r9d
 jnz 4b
 ret
put_hal:
 mov r10b,al
 mov dx,0x3fd
 mov ecx,65536
6: in al,dx
 test al,32
 jnz 7f
 loop 6b
 ret
7: mov dx,0x3f8
 mov al,r10b
 out dx,al
 ret
