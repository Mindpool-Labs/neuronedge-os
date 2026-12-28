.section .note.Xen,"a",@note
.balign 4
.long 4,4,18
.asciz "Xen"
.long _start_pvh

.section .bss.pvh,"aw",@nobits
.balign 4096
.global hal_network_root, hal_vault_root, hal_tables_end
hal_network_root: .skip 4096
pdpt: .skip 4096
pds: .skip 4*4096
pts: .skip 2048*4096
hal_vault_root: .skip 4096
vault_pdpt: .skip 4096
vault_pd: .skip 4096
vault_pt: .skip 4096
hal_tables_end:

.section .text.pvh,"ax"
.code32
.global _start_pvh
_start_pvh:
 cli
 cld
 mov ebp,ebx
 mov edi,offset __bss_start
 mov ecx,offset __bss_end
 sub ecx,edi
 xor eax,eax
 rep stosb
 mov eax,offset pdpt
 or eax,3
 mov [hal_network_root],eax
 mov edi,offset pdpt
 mov eax,offset pds
 or eax,3
 mov ecx,4
1:
 stosd
 add edi,4
 add eax,4096
 loop 1b
 mov edi,offset pds
 mov eax,offset pts
 or eax,3
 mov ecx,2048
2:
 stosd
 add edi,4
 add eax,4096
 loop 2b
 // Every leaf defaults to supervisor RW + NX. Never use global pages.
 mov edi,offset pts
 xor ebx,ebx
3:
 mov eax,ebx
 or eax,3
 mov edx,0x80000000
 test ebx,ebx
 jz 6f
 cmp ebx,offset __heap_guard
 je 6f
 cmp ebx,offset __stack_guard
 je 6f
 cmp ebx,offset __vault_page
 jb .Lmmio
 cmp ebx,offset __vault_stack_top
 jb 6f
.Lmmio:
 cmp ebx,{mmio_start}
 jb 4f
 or eax,24 // PCD | PWT
 jmp 7f
4:
 // Both roots expose page-table storage read-only after CR0.WP is set.
 cmp ebx,offset hal_network_root
 jb .Lsections
 cmp ebx,offset hal_tables_end
 jae .Lsections
 and eax,-3
 jmp 7f
.Lsections:
 cmp ebx,offset __text_start
 jb 7f
 cmp ebx,offset __text_end
 jae 5f
 xor edx,edx
 and eax,-3
 jmp 7f
5:
 cmp ebx,offset __rodata_start
 jb 7f
 cmp ebx,offset __rodata_end
 jae 7f
 and eax,-3
 jmp 7f
6:
 xor eax,eax
 xor edx,edx
7:
 stosd
 mov eax,edx
 stosd
 add ebx,4096
 jnz 3b
 // Clone only the first-GiB path to the private leaf.
 mov esi,offset pdpt
 mov edi,offset vault_pdpt
 mov ecx,2048
 rep movsd
 mov eax,offset vault_pdpt
 or eax,3
 mov [hal_vault_root],eax
 mov eax,offset vault_pd
 or eax,3
 mov [vault_pdpt],eax
 mov ebx,offset __vault_page
 shr ebx,21
 mov esi,ebx
 shl esi,12
 add esi,offset pts
 mov edi,offset vault_pt
 mov ecx,1024
 rep movsd
 mov eax,offset vault_pt
 or eax,3
 mov [vault_pd+ebx*8],eax
 mov eax,offset __vault_page
.Lprivate:
 mov ebx,eax
 shr ebx,12
 and ebx,511
 or eax,3
 mov [vault_pt+ebx*8],eax
 mov dword ptr [vault_pt+ebx*8+4],0x80000000
 and eax,-4096
 add eax,4096
 cmp eax,offset __vault_stack_guard
 jne .Lnext
 mov eax,offset __vault_stack_bottom
.Lnext:
 cmp eax,offset __vault_stack_top
 jb .Lprivate
 lgdt [hal_gdtr]
 mov eax,cr4
 or eax,0x20
 mov cr4,eax
 mov eax,offset hal_network_root
 mov cr3,eax
 mov ecx,0xc0000080
 rdmsr
 or eax,0x900
 wrmsr
 mov eax,cr0
 and eax,-13
 or eax,0x80010003
 mov cr0,eax
 .byte 0xea
 .long _start64
 .word 8
.code64
_start64:
 mov ax,16
 mov ds,ax
 mov es,ax
 mov ss,ax
 xor eax,eax
 mov fs,ax
 mov gs,ax
 lea rsp,[rip+__stack_top]
 mov eax,1
 cpuid
 mov rax,cr4
 or eax,0x600
 test ecx,0x04000000
 jz 8f
 or eax,0x40000
 mov cr4,rax
 xor ecx,ecx
 xor edx,edx
 mov eax,3
 xsetbv
 jmp 9f
8:
 mov cr4,rax
9:
 fninit
 ldmxcsr [rip+hal_mxcsr]
 call hal_install_idt
 mov edi,ebp
 xor ebp,ebp
 call neuronedge_os_pvh_entry
 ud2
.section .data.pvh,"aw"
.balign 8
hal_gdt:
 .quad 0,0x00af9b000000ffff,0x00cf93000000ffff
.global hal_tss_desc
hal_tss_desc: .quad 0,0
hal_gdtr:
 .word 39
 .long hal_gdt
.balign 4
hal_mxcsr: .long 0x1f80
