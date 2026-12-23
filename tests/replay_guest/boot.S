# 32-bit multiboot entry, page tables, long mode. Identity map and "direct map" cover the first 1 GiB
# with 2 MiB pages; pt_vm maps 4 KiB pages at VM_BASE.
.set MAGIC, 0x1BADB002
.set FLAGS, 3
.section .multiboot, "a"
.align 4
.long MAGIC, FLAGS, -(MAGIC + FLAGS)

.section .bss
.align 4096
pml4: .skip 4096
pdpt_lo: .skip 4096
pd_lo: .skip 4096
pdpt_vm: .skip 4096
pd_vm: .skip 4096
.globl pt_vm
pt_vm: .skip 4096
.skip 16384
stack_top:

.section .data
.align 16
gdt: .quad 0, 0x00af9b000000ffff, 0x00cf93000000ffff
gdt_ptr: .word . - gdt - 1
.long gdt

.text
.code32
.globl _start
_start:
    cli
    mov $stack_top, %esp
    movl $pdpt_lo + 3, pml4
    movl $pdpt_lo + 3, pml4 + 273 * 8
    movl $pdpt_vm + 3, pml4 + 402 * 8
    movl $pd_lo + 3, pdpt_lo
    movl $pd_vm + 3, pdpt_vm
    movl $pt_vm + 3, pd_vm
    mov $0x83, %eax
    xor %ecx, %ecx
1:  mov %eax, pd_lo(, %ecx, 8)
    add $0x200000, %eax
    inc %ecx
    cmp $512, %ecx
    jne 1b
    mov $pml4, %eax
    mov %eax, %cr3
    mov %cr4, %eax
    or $0x40620, %eax                   # OSXSAVE OSXMMEXCPT OSFXSR PAE
    mov %eax, %cr4
    mov $0xc0000080, %ecx
    rdmsr
    or $0x100, %eax
    wrmsr
    mov %cr0, %eax
    and $~4, %eax
    or $0x80010003, %eax
    mov %eax, %cr0
    lgdt gdt_ptr
    ljmp $8, $start64
.code64
start64:
    mov $16, %eax
    mov %eax, %ds
    mov %eax, %es
    mov %eax, %ss
    mov $stack_top, %rsp
    xor %ecx, %ecx
    xgetbv
    or $7, %eax
    xsetbv
    call main
1:  hlt
    jmp 1b

# Position-independent payload: main() copies it to a data page and runs it through two mappings.
.globl pcrel_code, pcrel_end
pcrel_code: movq %rdi, (%rsi)
    ret
pcrel_end:

.globl on_trap, on_fault, on_irq0
on_trap: iretq
on_fault:                               # page fault: step over the only instruction that causes one
    add $8, %rsp
    addq $3, (%rsp)
    iretq
on_irq0:
    push %rax
    mov $0x20, %al
    out %al, $0x20
    incl ticks
    pop %rax
    iretq

# trap_on(rsp): take an int3 with the stack at rsp. The trap and its return address are always the same.
.globl trap_on, trap_insn
trap_on:
    mov %rsp, %r11
    mov %rdi, %rsp
trap_insn: int3
    mov %r11, %rsp
    ret

# irq_on(rsp): spin with interrupts on until one timer tick lands on the stack at rsp.
.globl irq_on
irq_on:
    mov %rsp, %r11
    mov %rdi, %rsp
    mov ticks, %eax
    sti
1:  cmp ticks, %eax
    je 1b
    cli
    mov %r11, %rsp
    ret

# call_on(rsp): the only stack write at rsp - 8 is this call's return address.
.globl call_on, w_call
call_on:
    mov %rsp, %r11
    mov %rdi, %rsp
w_call: call 1f
1:  mov %r11, %rsp
    ret
.section .note.GNU-stack, "", @progbits
