/*
 * Go's g, in a thread-local variable reached through TLSDESC: the only model with which musl loads
 * a library by dlopen.
 *
 * runtime·load_g and runtime·save_g jump here with the caller's stack pointer and may change x0
 * and x27 alone. Go keeps a frame pointer at [sp, #-8], so the stack pointer moves down before
 * anything is stored; the linker's nosplit check does not see these 32 bytes, nor the 16 of
 * musl's resolver, which changes x0 alone.
 */

	.section .tbss,"awT",%nobits
	.p2align 3
	.type concord_g, %object
	.size concord_g, 8
concord_g:
	.zero 8

	.macro address_of_g
	sub sp, sp, #32
	stp x1, x30, [sp]
	adrp x0, :tlsdesc:concord_g
	ldr x1, [x0, :tlsdesc_lo12:concord_g]
	add x0, x0, :tlsdesc_lo12:concord_g
	.tlsdesccall concord_g
	blr x1
	mrs x1, tpidr_el0
	add x0, x1, x0
	ldp x1, x30, [sp]
	add sp, sp, #32
	.endm

	.text
	.p2align 2
	.globl concord_load_g
	.hidden concord_load_g
	.type concord_load_g, %function
concord_load_g:
	address_of_g
	ldr x28, [x0]
	ret
	.size concord_load_g, .-concord_load_g

	.globl concord_save_g
	.hidden concord_save_g
	.type concord_save_g, %function
concord_save_g:
	address_of_g
	str x28, [x0]
	ret
	.size concord_save_g, .-concord_save_g

	.section .note.GNU-stack,"",%progbits
