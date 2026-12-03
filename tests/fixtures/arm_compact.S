/* Hand-authored Arm EHABI scope records for testing the platform unwinder. */
.syntax unified
.arm
.text
.macro scope length, offset
#if PRINDEX == 2
.word \length
.word \offset
#else
.hword \length
.hword \offset
#endif
.endm

/* Include the return PC in the exception scope. */
.globl compact_catch
.type compact_catch,%function
compact_catch:
.fnstart
.save {r4,lr}
push {r4,lr}
.Lcatch_begin:
bl raise_case
nop
.Lcatch_end:
pop {r4,pc}
.globl compact_typed_pad
compact_typed_pad:
bl __cxa_begin_catch
ldr r4,[r0]
bl __cxa_end_catch
mov r0,r4
pop {r4,pc}
.globl compact_any_pad
compact_any_pad:
bl __cxa_begin_catch
bl __cxa_end_catch
mov r0,#29
pop {r4,pc}
.size compact_catch,.-compact_catch
.personalityindex PRINDEX
.handlerdata
scope .Lcatch_end-.Lcatch_begin+1,.Lcatch_begin-compact_catch
.reloc ., R_ARM_PREL31, compact_typed_pad
.word 0x80000000
.word _ZTI10FirstError(TARGET2)
scope .Lcatch_end-.Lcatch_begin+1,.Lcatch_begin-compact_catch
.reloc ., R_ARM_PREL31, compact_any_pad
.word 0
.word 0xffffffff
.word 0
.fnend

.text
.globl compact_cleanup
.type compact_cleanup,%function
compact_cleanup:
.fnstart
.save {r4,lr}
push {r4,lr}
.Lcleanup_begin:
bl raise_case
nop
.Lcleanup_end:
pop {r4,pc}
.globl compact_cleanup_pad
compact_cleanup_pad:
bl note_cleanup
bl __cxa_end_cleanup
.size compact_cleanup,.-compact_cleanup
.personalityindex PRINDEX
.handlerdata
scope .Lcleanup_end-.Lcleanup_begin,.Lcleanup_begin-compact_cleanup
.reloc ., R_ARM_PREL31, compact_cleanup_pad
.word 0
.word 0
.fnend

.text
.globl compact_spec
.type compact_spec,%function
compact_spec:
.fnstart
.save {r4,lr}
push {r4,lr}
.Lspec_begin:
bl raise_case
nop
.Lspec_end:
pop {r4,pc}
.size compact_spec,.-compact_spec
.personalityindex PRINDEX
.handlerdata
scope .Lspec_end-.Lspec_begin,.Lspec_begin-compact_spec+1
.word 1
.word _ZTI10FirstError(TARGET2)
.word 0
.fnend
.text
.globl compact_barrier
.type compact_barrier,%function
compact_barrier:
.fnstart
.save {r4,lr}
push {r4,lr}
.Lbarrier_begin:
bl raise_case
nop
.Lbarrier_end:
pop {r4,pc}
.size compact_barrier,.-compact_barrier
.personalityindex PRINDEX
.handlerdata
scope .Lbarrier_end-.Lbarrier_begin+1,.Lbarrier_begin-compact_barrier
.word 0
.word 0xfffffffe
.word 0
.fnend
.section .note.GNU-stack,"",%progbits
