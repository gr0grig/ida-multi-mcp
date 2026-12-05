#define API __declspec(noinline) __declspec(dllexport)

API __declspec(naked) void x87_scale_input(void) {
    __asm { fldl2e }
    __asm { xor edx, edx }
    __asm { fmulp st(1), st(0) }
    __asm { ret }
}
API __declspec(naked) void x87_replace_input(void) {
    __asm { fld1 }
    __asm { fst st(1) }
    __asm { fstp st(0) }
    __asm { ret }
}
API __declspec(naked) void x87_replace_after_pop(void) {
    __asm { fstp st(0) }
    __asm { fst st(1) }
    __asm { ret }
}
API __declspec(naked) void x87_copy_input(void) {
    __asm { fld st(1) }
    __asm { fst st(2) }
    __asm { ret }
}
API __declspec(naked) void x87_replace_after_compare(void) {
    __asm { fcompp }
    __asm { fst st(1) }
    __asm { ret }
}
API __declspec(naked) void x87_rotate_stack(void) {
    __asm { fincstp }
    __asm { fst st(1) }
    __asm { xor edx, edx }
    __asm { ret }
}
API __declspec(naked) unsigned read_x87_status(void) {
    __asm { fnstsw ax }
    __asm { movzx eax, ax }
    __asm { ret }
}
API __declspec(naked) unsigned vector_sign_mask(const void *source) {
    __asm { mov eax, [esp+4] }
    __asm { vmovdqu ymm0, [eax] }
    __asm { vpmovmskb edx, ymm0 }
    __asm { mov eax, edx }
    __asm { add eax, ecx }
    __asm { ret }
}

API __declspec(naked) unsigned vector_find_zero(void) {
    __asm {
        vxorps ymm1, ymm1, ymm1
    compare_block:
        vpcmpeqb ymm0, ymm1, [ecx]
        vpmovmskb eax, ymm0
        test eax, eax
        jnz finished
        add ecx, 32
        dec edx
        jnz compare_block
    finished:
        vzeroupper
        ret
    }
}
