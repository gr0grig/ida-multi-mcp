#define API __declspec(dllexport) __declspec(naked)
#define CHECK_WORD  __asm pop eax  \
    __asm and ax, 7fh              \
    __asm cmp ax, 7fh              \
    __asm sete al                 \
    __asm movzx eax, al           \
    __asm ret

API unsigned control(void) {
    __asm sub esp, 4
    __asm fnstcw word ptr [esp]
    CHECK_WORD
}

API unsigned conditional(unsigned use_fpu) {
    __asm sub esp, 4
    __asm cmp dword ptr [esp+8], 0
    __asm je read_slot
    __asm fnstcw word ptr [esp]
read_slot:
    CHECK_WORD
}

API unsigned other_slot(void) {
    __asm sub esp, 4
    __asm fnstcw word ptr [esp+2]
    CHECK_WORD
}

API unsigned full_dword(void) {
    __asm sub esp, 4
    __asm fnstcw word ptr [esp]
    __asm pop eax
    __asm and eax, 1007fh
    __asm ret
}
