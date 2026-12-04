/* Keep the register carrying the original pointer on both return paths. */
#define API __declspec(dllexport) __declspec(naked)
void *volatile current_allocation;
__declspec(dllexport) __declspec(noinline) void *get_input(void) { return current_allocation; }

API void *guard_null(void) {
    __asm {
        call get_input
        test eax, eax
        jnz payload
        int 3
        ret
    payload:
        mov dword ptr [eax], 7
        add eax, 4
        ret
    }
}
API void *guard_other(int mode) {
    __asm {
        call get_input
        cmp dword ptr [esp+4], 0
        jnz payload
        int 3
        ret
    payload:
        mov dword ptr [eax], 7
        add eax, 4
        ret
    }
}
API void *replace_null(void *p, void *replacement) {
    __asm {
        mov eax, [esp+4]
        test eax, eax
        jnz payload
        int 3
        mov eax, [esp+8]
        ret
    payload:
        mov dword ptr [eax], 7
        add eax, 4
        ret
    }
}
API void *guard_nonnull(void *p) {
    __asm {
        mov eax, [esp+4]
        test eax, eax
        jz empty
        int 3
        ret
    empty:
        xor eax, eax
        ret
    }
}
