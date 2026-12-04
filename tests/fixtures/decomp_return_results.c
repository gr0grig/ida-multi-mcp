#define API __declspec(noinline) __declspec(dllexport)
API __declspec(naked) int two_results(int value) {
    __asm { mov eax, [esp+4] }
    __asm { lea ecx, [eax+7] }
    __asm { ret }
}
API __declspec(naked) int consumes_both(void) {
    __asm { push 5 }
    __asm { call two_results }
    __asm { add esp, 4 }
    __asm { test eax, eax }
    __asm { jnz consume_result }
    __asm { ret }
consume_result:
    __asm { add eax, ecx }
    __asm { ret }
}
API __declspec(naked) int scratch_only(void) {
    __asm { mov eax, 2 }
    __asm { mov ecx, 8 }
    __asm { ret }
}
API __declspec(naked) int discards_scratch(void) {
    __asm { call scratch_only }
    __asm { xor ecx, ecx }
    __asm { add eax, ecx }
    __asm { ret }
}
API __declspec(naked) int preserved_ebx(void) {
    __asm { push ebx }
    __asm { mov ebx, 12 }
    __asm { mov eax, ebx }
    __asm { pop ebx }
    __asm { ret }
}
API __declspec(naked) int reads_saved(void) {
    __asm { call preserved_ebx }
    __asm { add eax, ebx }
    __asm { ret }
}
