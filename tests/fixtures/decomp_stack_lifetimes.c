#define API __declspec(dllexport) __declspec(noinline)
API int inspect(void *const *slot) { return *slot != 0; }

API __declspec(naked) int reused(void *first, void *second) {
    __asm {
        push ebp
        mov ebp, esp
        sub esp, 8
        mov eax, [ebp+8]
        mov [ebp-4], eax
        lea eax, [ebp-4]
        push eax
        call inspect
        add esp, 4
        mov [ebp-8], eax
        mov eax, [ebp+12]
        mov [ebp-4], eax
        lea eax, [ebp-4]
        push eax
        call inspect
        add esp, 4
        add eax, [ebp-8]
        mov esp, ebp
        pop ebp
        ret
    }
}
