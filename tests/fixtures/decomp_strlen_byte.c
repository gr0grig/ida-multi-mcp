#define API __declspec(dllexport) __declspec(naked)
#define LENGTH_SCAN                 \
    __asm mov ecx, [esp+4]          \
    __asm lea edx, [ecx+1]          \
    __asm scan_next:                \
    __asm mov al, [ecx]             \
    __asm inc ecx                   \
    __asm test al, al               \
    __asm jnz scan_next             \
    __asm sub ecx, edx

API void trim(char *name) {
    LENGTH_SCAN
    __asm cmp ecx, 4
    __asm jl done
    __asm sub ecx, 4
    __asm mov [edx+ecx-1], al
    __asm done:
    __asm ret
}

API void overwritten(char *name) {
    LENGTH_SCAN
    __asm mov al, [esp+8]
    __asm mov [edx+ecx-1], al
    __asm ret
}

API void alternate_path(char *name, int alternate) {
    __asm cmp dword ptr [esp+8], 0
    __asm jne store_byte
    LENGTH_SCAN
    __asm store_byte:
    __asm mov [edx+ecx-1], al
    __asm ret
}
