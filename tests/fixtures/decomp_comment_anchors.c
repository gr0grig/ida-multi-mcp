/* Hex-Rays maps both stack writes and the indirect call to one return statement. */
__declspec(dllexport) __declspec(naked) int shared_line(int (__cdecl *callback)(void)) {
    __asm {
        push ebp
        mov ebp, esp
        sub esp, 8
        mov dword ptr [ebp-8], 1
        mov dword ptr [ebp-4], 2
        call dword ptr [ebp+8]
        leave
        ret
    }
}
