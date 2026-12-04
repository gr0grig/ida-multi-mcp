/* The headless test assigns shared_tail as a tail chunk of owner. */
#pragma code_seg(push, ".tail")
__declspec(dllexport, naked) void shared_tail(void)
{
    __asm {
        mov eax, [ecx+8]
        mov edx, [ecx]
        ret
    }
}
#pragma code_seg(pop)

__declspec(dllexport, naked) void owner(void)
{
    __asm {
        mov edx, 0x11223344
        mov eax, ecx
        ret
    }
}

__declspec(dllexport, naked) void other_owner(void)
{
    __asm {
        xor eax, eax
        ret
    }
}
