/* The headless test assigns shared_tail as a tail chunk of owner. */
__declspec(dllexport) unsigned shared_value = 47;
__declspec(dllexport, naked) void shared_target(void)
{
    __asm ret
}
#pragma code_seg(push, ".tail")
__declspec(dllexport, naked) void shared_tail(void)
{
    __asm {
        mov eax, [ecx+8]
        mov edx, [ecx]
        call shared_target
        call shared_target
        mov eax, shared_value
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

__declspec(dllexport, naked) void recursive(void)
{
    __asm {
        test ecx, ecx
        jz done
        dec ecx
        call recursive
done:
        ret
    }
}

__declspec(dllexport, naked) void graph_root(void)
{
    __asm {
        call owner
        call recursive
        ret
    }
}

__declspec(dllexport, naked) void indirect_only(void)
{
    __asm {
        push esi
        mov esi, ecx
        call esi
        call dword ptr [esi+4]
        pop esi
        ret
    }
}
