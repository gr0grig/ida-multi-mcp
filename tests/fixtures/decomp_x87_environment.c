__declspec(dllexport, naked) void update_status(unsigned status)
{
    __asm {
        push ebp
        mov ebp, esp
        sub esp, 28
        fnstenv [ebp-28]
        mov eax, [ebp+8]
        mov [ebp-24], eax
        fldenv [ebp-28]
        mov esp, ebp
        pop ebp
        ret
    }
}

__declspec(noinline) unsigned convert_control(unsigned flags)
{
    return (flags << 1) & 0xC3F;
}

__declspec(dllexport, naked) void update_control(unsigned control)
{
    __asm {
        push ebp
        mov ebp, esp
        sub esp, 28
        push esi
        fnstenv [ebp-28]
        push 0x31f
        call convert_control
        mov esi, eax
        not esi
        and esi, [ebp-28]
        push [ebp+8]
        call convert_control
        add esp, 8
        or esi, eax
        mov [ebp-28], esi
        fldenv [ebp-28]
        pop esi
        mov esp, ebp
        pop ebp
        ret
    }
}

__declspec(dllexport, naked) unsigned classify_control(void)
{
    __asm {
        push edx
        fnstcw [esp]
        jz special
        movzx eax, word ptr [esp]
        add esp, 4
        ret
    special:
        mov eax, 0xDEAD
        add esp, 4
        ret
    }
}
