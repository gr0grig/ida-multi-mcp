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

__declspec(dllexport, naked) unsigned folded_control(void)
{
    __asm {
        push ebp
        mov ebp, esp
        sub esp, 8
        mov word ptr [ebp-4], 0
        fnstcw [ebp-4]
        movzx eax, word ptr [ebp-4]
        push eax
        call convert_control
        mov esp, ebp
        pop ebp
        ret
    }
}

__declspec(dllexport, naked) unsigned overwritten_control(void)
{
    __asm {
        push ebp
        mov ebp, esp
        sub esp, 8
        fnstcw [ebp-4]
        mov word ptr [ebp-4], 0
        movzx eax, word ptr [ebp-4]
        push eax
        call convert_control
        mov esp, ebp
        pop ebp
        ret
    }
}

__declspec(dllexport, naked) unsigned bypassed_control(int skip)
{
    __asm {
        push ebp
        mov ebp, esp
        sub esp, 8
        mov word ptr [ebp-4], 0
        cmp dword ptr [ebp+8], 0
        jne read_word
        fnstcw [ebp-4]
    read_word:
        movzx eax, word ptr [ebp-4]
        push eax
        call convert_control
        mov esp, ebp
        pop ebp
        ret
    }
}
