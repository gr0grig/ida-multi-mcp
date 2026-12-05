/* One instruction supplies a comparison limit and two arguments. */
typedef int (__cdecl *consumer)(unsigned, unsigned);

__declspec(dllexport, naked) int __cdecl shared_limit(unsigned n, consumer consume)
{
    __asm {
        push ebx
        mov ebx, 256
        mov eax, [esp+8]
        cmp eax, ebx
        jae done
        push ebx
        push ebx
        call dword ptr [esp+20]
        add esp, 8
    done:
        pop ebx
        ret
    }
}
