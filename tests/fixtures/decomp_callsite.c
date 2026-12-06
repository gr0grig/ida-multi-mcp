typedef int (__fastcall *Unary)(int);
typedef int (__fastcall *Ternary)(int, int, int);
typedef union Kernels { Unary unary; Ternary ternary; } Kernels;
__declspec(dllexport) volatile Kernels active_kernel;
__declspec(dllexport) volatile Kernels pending_kernel;
typedef struct RawSlot { int tag; void *address; } RawSlot;

__declspec(dllexport) void set_handlers(Unary first, Ternary second) {
    pending_kernel.unary = first;
    pending_kernel.ternary = second;
}

__declspec(dllexport) int one_value(int value) {
    return active_kernel.unary(value) + 1;
}

__declspec(dllexport) int three_values(int a, int b, int c) {
    return active_kernel.ternary(a, b, c) + 3;
}

__declspec(dllexport) int raw_value(RawSlot *slot, int value) {
    return ((Unary)slot->address)(value) + 1;
}

__declspec(noinline) int __cdecl direct_one(int x) { return x * 3; }
__declspec(noinline) int __cdecl direct_two(int x) { return x - 5; }
__declspec(dllexport) int biased_field(int *interior) { return interior[1]; }
__declspec(dllexport) int grouped_calls(int x) { return direct_two(direct_one(x)) + 7; }
__declspec(dllexport) int separate_caller(int x) { return direct_one(x) + 1; }

__declspec(dllexport) int enum_caller(void) { return direct_one(28) + 1; }

__declspec(dllexport) int discard_value(int value) {
    active_kernel.unary(value);
    return 17;
}

#ifdef _M_IX86
__declspec(noinline) int __stdcall shared_sum(int a, int b, int c, int d) {
    return a + b + c + d;
}

__declspec(dllexport,naked) int shared_call(int mode, int *values) {
    __asm {
        mov ecx, [esp+8]
        cmp dword ptr [esp+4], 0
        jz alternate
        mov eax, [ecx+12]
        sub eax, [ecx+4]
        push eax
        mov eax, [ecx+8]
        sub eax, [ecx]
        push eax
        push dword ptr [ecx+4]
        jmp invoke
    alternate:
        push dword ptr [ecx+8]
        push dword ptr [ecx+12]
        push 0
    invoke:
        push 17
        call shared_sum
        ret
    }
}
#endif
