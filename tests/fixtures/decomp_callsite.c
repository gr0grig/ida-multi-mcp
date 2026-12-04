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
