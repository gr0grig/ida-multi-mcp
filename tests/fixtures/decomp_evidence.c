/* Additional, independent ABI and layout examples. No runtime dependencies. */
#define API __declspec(noinline) __declspec(dllexport)
typedef struct Pair { int numerator, denominator; } Pair;
__declspec(dllexport) unsigned char storage[32] = { 7, 0, 3, 0 };
__declspec(dllexport) Pair data_pair = { 9, 3 };
API Pair *get_pair(void) { return &data_pair; }
API int consume(Pair *p) { return p->numerator / p->denominator; }
API int returned(void) { return consume(get_pair()); }
API int forwarded(void *p) { return consume((Pair *)p); }
API int read_word(unsigned int i) { return ((unsigned short *)storage)[i]; }
API int fetch_limit(void) { return *(volatile int *)0x30000000; }
API int fetch(void) { return *(volatile int *)0x3fc; }
API __declspec(naked) int __stdcall pop_two(int a, int b) {
    __asm { mov eax, [esp+4] }
    __asm { add eax, [esp+8] }
    __asm { ret 8 }
}
API __declspec(naked) int plus_reg(void) {
    __asm { mov eax, ecx }
    __asm { add eax, edx }
    __asm { ret }
}
API __declspec(naked) double round_remainder(void) {
    __asm {
        fld st(0)
        frndint
        fsubr st(1), st(0)
        fstp st(0)
        ret
    }
}

API __declspec(naked) unsigned cpu_features(void) {
    __asm { push ebx }
    __asm { mov eax, 1 }
    __asm { xor ecx, ecx }
    __asm { cpuid }
    __asm { pop ebx }
    __asm { mov eax, edx }
    __asm { shr eax, 26 }
    __asm { and eax, 1 }
    __asm { ret }
}
API __declspec(naked) int reg_caller(int a) {
    __asm { mov ecx, [esp+4] }
    __asm { mov edx, 7 }
    __asm { call plus_reg }
    __asm { inc eax }
    __asm { ret }
}
API __declspec(naked) void do_x87(void) {
    __asm { fnop }
    __asm { ret }
}
API __declspec(naked) int branch(int x) {
    __asm { mov eax, [esp+4] }
    __asm { test eax, eax }
    __asm { jz empty }
    __asm { inc eax }
    __asm { ret }
empty:
    __asm { dec eax }
    __asm { ret }
}
API unsigned __int64 halves(unsigned low, unsigned high) {
    return ((unsigned __int64) high << 32) | low;
}
API int field_array(int *values, int i) { return values[i + 8]; }
API int single_field(Pair *value) { return value->denominator; }
API __declspec(naked) unsigned char narrow_result(unsigned char value) {
    __asm { mov al, [esp+4] }
    __asm { ret }
}
