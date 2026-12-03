/* This file is inspected statically. Its functions are never executed. */
#define API __declspec(dllexport) __declspec(noinline)
#define FOUR(x) x x x x
#define NOP __asm { nop }
API __declspec(naked) int long_body(void) {
    FOUR(FOUR(FOUR(FOUR(FOUR(NOP)))))
    __asm { xor eax,eax }
    __asm { ret }
}
API __declspec(naked) void inspect_bcd(void *p) {
    __asm { mov eax,[esp+4] }
    __asm { fbld tbyte ptr [eax] }
    __asm { fxam }
    __asm { fbstp tbyte ptr [eax] }
    __asm { ret }
}
API __declspec(naked) void inspect_segment(void) {
    __asm { arpl ax,bx }
    __asm { ret }
}
API double from_words(unsigned low, unsigned high) {
    union { double value; unsigned halves[2]; } bits;
    bits.halves[0] = low;
    bits.halves[1] = high;
    return bits.value;
}
API unsigned __int64 mixed_halves(unsigned low, unsigned high) {
    return (((unsigned __int64)(high + 3)) << 32) | (low ^ 0x93810312);
}
int _fltused = 0;
