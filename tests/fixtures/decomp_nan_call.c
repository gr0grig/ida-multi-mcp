#define API __declspec(dllexport) __declspec(noinline)

API int observe_nan(void) { return 73; }

API __declspec(naked) int classify_nan(double value) {
    __asm {
        movsd xmm0, qword ptr [esp+4]
        ucomisd xmm0, xmm0
        jnp ordered
        call observe_nan
        ret
    ordered:
        xor eax, eax
        ret
    }
}
