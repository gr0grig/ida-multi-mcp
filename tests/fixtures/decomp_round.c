__declspec(dllexport) __declspec(naked) double round_remainder(void) {
    __asm {
        fld st(0)
        frndint
        fsubr st(1), st(0)
        fstp st(0)
        ret
    }
}

__declspec(dllexport) const char *render_status(void) {
    return "status: ready";
}
