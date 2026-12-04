#define API __declspec(noinline) __declspec(dllexport)
__declspec(dllexport) unsigned storage = 47;

API __declspec(naked) void terminal_loop(void) {
again:
    __asm { jmp again }
}
API __declspec(naked) void terminal_call(void) {
    __asm { call terminal_loop }
    __asm { nop }
    __asm { ret }
}
API __declspec(naked) void conditional_terminal(void) {
    __asm { test ecx, ecx }
    __asm { jz finished }
    __asm { call terminal_loop }
finished:
    __asm { ret }
}
