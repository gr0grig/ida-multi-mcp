/* Build as a freestanding 32-bit MSVC DLL for the live IDA regression. */
#define API __declspec(dllexport) __declspec(noinline)
typedef int (__cdecl *Method)(void *, int);
volatile unsigned state = 17;
volatile int sink;
API int raw_record(unsigned char *p) {
    return *(int *)(p + 4) + *(short *)(p + 10) + *(int *)(p + 16);
}
API int array_sum(const int *p, int i) {
    return p[i] + p[i + 1] + p[i + 2];
}
API int read_global(void) { return state; }
API int method_a(void *p, int n) { return n + 1; }
API int method_b(void *p, int n) { return n - 1; }
Method slots[] = { method_a, method_b };
API void init_object(Method **out) { *out = slots; }
API int dispatch(Method **obj, int n) { return (*obj)[1](obj, n); }
API unsigned byte_slice(unsigned n, unsigned char b) {
    return (n & 0xffff00ffu) | ((unsigned)b << 8);
}
API __declspec(naked) int odd_input(void) {
    __asm { add eax, edx }
    __asm { ret }
}
API __declspec(naked) void opaque(void) {
    __asm { pause }
    __asm { ret }
}
API int flags(unsigned n) {
    switch (n) {
        case 0x1234: return 1;
        case 0x8123: return 2;
        default: return 3;
    }
}
API int typed_record(void *p) { return raw_record(p); }
