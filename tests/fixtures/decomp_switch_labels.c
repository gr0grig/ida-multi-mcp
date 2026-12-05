/* Keep each case as an executable arm in the optimized x86 fixture. */
#define ARMS(a, b, c, d, e) \
    case a: return value * 7; \
    case b: return value >> 3; \
    case c: return value | 19; \
    case d: return value ^ 37; \
    case e: return value + 11; \
    default: return value;

__declspec(dllexport) unsigned letters(char key, unsigned value)
{
    switch (key) { ARMS('A', 'B', 'C', 'D', 'E') }
}

__declspec(dllexport) unsigned signed_codes(int key, unsigned value)
{
    switch (key) { ARMS(-5, -4, -3, -2, -1) }
}

__declspec(dllexport) unsigned integer_codes(int key, unsigned value)
{
    switch (key) { ARMS(65, 66, 67, 68, 69) }
}

__declspec(dllexport) unsigned mixed_codes(char key, unsigned value)
{
    switch (key) { ARMS(30, 31, ' ', '!', '"') }
}

#define COMPARE(name, a, b, c) \
    __declspec(dllexport) unsigned name(int key, unsigned value) { \
        volatile unsigned result = value; \
        if (key == a) result += 5; \
        if (key == b) result *= 7; \
        if (key == c) result ^= 19; \
        return result; \
    }
COMPARE(large_comparisons, 601, 701, 801)
COMPARE(small_comparisons, 3, 5, 7)

__declspec(dllexport) int status_code(unsigned value)
{
    return value > 0xc0000417u;
}

__declspec(dllexport) int special_handle(int (__stdcall *callback)(void *))
{
    return callback((void *)-1);
}
