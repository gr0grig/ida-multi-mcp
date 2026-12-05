#define API __declspec(dllexport) __declspec(noinline)
typedef struct { unsigned header; unsigned short planes, bit_count; } Format;
API void set_format(Format *fmt) {
    *(unsigned *)&fmt->planes = 0x00200001u;
}
