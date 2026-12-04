/* Freestanding vector-copy witness for IDA argument type inspection. */
#define API __declspec(noinline) __declspec(dllexport)
typedef union Block { unsigned words[4]; } Block;
API void copy_block(Block *dst, const Block *src) { *dst = *src; }
API void *copy_bytes(void *dst, const void *src, unsigned size) {
    if (size >= sizeof(Block)) copy_block(dst, src);
    return dst;
}
