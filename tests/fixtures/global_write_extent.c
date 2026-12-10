__declspec(dllexport) unsigned char storage[64];
__declspec(dllexport) unsigned char *external_buffer;

__declspec(dllexport) __declspec(noinline)
void *copy_bytes(unsigned char *dst, const unsigned char *src, unsigned count)
{
    for (unsigned i = 0; i < count; ++i)
        dst[i] = src[i];
    return dst;
}

__declspec(dllexport) void *fixed_copy(const unsigned char *src)
{
    return copy_bytes(storage, src, 32);
}

__declspec(dllexport) void *indirect_copy(const unsigned char *src)
{
    return copy_bytes(external_buffer, src, 32);
}

__declspec(dllexport) void *variable_copy(const unsigned char *src, unsigned count)
{
    return copy_bytes(storage, src, count);
}
