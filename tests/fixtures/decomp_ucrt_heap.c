/* Store-backed stand-ins expose the UCRT heap signatures without linking the CRT. */
#define API __declspec(noinline) __declspec(dllexport)
#ifdef _WIN64
typedef unsigned __int64 HeapSize;
#else
typedef unsigned int HeapSize;
#endif
static unsigned char storage[256];
static volatile unsigned calls;
typedef struct Product { unsigned width, height; } Product;
#define PROVIDER(name, params, args, index)                       \
    API void *_##name params { return storage + ((index) & 127); } \
    API Product *use_##name params { Product *result = (Product *)_##name args; ++calls; return result; }

API void * __stdcall stdcall_provider(HeapSize size) {
    return storage + (size & 127);
}
API Product *use_stdcall_provider(HeapSize size) {
    Product *result = (Product *)stdcall_provider(size);
    ++calls;
    return result;
}

PROVIDER(malloc_base, (HeapSize n), (n), n)
PROVIDER(calloc_base, (HeapSize n, HeapSize size), (n, size), n + size)
PROVIDER(realloc_base, (void *p, HeapSize n), (p, n), (HeapSize)p + n)
PROVIDER(recalloc_base, (void *p, HeapSize n, HeapSize size), (p, n, size), (HeapSize)p + n + size)
PROVIDER(aligned_malloc_base, (HeapSize n, HeapSize a), (n, a), n + a)
PROVIDER(aligned_offset_malloc_base, (HeapSize n, HeapSize a, HeapSize off), (n, a, off), n + a + off)
PROVIDER(aligned_realloc_base, (void *p, HeapSize n, HeapSize a), (p, n, a), (HeapSize)p + n + a)
PROVIDER(aligned_recalloc_base, (void *p, HeapSize n, HeapSize size, HeapSize a), (p, n, size, a), (HeapSize)p + n + size + a)
PROVIDER(aligned_offset_realloc_base, (void *p, HeapSize n, HeapSize a, HeapSize off), (p, n, a, off), (HeapSize)p + n + a + off)
PROVIDER(aligned_offset_recalloc_base, (void *p, HeapSize n, HeapSize size, HeapSize a, HeapSize off), (p, n, size, a, off), (HeapSize)p + n + size + a + off)
PROVIDER(malloc_base_probe, (HeapSize n), (n), n)
