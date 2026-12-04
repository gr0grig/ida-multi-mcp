#include <typeinfo>
extern "C" int printf(const char *, ...);
typedef __SIZE_TYPE__ Word;
#ifdef _WIN32
extern "C" char __ImageBase[];
#elif defined(ORACLE_PIE)
extern "C" char __executable_start;
#endif
static Word address(const void *p) {
#ifdef _WIN32
    return (Word)p - (Word)__ImageBase;
#elif defined(ORACLE_PIE)
    return (Word)p - (Word)&__executable_start;
#else
    return (Word)p;
#endif
}

struct Left { virtual int first() { return 11; } int left; };
struct Right {
    virtual int first() { return 21; }
    virtual int second() { return 22; }
    int direct() { return right; }
    int right;
};
struct Plain { int first; };
static void *volatile seen_this;
struct Both : Left, Right {
    virtual int second() { return right + 1; }
    int own() { seen_this = this; return left; }
};
typedef int (Both::*Method)();
typedef int (Right::*BaseMethod)();
typedef int Both::*Field;
Method methods[] = {&Right::direct, &Right::first, &Right::second, 0};
BaseMethod negative[] = {static_cast<BaseMethod>(&Both::own), 0};
Field fields[] = {&Left::left, &Right::right, 0};
struct __attribute__((aligned(8))) Empty {};
struct FirstEmpty : Empty {};
struct SecondEmpty : Empty {};
struct Storage : FirstEmpty, SecondEmpty { char a, b; };
typedef char SecondEmpty::*BaseField;
BaseField inverse_fields[] = {static_cast<BaseField>(&Storage::b), 0};
typedef const int Both::*ConstField;
ConstField const_fields[] = {&Right::right, 0};
typedef int Plain::*PlainField;
PlainField plain_fields[] = {&Plain::first, 0};

__attribute__((noinline)) static int call(Both &o, Method m) { return (o.*m)(); }
__attribute__((noinline)) static int call_base(Right &o, BaseMethod m) { return (o.*m)(); }
#if defined(_WIN32) || defined(__IBMCPP__) || defined(__ibmxl__) || defined(__OPENCC__)
extern "C" void _ZN5Right6directEv();
extern "C" void _ZN4Both3ownEv();
static const Word direct_words[] = {(Word)&_ZN5Right6directEv, (Word)&_ZN4Both3ownEv};
#else
extern "C" const Word direct_words[];
#if __SIZEOF_POINTER__ == 8 || defined(__LP64__)
#define PTR ".quad "
#else
#define PTR ".long "
#endif
asm(".pushsection .data\n.balign 8\n.globl direct_words\ndirect_words:\n"
    PTR "_ZN5Right6directEv, _ZN4Both3ownEv\n.popsection");
#endif

static Word code(Word p) {
#if defined(_CALL_ELF) && _CALL_ELF == 1
    p = *(const Word *)p;
#elif defined(__hppa__)
    if ((p & 3) == 2) p = *(const Word *)(p - 2);
#endif
    return address((void *)p);
}

int main() {
    Both o;
    o.left = 47; o.right = 73;
    Right *base = &o;
    int inverse = call_base(*base, negative[0]);
    printf("inverse %ld %d\n", (long)((char *)seen_this - (char *)base), inverse);
    if (call(o, methods[0]) != 73 || call(o, methods[1]) != 21 ||
        call(o, methods[2]) != 74 || methods[3] ||
        negative[1] || o.*fields[0] != 47 || o.*fields[1] != 73 || fields[2]) return 1;
    Storage storage;
    storage.b = 47;
    SecondEmpty *empty = &storage;
    if (o.*const_fields[0] != 73 || !inverse_fields[0]) return 3;
    printf("field_delta %ld %ld\n", (long)((Word)&storage.b - (Word)empty),
           (long)((Word)&(empty->*inverse_fields[0]) - (Word)empty));
    printf("extra_fields %llu %llu %llu %llu\n", (unsigned long long)address(&typeid(BaseField)),
           (unsigned long long)address(inverse_fields), (unsigned long long)address(&typeid(ConstField)),
           (unsigned long long)address(const_fields));
    printf("types %llu %llu %llu\n", (unsigned long long)address(&typeid(Method)),
           (unsigned long long)address(&typeid(BaseMethod)), (unsigned long long)address(&typeid(Field)));
    printf("plain %llu %llu\n", (unsigned long long)address(&typeid(PlainField)), (unsigned long long)address(plain_fields));
    printf("values %llu %llu %llu\n", (unsigned long long)address(methods),
           (unsigned long long)address(negative), (unsigned long long)address(fields));
    printf("layout %ld %ld %ld\n", (long)((char *)base-(char *)&o),
           (long)((char *)&o.left-(char *)&o), (long)((char *)&o.right-(char *)&o));
    printf("direct %llu %llu\n", (unsigned long long)code(direct_words[0]),
           (unsigned long long)code(direct_words[1]));
    const void *primary = *(const void *const *)&o, *secondary = *(const void *const *)base;
    printf("tables %llu %llu\n", (unsigned long long)address(primary), (unsigned long long)address(secondary));
    for (unsigned i = 0; i != 2; ++i) {
#ifdef RELATIVE_VTABLES
        Word p = (Word)secondary + ((const int *)secondary)[i];
#else
        Word p = ((const Word *)secondary)[i];
#endif
        printf("slot%d %llu\n", i, (unsigned long long)code(p));
    }
}
