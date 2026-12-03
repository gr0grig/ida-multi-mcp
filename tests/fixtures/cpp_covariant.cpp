/* Independent receiver and result objects for the four Itanium call-offset pairs. */
extern "C" int printf(const char *, ...);
typedef __SIZE_TYPE__ Word;
#ifdef ORACLE_PIE
extern "C" char __executable_start;
#endif
static Word address(Word value) {
#ifdef ORACLE_PIE
    return value - (Word)&__executable_start;
#else
    return value;
#endif
}

struct Left { virtual int left() { return 1; } };
struct Pad { Word pad[3]; virtual int payload() { return 2; } };
struct Result { virtual int check() { return 3; } int data; };
struct FixedResult : Pad, Result {};
struct VirtualResult : Pad, virtual Result {};
struct Interface { virtual Result *get(int) = 0; int other; };

static FixedResult fixed_output;
static VirtualResult virtual_output;
static void *volatile seen_this;
#define FACTORY(Name, Base, Type, Output) \
    struct Name : Left, Base { virtual Type *get(int); }; \
    Type *Name::get(int n) { seen_this = this; return n ? &Output : 0; }

FACTORY(FF, Interface, FixedResult, fixed_output)
FACTORY(FV, Interface, VirtualResult, virtual_output)
FACTORY(VF, virtual Interface, FixedResult, fixed_output)
FACTORY(VV, virtual Interface, VirtualResult, virtual_output)

#ifdef __OPENCC__
// Open64 5.0 drops file-scope assembly. These operands refer to the real ELF
// entries without redeclaring them in the frontend that generates the thunks.
static __attribute__((noinline)) Word method_address(unsigned index) {
    Word methods[4];
    asm("mov $_ZN2FF3getEi, %0" : "=r"(methods[0]));
    asm("mov $_ZN2FV3getEi, %0" : "=r"(methods[1]));
    asm("mov $_ZN2VF3getEi, %0" : "=r"(methods[2]));
    asm("mov $_ZN2VV3getEi, %0" : "=r"(methods[3]));
    return methods[index];
}
#else
extern "C" const Word implementation_words[];
#if __SIZEOF_POINTER__ == 8 || defined(__LP64__)
#define PTR ".quad "
#else
#define PTR ".long "
#endif
asm(".pushsection .data\n.balign 8\nimplementation_words:\n"
    PTR "_ZN2FF3getEi, _ZN2FV3getEi, _ZN2VF3getEi, _ZN2VV3getEi\n.popsection");
#endif

__attribute__((noinline)) Result *dispatch(Interface *obj, int n) { return obj->get(n); }

template<class Factory, class Output>
static int check(const char *label, unsigned index, Factory &object, Output &output) {
    Interface *receiver = &object;
    Result *expected = &output;
    seen_this = 0;
    if (dispatch(receiver, 1) != expected || seen_this != &object) return 1;
#ifdef CORPUS_GCC34
    // GCC 3.4.4 on PPC32 adds the fixed offset even to null. The virtual case
    // dereferences null, so exercise its non-null path only on this toolchain.
    if (label[1] == 'f') {
        seen_this = 0;
        Result *actual = dispatch(receiver, 0);
        printf("null_%s %llu\n", label, (unsigned long long)(Word)actual);
        if (seen_this != &object) return 2;
    }
#else
    seen_this = 0;
    if (dispatch(receiver, 0) != 0 || seen_this != &object) return 2;
#endif
    Word table = *reinterpret_cast<const Word *>(receiver);
    Word output_table = *reinterpret_cast<const Word *>(&output);
#ifdef __OPENCC__
    Word method = method_address(index);
#else
    Word method = implementation_words[index];
#endif
#if defined(_CALL_ELF) && _CALL_ELF == 1
    method = *reinterpret_cast<const Word *>(method);
#endif
    // Record numeric facts only. IDA must recover both adjustments independently.
    printf("%s %llu %ld %llu %ld %llu\n", label, (unsigned long long)address(table),
           (long)((char *)seen_this - (char *)receiver),
           (unsigned long long)address(output_table), (long)((char *)expected - (char *)&output),
           (unsigned long long)address(method));
    return 0;
}

int main() {
    FF ff; FV fv; VF vf; VV vv;
    return check("ff", 0, ff, fixed_output) || check("fv", 1, fv, virtual_output)
        || check("vf", 2, vf, fixed_output) || check("vv", 3, vv, virtual_output);
}
