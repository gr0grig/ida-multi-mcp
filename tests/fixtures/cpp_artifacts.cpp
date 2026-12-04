#include "corpus.h"
/* Native oracle. Print RVAs on Windows and linked addresses in non-PIE ELF files. */
extern "C" int printf(const char *, ...);
#ifdef _MSC_VER
#ifdef _WIN64
typedef unsigned __int64 Word;
#else
typedef unsigned int Word;
#endif
#else
typedef __SIZE_TYPE__ Word;
#endif
#if defined(_MSC_VER) && _MSC_VER < 1900
#define OVERRIDE
#define U64 "%I64u"
#else
#define OVERRIDE override
#define U64 "%llu"
#endif
#ifdef _WIN32
extern "C" char __ImageBase[];
#define NOINLINE __declspec(noinline)
#elif defined(CORPUS_EARLY_GNU3)
// Early GCC 3 rejects attributes before constructors. The build passes -fno-inline.
#define NOINLINE
#else
#define NOINLINE __attribute__((noinline))
#endif
#ifdef ORACLE_PIE
extern "C" char __executable_start;
#endif
static Word address(Word value) {
#ifdef _WIN32
    return value - reinterpret_cast<Word>(&__ImageBase);
#elif defined(ORACLE_PIE)
    return value - reinterpret_cast<Word>(&__executable_start);
#else
    return value;
#endif
}
static NOINLINE void table(const char *label, void *object, void *part);
namespace sample {
struct Abstract {
    NOINLINE Abstract() { table("abstract",this,this); }
    virtual ~Abstract() {}
    virtual int pure() = 0;
    virtual int fallback() { return 73; }
};
struct Concrete : Abstract { int pure() OVERRIDE { return 74; } };

struct Left { virtual int left() { return 11; } virtual int common() { return 12; } };
struct Right { virtual int right() { return 21; } virtual int common() { return 22; } };
#ifdef CORPUS_EARLY_GNU3
struct Mixed : Left, private Right { int left() { return 73; } };
#endif
struct Gadget : Left, Right {
    int bias;
    NOINLINE Gadget() : bias(30) {}
    NOINLINE ~Gadget() { bias = 0; }
    int left() OVERRIDE { return bias + 1; }
    int right() OVERRIDE { return bias + 2; }
    int common() OVERRIDE { return bias + 3; }
};
struct Shared { virtual int shared() { return 40; } int value; Shared() : value(5) {} };
struct Branch : virtual Shared { virtual int branch() { return 41; } };
struct Other : virtual Shared { virtual int other() { return 42; } };
struct Diamond : Branch, Other { int shared() OVERRIDE { return value + 40; } };
template<class T> struct Box : Left { int left() OVERRIDE { return sizeof(T); } };
}
static NOINLINE sample::Gadget *make_gadget() { return new sample::Gadget; }
static NOINLINE void drop_gadget(sample::Gadget *g) { delete g; }
#ifdef RELATIVE_VTABLES
extern "C" const void *const fixture_vtt[] asm("_ZTTN6sample7DiamondE");
extern "C" NOINLINE int separate_bases(sample::Left *p, sample::Left *q) {
    const Word origin = *reinterpret_cast<const Word *>(p);
    const int *offsets = *reinterpret_cast<const int *const *>(q);
    typedef int (*Method)(sample::Left *);
    return reinterpret_cast<Method>(origin + offsets[0])(p);
}
struct SplitTable { const char *origin; const int *offsets; };
extern "C" NOINLINE int separate_fields(const SplitTable *p) {
    typedef int (*Method)();
    return reinterpret_cast<Method>(reinterpret_cast<Word>(p->origin) + p->offsets[0])();
}

#endif
#if defined(_CALL_ELF) && _CALL_ELF == 1
// Separate assembler references keep the old GNU frontend from redeclaring the overrides.
extern "C" const Word *const witness_bodies[2];
asm(".pushsection .data\n.balign 8\nwitness_bodies:\n"
    ".quad _ZN6sample6Gadget5rightEv,_ZN6sample7Diamond6sharedEv\n.popsection");
#endif
static NOINLINE int via_left(sample::Left *p) { return p->left(); }
static NOINLINE int via_right(sample::Right *p) { return p->common(); }
static NOINLINE int via_shared(sample::Shared *p) { return p->shared(); }
static NOINLINE void table(const char *label, void *object, void *part) {
#ifdef RELATIVE_VTABLES
    const int *slots = *static_cast<const int *const *>(part);
    const Word target = slots[0] ? (Word)slots + slots[0] : 0;
#else
    const Word *slots = *static_cast<const Word *const *>(part);
#if defined(__hppa__)
    const Word raw = slots[0];
    const Word *descriptor = (const Word *)(raw & ~Word(3));
    const Word target = (raw & 3) == 2 ? descriptor[0] : raw;
    if ((raw & 3) == 2)
        printf("%s_descriptor " U64 " " U64 "\n", label,
               (unsigned long long)address((Word)descriptor),
               (unsigned long long)address(descriptor[1]));
#elif defined(_CALL_ELF) && _CALL_ELF == 1
    const Word *descriptor = (const Word *)slots[0];
    const Word target = descriptor ? descriptor[0] : 0;
    if (descriptor)
        printf("%s_descriptor " U64 " " U64 "\n", label,
               (unsigned long long)address((Word)descriptor),
               (unsigned long long)address(descriptor[1]));
#else
    const Word target = slots[0];
#endif
#endif
    printf("%s " U64 " " U64 " " U64 "\n", label, (unsigned long long)address((Word)slots),
           (unsigned long long)((char *)part - (char *)object), (unsigned long long)(target ? address(target) : 0));
}
static NOINLINE int one() { return 1; }
static NOINLINE int two() { return 2; }
static int (*volatile handlers[])() = {one, two};
int main(int argc, char **) {
    if (!corpus_check()) return 83;
    using namespace sample;
#if defined(__sh__) || defined(__riscv) || (defined(_CALL_ELF) && _CALL_ELF == 1)
#if defined(__sh__) || defined(__riscv)
    extern void right_body() asm("_ZN6sample6Gadget5rightEv");
    extern void shared_body() asm("_ZN6sample7Diamond6sharedEv");
    const Word right_code = (Word)&right_body, shared_code = (Word)&shared_body;
#else
    const Word right_code = witness_bodies[0][0], shared_code = witness_bodies[1][0];
#endif
    printf("secondary_body " U64 "\n", (unsigned long long)address(right_code));
    printf("shared_body " U64 "\n", (unsigned long long)address(shared_code));
#endif
    Concrete concrete;
    if (concrete.pure() != 74) return 3;
#ifdef CORPUS_EARLY_GNU3
    Mixed mixed;
    table("mixed", &mixed, static_cast<Left *>(&mixed));
#endif
    Gadget gadget;
    static Diamond diamond;
    Box<int> box;
    if (via_left(&gadget) != 31 || via_right(&gadget) != 33 || via_shared(&diamond) != 45
        || via_left(&box) != sizeof(int) || handlers[argc & 1]() < 1) return 1;
    Gadget *heap = make_gadget();
    if (via_left(heap) != 31) return 2;
    drop_gadget(heap);
#if defined(__m68k__) || defined(__hppa__) || defined(__sh__)
    const Word *right_slots = *reinterpret_cast<const Word *const *>(static_cast<Right *>(&gadget));
    printf("right_slot " U64 "\n", (unsigned long long)address(right_slots[1]));
    printf("via_right " U64 "\n", (unsigned long long)address((Word)&via_right));
    printf("callback_reader " U64 "\n", (unsigned long long)address((Word)&corpus_read));
#endif
#ifdef RELATIVE_VTABLES
    printf("separate_bases " U64 "\n", (unsigned long long)address((Word)&separate_bases));
    printf("separate_fields " U64 "\n", (unsigned long long)address((Word)&separate_fields));
    for (unsigned i = 0; i < 7; ++i)
        printf("vtt%u " U64 "\n", i, (unsigned long long)address((Word)fixture_vtt[i]));
    printf("via_right " U64 "\n", (unsigned long long)address((Word)&via_right));
#endif
#if defined(_CALL_ELF) && _CALL_ELF == 1
    printf("via_left_code " U64 "\n", (unsigned long long)address(((const Word *)&via_left)[0]));
    printf("via_right " U64 "\n", (unsigned long long)address((Word)&via_right));
    printf("via_right_code " U64 "\n", (unsigned long long)address(((const Word *)&via_right)[0]));
#endif
    printf("via_left " U64 "\n", (unsigned long long)address((Word)&via_left));
    printf("make " U64 "\n", (unsigned long long)address((Word)&make_gadget));
    printf("drop " U64 "\n", (unsigned long long)address((Word)&drop_gadget));
    table("primary", &gadget, static_cast<Left *>(&gadget));
    table("secondary", &gadget, static_cast<Right *>(&gadget));
    table("diamond", &diamond, static_cast<Branch *>(&diamond));
    table("shared", &diamond, static_cast<Shared *>(&diamond));
    table("template", &box, static_cast<Left *>(&box));
    printf("handlers " U64 "\n", (unsigned long long)address((Word)&handlers));
    // Both arms contain a vbptr on MSVC. Print the actual words from the object.
    // Tests restore known vfptr/vbptr words into a disposable IDB segment.
    printf("object");
    for (Word i = 0; i < sizeof(diamond) / sizeof(Word); ++i) {
        Word word = 0;
        const unsigned char *from = reinterpret_cast<const unsigned char *>(&diamond) + i * sizeof(Word);
        unsigned char *to = reinterpret_cast<unsigned char *>(&word);
        for (Word j=0; j<sizeof(Word); ++j) to[j]=from[j];
        printf(" " U64, (unsigned long long)address(word));
    }
    printf("\n");
    return 0;
}
