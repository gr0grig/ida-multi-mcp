#ifdef LEGACY_GNU272
extern "C" int strcmp(const char *, const char *);
#include <std/typeinfo.h>
#endif
#include "corpus.h"
#if defined(__DJGPP__)
#include <stdio.h>
#include <string.h>
#elif defined(LEGACY_GNU)
extern "C" int printf(const char *, ...);
extern "C" void *memcpy(void *, const void *, unsigned);
#else
#include <stdio.h>
#include <string.h>
#ifndef NO_RTTI
#include <typeinfo.h>
#endif
#endif

#ifdef LEGACY_GNU
static void *volatile right_this;
static void *volatile shared_this;
#define REMEMBER_THIS(variable) (variable = this)
#else
#define REMEMBER_THIS(variable) ((void)0)
#endif
#ifndef LEGACY_NO_NAMESPACE
namespace sample {
#endif
struct Left { virtual int left() { return 11; } virtual int alternate() { return 12; } };
struct Right { virtual int right() { return 21; } };
struct Gadget : Left, Right {
    int left() { return 31; }
    int right() { REMEMBER_THIS(right_this); return 32; }
};
struct Shared { virtual int shared() { return 41; } };
struct Arm : virtual Shared { int tag; };
struct Other : virtual Shared { int tag; };
struct Diamond : Arm, Other { int shared() { REMEMBER_THIS(shared_this); return 51; } };
template<class T> struct Box : Left { int left() { return sizeof(T); } };
#ifndef LEGACY_NO_NAMESPACE
}
#endif
typedef unsigned long Word;
static int one() { return 1; }
static int two() { return 2; }
int (*volatile handlers[])() = {one, two};

static void report(const char *label, void *top, void *part) {
    Word *slots = *(Word **)part;
#ifdef LEGACY_GNU_DELTA
    struct Entry {
        LEGACY_GNU_DELTA adjustment, unused;
        Word target;
#ifdef LEGACY_GNU_PADDED
        Word padding;
#endif
    };
    const Entry *entries = (const Entry *)slots;
    Word method = entries[1].target;
#elif defined(LEGACY_GNU)
    Word method = slots[2];
#else
    Word method = slots[0];
#endif
    printf("%s %lu %ld %lu\n", label, (Word)slots, (long)((char *)part - (char *)top), method);
}

int main(int argc, char **) {
    if (!corpus_check()) return 83;
#ifndef LEGACY_NO_NAMESPACE
    using namespace sample;
#endif
    Gadget gadget;
    Diamond diamond;
    Box<int> box;
    Left *left = &gadget;
    Right *right = &gadget;
    Shared *shared = &diamond;
    if (left->left() != 31 || right->right() != 32 || shared->shared() != 51
        || handlers[argc & 1]() < 1) return 1;
#ifndef NO_RTTI
    if (dynamic_cast<Left *>(right) != left || dynamic_cast<Diamond *>(shared) != &diamond)
        return 2;
#ifdef __WATCOMC__
    printf("types %s %s\n", typeid(*left).raw_name(), typeid(*shared).raw_name());
#elif !defined(LEGACY_GNU)
    printf("types %s | %s\n", typeid(*left).name(), typeid(*shared).name());
#endif
#endif
#ifdef LEGACY_GNU
    printf("dispatch_adjustments %ld %ld\n", (long)((char *)right_this - (char *)right),
           (long)((char *)shared_this - (char *)shared));
#endif
    report("primary", &gadget, left);
    report("secondary", &gadget, right);
    report("shared", &diamond, shared);
    report("template", &box, static_cast<Left *>(&box));
    printf("handlers %lu\n", (Word)&handlers);
    printf("offsets %ld %ld %ld\n", (long)((char *)(Arm *)&diamond - (char *)&diamond),
           (long)((char *)(Other *)&diamond - (char *)&diamond), (long)((char *)shared - (char *)&diamond));
    printf("top %lu\n", (Word)&diamond);
    printf("object");
    for (unsigned i = 0; i < sizeof(diamond); i += sizeof(Word)) {
        Word word;
        memcpy(&word, (char *)&diamond + i, sizeof(word));
        printf(" %lu", word);
    }
    printf("\n");
    return 0;
}
