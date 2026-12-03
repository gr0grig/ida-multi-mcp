extern "C" {
#include "corpus.h"
}

extern "C" int printf(const char *, ...);
namespace std { class type_info; }

struct Root {
    int x;
    virtual int value();
};
struct Left : virtual Root { int left; virtual int lf(); };
struct Right : virtual Root { int right; virtual int rf(); };
struct Both : Left, Right {
    int marker;
    virtual int value();
    virtual int lf();
    virtual int rf();
    int direct();
};
struct Hidden : private Left, protected Right { virtual int leaf(); };
int Hidden::leaf() { return 11; }
Hidden hidden;

int Root::value() { return x; }
int Left::lf() { return left; }
int Right::rf() { return right; }
int Both::value() { return marker; }
int Both::lf() { return 10 + marker; }
int Both::rf() { return 20 + marker; }
int Both::direct() { return 30 + marker; }

typedef int (Both::*Method)();
typedef int Both::*Field;
Method pm_virt = &Both::rf;
Method pm_direct = &Both::direct;
Method methods[] = { &Both::direct, 0 };
typedef int (Right::*RightMethod)();
RightMethod pm_right = &Right::rf;
Field pm_field = &Both::marker;
Field fields[] = { &Both::marker, 0 };
Both object;
enum Channel { first_channel, last_channel };
typedef const volatile CorpusCell *CellPointer;
typedef CellPointer CellArray[3];
typedef int Signature(CorpusInner &, CellPointer, ...);
extern "C" { typedef int CSignature(CorpusInner &, CellPointer); }

struct Signal { int code; Signal(int n) : code(n) {} ~Signal(); };
Signal::~Signal() { code = 0; }
extern "C" int throw_signal(int n) { throw Signal(n); }
extern "C" int catch_signal(int n) {
    try { return throw_signal(n); } catch (const Signal &s) { return s.code; }
}
extern "C" Right *cross(Left *p) { return dynamic_cast<Right *>(p); }

int main() {
    Both *o = &object;
    Left *l = o;
    Right *r = o;
    Root *base = l;
    o->marker = 7;
    o->x = 1;
    printf("offsets %d %d %d %d\n", (char *)l - (char *)o, (char *)r - (char *)o,
           (char *)base - (char *)o, (char *)&o->marker - (char *)o);
    printf("types %u %u %u %u %u\n", (unsigned)&typeid(Both), (unsigned)&typeid(Hidden),
           (unsigned)&typeid(Method), (unsigned)&typeid(Field), (unsigned)&typeid(RightMethod));
    printf("values %u %u %u %u %u %u\n", (unsigned)&pm_virt, (unsigned)&pm_direct,
           (unsigned)&pm_field, (unsigned)&methods[1], (unsigned)&fields[1], (unsigned)&pm_right);
    printf("extra %u %u %u %u %u %u %u %u %u\n",
           (unsigned)&typeid(Channel), (unsigned)&typeid(CorpusCell),
           (unsigned)&typeid(CellPointer), (unsigned)&typeid(CellArray),
           (unsigned)&typeid(Signature), (unsigned)&typeid(CSignature),
           (unsigned)&typeid(double), (unsigned)&typeid(void),
           (unsigned)&typeid(corpus_packet.flags.kind));
    printf("runtime_types %u %u\n", (unsigned)&typeid(Signal), (unsigned)&typeid(Right));
    printf("object %u", (unsigned)o);
    for (unsigned i = 0; i < sizeof(Both); ++i) printf(" %u", ((unsigned char *)o)[i]);
    printf("\n");
    return catch_signal(43) == 43 && cross(l) == r && corpus_check() &&
           (r->*pm_right)() == 27 && !methods[1] && !fields[1] &&
           dynamic_cast<Right *>(l) == r && base == (Root *)r &&
           l->lf() == 17 && r->rf() == 27 && (o->*pm_virt)() == 27 &&
           (o->*pm_direct)() == 37 && (o->*pm_field) == 7 && base->value() == 7 ? 0 : 1;
}
