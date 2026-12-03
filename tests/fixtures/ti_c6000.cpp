#include "corpus.h"

struct Left { virtual int f(); };
struct Right { virtual int g(); };
struct Both : Left, Right { int f(); int g(); };

int Left::f() { return 1; }
int Right::g() { return 2; }
int Both::f() { return 3; }
int Both::g() { return 4; }

Both object;
extern "C" int dispatch(Right *p) { return p->g(); }
int main() { return dispatch(&object) == 4 && corpus_check() ? 0 : 1; }
