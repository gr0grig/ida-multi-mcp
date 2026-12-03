#include "corpus.h"
namespace sample {
struct Left {
  virtual int left() { return 11; }
  virtual int alternate() { return 12; }
};
struct Right {
  virtual int right() { return 21; }
};
struct Gadget : Left, Right {
  int left() { return 31; }
  int right() { return 32; }
};
struct Shared {
  virtual int shared() { return 41; }
};
struct Arm : virtual Shared {
  int tag;
};
struct Other : virtual Shared {
  int tag;
};
struct Diamond : Arm, Other {
  int shared() { return 51; }
};
struct FirstBranch : Left {};
struct SecondBranch : Left {};
struct Repeated : FirstBranch, SecondBranch {
  int left() { return 61; }
};
template <class T> struct Bag : Left {
  int left() { return sizeof(T); }
};
} // namespace sample
static int one() { return 1; }
static int two() { return 2; }
extern "C" {
unsigned long witness[20];
int (*handlers[])() = {one, two};
int dispatch(sample::Left *p) { return p->left(); }
int cw_check() {
  sample::Gadget g;
  sample::Diamond d;
  sample::Bag<int> box;
  sample::Repeated repeated;
  sample::Right *right = &g;
  sample::Shared *shared = &d;
  // The EABI vfptr addresses the RTTI header. Word two is the first method.
  void *parts[] = {&g, right, shared, &box, (sample::SecondBranch *)&repeated};
  void *complete[] = {&g, &g, &d, &box, &repeated};
  for (unsigned i = 0; i < 5; i++) {
    unsigned long *v = *(unsigned long **)parts[i];
    witness[i * 3] = (unsigned long)v;
    witness[i * 3 + 1] = (char *)parts[i] - (char *)complete[i];
    witness[i * 3 + 2] = v[2];
  }
  witness[15] = (char *)(sample::Arm *)&d - (char *)&d;
  witness[16] = (char *)(sample::Other *)&d - (char *)&d;
  return dispatch(&g) == 31 && right->right() == 32 && shared->shared() == 51 &&
                 corpus_check()
             ? 0
             : 1;
}
}
