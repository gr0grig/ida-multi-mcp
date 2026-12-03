#include "corpus.h"
struct WireLeft {
  virtual int left();
  virtual int alt();
};
struct WireRight {
  virtual int right();
};
struct WireChild : public WireLeft, public WireRight {
  int left();
  int right();
};
int WireLeft::left() { return 11; }
int WireLeft::alt() { return 12; }
int WireRight::right() { return 21; }
int WireChild::left() { return 31; }
int WireChild::right() { return 32; }
extern "C" void report(const void *, const void *);
extern "C" int exercise() {
  WireChild object;
  WireLeft *left = &object;
  WireRight *right = &object;
  report(left, right);
  return left->left() == 31 && right->right() == 32 && corpus_check() ? 0 : 1;
}
