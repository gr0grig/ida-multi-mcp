#include "corpus.h"
#include <dos.h>
#include <stdio.h>
extern unsigned _psp;

class Animal {
public:
  virtual int first() { return 7; }
  virtual int second() { return 8; }
};
class Bird : public Animal {
public:
  int first() { return 11; }
  int second() { return 12; }
};
static int one() { return 1; }
static int two() { return 2; }
typedef int (*Proc)();
Proc handlers[] = {one, two};

static unsigned long image_offset(void far *p) {
  return ((unsigned long)FP_SEG(p) - _psp - 16) * 16 + FP_OFF(p);
}
static int dispatch(Animal *p) { return p->first() + p->second(); }

int main(int argc, char **) {
  if (!corpus_check())
    return 83;
  Bird bird;
  if (dispatch(&bird) != 23 || handlers[argc & 1]() < 1)
    return 1;
  Proc *slots = *(Proc **)&bird;
  printf("widths %u %u\n", sizeof(slots), sizeof(Proc));
  printf("table %lu\n", image_offset((void far *)slots));
  printf("handlers %lu\n", image_offset((void far *)handlers));
  // Turbo small-model C++ can emit far virtual method entries even with near C
  // functions.
  for (unsigned i = 0; i < 8; ++i)
    printf("%02x ", ((unsigned char *)slots)[i]);
  printf("\n");
  return 0;
}
