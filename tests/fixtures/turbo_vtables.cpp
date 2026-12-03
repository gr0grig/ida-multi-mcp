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
  Animal animal;
  Bird bird;
  if (dispatch(&animal) != 15 || dispatch(&bird) != 23 || handlers[argc & 1]() < 1)
    return 1;
  // Turbo stores a near vfptr under each of the four standard memory models.
  // Read that word relative to DS, even when an ordinary data pointer is far.
  Proc far *slots = (Proc far *)MK_FP(_DS, *(unsigned *)&bird);
  printf("widths %u %u\n", sizeof(void *), sizeof(Proc));
  printf("table %lu\n", image_offset((void far *)slots));
  printf("handlers %lu\n", image_offset((void far *)handlers));
  printf("first %lu\n", image_offset((void far *)slots[0]));
  printf("second %lu\n", image_offset((void far *)slots[1]));
  return 0;
}
