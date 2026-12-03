#include <stdio.h>
extern "C" int compact_barrier(int);
extern "C" int compact_catch(int);
extern "C" int compact_cleanup(int);
extern "C" int compact_spec(int);
static int cleanups;
extern "C" void note_cleanup() { ++cleanups; }
int main() {
  int normal = compact_catch(0), typed = compact_catch(1),
      other = compact_catch(2);
  int caught = 0;
  try {
    compact_cleanup(1);
  } catch (...) {
    ++caught;
  }
  try {
    compact_spec(1);
  } catch (...) {
    ++caught;
  }
  printf("%d %d %d %d %d\n", normal, typed, other, cleanups, caught);
  return compact_barrier(0) != 7 || normal != 7 || typed != 13 || other != 29 ||
         cleanups != 1 || caught != 2;
}
