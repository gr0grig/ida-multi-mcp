#include <stdio.h>
struct FirstError {
  int value;
};
struct SecondError {
  int value;
};
static int destroyed;
struct Guard {
  ~Guard() { ++destroyed; }
};

extern "C" __attribute__((noinline)) int raise_case(int n) {
  if (n == 1)
    throw FirstError{13};
  if (n == 2)
    throw SecondError{17};
  if (n == 3)
    throw 19;
  return 7;
}

extern "C" __attribute__((noinline)) int cleanup_case(int n) {
  Guard object;
  return raise_case(n);
}

extern "C" __attribute__((noinline)) int catch_case(int n) {
  try {
    return cleanup_case(n);
  } catch (FirstError const &ex) {
    return ex.value;
  } catch (SecondError const &ex) {
    return ex.value;
  } catch (...) {
    return 23;
  }
}

int main() {
  int a = catch_case(0), b = catch_case(1), c = catch_case(2),
      d = catch_case(3);
  printf("%d %d %d %d %d\n", a, b, c, d, destroyed);
  return a != 7 || b != 13 || c != 17 || d != 23 || destroyed != 4;
}
