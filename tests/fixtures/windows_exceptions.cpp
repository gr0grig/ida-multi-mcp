extern "C" int printf(const char *, ...);
struct FirstError { int value; };
struct SecondError { int value; };
static int destroyed;
struct Guard {
  __declspec(noinline) ~Guard() { ++destroyed; }
};
__declspec(noinline) int raise_case(int n) {
  FirstError first = {13};
  SecondError second = {17};
  if (n == 1) throw first;
  if (n == 2) throw second;
  if (n == 3) throw 19;
  if (n == 4) throw 'x';
  return 7;
}
__declspec(noinline) int cleanup_case(int n) {
  Guard object;
  return raise_case(n);
}
__declspec(noinline) int catch_case(int n) {
  try {
    return cleanup_case(n);
  } catch (FirstError const &ex) {
    return ex.value;
  } catch (SecondError const &ex) {
    return ex.value;
  } catch (int value) {
    return value;
  } catch (...) {
    return 23;
  }
}
__declspec(noinline) int nested_case(int n) {
  try {
    try {
      return cleanup_case(n);
    } catch (FirstError const &) {
      throw;
    } catch (SecondError const &ex) {
      return 2 * ex.value;
    }
  } catch (FirstError const &ex) {
    return 3 * ex.value;
  }
}
extern "C" __declspec(dllimport) void __stdcall RaiseException(unsigned long, unsigned long, unsigned long, const void *);
__declspec(noinline) int seh_case(int n) {
  __try {
    if (n) RaiseException(0xe0011234, 0, 0, 0);
    return 1;
  } __except (1) {
    return 2;
  }
}
struct RuntimeFunction { unsigned begin, end, unwind; };
extern "C" __declspec(dllimport) RuntimeFunction * __stdcall RtlLookupFunctionEntry(
    unsigned __int64 pc, unsigned __int64 *image, void *history);
static void coverage(const char *name, int (*func)(int)) {
  unsigned __int64 image = 0;
  RuntimeFunction *row = RtlLookupFunctionEntry((unsigned __int64)func, &image, 0);
  if (row) {
    const unsigned char *info = (const unsigned char *)(image + row->unwind);
    const unsigned *language = (const unsigned *)(info + 4 + ((info[2] + 1) / 2) * 4);
    printf("%s %u %u %u %u\n", name, row->begin, row->end, row->unwind,
           (info[0] >> 3) & 3 ? language[1] : 0);
  }
}

int main() {
  int a=catch_case(0), b=catch_case(1), c=catch_case(2), d=catch_case(3), e=catch_case(4);
  printf("results %d %d %d %d %d %d\n", a,b,c,d,e,destroyed);
  if (a!=7 || b!=13 || c!=17 || d!=19 || e!=23 || destroyed!=5) return 1;
  coverage("catch", catch_case);
  coverage("cleanup", cleanup_case);
  coverage("nested", nested_case);
  coverage("seh", seh_case);
  return nested_case(1)!=39 || nested_case(2)!=34 || destroyed!=7 || seh_case(1)!=2;
}
