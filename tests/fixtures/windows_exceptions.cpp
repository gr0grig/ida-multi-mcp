extern "C" int printf(const char *, ...);
#if _MSC_VER <= 1200
#define NOINLINE
#else
#define NOINLINE __declspec(noinline)
#endif

#ifdef _M_IX86
extern "C" __declspec(dllimport) void *__stdcall GetModuleHandleA(const char *);
#ifdef __clang__
static NOINLINE void record_catch(const char *name) {
  printf("%s %u\n", name, (unsigned)__builtin_return_address(0) - (unsigned)GetModuleHandleA(0));
}
#else
static __declspec(naked) unsigned return_pc() {
  __asm {
    mov eax, [esp]
    ret
  }
}
#define record_catch(name) printf("%s %u\n", name, return_pc() - (unsigned)GetModuleHandleA(0))
#endif
static NOINLINE void record_frame(const char *name) {
  void **registration;
  __asm {
    mov eax, fs:[0]
    mov registration, eax
  }
  printf("%s %u\n", name, (unsigned)registration[1] - (unsigned)GetModuleHandleA(0));
}
#else
#define record_frame(name) ((void)0)
#define record_catch(name) ((void)0)
#endif

#ifdef TEST_FRAME_BUFFER
static NOINLINE void touch_frame(volatile char *buffer, int n) { buffer[n & 63] = (char)n; }
#define FRAME_BUFFER(n) volatile char frame_buffer[96]; touch_frame(frame_buffer, n)
#else
#define FRAME_BUFFER(n) ((void)0)
#endif
struct FirstError { int value; };
struct SecondError { int value; };
static int destroyed;
struct Guard {
  NOINLINE ~Guard() { ++destroyed; }
};
NOINLINE int raise_case(int n) {
  FirstError first = {13};
  SecondError second = {17};
  if (n == 1) throw first;
  if (n == 2) throw second;
  if (n == 3) throw 19;
  if (n == 4) throw 'x';
  return 7;
}
NOINLINE int cleanup_case(int n) {
  Guard object;
  FRAME_BUFFER(n);
  record_frame("cleanup_frame");
  return raise_case(n);
}
NOINLINE int catch_case(int n) {
  FRAME_BUFFER(n);
  try {
    record_frame("catch_frame");
    return cleanup_case(n);
  } catch (FirstError const &ex) {
    record_catch("first");
    return ex.value;
  } catch (SecondError const &ex) {
    record_catch("second");
    return ex.value;
  } catch (int value) {
    record_catch("integer");
    return value;
  } catch (...) {
    record_catch("fallback");
    return 23;
  }
}
NOINLINE int nested_case(int n) {
  try {
    try {
      record_frame("nested_frame");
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
NOINLINE int seh_case(int n) {
  __try {
    record_frame("seh_frame");
    if (n) RaiseException(0xe0011234, 0, 0, 0);
    return 1;
  } __except (1) {
    return 2;
  }
}
#ifdef _M_X64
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

#endif

int main() {
  int a=catch_case(0), b=catch_case(1), c=catch_case(2), d=catch_case(3), e=catch_case(4);
  printf("results %d %d %d %d %d %d\n", a,b,c,d,e,destroyed);
  if (a!=7 || b!=13 || c!=17 || d!=19 || e!=23 || destroyed!=5) return 1;
#ifdef _M_X64
  coverage("catch", catch_case);
  coverage("cleanup", cleanup_case);
  coverage("nested", nested_case);
  coverage("seh", seh_case);
#endif
  return nested_case(1)!=39 || nested_case(2)!=34 || destroyed!=7 || seh_case(1)!=2;
}
