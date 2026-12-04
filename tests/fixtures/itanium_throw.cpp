#include <stdio.h>
#include <string.h>
#include <cxxabi.h>
#include <typeinfo>
#ifdef __OPENCC__
// The old GNU runtime headers shipped with Open64 omit the C++ ABI throw declarations.
namespace __cxxabiv1 {
extern "C" void *__cxa_allocate_exception(__SIZE_TYPE__) throw();
extern "C" void __cxa_throw(void *, std::type_info *, void (*)(void *)) __attribute__((noreturn));
}
#endif
struct Error {
  int value;
  explicit Error(int n) : value(n) {}
  __attribute__((noinline)) ~Error();
};
static int destroyed;
Error::~Error() { ++destroyed; }

extern "C" __attribute__((noinline)) void raise_object() { throw Error(31); }
extern "C" __attribute__((noinline)) void raise_number() { throw 43; }

struct A { int value; };
struct B { int value; };
extern "C" __attribute__((noinline)) void raise_choice(bool first) {
  if (first) { A value = {11}; throw value; }
  B value = {17};
  throw value;
}

#ifdef _LIBCXXABI_DTOR_FUNC
typedef void (_LIBCXXABI_DTOR_FUNC *Cleanup)(void *);
#else
typedef void (*Cleanup)(void *);
#endif

extern "C" __attribute__((noinline)) void raise_dynamic(int n, std::type_info *type,
                                                         Cleanup cleanup) {
  void *storage = __cxxabiv1::__cxa_allocate_exception(sizeof(int));
  *static_cast<int *>(storage) = n;
  __cxxabiv1::__cxa_throw(storage, type, cleanup);
}

#if defined(_WIN32) && defined(_LIBCPP_VERSION)
// This ordinary pointer can change at runtime. Its initial value is not proof
// of the descriptor passed by a later call.
static std::type_info *volatile selected_type;
extern "C" __attribute__((noinline)) void raise_selected() {
  void *storage = __cxxabiv1::__cxa_allocate_exception(sizeof(int));
  *static_cast<int *>(storage) = 59;
  __cxxabiv1::__cxa_throw(storage, selected_type, 0);
}
#endif

int main(int argc, char **argv) {
#if defined(_WIN32) && defined(_LIBCPP_VERSION)
  selected_type = const_cast<std::type_info *>(&typeid(int));
  try { raise_selected(); } catch (int n) { if (n != 59) return 2; }
#endif
  int object = 0, number = 0, a = 0, b = 0;
  try { raise_object(); } catch (const Error &e) { object = e.value; }
  try { raise_number(); } catch (int n) { number = n; }
  try { raise_choice(true); } catch (const A &e) { a = e.value; }
  try { raise_choice(false); } catch (const B &e) { b = e.value; }
  if (argc == 2 && strcmp(argv[1], "--language-throws") == 0) {
    printf("%d %d %d %d %d\n", object, number, a, b, destroyed);
    return object != 31 || number != 43 || a != 11 || b != 17 || destroyed != 1;
  }
  int dynamic = 0;
  try { raise_dynamic(53, const_cast<std::type_info *>(&typeid(int)), 0); }
  catch (int n) { dynamic = n; }
  printf("%d %d %d %d %d %d\n", object, number, a, b, destroyed, dynamic);
  return object != 31 || number != 43 || a != 11 || b != 17 || destroyed != 1 || dynamic != 53;
}
