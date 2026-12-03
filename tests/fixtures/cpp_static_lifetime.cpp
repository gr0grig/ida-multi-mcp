extern "C" int puts(const char *);
extern "C" int atexit(void (*)());

struct Tracked {
  int value;
  explicit Tracked(int n) : value(n) {}
  __attribute__((noinline)) ~Tracked() { puts(value == 11 ? "first" : "second"); }
};

extern "C" __attribute__((noinline)) Tracked *first_static() {
  static Tracked instance(11);
  return &instance;
}
extern "C" __attribute__((noinline)) Tracked *second_static() {
  static Tracked instance(22);
  return &instance;
}
static void exit_callback() { puts("callback"); }
static void (*volatile selected)() = exit_callback;
extern "C" __attribute__((noinline)) int register_selected() {
  return atexit(selected);
}

int main() {
  return first_static()->value != 11 || second_static()->value != 22 ||
         register_selected();
}
