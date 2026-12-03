extern "C" int printf(const char *, ...);
static int copies, destroyed;
struct Shared { int shared; Shared() : shared(31) {} };
struct Left : virtual Shared { int left; Left() : left(41) {} };
struct Right : virtual Shared { int right; Right() : right(43) {} };
struct Event : Left, Right {
  int value;
  Event() : value(47) {}
  Event(const Event &src) : Shared(src), Left(src), Right(src), value(src.value) { ++copies; }
  ~Event() { ++destroyed; }
};
void raise_event(const Event *event) { throw *event; }
int handle(const Event *event, int which) {
  try {
    if (which == 0) {
      try { raise_event(event); } catch (Left const &left) { return left.left; }
    }
    if (which == 1) {
      try { raise_event(event); } catch (Right const &right) { return right.right; }
    }
    if (which == 2) {
      try { raise_event(event); } catch (Shared const &shared) { return shared.shared; }
    }
    raise_event(event);
  } catch (Event const &result) { return result.value; }
  return -1;
}
int main() {
  Event object;
  int a=handle(&object,0), b=handle(&object,1), c=handle(&object,2), d=handle(&object,3);
  printf("results %d %d %d %d %d %d\n",a,b,c,d,copies,destroyed);
  printf("sizes %u %u %u %u\n",(unsigned)sizeof(Event),(unsigned)sizeof(Left),(unsigned)sizeof(Right),(unsigned)sizeof(Shared));
  printf("offsets %d %d %d\n",(int)((char *)(Left *)&object-(char *)&object),
    (int)((char *)(Right *)&object-(char *)&object),(int)((char *)(Shared *)&object-(char *)&object));
  const int *vb_left=*(const int *const *)(Left *)&object;
  const int *vb_right=*(const int *const *)(Right *)&object;
  printf("vbtables %d %d %d %d\n",vb_left[0],vb_left[1],vb_right[0],vb_right[1]);
  return a!=41 || b!=43 || c!=31 || d!=47 || copies<4 || destroyed<4;
}
