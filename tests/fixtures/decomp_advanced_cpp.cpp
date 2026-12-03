// No CRT, debug symbols or standard-library types are needed for these ABI cases.
#define API extern "C" __declspec(dllexport) __declspec(noinline)

struct Shared { int shared; };
struct LeftArm : virtual Shared { int left; };
struct RightArm : virtual Shared { int right; };
struct Diamond : LeftArm, RightArm { int pivot; };
static_assert(sizeof(Diamond) == 6 * sizeof(void *), "complete MSVC diamond layout");

API int read_left(const LeftArm *arm) { return arm->shared + arm->left; }
API int read_right(const RightArm *arm) { return arm->shared + arm->right; }
API int both_paths(const Diamond *object) {
    return read_left(object) + read_right(object) + object->pivot;
}

template<class T> struct Cell { unsigned short tag; T sample; };
template<class T, unsigned N> struct Block { unsigned sequence; Cell<T> cells[N]; };
template<class T, unsigned N> int sample_at(const Block<T, N> *block, unsigned index) {
    return block->cells[index].sample + block->cells[index].tag;
}
API int narrow_sample(const Block<short, 3> *block, unsigned index) {
    return sample_at(block, index);
}
API int wide_sample(const Block<int, 5> *block, unsigned index) {
    return sample_at(block, index);
}
static_assert(sizeof(Cell<short>) == 4 && sizeof(Cell<int>) == 8, "cell strides");

union Payload { unsigned code; int number; unsigned mask; };
struct Tagged { unsigned kind; Payload payload; };
API unsigned mask_bits(const Tagged *record) { return record->payload.mask ^ 1U; }
API int direct_number(const Payload *payload) { return payload->number + 10; }

struct Prefix { int prefix; };
struct Tail {
    int bias;
    __declspec(noinline) int apply(int value) const { return bias + value; }
};
struct Receiver : Prefix, Tail {};
using Method = int (Receiver::*)(int) const;
static_assert(sizeof(Method) == 2 * sizeof(void *), "multiple-inheritance member pointer");
API int invoke_member(const Receiver *object, Method action, int value) {
    return (object->*action)(value);
}

struct ScopeCount {
    volatile int *count;
    ~ScopeCount() { ++*count; }
};
API int scoped_read(volatile int *count, int input) {
    ScopeCount guard = {count};
    if (input < 0) return *count;
    return *count + input;
}

// Linked as the entry point of a separate executable from the same object file.
extern "C" int __cdecl check_fixture() {
    Diamond diamond;
    diamond.shared = 11;
    diamond.left = 3;
    diamond.right = 5;
    diamond.pivot = 7;
    const char *start = reinterpret_cast<const char *>(&diamond);
    if (static_cast<const void *>(&diamond.shared) != start + 5 * sizeof(void *)) return 1;
    if (static_cast<const void *>(static_cast<RightArm *>(&diamond)) != start + 2 * sizeof(void *)) return 1;
    if (both_paths(&diamond) != 37) return 1;
    LeftArm standalone;
    standalone.shared = 20;
    standalone.left = 4;
    if (read_left(&standalone) != 24) return 1;
    Block<short, 3> narrow;
    Block<int, 5> wide;
    narrow.cells[2] = {9, -17};
    wide.cells[4] = {3, 90000};
    if (narrow_sample(&narrow, 2) != -8 || wide_sample(&wide, 4) != 90003) return 2;
    Tagged tagged;
    tagged.payload.mask = 0x80000002U;
    if (mask_bits(&tagged) != 0x80000003U) return 3;
    tagged.payload.number = -30;
    if (direct_number(&tagged.payload) != -20) return 3;
    Receiver receiver;
    receiver.prefix = 71;
    receiver.bias = 13;
    if (invoke_member(&receiver, &Tail::apply, 7) != 20) return 4;
    volatile int count = 4;
    if (scoped_read(&count, -1) != 4 || count != 5) return 5;
    if (scoped_read(&count, 8) != 13 || count != 6) return 6;
    return 0;
}
