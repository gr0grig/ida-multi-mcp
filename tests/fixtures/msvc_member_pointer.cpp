extern "C" int printf(const char *, ...);

struct Left {
    int value;
    virtual int read() { return value + 1; }
};

struct Right {
    int value;
    virtual int read() { return value; }
    int direct() { return value; }
};

struct Multiple : Left, Right {};

struct Virtual : virtual Left {
    int own;
    int direct() { return own; }
};

typedef int (Left::*SingleMethod)();
typedef int (Multiple::*MultipleMethod)();
typedef int (Virtual::*VirtualMethod)();

SingleMethod single = &Left::read;
MultipleMethod multiple = &Right::direct;
VirtualMethod with_virtual_base = &Virtual::direct;

extern "C" __declspec(dllexport) void throw_single() { throw single; }
extern "C" __declspec(dllexport) void throw_multiple() { throw multiple; }
extern "C" __declspec(dllexport) void throw_virtual() { throw with_virtual_base; }

int main() {
    Left a;
    Multiple m;
    Virtual v;
    a.value = 3;
    m.Right::value = 7;
    v.own = 9;
    if ((a.*single)() != 4 || (m.*multiple)() != 7 || (v.*with_virtual_base)() != 9)
        return 1;
    printf("sizes %d %d %d\n", (int)sizeof(single), (int)sizeof(multiple),
           (int)sizeof(with_virtual_base));
    return 0;
}
