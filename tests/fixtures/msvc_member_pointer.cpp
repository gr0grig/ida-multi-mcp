extern "C" int printf(const char *, ...);

struct Left {
    int value;
    virtual int first() { return 11; }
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

extern "C" {
__declspec(dllexport) unsigned char storage[32] = {1};
__declspec(dllexport) SingleMethod single = &Left::read;
MultipleMethod multiple = &Right::direct;
VirtualMethod with_virtual_base = &Virtual::direct;
}

#ifdef _WIN64
typedef unsigned __int64 Address;
#else
typedef unsigned int Address;
#endif

template<class Method>
void print_value(const char *label, const Method &method) {
    const unsigned char *bytes = reinterpret_cast<const unsigned char *>(&method);
    Address entry = 0;
    for (unsigned i = 0; i < sizeof(entry); ++i)
        reinterpret_cast<unsigned char *>(&entry)[i] = bytes[i];
    // Relative to an exported location so this value survives ASLR.
    printf("%s %d", label, (int)(entry - (Address)&storage[0]));
    for (unsigned j = sizeof(entry); j < sizeof(method); ++j)
        printf(" %d", (int)bytes[j]);
    printf("\n");
}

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
    print_value("single", single);
    print_value("multiple", multiple);
    print_value("virtual", with_virtual_base);
    printf("receiver %d\n", (int)((char *)(Right *)&m - (char *)&m));
    return 0;
}
