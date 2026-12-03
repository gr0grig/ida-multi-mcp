extern "C" int printf(const char *, ...);

struct Plain { int first; };
struct Poly {
    int first;
    virtual int read() { return first; }
};
struct Multi : Plain, Poly {};
struct VBase : virtual Plain { int middle; };
struct Virt : Poly, VBase { int field; };

typedef int Plain::*PlainField;
typedef int Poly::*PolyField;
typedef int Multi::*MultiField;
typedef int Virt::*VirtField;
typedef const int Multi::*ConstField;

extern "C" {
__declspec(dllexport) unsigned char storage[192] = {1};
__declspec(dllexport) PlainField plain = &Plain::first;
PolyField poly = &Poly::first;
MultiField multi;
VirtField virt = &Virt::field;
ConstField qualified;
}

extern "C" __declspec(dllexport) void throw_plain() { throw plain; }
extern "C" __declspec(dllexport) void throw_poly() { throw poly; }
extern "C" __declspec(dllexport) void throw_multi() { throw multi; }
extern "C" __declspec(dllexport) void throw_virt() { throw virt; }
extern "C" __declspec(dllexport) void throw_const() { throw qualified; }

#ifdef _WIN64
typedef unsigned __int64 Address;
#else
typedef unsigned int Address;
#endif

template<class T>
void dump(const char *label, const T &value) {
    printf("%s", label);
    const unsigned char *p = reinterpret_cast<const unsigned char *>(&value);
    for (unsigned i = 0; i < sizeof(value); i += 4) {
        int n = 0;
        for (unsigned j = 0; j < 4; ++j)
            reinterpret_cast<unsigned char *>(&n)[j] = p[i+j];
        printf(" %d", n);
    }
    printf("\n");
}

int main() {
    Plain a;
    Poly b;
    Multi c;
    Virt d;
    multi = plain;
    qualified = multi;
    a.*plain = 1;
    b.*poly = 2;
    c.*multi = 3;
    d.*virt = 4;
    if (a.first != 1 || b.first != 2 || c.*qualified != 3 || d.field != 4)
        return 1;
    dump("plain", plain); dump("nplain", PlainField());
    dump("poly", poly); dump("npoly", PolyField());
    dump("multi", multi); dump("nmulti", MultiField());
    dump("virt", virt); dump("nvirt", VirtField());
    dump("const", qualified); dump("nconst", ConstField());
    printf("offsets %d %d %d %d %d\n", (int)((char *)&a.first - (char *)&a),
           (int)((char *)&b.first - (char *)&b), (int)((char *)&c.Plain::first - (char *)&c),
           (int)((char *)&d.field - (char *)&d), (int)((char *)&c.Plain::first - (char *)&c));

    // The non-polymorphic VBase subobject owns the vbptr. Verify the table
    // entry against the compiler's own conversion to the shared Plain base.
    VBase *base = &d;
    int *vbtable = 0;
    for (unsigned k = 0; k < sizeof(vbtable); ++k)
        reinterpret_cast<unsigned char *>(&vbtable)[k] = reinterpret_cast<unsigned char *>(base)[k];
    int vbptr_offset = (int)((char *)base - (char *)&d);
    int virtual_offset = (int)((char *)(Plain *)&d - (char *)&d);
    if (vbptr_offset + vbtable[1] != virtual_offset)
        return 2;
    Address vftable = 0;
    for (unsigned m = 0; m < sizeof(vftable); ++m)
        reinterpret_cast<unsigned char *>(&vftable)[m] = reinterpret_cast<unsigned char *>(&d)[m];
    printf("vbase %d %d %d %d %d\n", vbptr_offset, vbtable[1], virtual_offset,
           (int)(vftable - (Address)storage), (int)((Address)vbtable - (Address)storage));

    // Construct a representation selecting the real virtual base, then let
    // this compiler dereference it independently of the IDA byte reader.
    int words[3] = {0, vbptr_offset, 4};
    if (sizeof(VirtField) == 8)
        words[1] = 4;
    VirtField virtual_field = virt;
    for (unsigned j = 0; j < sizeof(virtual_field); ++j)
        reinterpret_cast<unsigned char *>(&virtual_field)[j] = reinterpret_cast<unsigned char *>(words)[j];
    if (&(d.*virtual_field) != &d.Plain::first)
        return 3;
    dump("virtual_base_field", virtual_field);
    return 0;
}
