#define EXPORTED extern "C" __declspec(dllexport)
#define API EXPORTED __declspec(noinline)

struct Flags {
    unsigned kind : 3;
    signed delta : 6;
    unsigned count : 12;
    unsigned ready : 1;
    unsigned spare : 10;
};
struct WideBits {
    unsigned __int64 low : 9;
    signed __int64 balance : 51;
    unsigned __int64 high : 4;
};
struct SplitBits {
    unsigned lead : 3;
    unsigned : 0;
    signed active : 1;
    unsigned repeats : 9;
};
union InnerWord { unsigned code; unsigned mask; };
union OuterWord { InnerWord inner; unsigned raw; };
#pragma pack(push, 1)
struct Packet {
    unsigned char version;
    Flags flags;
    OuterWord slots[2];
    short tail;
};
#pragma pack(pop)
static_assert(sizeof(Packet) == 15 && sizeof(Flags) == 4, "packed packet");
static_assert(sizeof(WideBits) == 8 && sizeof(SplitBits) == 8, "bit storage units");

EXPORTED Packet packet_data = {7, {5, -17, 0xA35, 1, 0x155},
                               {{{0x12345678U}}, {{0xABCDEFA0U}}}, -1234};
EXPORTED WideBits wide_data = {0x105, -0x123456789ABLL, 0xD};
EXPORTED SplitBits split_data = {6, -1, 0x155};
#pragma bss_seg(push, ".testbss")
extern "C" {
    __declspec(dllexport) Flags zero_data;
    __declspec(dllexport) OuterWord sparse_data;
}
#pragma bss_seg(pop)

API int read_delta(const Flags *flags) { return flags->delta; }
API unsigned read_count(const Flags *flags) { return flags->count; }
API unsigned read_subset(const Flags *flags) { return (flags->count >> 2) & 7; }
API unsigned opaque_count(const unsigned *word) { return (*word >> 9) & 0xFFF; }
API unsigned packet_code(const Packet *packet, unsigned index) {
    return packet->slots[index].inner.code + packet->version;
}
API int packet_tail(const Packet *packet) { return packet->tail; }
API void update_count(Flags *flags, unsigned count) { flags->count = count; }

extern "C" int __cdecl check_fixture() {
    const unsigned char *bytes = reinterpret_cast<const unsigned char *>(&packet_data);
    if (static_cast<const void *>(&packet_data.flags) != bytes + 1 ||
        static_cast<const void *>(&packet_data.slots[1]) != bytes + 9 ||
        static_cast<const void *>(&packet_data.tail) != bytes + 13) return 1;
    if (packet_code(&packet_data, 0) != 0x1234567FU ||
        packet_code(&packet_data, 1) != 0xABCDEFA7U || packet_tail(&packet_data) != -1234) return 2;
    if (read_delta(&packet_data.flags) != -17 || read_count(&packet_data.flags) != 0xA35) return 3;
    unsigned raw = 0xA35U << 9;
    if (read_subset(&packet_data.flags) != 5 || opaque_count(&raw) != 0xA35) return 3;
    Flags copy = packet_data.flags;
    update_count(&copy, 0x1FFF);
    if (copy.count != 0xFFF || copy.delta != -17 || copy.kind != 5 ||
        copy.ready != 1 || copy.spare != 0x155) return 4;
    if (wide_data.low != 0x105 || wide_data.balance != -0x123456789ABLL || wide_data.high != 0xD) return 5;
    if (split_data.lead != 6 || split_data.active != -1 || split_data.repeats != 0x155) return 6;
    if (zero_data.count || zero_data.delta) return 7;
    return 0;
}
