/* Portable source, tested in a GUI IDB with 64-bit addresses. */
typedef struct Event {
    unsigned short kind;
    unsigned short group;
    unsigned count;
    const void *owner;
    unsigned long long serial;
} Event;

__declspec(dllexport) unsigned long long weight(const Event *event) {
    return event->group + event->count + event->serial;
}

__declspec(dllexport) unsigned read_histogram(const unsigned *histogram, unsigned index) {
    return histogram[index];
}

__declspec(dllexport) unsigned transform(unsigned operation, unsigned value) {
    switch (operation) {
        case 0: return value + 1;
        case 1: return value * 7;
        case 2: return value >> 3;
        case 3: return value | 5;
        case 4: return value / 9;
        case 5: return ~value;
        case 6: return value + (value >> 2);
        case 7: return value % 11;
        case 8: return value << 8;
        case 9: return value ^ 31;
        case 10: return value * value;
        case 11: return value / 13;
        default: return value;
    }
}
