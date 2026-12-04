typedef int (__cdecl *TailHandler)(int);
__declspec(dllexport) volatile TailHandler tail_handler;
static volatile unsigned total;

__declspec(dllexport) int tail_value(int value) {
    ++total;
    return tail_handler(value);
}

__declspec(dllexport) unsigned branch_value(unsigned choice, unsigned value) {
    switch (choice) {
    case 0: total += value; break;
    case 1: total -= value; break;
    case 2: total *= value; break;
    case 3: total ^= value; break;
    case 4: total &= value; break;
    case 5: total |= value; break;
    case 6: total >>= value; break;
    default: total = value; break;
    }
    return total;
}
