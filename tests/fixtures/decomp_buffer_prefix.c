#define API __declspec(noinline) __declspec(dllexport)

API unsigned consume(const unsigned *record) {
    return record[0] + record[1];
}

API unsigned check_prefix(unsigned *data) {
    return data[-1] == 0xA17EB10Cu ? consume(data - 1) : 0;
}

API unsigned check_previous(unsigned *data) {
    return data[-1] == 0xA17EB10Cu ? consume(data) : 0;
}
