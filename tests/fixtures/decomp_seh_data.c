#define API __declspec(dllexport)
#pragma section(".text$t", read, execute)
__declspec(allocate(".text$t")) API const unsigned char filter_bytes[4] = {0x90, 0xC3, 0x90, 0xC3};
API const struct {
    int cookie[4], enclosing;
    const unsigned char *filter, *handler;
} scope_table = {{-2, 0, -32, 0}, -2, filter_bytes, filter_bytes + 1};
API const void *get_scope_table(void) { return &scope_table; }
