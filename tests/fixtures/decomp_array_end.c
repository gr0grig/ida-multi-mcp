/* Ordered subsections keep the exclusive end of rows at the next object's address. */
#define API __declspec(dllexport) __declspec(noinline)
typedef struct Row { int key, value; } Row;
typedef struct Next { int a, b, c; } Next;
#pragma section(".data$a", read, write)
#pragma section(".data$b", read, write)
__declspec(dllexport) __declspec(allocate(".data$a")) Row rows[3] = { {1,2}, {3,4}, {5,6} };
__declspec(dllexport) __declspec(allocate(".data$b")) Next following = {7,8,9};

API int span(Row *first, Row *end) { return end != first; }
API int one(Row *item) { return item->value; }
API int bounds(void) { return span(rows, (Row *)&following); }
API int other(void) { return one((Row *)&following); }
API __declspec(naked) int sum(Row *p) {
    __asm {
        mov eax, [esp+4]
        xor edx, edx
    again:
        add edx, [eax]
        add eax, 8
        cmp eax, offset following
        jne again
        mov eax, edx
        ret
    }
}
