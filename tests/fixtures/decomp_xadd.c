#define API __declspec(dllexport) __declspec(noinline)

static volatile int enabled = 1;
static volatile int releases;

API __declspec(naked) void release_at_zero(int *counter) {
    __asm {
        mov eax, [esp+4]
        or ecx, -1
        lock xadd [eax], ecx
        jnz done
        cmp enabled, 0
        je done
        inc releases
    done:
        ret
    }
}

API __declspec(naked) void test_previous(int *counter) {
    __asm {
        mov eax, [esp+4]
        or ecx, -1
        lock xadd [eax], ecx
        test ecx, ecx
        jnz done
        cmp enabled, 0
        je done
        inc releases
    done:
        ret
    }
}

int __cdecl check_fixture(void) {
    int counter = 2;
    release_at_zero(&counter);
    if (releases != 0 || counter != 1) return 1;
    release_at_zero(&counter);
    if (releases != 1 || counter != 0) return 2;
    test_previous(&counter);
    return releases != 2 || counter != -1;
}
