extern "C" int printf(const char *, ...);

typedef int (*Callback)(int);
struct Handler {
    int value;
    int invoke(int n) { return value + n; }
};
typedef int (Handler::*Method)(int);
struct Members {
    int prefix;
    Callback callback;
    int values[3];
    Method method;
};
typedef Callback Members::*CallbackField;
typedef int (Members::*ArrayField)[3];
typedef Method Members::*MethodField;

extern "C" {
__declspec(dllexport) CallbackField callback_field = &Members::callback;
__declspec(dllexport) ArrayField array_field = &Members::values;
__declspec(dllexport) MethodField method_field = &Members::method;
}
extern "C" __declspec(dllexport) void throw_callback() { throw callback_field; }
extern "C" __declspec(dllexport) void throw_array() { throw array_field; }
extern "C" __declspec(dllexport) void throw_method() { throw method_field; }

int increment(int value) { return value + 1; }
int main() {
    Handler handler;
    Members object;
    handler.value = 17;
    object.callback = &increment;
    object.values[1] = 11;
    object.method = &Handler::invoke;
    int (*selected)[3] = &(object.*array_field);
    if ((object.*callback_field)(4) != 5 || (*selected)[1] != 11 ||
        (handler.*(object.*method_field))(5) != 22)
        return 1;
    printf("offsets %d %d %d\n", (int)((char *)&object.callback - (char *)&object),
           (int)((char *)&object.values - (char *)&object),
           (int)((char *)&object.method - (char *)&object));
    return 0;
}
