/* Portable MSVC callback ABI examples. All callbacks operate on local numeric data. */
#define API __declspec(dllexport) __declspec(noinline)
typedef struct Job { int base; } Job;
typedef int (__stdcall *Callback)(const Job *job, int value);
typedef struct Hooks { unsigned tag; Callback run; } Hooks;

API int __stdcall accumulate(const Job *job, int value) { return job->base + value; }
API int __stdcall subtract(const Job *job, int value) { return job->base - value; }
__declspec(dllexport) Callback volatile active_callback = accumulate;

API int via_argument(Callback cb, const Job *job, int value) { return cb(job, value) + 1; }
API int via_global(const Job *job, int value) { return active_callback(job, value) + 2; }
API int via_array(const Callback *slots, unsigned index, const Job *job, int value) {
    return slots[index & 1](job, value) + 9;
}
API int via_member(const Hooks *hooks, const Job *job, int value) { return hooks->run(job, value) + 3; }
API int via_byte_offset(const Callback *slots, unsigned offset, const Job *job, int value) {
    return (*(const Callback *)((const char *)slots + offset))(job, value) + 9;
}
API int via_local(unsigned choose, const Job *job, int value) {
    Callback volatile selected = choose ? accumulate : subtract;
    return selected(job, value) + 4;
}
API int pass_argument(Callback cb, const Job *job, int value) {
    return via_argument(cb, job, value) + 5;
}
typedef int (__cdecl *Invoker)(Callback, const Job *, int);
API int forward_callback(Invoker invoke, Callback cb, const Job *job, int value) {
    return invoke(cb, job, value) + 1;
}
API void wire_default(Hooks *hooks) { hooks->run = accumulate; }
API void wire_argument(Hooks *hooks, Callback cb) { hooks->run = cb; }
API void wire_member(Hooks *hooks, const Hooks *source) { hooks->run = source->run; }
API Callback choose_callback(unsigned choose) { return choose ? accumulate : subtract; }
API int compare_callback(const Hooks *hooks, unsigned choose) {
    return hooks->run == choose_callback(choose);
}
API void wire_factory(Hooks *hooks, unsigned choose) { hooks->run = choose_callback(choose); }
API int via_factory(unsigned choose, const Job *job, int value) {
    return choose_callback(choose)(job, value) + 8;
}
API int ordinary_scalar(int n) { return n + 6; }
API int direct_call(const Job *job, int value) { return accumulate(job, value) + 7; }
API int read_tag(const Hooks *hooks) { return hooks->tag; }

int __cdecl check_fixture(void) {
    Job job = {20};
    Hooks hooks = {31, subtract};
    if (!compare_callback(&hooks, 0) || compare_callback(&hooks, 1)) return 11;
    const Callback slots[2] = {subtract, accumulate};
    if (via_array(slots, 1, &job, 3) != 32 || via_array(slots, 0, &job, 3) != 26) return 7;
    if (via_argument(subtract, &job, 3) != 18 || via_global(&job, 3) != 25) return 1;
    if (via_member(&hooks, &job, 3) != 20 || read_tag(&hooks) != 31) return 2;
    if (via_local(1, &job, 3) != 27 || via_local(0, &job, 3) != 21) return 3;
    if (pass_argument(accumulate, &job, 3) != 29 || direct_call(&job, 3) != 30) return 4;
    if (forward_callback(via_argument, subtract, &job, 3) != 19) return 8;
    wire_default(&hooks);
    if (via_member(&hooks, &job, 3) != 26 || via_factory(0, &job, 3) != 25) return 6;
    Hooks source = {0, 0};
    wire_argument(&source, subtract);
    wire_member(&hooks, &source);
    if (via_member(&hooks, &job, 3) != 20) return 9;
    wire_factory(&hooks, 1);
    if (via_member(&hooks, &job, 3) != 26) return 10;
    return ordinary_scalar(4) == 10 ? 0 : 5;
}
