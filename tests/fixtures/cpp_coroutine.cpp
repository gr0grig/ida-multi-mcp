#include <coroutine>
#include <cstdio>
#include <cstring>
#include <exception>

struct Task {
    struct promise_type {
        Task get_return_object() {
            return {std::coroutine_handle<promise_type>::from_promise(*this)};
        }
        std::suspend_always initial_suspend() noexcept { return {}; }
        std::suspend_always final_suspend() noexcept { return {}; }
        void return_void() {}
        void unhandled_exception() { std::terminate(); }
    };
    std::coroutine_handle<promise_type> handle;
};

volatile int observed;

__attribute__((noinline)) Task sequence(int value) {
    observed = value;
    co_await std::suspend_always{};
    observed = value + 1;
}

namespace jobs {
struct Worker {
    __attribute__((noinline)) Task run(int);
};

Task Worker::run(int seed) {
    volatile int buffer[12]{};
    buffer[11] = seed;
    co_await std::suspend_always{};
    observed = buffer[11] + 3;
}
}

struct Callbacks {
    void (*step)(Callbacks *);
    void (*release)(Callbacks *);
    int state;
};

__attribute__((noinline)) void ordinary_step(Callbacks *obj) {
    if (obj->state) obj->release = nullptr;
    else obj->state = 1;
}

__attribute__((noinline)) void ordinary_release(Callbacks *obj) { delete obj; }

__attribute__((noinline)) Callbacks *ordinary_factory() {
    return new Callbacks{ordinary_step, ordinary_release, 0};
}

int main() {
    std::printf("factory %p\n", reinterpret_cast<void *>(&sequence));
    auto *callbacks = ordinary_factory();
    std::printf("callbacks %p %p\n", reinterpret_cast<void *>(callbacks->step),
                reinterpret_cast<void *>(callbacks->release));
    callbacks->step(callbacks);
    callbacks->release(callbacks);
    auto task = sequence(41);
    void *slots[2]{};
    auto frame = task.handle.address();
    std::memcpy(slots, frame, sizeof slots);
    std::printf("suspended %p %p\n", slots[0], slots[1]);
    task.handle.resume();
    if (observed != 41 || task.handle.done()) return 1;
    task.handle.resume();
    if (observed != 42 || !task.handle.done()) return 2;
    std::memcpy(slots, frame, sizeof slots);
    std::printf("completed %p %p\n", slots[0], slots[1]);
    task.handle.destroy();

    jobs::Worker worker;
    auto other = worker.run(49);
    std::memcpy(slots, other.handle.address(), sizeof slots);
    std::printf("other %p %p\n", slots[0], slots[1]);
    other.handle.resume();
    other.handle.resume();
    if (!other.handle.done() || observed != 52) return 3;
    other.handle.destroy();
}
