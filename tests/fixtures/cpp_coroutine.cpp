#include <coroutine>
#include <cstdio>
#include <cstring>
#include <exception>

#if defined(_MSC_VER)
#define CORO_NOINLINE __declspec(noinline)
#else
#define CORO_NOINLINE __attribute__((noinline))
#endif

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

CORO_NOINLINE Task sequence(int value) {
    observed = value;
    co_await std::suspend_always{};
    observed = value + 1;
#ifdef CORO_SECOND_AWAIT
    co_await std::suspend_always{};
    observed = value + 2;
#endif
}

#ifdef CORO_FOLD_FIXTURE
CORO_NOINLINE Task twin(int value) {
    observed = -value;
    co_await std::suspend_always{};
    observed = value + 5;
}
#endif

namespace jobs {
struct Worker {
    CORO_NOINLINE Task run(int);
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

CORO_NOINLINE void ordinary_step(Callbacks *obj) {
    if (obj->state) obj->release = nullptr;
    else obj->state = 1;
}

CORO_NOINLINE void ordinary_release(Callbacks *obj) { delete obj; }

CORO_NOINLINE Callbacks *ordinary_factory() {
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
#ifdef CORO_SECOND_AWAIT
    if (observed != 42 || task.handle.done()) return 2;
    task.handle.resume();
    if (observed != 43 || !task.handle.done()) return 2;
#else
    if (observed != 42 || !task.handle.done()) return 2;
#endif
    std::memcpy(slots, frame, sizeof slots);
    std::printf("completed %p %p\n", slots[0], slots[1]);
    task.handle.destroy();

#ifdef CORO_FOLD_FIXTURE
    auto second = twin(7);
    std::memcpy(slots, second.handle.address(), sizeof slots);
    std::printf("twin %p %p\n", slots[0], slots[1]);
    second.handle.resume();
    second.handle.resume();
    if (!second.handle.done() || observed != 12) return 4;
    second.handle.destroy();
#endif

    jobs::Worker worker;
    auto other = worker.run(49);
    std::memcpy(slots, other.handle.address(), sizeof slots);
    std::printf("other %p %p\n", slots[0], slots[1]);
    other.handle.resume();
    other.handle.resume();
    if (!other.handle.done() || observed != 52) return 3;
    other.handle.destroy();
}
