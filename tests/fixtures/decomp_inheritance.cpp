// Freestanding MSVC fixture. Recovery tests open the DLL without debug types.
#define API extern "C" __declspec(dllexport) __declspec(noinline)

struct Header { int tag; };
struct Counter : Header { int count; };
struct Channel { int gain; };
struct Point { short x, y; };
struct Packet { Point points[3]; unsigned serial; };
struct Payload { Packet batches[2]; };
class Sensor : public Counter, public Channel {
public:
    Payload payload;
};
class Recorder : public Counter {
public:
    unsigned long flags;
};
class Scaler {
public:
    virtual int sample(int value) const = 0;
};
class Meter : public Scaler {
public:
    int bias;
};
struct CallbackTable { int (*sample)(); };
struct CallbackHost { const CallbackTable *methods; int bias; };

static_assert(sizeof(Counter) == 8 && sizeof(Channel) == 4, "base layouts");
static_assert(sizeof(Packet) == 16 && sizeof(Sensor) == 44, "nested layout");

API int read_tag(const Header *header) { return header->tag; }
API int read_gain(const Channel *channel) { return channel->gain; }
API unsigned long read_recorder(const Recorder *recorder) {
    return recorder->flags + recorder->count;
}
API int read_sensor(const Sensor *sensor) {
    return sensor->tag + sensor->count + sensor->gain
         + sensor->payload.batches[1].points[2].y;
}
API int forward_sensor(const Sensor *sensor) { return read_sensor(sensor) + 1; }
API int primary_base(const Sensor *sensor) { return read_tag(sensor) + 2; }
API int secondary_base(const Sensor *sensor) { return read_gain(sensor) + 3; }
// The caller supplies the Header subobject of a Sensor.
API int from_header(const Header *header) {
    return read_sensor(static_cast<const Sensor *>(header)) + 4;
}
API int indexed_point(const Sensor *sensor, unsigned batch, unsigned point) {
    return sensor->payload.batches[batch].points[point].y;
}
API int virtual_sample(const Meter *meter, int value) {
    return meter->sample(value) + meter->bias;
}
API int free_sample(const CallbackHost *host) {
    return host->methods->sample() + host->bias;
}
