__declspec(dllexport) int weighted_sum(const volatile int *weights, int count) {
    int total = 0;
    for (int first = 0; first < count; ++first) {
        for (int second = first + 1; second < count; ++second) {
            total += weights[first] * weights[second];
        }
    }
    return total;
}
