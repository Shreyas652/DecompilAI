/* The original function: clamp to [0, 100]. */
int func0(int x) {
    if (x < 0) return 0;
    if (x > 100) return 100;
    return x;
}
