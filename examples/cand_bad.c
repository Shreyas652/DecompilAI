/* A rewrite with an off-by-one bound: it returns 101 for x == 101. */
int func0(int value) {
    if (value < 0) return 0;
    if (value > 101) return 100;
    return value;
}
