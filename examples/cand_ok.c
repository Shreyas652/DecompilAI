/* A rewrite that behaves the same. */
int func0(int value) {
    return value < 0 ? 0 : (value > 100 ? 100 : value);
}
