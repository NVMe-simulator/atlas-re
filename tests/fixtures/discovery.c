/* Static-analysis fixture, never executed. No SSD semantics are inferred from
 * the symbol names: strip removes them before the worker gets the image. */
static volatile unsigned words[136], parity, flag;
static const char *volatile message;
#define KEEP __attribute__((noinline))
static KEEP void combine(unsigned n) {
    unsigned x = 0;
    for (unsigned i=0; i<n; ++i) x ^= words[i & 127];
    parity = x;
}
static KEEP unsigned lookup(unsigned n) {
    message = "L2P miss";
    return words[n & 127];
}
/* Small state changes for operand-slice regression. The checker uses
 * their locations from the separate oracle, never from Ghidra symbol names. */
static KEEP unsigned indexed(volatile unsigned *t, unsigned n) {
    return t[(n >> 3) & 127];
}
static KEEP void increment(volatile unsigned *counter) { ++*counter; }
static KEEP void decrement(volatile unsigned *counter) { --*counter; }
static KEEP void advance(volatile unsigned *index) { *index = (*index + 1) & 63; }
static KEEP void retreat(volatile unsigned *index) { *index = (*index - 1) & 63; }
static KEEP void threshold(volatile unsigned *used, volatile unsigned *out) {
    if (*used >= 47) *out = 1;
}
static KEEP unsigned select_min(volatile unsigned *t, unsigned n) {
    unsigned best = ~0U, index = ~0U;
    for (unsigned i = 0; i < n; ++i) {
        unsigned value = t[i];
        if (value < best) { best = value; index = i; }
    }
    return index;
}
static KEEP void commit(unsigned n) {
    combine(n);
    flag = 0;
}
static KEEP void tick(unsigned n) {
    if (flag) commit(lookup(n));
}
static KEEP unsigned extra(unsigned x) {
    for (unsigned i=0; i<16; i++)
        x = ((x ^ words[i]) >> 1) ^ ((x & 1) ? 0xedb88320u : 0);
    return x;
}
/* Unrelated leaf routines create background candidates without names. */
#define LEAF(n) static KEEP unsigned leaf##n(unsigned x) { return x * (2*n+1) + n; }
LEAF(1) LEAF(2) LEAF(3) LEAF(4) LEAF(5) LEAF(6) LEAF(7) LEAF(8)
LEAF(9) LEAF(10) LEAF(11) LEAF(12) LEAF(13) LEAF(14) LEAF(15) LEAF(16)
LEAF(17) LEAF(18) LEAF(19) LEAF(20)
static unsigned (*volatile steps[])(unsigned) = {leaf17,leaf18,leaf19,leaf20};
void _start(void) {
    for (;;) {
        unsigned n = steps[flag & 3](flag);
        n=leaf1(n); n=leaf2(n); n=leaf3(n); n=leaf4(n);
        n=leaf5(n); n=leaf6(n); n=leaf7(n); n=leaf8(n);
        n=leaf9(n); n=leaf10(n); n=leaf11(n); n=leaf12(n);
        n=leaf13(n); n=leaf14(n); n=leaf15(n); n=leaf16(n);
        tick(extra(n));
        increment(words + (n & 3));
        decrement(words + (n & 15));
        advance(words + (n & 7));
        retreat(words + (n & 31));
        threshold(words + (n & 15), words + (n & 31));
        words[0] = indexed(words + (n & 3), select_min(words + (n & 7), n & 127));
    }
}
