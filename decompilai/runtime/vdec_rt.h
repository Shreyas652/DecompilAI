/* vdec runtime: deterministic inputs, isolated runs and output snapshots.
 *
 * The generated harness includes this file once. Each input runs in a forked
 * child, so a crash or hang in the function under test is recorded, not fatal.
 * Heap objects are found with the ASan allocator API, so the snapshot can
 * follow pointers the function returns or stores.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <math.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <sanitizer/allocator_interface.h>

/* ---------- byte mode: inputs decoded directly from fuzzer bytes ----------
 * Used for coverage-guided corpus building (libFuzzer) and for replaying the
 * saved corpus. Values are copied from the bytes, so libFuzzer's comparison
 * tracing can place constants such as '-' or 2000 exactly. */
static int vd_byte_mode;
static const uint8_t *vd_bytes;
static size_t vd_nbytes, vd_bpos;

static void vd_take(void *dst, size_t n) {
  memset(dst, 0, n);
  size_t avail = vd_bpos < vd_nbytes ? vd_nbytes - vd_bpos : 0;
  size_t c = n < avail ? n : avail;
  memcpy(dst, vd_bytes + vd_bpos, c);
  vd_bpos += n;
}
static uint8_t vd_take1(void) {
  uint8_t b;
  vd_take(&b, 1);
  return b;
}

/* ---------- deterministic random numbers (splitmix64) ---------- */
static uint64_t vd_rng_state;
/* Opt-in callee models: while a modelled callee builds its return value,
 * random numbers come from a stream of its own (vd_stub_state), seeded from
 * the input and the call, and are not read from or written to the tape. */
static int vd_stub_mode;
static uint64_t vd_stub_state;
static uint64_t vd_rng(void) {
  if (vd_stub_mode) {
    uint64_t z = (vd_stub_state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
  }
  if (vd_byte_mode) {
    uint64_t v;
    vd_take(&v, 8);
    return v;
  }
  uint64_t z = (vd_rng_state += 0x9e3779b97f4a7c15ULL);
  z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
  z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
  return z ^ (z >> 31);
}
static uint64_t vd_below(uint64_t n) { return n ? vd_rng() % n : 0; }

static int vd_L; /* shared length for arrays and size arguments of one input */
static const char *vd_alpha; /* alphabet for strings of one input */

static const char *const vd_alphabets[] = {
    "()",
    "()[]{} ",
    "abcdefghijklmnopqrstuvwxyz",
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ ",
    "0123456789",
    "0123456789 -+.",
    "aeiouAEIOUbcdxyz !?.,",
    "01",
    "abc ",
    " !\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`"
    "abcdefghijklmnopqrstuvwxyz{|}~",
};

/* Dictionary from the original function's own constants (char, string and
 * integer literals). The generated harness defines these before including
 * this file. */
#ifndef VD_HAVE_DICT
static const char *const vd_dict_s[1] = {0};
static const int vd_dict_ns = 0;
static const long long vd_dict_i[1] = {0};
static const int vd_dict_ni = 0;
static const char vd_dict_alpha_digits[1] = "";
static const char vd_dict_alpha_lower[1] = "";
static const char vd_dict_lits[1] = "";
#endif

static void vd_seed_input_raw(uint64_t seed, long i) {
  if (vd_byte_mode) {
    vd_L = vd_take1() % 33;
    vd_alpha = vd_alphabets[0];
    return;
  }
  vd_rng_state = seed * 0x100000001b3ULL ^ (uint64_t)i * 0x9e3779b97f4a7c15ULL;
  vd_rng();
  uint64_t m = vd_below(100);
  vd_L = m < 10 ? 0 : m < 75 ? 1 + (int)vd_below(8) : 1 + (int)vd_below(32);
  uint64_t a = vd_below(6);
  if (vd_dict_alpha_digits[0] && a == 0)
    vd_alpha = vd_dict_alpha_digits;
  else if (vd_dict_alpha_lower[0] && a == 1)
    vd_alpha = vd_dict_alpha_lower;
  else
    vd_alpha = vd_alphabets[vd_below(sizeof vd_alphabets / sizeof *vd_alphabets)];
}

static long long vd_gen_int_raw(int bits, int is_signed) {
  if (vd_byte_mode) {
    if (bits <= 8) {
      int8_t s;
      vd_take(&s, 1);
      return is_signed ? s : (uint8_t)s;
    }
    if (bits <= 16) {
      int16_t s;
      vd_take(&s, 2);
      return is_signed ? s : (uint16_t)s;
    }
    if (bits <= 32) {
      int32_t s;
      vd_take(&s, 4);
      return is_signed ? s : (uint32_t)s;
    }
    int64_t s;
    vd_take(&s, 8);
    return s;
  }
  uint64_t m = vd_below(100);
  long long v;
  if (vd_dict_ni && vd_below(100) < 12)
    return vd_dict_i[vd_below((uint64_t)vd_dict_ni)] + (long long)vd_below(3) - 1;
  if (m < 45) {
    v = (long long)vd_below((uint64_t)vd_L + 1);
  } else if (m < 70) {
    v = (long long)vd_below(26) - 5;
  } else if (m < 85) {
    static const long long b[] = {0, 1, -1, 2, -2, 3, 7, 8, 10, 16, 31, 32,
                                  100, 127, 128, 255, 256, 1000, -100};
    v = b[vd_below(sizeof b / sizeof *b)];
  } else if (m < 95) {
    v = (long long)vd_below(2001) - 1000;
  } else if (m < 98) {
    v = (long long)vd_rng();
  } else {
    unsigned long long umax = bits >= 64 ? ~0ULL : (1ULL << bits) - 1;
    long long smax = (long long)(umax >> 1);
    if (is_signed)
      v = vd_below(2) ? smax : -smax - 1;
    else
      v = vd_below(2) ? (long long)umax : 0;
  }
  if (!is_signed && v < 0 && m < 95)
    v = -v;
  return v;
}

static double vd_gen_float_raw(void) {
  if (vd_byte_mode) {
    /* Small exact values from 2 bytes, so comparisons stay meaningful. */
    int16_t s;
    vd_take(&s, 2);
    return (double)s / 16.0;
  }
  uint64_t m = vd_below(100);
  if (m < 30)
    return (double)((long long)vd_below(41) - 20);
  if (m < 70)
    return ((double)vd_below(200001) - 100000.0) / 1000.0;
  if (m < 85) {
    static const double b[] = {0.0, -0.0, 0.5, -0.5, 1.0, -1.0, 0.1,
                               1e-3, 3.14159, 2.5, 1e6, -1e6};
    return b[vd_below(sizeof b / sizeof *b)];
  }
  if (m < 95)
    return ((double)vd_below(2001) - 1000.0) / 7.0;
  return (double)(int64_t)vd_rng() / 1e9;
}

static char vd_gen_char_raw(void) {
  if (vd_byte_mode) {
    char c = (char)vd_take1();
    return c ? c : ' ';
  }
  size_t n = strlen(vd_alpha);
  return vd_alpha[vd_below(n)];
}

/* ---------- harness-owned objects ---------- */
#define VD_MAXOBJ 8192
static const void *vd_objs[VD_MAXOBJ];
static int vd_nobj;

/* VDEC_FENCE=1 (binary mode's probe of the original): each harness object
 * ends at an inaccessible page, so uninstrumented code that reads or writes
 * past it crashes, as ASan would stop the source-built original. Only the
 * status of such a run is used (the snapshot does not see these objects). */
static int vd_fence = -1;

static void *vd_alloc(size_t n) {
  if (vd_fence < 0) {
    const char *f = getenv("VDEC_FENCE");
    vd_fence = f && *f == '1';
  }
  if (vd_fence) {
    size_t sz = n ? n : 1, pg = 4096, span = (sz + pg - 1) / pg * pg + pg;
    char *m = mmap(NULL, span, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED || mprotect(m + span - pg, pg, PROT_NONE))
      abort();
    char *q = m + span - pg - sz;
    if (vd_nobj < VD_MAXOBJ)
      vd_objs[vd_nobj++] = q;
    return q;
  }
  void *p = malloc(n ? n : 1);
  if (!p)
    abort();
  memset(p, 0, n ? n : 1);
  if (vd_nobj < VD_MAXOBJ)
    vd_objs[vd_nobj++] = p;
  return p;
}

#ifdef VD_NUMERIC_STRINGS
/* Well-formed numbers, for originals that parse strings with atof, strtod,
 * atoi, strtol, sscanf and the like: random characters almost never form
 * "2.5" or "-1e3", so rounding and truncating parsers would look the same.
 * Integers, signs, decimals, halves (rounding boundaries), exponents, hex,
 * overflowing values and specials, with optional leading white space and
 * trailing junk. */
static size_t vd_put_digits(char *t, size_t len, int lo, int hi) {
  int k = lo + (int)vd_below((uint64_t)(hi - lo + 1));
  for (int j = 0; j < k && len < 60; j++)
    t[len++] = (char)('0' + vd_below(10));
  return len;
}

static size_t vd_put_number(char *t, size_t len) {
  if (vd_below(5) == 0) {
    static const char *const ws[] = {" ", "  ", "\t", " \t", "\n "};
    const char *w = ws[vd_below(5)];
    while (*w && len < 60)
      t[len++] = *w++;
  }
  uint64_t sg = vd_below(10);
  if (sg < 3)
    t[len++] = '-';
  else if (sg == 3)
    t[len++] = '+';
  uint64_t form = vd_below(100);
  if (form < 25) { /* integer, sometimes with leading zeros */
    if (vd_below(8) == 0)
      t[len++] = '0';
    len = vd_put_digits(t, len, 1, 5);
  } else if (form < 55) { /* decimal: "12.75", ".5", "3." */
    uint64_t sh = vd_below(6);
    if (sh)
      len = vd_put_digits(t, len, 1, 4);
    t[len++] = '.';
    if (sh != 1)
      len = vd_put_digits(t, len, 1, 4);
  } else if (form < 70) { /* halves and near-halves: rounding boundaries */
    len = vd_put_digits(t, len, 1, 3);
    static const char *const fr[] = {".5", ".49", ".51", ".4999999", ".5000001", ".0", ".25", ".75"};
    const char *f = fr[vd_below(8)];
    while (*f && len < 60)
      t[len++] = *f++;
  } else if (form < 82) { /* exponent */
    len = vd_put_digits(t, len, 1, 2);
    if (vd_below(2)) {
      t[len++] = '.';
      len = vd_put_digits(t, len, 1, 3);
    }
    t[len++] = vd_below(2) ? 'e' : 'E';
    if (vd_below(2))
      t[len++] = vd_below(2) ? '-' : '+';
    len = vd_put_digits(t, len, 1, 2);
  } else if (form < 88) { /* hex */
    t[len++] = '0';
    t[len++] = vd_below(2) ? 'x' : 'X';
    int k = 1 + (int)vd_below(6);
    for (int j = 0; j < k && len < 60; j++)
      t[len++] = "0123456789abcdefABCDEF"[vd_below(22)];
  } else if (form < 94) { /* overflows int, long or double's integer range */
    len = vd_put_digits(t, len, 10, 21);
  } else { /* specials */
    static const char *const sp[] = {"0", "inf", "nan", "INF", "infinity", "0.0", "1e400", "1e-400"};
    const char *s = sp[vd_below(8)];
    while (*s && len < 60)
      t[len++] = *s++;
  }
  return len;
}

static char *vd_gen_numeric(int is_const) {
  char tmp[64];
  size_t len = vd_put_number(tmp, 0);
  uint64_t tail = vd_below(100);
  if (tail < 12 && len < 40) { /* a second number, for sscanf("%d %d") */
    tmp[len++] = " ,;:/x"[vd_below(6)];
    len = vd_put_number(tmp, len);
  } else if (tail < 35 && len < 56) { /* trailing junk */
    static const char *const junk[] = {" ", "abc", "x", ".", "e", "%", "-", ".5.5", "1a", "\n"};
    const char *j = junk[vd_below(10)];
    while (*j && len < 62)
      tmp[len++] = *j++;
  }
  char *s = vd_alloc(is_const ? len + 1 : len + 257);
  memcpy(s, tmp, len);
  return s;
}
#endif

/* A string of up to vd_L (or 2 * vd_L) characters. Mutable strings get extra
 * zeroed room so that functions writing into them do not overflow at once. */
static char *vd_gen_string_raw(int is_const) {
#ifdef VD_NUMERIC_STRINGS
  if (!vd_byte_mode && vd_below(100) < 30)
    return vd_gen_numeric(is_const);
#endif
  if (vd_byte_mode) {
    /* Length byte, then raw bytes up to the first NUL. */
    size_t len = vd_take1() % 64;
    char tmp[64];
    vd_take(tmp, len);
    len = strnlen(tmp, len);
    char *s = vd_alloc(is_const ? len + 1 : len + 257);
    memcpy(s, tmp, len);
    return s;
  }
  if (vd_dict_ns && vd_below(100) < 25) {
    /* A string literal from the original, sometimes with one character
     * changed. */
    const char *d = vd_dict_s[vd_below((uint64_t)vd_dict_ns)];
    size_t len = strlen(d);
    char *s = vd_alloc(is_const ? len + 1 : len + 257);
    memcpy(s, d, len);
    if (len && vd_below(3) == 0)
      s[vd_below(len)] = vd_gen_char_raw();
    return s;
  }
  if ((vd_alpha == vd_dict_alpha_digits || vd_alpha == vd_dict_alpha_lower) &&
      vd_dict_lits[0] && vd_below(2)) {
    /* Short runs of digits or letters separated by the function's own
     * characters, e.g. "12/5" or "ab cd". */
    const char *base = vd_alpha == vd_dict_alpha_digits ? "0123456789"
                                                        : "abcdefghijklmnopqrstuvwxyz";
    size_t nb = strlen(base), nl = strlen(vd_dict_lits);
    char tmp[64];
    size_t len = 0;
    int segs = 1 + (int)vd_below(3);
    for (int sgi = 0; sgi < segs && len < 48; sgi++) {
      if (sgi)
        tmp[len++] = vd_dict_lits[vd_below(nl)];
      int run = 1 + (int)vd_below(3);
      for (int k = 0; k < run; k++)
        tmp[len++] = base[vd_below(nb)];
    }
    char *s = vd_alloc(is_const ? len + 1 : len + 257);
    memcpy(s, tmp, len);
    return s;
  }
  int len = (int)vd_below((uint64_t)(vd_below(4) ? vd_L : 2 * vd_L) + 1);
  size_t cap = is_const ? (size_t)len + 1 : (size_t)len + 257;
  char *s = vd_alloc(cap);
  for (int k = 0; k < len; k++)
    s[k] = vd_gen_char_raw();
  return s;
}

/* ---------- value tapes: exact record and replay of one input ----------
 * A tape lists the values one input was built from, one per line, in the
 * order the harness asked for them:
 *   L <shared length>   i <integer>   f <double, %a>   c <char code>
 *   b <0|1>             s <hex bytes of a string>
 * With VDEC_TAPE_OUT set, the child writes the tape of the input it runs
 * (random or corpus). In tape mode (harness --tapes DIR) each file is one
 * input and the generators return the recorded values. A tape depends only on
 * the signature, not on the generators' probabilities, the dictionary or the
 * numeric-string option, so the input bank survives changes to those. A tape
 * that does not fit the harness aborts the child, which makes the input
 * invalid for the original (never a divergence). */
static FILE *vd_tape_out;
static int vd_tape_mode;
static const char *vd_tape_p, *vd_tape_end;

static const char *vd_tape_get(char tag) {
  while (vd_tape_p < vd_tape_end && (*vd_tape_p == '\n' || *vd_tape_p == '\r'))
    vd_tape_p++;
  if (vd_tape_end - vd_tape_p < 2 || vd_tape_p[0] != tag || vd_tape_p[1] != ' ')
    abort();
  const char *v = vd_tape_p + 2;
  const char *nl = memchr(v, '\n', (size_t)(vd_tape_end - v));
  vd_tape_p = nl ? nl + 1 : vd_tape_end;
  return v;
}

static void vd_seed_input(uint64_t seed, long i) {
  if (vd_tape_mode) {
    vd_L = atoi(vd_tape_get('L'));
    if (vd_L < 0 || vd_L > 4096)
      abort();
    vd_alpha = vd_alphabets[0];
    return;
  }
  vd_seed_input_raw(seed, i);
  if (vd_tape_out)
    fprintf(vd_tape_out, "L %d\n", vd_L);
}

static long long vd_gen_int(int bits, int is_signed) {
  if (vd_tape_mode && !vd_stub_mode)
    return strtoll(vd_tape_get('i'), NULL, 10);
  long long v = vd_gen_int_raw(bits, is_signed);
  if (vd_tape_out && !vd_stub_mode)
    fprintf(vd_tape_out, "i %lld\n", v);
  return v;
}

static double vd_gen_float(void) {
  if (vd_tape_mode && !vd_stub_mode)
    return strtod(vd_tape_get('f'), NULL);
  double v = vd_gen_float_raw();
  if (vd_tape_out && !vd_stub_mode)
    fprintf(vd_tape_out, "f %a\n", v);
  return v;
}

static char vd_gen_char(void) {
  if (vd_tape_mode && !vd_stub_mode)
    return (char)atoi(vd_tape_get('c'));
  char v = vd_gen_char_raw();
  if (vd_tape_out && !vd_stub_mode)
    fprintf(vd_tape_out, "c %d\n", (int)v);
  return v;
}

static _Bool vd_gen_bool(void) {
  if (vd_tape_mode && !vd_stub_mode)
    return atoi(vd_tape_get('b')) != 0;
  _Bool v = (_Bool)vd_below(2);
  if (vd_tape_out && !vd_stub_mode)
    fprintf(vd_tape_out, "b %d\n", (int)v);
  return v;
}

static int vd_hexval(char c) {
  return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10
                                        : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
}

static char *vd_gen_string(int is_const) {
  if (vd_tape_mode && !vd_stub_mode) {
    const char *v = vd_tape_get('s');
    size_t len = 0;
    while (v + 2 * len + 1 < vd_tape_end && vd_hexval(v[2 * len]) >= 0 &&
           vd_hexval(v[2 * len + 1]) >= 0)
      len++;
    char *s = vd_alloc(is_const ? len + 1 : len + 257);
    for (size_t k = 0; k < len; k++)
      s[k] = (char)(vd_hexval(v[2 * k]) << 4 | vd_hexval(v[2 * k + 1]));
    if (strlen(s) != len) /* a NUL inside: not a string this harness makes */
      abort();
    return s;
  }
  char *s = vd_gen_string_raw(is_const);
  if (vd_tape_out && !vd_stub_mode) {
    fputs("s ", vd_tape_out);
    for (const unsigned char *p = (const unsigned char *)s; *p; p++)
      fprintf(vd_tape_out, "%02x", *p);
    fputc('\n', vd_tape_out);
  }
  return s;
}

/* ---------- opt-in: structs (linked inputs) ----------
 * A pointer to a struct gets one struct or an array of them; a pointer field
 * to a struct gets NULL, a new node, or (on some inputs) a node made before,
 * so lists and trees come out, sometimes with sharing or cycles. Every choice
 * is a tape value 'k', so banked inputs replay exactly. */
static long vd_gen_choice(long n) {
  if (n <= 1)
    return 0;
  if (vd_tape_mode && !vd_stub_mode) {
    long v = atol(vd_tape_get('k'));
    if (v < 0 || v >= n)
      abort();
    return v;
  }
  long v = (long)vd_below((uint64_t)n);
  if (vd_tape_out && !vd_stub_mode)
    fprintf(vd_tape_out, "k %ld\n", v);
  return v;
}

#define VD_MAXNODES 256
static int vd_nodes_left; /* nodes left for this input */
static int vd_node_density; /* per mille chance that a pointer field gets a new node */
static int vd_share; /* whether this input may reuse nodes (sharing, cycles) */

static void vd_struct_begin(void) {
  static const int dens[4] = {350, 600, 800, 950};
  vd_nodes_left = 4 + 2 * vd_L;
  vd_node_density = dens[vd_gen_choice(4)];
  vd_share = vd_gen_choice(8) == 0;
}

static int vd_node_new(void) {
  return vd_nodes_left > 0 && vd_gen_choice(1000) < vd_node_density;
}

/* Ordered fill: a struct's first numeric field (its "key") is rewritten so
 * that the keys are sorted in the order a walk visits them (in-order for
 * nodes with two or more child pointers, list order otherwise). Shapes come
 * from the types; orderings such as a binary search tree's do not, so half
 * of the inputs get them this way. */
#define VD_ORDMAX (VD_MAXNODES * 8)
static const void *vd_ord_vis[VD_ORDMAX];
static int vd_ord_nvis;
static void *vd_ord_key[VD_ORDMAX];
static int vd_ord_n;

static void vd_ord_reset(void) { vd_ord_nvis = vd_ord_n = 0; }
static int vd_ord_seen(const void *p) {
  for (int k = 0; k < vd_ord_nvis; k++)
    if (vd_ord_vis[k] == p)
      return 1;
  if (vd_ord_nvis < VD_ORDMAX)
    vd_ord_vis[vd_ord_nvis++] = p;
  return 0;
}
static void vd_ord_push(void *key) {
  if (vd_ord_n < VD_ORDMAX)
    vd_ord_key[vd_ord_n++] = key;
}
static int vd_cmp_ll(const void *a, const void *b) {
  long long x = *(const long long *)a, y = *(const long long *)b;
  return (x > y) - (x < y);
}
static int vd_cmp_d(const void *a, const void *b) {
  double x = *(const double *)a, y = *(const double *)b;
  return (x > y) - (x < y);
}

/* Called by the generated code once all arguments are built, before the
 * call: the tape must be complete even if the function then crashes. */
static void vd_inputs_ready(void) {
  if (vd_tape_out) {
    fclose(vd_tape_out);
    vd_tape_out = NULL;
  }
}

/* ---------- record output ---------- */
#define VD_RECMAX (4 << 20)
static char vd_rec[VD_RECMAX];
static size_t vd_reclen;
static int vd_truncated;
static int vd_rec_fd = -1;

static void vd_emit(const char *fmt, ...) {
  if (vd_truncated)
    return;
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(vd_rec + vd_reclen, VD_RECMAX - vd_reclen, fmt, ap);
  va_end(ap);
  if (n < 0 || vd_reclen + (size_t)n + 16 >= VD_RECMAX) {
    vd_truncated = 1;
    return;
  }
  vd_reclen += (size_t)n;
}

static void vd_emit_hex(const char *tag, const unsigned char *p, size_t n) {
  vd_emit(" %s:", tag);
  for (size_t k = 0; k < n && !vd_truncated; k++)
    vd_emit("%02x", p[k]);
}

static void vd_emit_i(long long v) { vd_emit(" i:%lld", v); }
static void vd_emit_u(unsigned long long v) { vd_emit(" u:%llu", v); }
static void vd_emit_f(double v) { vd_emit(" f:%.9g", v); }

/* ---------- pointer snapshots ---------- */
#define VD_MAXVIS 65536
static const void *vd_vis[VD_MAXVIS];
static int vd_vis_id[VD_MAXVIS];
static int vd_nvis, vd_nnew;

typedef void (*vd_elem_fn)(const void *);

static int vd_all_zero(const unsigned char *p, size_t n) {
  for (size_t k = 0; k < n; k++)
    if (p[k])
      return 0;
  return 1;
}

/* Emit a pointer as <object id>+<offset>, and the object's contents at its
 * first visit. Harness objects are A<k> (allocation order, the same on both
 * sides). New heap objects are N<k> (order of first visit). */
static void vd_ptr(const void *p, size_t esz, vd_elem_fn elem, int is_char) {
  if (!p) {
    vd_emit(" NULL");
    return;
  }
  const void *begin = __sanitizer_get_allocated_begin(p);
  if (!begin) {
    /* Not a heap object: static data, stack or a bad pointer. */
    if (is_char)
      vd_emit_hex("S", (const unsigned char *)p, strnlen((const char *)p, 4096));
    else
      vd_emit(" P:nonheap");
    return;
  }
  size_t size = __sanitizer_get_allocated_size(begin);
  size_t off = (size_t)((const char *)p - (const char *)begin);
  for (int k = 0; k < vd_nvis; k++) {
    if (vd_vis[k] == begin) {
      int id = vd_vis_id[k];
      vd_emit(id >= 0 ? " @A%d+%zu" : " @N%d+%zu", id >= 0 ? id : -id - 1, off);
      return;
    }
  }
  int id = -(++vd_nnew);
  for (int k = 0; k < vd_nobj; k++)
    if (vd_objs[k] == begin) {
      id = k;
      vd_nnew--;
      break;
    }
  if (vd_nvis < VD_MAXVIS) {
    vd_vis[vd_nvis] = begin;
    vd_vis_id[vd_nvis++] = id;
  }
  vd_emit(id >= 0 ? " P:A%d+%zu {" : " P:N%d+%zu {", id >= 0 ? id : -id - 1, off);
  const unsigned char *b = (const unsigned char *)begin;
  if (is_char) {
    vd_emit_hex("s", b, strnlen((const char *)b, size));
  } else if (esz) {
    size_t count = size / esz;
    while (count && vd_all_zero(b + (count - 1) * esz, esz))
      count--;
    for (size_t k = 0; k < count && !vd_truncated; k++)
      elem(b + k * esz);
  }
  vd_emit(" }");
}

/* ---------- opt-in: modelled callees ----------
 * A function the original only declares is replaced by a model in the
 * harness: each call is recorded (" CALL name" and its arguments) and returns
 * a value that depends only on the input, the callee and the arguments (an
 * uninterpreted function), so the original and the candidate get the same
 * answer to the same call. */
static uint64_t vd_call_seed;

/* Zero the stack the function under test is about to use. A compiled
 * original that reads a local before setting it (real code does) then reads
 * zero, as a candidate built with -ftrivial-auto-var-init=zero does, instead
 * of whatever the harness left there. Opt-in (structs and callees). */
static __attribute__((noinline)) void vd_scrub_stack(void) {
  volatile char buf[1 << 16];
  memset((char *)buf, 0, sizeof buf);
  __asm__ volatile("" : : "r"(buf) : "memory");
}

static void vd_calls_begin(void) {
  vd_call_seed = (uint64_t)vd_gen_choice(1L << 30) << 30 | (uint64_t)vd_gen_choice(1L << 30);
}

static uint64_t vd_hash(uint64_t h, const void *p, size_t n) {
  const unsigned char *b = p;
  for (size_t k = 0; k < n; k++)
    h = (h ^ b[k]) * 0x100000001b3ULL;
  return h;
}

/* A pointer argument of a call: which object it points into, not its
 * contents (the callee may change them; the final snapshot shows that). */
static uint64_t vd_ptr_id(uint64_t h, const void *p, int is_char) {
  if (!p) {
    vd_emit(" NULL");
    return vd_hash(h, "N", 1);
  }
  const void *begin = __sanitizer_get_allocated_begin(p);
  if (begin) {
    size_t off = (size_t)((const char *)p - (const char *)begin);
    for (int k = 0; k < vd_nobj; k++)
      if (vd_objs[k] == begin) {
        if (is_char) { /* a string argument: its text */
          size_t n = strnlen((const char *)p, __sanitizer_get_allocated_size(begin) - off);
          vd_emit_hex("S", (const unsigned char *)p, n);
          return vd_hash(h, p, n);
        }
        vd_emit(" @A%d+%zu", k, off);
        uint64_t id[2] = {(uint64_t)k, off};
        return vd_hash(h, id, sizeof id);
      }
    if (is_char) {
      size_t n = strnlen((const char *)p, __sanitizer_get_allocated_size(begin) - off);
      vd_emit_hex("S", (const unsigned char *)p, n);
      return vd_hash(h, p, n);
    }
    vd_emit(" P:heap+%zu", off);
    return vd_hash(h, &off, sizeof off);
  }
  if (is_char) {
    size_t n = strnlen((const char *)p, 4096);
    vd_emit_hex("S", (const unsigned char *)p, n);
    return vd_hash(h, p, n);
  }
  vd_emit(" P:nonheap");
  return vd_hash(h, "S", 1);
}

/* ---------- running one input in a child process ---------- */
static void vd_run_one(int dump_input); /* generated per function */

static void vd_write_all(int fd, const char *p, size_t n) {
  while (n) {
    ssize_t w = write(fd, p, n);
    if (w <= 0) {
      if (w < 0 && errno == EINTR)
        continue;
      return;
    }
    p += w;
    n -= (size_t)w;
  }
}

/* Called by the generated code right after the function returns. */
static void vd_returned(void) {
  fflush(stdout);
  vd_write_all(vd_rec_fd, "R", 1);
}

static void vd_finish(void) {
  if (vd_truncated)
    vd_emit(" TRUNC");
  vd_write_all(vd_rec_fd, vd_rec, vd_reclen);
}

static void vd_hex_out(FILE *f, const char *p, size_t n) {
  for (size_t k = 0; k < n; k++)
    fprintf(f, "%02x", (unsigned char)p[k]);
}

static long long vd_now_us(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (long long)ts.tv_sec * 1000000LL + ts.tv_nsec / 1000;
}

#ifdef VD_FUZZ
/* libFuzzer entry: explore the original; inputs it keeps form the corpus. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  vd_byte_mode = 1;
  vd_bytes = data;
  vd_nbytes = size;
  vd_bpos = 0;
  vd_nobj = vd_nvis = vd_nnew = 0;
  vd_reclen = 0;
  vd_truncated = 0;
  vd_seed_input(0, 0);
  vd_run_one(0);
  vd_reclen = 0;
  return 0;
}
#else

#include <dirent.h>

#ifdef VD_LOADER
#include "vdec_loader.h"
#endif
#if defined(VD_LOADER) || defined(VD_DISPATCH)
static void vd_set_target(void *p); /* generated per function */
#endif
#if defined(VD_DISPATCH) && !defined(VD_LOADER)
static void *vd_orig_func(void); /* generated: the linked original */
#endif

static char **vd_files;
static long vd_nfiles;

static int vd_cmp_str(const void *a, const void *b) {
  return strcmp(*(char *const *)a, *(char *const *)b);
}

static void vd_list_corpus(const char *dir) {
  DIR *d = opendir(dir);
  if (!d)
    return;
  struct dirent *e;
  long cap = 0;
  while ((e = readdir(d))) {
    if (e->d_name[0] == '.')
      continue;
    if (vd_nfiles == cap) {
      cap = cap ? 2 * cap : 256;
      vd_files = realloc(vd_files, (size_t)cap * sizeof *vd_files);
    }
    size_t len = strlen(dir) + strlen(e->d_name) + 2;
    vd_files[vd_nfiles] = malloc(len);
    snprintf(vd_files[vd_nfiles++], len, "%s/%s", dir, e->d_name);
  }
  closedir(d);
  qsort(vd_files, (size_t)vd_nfiles, sizeof *vd_files, vd_cmp_str);
}

static uint8_t *vd_read_file(const char *path, size_t *n) {
  *n = 0;
  FILE *f = fopen(path, "rb");
  if (!f)
    return NULL;
  uint8_t *buf = malloc(1 << 20);
  *n = fread(buf, 1, 1 << 20, f);
  fclose(f);
  return buf;
}

/* usage: harness N SEED [dump_index]
 *        harness --corpus DIR [dump_index]
 *        harness --tapes DIR [dump_index]
 * Prints one line per input: index, status, record, captured stdout (hex),
 * wall time in microseconds. Stops early once VDEC_BUDGET_MS (default
 * 60000) has passed. VDEC_TIMEOUT_S sets the per-input limit (default 2).
 * In corpus mode each file (sorted by name) is one input, decoded from its
 * bytes. In tape mode each file is one recorded input (the input bank).
 * With VDEC_TAPE_OUT=PATH and a dump_index, the tape of that input is
 * written to PATH. */
int main(int argc, char **argv) {
  int tapes = argc > 2 && strcmp(argv[1], "--tapes") == 0;
  int corpus = tapes || (argc > 2 && strcmp(argv[1], "--corpus") == 0);
  if (corpus)
    vd_list_corpus(argv[2]);
  const char *tape_out = getenv("VDEC_TAPE_OUT");
  /* VDEC_MARK_STDERR=1: a line "@@vdec <index>" on stderr before each input,
   * so sanitizer reports can be matched to inputs. */
  const char *ms = getenv("VDEC_MARK_STDERR");
  int mark_stderr = ms && *ms == '1';
#ifdef VD_LOADER
  void *target = vd_load_binary(getenv("VDEC_BINARY"), getenv("VDEC_BINARY_FUNC"));
  if (!target) {
    fprintf(stderr, "vdec loader: cannot load %s from %s\n", getenv("VDEC_BINARY_FUNC"),
            getenv("VDEC_BINARY"));
    return 3;
  }
  vd_set_target(target);
#elif defined(VD_DISPATCH)
  vd_set_target(vd_orig_func());
#endif
  long n = corpus ? vd_nfiles : argc > 1 ? atol(argv[1]) : 1000;
  uint64_t seed = !corpus && argc > 2 ? strtoull(argv[2], 0, 10) : 1;
  long only = argc > 3 ? atol(argv[3]) : -1;
  const char *b = getenv("VDEC_BUDGET_MS");
  long long budget_us = (b ? atoll(b) : 60000) * 1000LL;
  const char *t = getenv("VDEC_TIMEOUT_S");
  unsigned per_input = t ? (unsigned)atoi(t) : 2;
  /* Reward mode: VDEC_CORPUS_MAX caps the corpus inputs replayed, and
   * VDEC_STOP_ON_TIMEOUT stops after the first input that times out (one
   * timeout already decides the verdict, and a hanging candidate would
   * otherwise spend the whole budget). */
  const char *cm = getenv("VDEC_CORPUS_MAX");
  if (corpus && cm && atol(cm) > 0 && n > atol(cm))
    n = atol(cm);
  const char *sot = getenv("VDEC_STOP_ON_TIMEOUT");
  int stop_on_timeout = sot && *sot == '1';
  long long t0 = vd_now_us();
  signal(SIGPIPE, SIG_IGN);
  static char rbuf[VD_RECMAX + 64], obuf[1 << 16];
  /* VDEC_INDICES=i,j,...: run only these inputs (binary mode's probes). */
  const char *ix = getenv("VDEC_INDICES");
  long *idx = NULL, nidx = 0;
  if (ix && only < 0) {
    idx = malloc(sizeof *idx * (strlen(ix) / 2 + 2));
    for (const char *p = ix; *p;) {
      char *e;
      long v = strtol(p, &e, 10);
      if (e == p)
        break;
      if (v >= 0 && v < n)
        idx[nidx++] = v;
      p = *e ? e + 1 : e;
    }
  }
  long i_first = only >= 0 ? only : 0, i_end = only >= 0 ? only + 1 : n;
  long iters = idx ? nidx : i_end - i_first;
  for (long q = 0; q < iters; q++) {
    long i = idx ? idx[q] : i_first + q;
    if (only < 0 && vd_now_us() - t0 > budget_us)
      break;
    long long ti = vd_now_us();
    uint8_t *fbytes = NULL;
    size_t fsize = 0;
    if (corpus)
      fbytes = vd_read_file(vd_files[i], &fsize);
    int rp[2], op[2];
    if (pipe(rp) || pipe(op))
      return 2;
    fflush(stdout);
    if (mark_stderr) {
      fprintf(stderr, "\n@@vdec %ld\n", i);
      fflush(stderr);
    }
    pid_t pid = fork();
    if (pid == 0) {
      close(rp[0]);
      close(op[0]);
      dup2(op[1], 1);
      close(op[1]);
      vd_rec_fd = rp[1];
      alarm(per_input);
      if (tapes) {
        vd_tape_mode = 1;
        vd_tape_p = (const char *)fbytes;
        vd_tape_end = vd_tape_p + fsize;
      } else if (corpus) {
        vd_byte_mode = 1;
        vd_bytes = fbytes;
        vd_nbytes = fsize;
        vd_bpos = 0;
      }
      if (tape_out && only >= 0 && !tapes)
        vd_tape_out = fopen(tape_out, "w");
      vd_seed_input(seed, i);
      vd_run_one(only >= 0);
      vd_finish();
      _exit(0);
    }
    close(rp[1]);
    close(op[1]);
    size_t rl = 0, ol = 0;
    struct pollfd fds[2] = {{rp[0], POLLIN, 0}, {op[0], POLLIN, 0}};
    int open_fds = 2;
    while (open_fds) {
      if (poll(fds, 2, -1) < 0) {
        if (errno == EINTR)
          continue;
        break;
      }
      for (int k = 0; k < 2; k++) {
        if (fds[k].fd < 0 || !(fds[k].revents & (POLLIN | POLLHUP | POLLERR)))
          continue;
        char tmp[65536];
        ssize_t r = read(fds[k].fd, tmp, sizeof tmp);
        if (r <= 0) {
          close(fds[k].fd);
          fds[k].fd = -1;
          open_fds--;
          continue;
        }
        if (k == 0) {
          size_t c = (size_t)r < sizeof rbuf - 1 - rl ? (size_t)r : sizeof rbuf - 1 - rl;
          memcpy(rbuf + rl, tmp, c);
          rl += c;
        } else {
          size_t c = (size_t)r < sizeof obuf - ol ? (size_t)r : sizeof obuf - ol;
          memcpy(obuf + ol, tmp, c);
          ol += c;
        }
      }
    }
    int st = 0;
    waitpid(pid, &st, 0);
    rbuf[rl] = 0;
    int returned = rl > 0 && rbuf[0] == 'R';
    const char *status;
    char sbuf[32];
    if (WIFSIGNALED(st)) {
      int sig = WTERMSIG(st);
      if (sig == SIGALRM)
        status = "TIMEOUT";
      else {
        snprintf(sbuf, sizeof sbuf, "%s:%d", returned ? "SNAPCRASH" : "CRASH", sig);
        status = sbuf;
      }
    } else if (!returned) {
      snprintf(sbuf, sizeof sbuf, "EXIT:%d", WEXITSTATUS(st));
      status = sbuf;
    } else {
      status = "OK";
    }
    printf("%ld\t%s\t%s\t", i, status, returned ? rbuf + 1 : "");
    vd_hex_out(stdout, obuf, ol);
    printf("\t%lld\n", vd_now_us() - ti);
    free(fbytes);
    if (stop_on_timeout && status[0] == 'T')
      break;
  }
  return 0;
}
#endif /* VD_FUZZ */
