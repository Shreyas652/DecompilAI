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
static uint64_t vd_rng(void) {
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

static void vd_seed_input(uint64_t seed, long i) {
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

static long long vd_gen_int(int bits, int is_signed) {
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

static double vd_gen_float(void) {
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

static char vd_gen_char(void) {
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

static void *vd_alloc(size_t n) {
  void *p = malloc(n ? n : 1);
  if (!p)
    abort();
  memset(p, 0, n ? n : 1);
  if (vd_nobj < VD_MAXOBJ)
    vd_objs[vd_nobj++] = p;
  return p;
}

/* A string of up to vd_L (or 2 * vd_L) characters. Mutable strings get extra
 * zeroed room so that functions writing into them do not overflow at once. */
static char *vd_gen_string(int is_const) {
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
      s[vd_below(len)] = vd_gen_char();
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
    s[k] = vd_gen_char();
  return s;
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
 * Prints one line per input: index, status, record, captured stdout (hex),
 * wall time in microseconds. Stops early once VDEC_BUDGET_MS (default
 * 60000) has passed. VDEC_TIMEOUT_S sets the per-input limit (default 2).
 * In corpus mode each file (sorted by name) is one input, decoded from its
 * bytes. */
int main(int argc, char **argv) {
  int corpus = argc > 2 && strcmp(argv[1], "--corpus") == 0;
  if (corpus)
    vd_list_corpus(argv[2]);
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
  for (long i = (only >= 0 ? only : 0); i < (only >= 0 ? only + 1 : n); i++) {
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
    pid_t pid = fork();
    if (pid == 0) {
      close(rp[0]);
      close(op[0]);
      dup2(op[1], 1);
      close(op[1]);
      vd_rec_fd = rp[1];
      alarm(per_input);
      if (corpus) {
        vd_byte_mode = 1;
        vd_bytes = fbytes;
        vd_nbytes = fsize;
        vd_bpos = 0;
      }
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
