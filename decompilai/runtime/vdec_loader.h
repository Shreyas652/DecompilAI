/* vdec binary loader: map an x86-64 ELF executable (or shared object) into
 * the harness process and return the address of one of its functions.
 *
 * Binary mode, for originals given as executables. The harness is built with
 * VD_LOADER; before forking the children it calls vd_load_binary() with
 * $VDEC_BINARY and $VDEC_BINARY_FUNC (a symbol name, or 0x<address> for a
 * stripped binary). The loaded code shares the harness's C library and ASan
 * allocator, so its heap objects are visible to the snapshot.
 *
 * What it does: maps the PT_LOAD segments (at their addresses for ET_EXEC, at
 * any base for ET_DYN), applies the dynamic relocations (RELATIVE, GLOB_DAT,
 * JUMP_SLOT, 64, COPY, IRELATIVE), resolving imports with dlsym in the
 * harness. What it does not do: run the binary's constructors, set up its
 * thread-local storage or load the libraries it needs other than those the
 * harness already has (the C and math libraries). An import it cannot
 * resolve points to a stub that aborts, so an input that reaches it is
 * invalid. */
#include <dlfcn.h>
#include <elf.h>
#include <sys/mman.h>

static int vd_loader_missing;

static void vd_missing_import(void) {
  static const char msg[] = "vdec loader: call to an unresolved import\n";
  write(2, msg, sizeof msg - 1);
  abort();
}

static int vd_pflags(Elf64_Word f) {
  return (f & PF_R ? PROT_READ : 0) | (f & PF_W ? PROT_WRITE : 0) | (f & PF_X ? PROT_EXEC : 0);
}

static void *vd_load_binary(const char *path, const char *func) {
  if (!path || !func)
    return NULL;
  FILE *f = fopen(path, "rb");
  if (!f)
    return NULL;
  fseek(f, 0, SEEK_END);
  long fsz = ftell(f);
  fseek(f, 0, SEEK_SET);
  unsigned char *img = malloc((size_t)fsz);
  if (!img || fread(img, 1, (size_t)fsz, f) != (size_t)fsz) {
    fclose(f);
    return NULL;
  }
  fclose(f);
  Elf64_Ehdr *eh = (Elf64_Ehdr *)img;
  if (fsz < (long)sizeof *eh || memcmp(eh->e_ident, ELFMAG, SELFMAG) ||
      eh->e_ident[EI_CLASS] != ELFCLASS64 || eh->e_machine != EM_X86_64 ||
      (eh->e_type != ET_EXEC && eh->e_type != ET_DYN))
    return NULL;
  Elf64_Phdr *ph = (Elf64_Phdr *)(img + eh->e_phoff);
  uint64_t lo = ~0ULL, hi = 0;
  for (int k = 0; k < eh->e_phnum; k++) {
    if (ph[k].p_type != PT_LOAD)
      continue;
    uint64_t a = ph[k].p_vaddr & ~0xfffULL, b = (ph[k].p_vaddr + ph[k].p_memsz + 0xfff) & ~0xfffULL;
    if (a < lo)
      lo = a;
    if (b > hi)
      hi = b;
  }
  if (hi <= lo)
    return NULL;
  int flags = MAP_PRIVATE | MAP_ANONYMOUS;
  void *want = NULL;
  if (eh->e_type == ET_EXEC) {
    flags |= MAP_FIXED_NOREPLACE;
    want = (void *)lo;
  }
  unsigned char *mem = mmap(want, hi - lo, PROT_READ | PROT_WRITE | PROT_EXEC, flags, -1, 0);
  if (mem == MAP_FAILED || (want && mem != want))
    return NULL;
  uint64_t bias = (uint64_t)mem - lo;
  for (int k = 0; k < eh->e_phnum; k++)
    if (ph[k].p_type == PT_LOAD && ph[k].p_filesz)
      memcpy((void *)(bias + ph[k].p_vaddr), img + ph[k].p_offset, ph[k].p_filesz);

  /* Dynamic relocations. */
  Elf64_Dyn *dyn = NULL;
  for (int k = 0; k < eh->e_phnum; k++)
    if (ph[k].p_type == PT_DYNAMIC)
      dyn = (Elf64_Dyn *)(bias + ph[k].p_vaddr);
  Elf64_Sym *dsym = NULL;
  const char *dstr = NULL;
  Elf64_Rela *rel[2] = {NULL, NULL};
  uint64_t relsz[2] = {0, 0};
  for (Elf64_Dyn *d = dyn; d && d->d_tag != DT_NULL; d++) {
    switch (d->d_tag) {
    case DT_SYMTAB: dsym = (Elf64_Sym *)(bias + d->d_un.d_ptr); break;
    case DT_STRTAB: dstr = (const char *)(bias + d->d_un.d_ptr); break;
    case DT_RELA: rel[0] = (Elf64_Rela *)(bias + d->d_un.d_ptr); break;
    case DT_RELASZ: relsz[0] = d->d_un.d_val; break;
    case DT_JMPREL: rel[1] = (Elf64_Rela *)(bias + d->d_un.d_ptr); break;
    case DT_PLTRELSZ: relsz[1] = d->d_un.d_val; break;
    }
  }
  for (int t = 0; t < 2; t++) {
    for (uint64_t k = 0; rel[t] && k < relsz[t] / sizeof(Elf64_Rela); k++) {
      Elf64_Rela *r = &rel[t][k];
      uint64_t *where = (uint64_t *)(bias + r->r_offset);
      uint32_t type = ELF64_R_TYPE(r->r_info), si = ELF64_R_SYM(r->r_info);
      uint64_t S = 0;
      Elf64_Sym *sym = si && dsym ? &dsym[si] : NULL;
      const char *name = sym && dstr ? dstr + sym->st_name : "";
      if (sym && type != R_X86_64_RELATIVE && type != R_X86_64_IRELATIVE) {
        if (sym->st_shndx != SHN_UNDEF)
          S = bias + sym->st_value;
        else {
          void *p = dlsym(RTLD_DEFAULT, name);
          if (p)
            S = (uint64_t)p;
          else if (ELF64_ST_BIND(sym->st_info) == STB_WEAK)
            S = 0;
          else {
            vd_loader_missing++;
            S = ELF64_ST_TYPE(sym->st_info) == STT_OBJECT ? 0 : (uint64_t)vd_missing_import;
          }
        }
      }
      switch (type) {
      case R_X86_64_NONE: break;
      case R_X86_64_RELATIVE: *where = bias + (uint64_t)r->r_addend; break;
      case R_X86_64_GLOB_DAT:
      case R_X86_64_JUMP_SLOT: *where = S; break;
      case R_X86_64_64: *where = S + (uint64_t)r->r_addend; break;
      case R_X86_64_COPY:
        if (S && sym)
          memcpy(where, (void *)S, sym->st_size);
        break;
      case R_X86_64_IRELATIVE:
        *where = ((uint64_t(*)(void))(bias + (uint64_t)r->r_addend))();
        break;
      default:
        /* TLS and others: not supported; code that uses them will fail. */
        vd_loader_missing++;
        break;
      }
    }
  }
  for (int k = 0; k < eh->e_phnum; k++) {
    if (ph[k].p_type != PT_LOAD)
      continue;
    uint64_t a = (bias + ph[k].p_vaddr) & ~0xfffULL;
    uint64_t b = (bias + ph[k].p_vaddr + ph[k].p_memsz + 0xfff) & ~0xfffULL;
    mprotect((void *)a, b - a, vd_pflags(ph[k].p_flags) | PROT_READ);
  }

  /* The function: an address, or a symbol of .symtab (then .dynsym). */
  void *target = NULL;
  if (func[0] == '0' && (func[1] == 'x' || func[1] == 'X')) {
    target = (void *)(bias + strtoull(func, NULL, 16));
  } else if (eh->e_shoff) {
    Elf64_Shdr *sh = (Elf64_Shdr *)(img + eh->e_shoff);
    for (int pass = 0; pass < 2 && !target; pass++) {
      uint32_t want_type = pass == 0 ? SHT_SYMTAB : SHT_DYNSYM;
      for (int k = 0; k < eh->e_shnum && !target; k++) {
        if (sh[k].sh_type != want_type)
          continue;
        Elf64_Sym *syms = (Elf64_Sym *)(img + sh[k].sh_offset);
        const char *strs = (const char *)(img + sh[sh[k].sh_link].sh_offset);
        for (uint64_t j = 0; j < sh[k].sh_size / sizeof(Elf64_Sym); j++)
          if (ELF64_ST_TYPE(syms[j].st_info) == STT_FUNC && syms[j].st_shndx != SHN_UNDEF &&
              strcmp(strs + syms[j].st_name, func) == 0) {
            target = (void *)(bias + syms[j].st_value);
            break;
          }
      }
    }
  }
  free(img);
  return target;
}
