/******************************************************************************
  Copyright (c) 1992, 1995, 1996 Xerox Corporation.  All rights reserved.
  Portions of this code were written by Stephen White, aka ghond.
  Use and copying of this software and preparation of derivative works based
  upon this software are permitted.  Any distribution of this software or
  derivative works must comply with all applicable United States export
  control laws.  This software is made available AS IS, and Xerox Corporation
  makes no warranty about the software, its performance or its conformity to
  any specification.  Any person obtaining a copy of this software is requested
  to send their name and post office or electronic mail address to:
    Pavel Curtis
    Xerox PARC
    3333 Coyote Hill Rd.
    Palo Alto, CA 94304
    Pavel@Xerox.Com
 *****************************************************************************/

#ifndef Storage_h
#define Storage_h 1

#include <string>

#include "my-string.h"

#include "options.h"

/* See "Concurrent Cycle Collection in Reference Counted Systems",
 * (Bacon and Rajan, 2001) for a description of the cycle collection
 * algorithm and the colors.
 */
typedef enum GC_Color {
    GC_GREEN,
    GC_YELLOW,
    GC_BLACK,
    GC_GRAY,
    GC_WHITE,
    GC_PURPLE,
    GC_PINK
} GC_Color;

typedef struct reference_overhead {
    unsigned int count:28;
    unsigned int buffered:1;
    GC_Color color:3;
} reference_overhead;

static inline int
addref(const void *ptr)
{
    return ++((reference_overhead *)ptr)[-1].count;
}

static inline int
delref(const void *ptr)
{
    return --((reference_overhead *)ptr)[-1].count;
}

static inline int
refcount(const void *ptr)
{
    return ((reference_overhead *)ptr)[-1].count;
}

static inline void
gc_set_buffered(const void *ptr)
{
    ((reference_overhead *)ptr)[-1].buffered = 1;
}

static inline void
gc_clear_buffered(const void *ptr)
{
    ((reference_overhead *)ptr)[-1].buffered = 0;
}

static inline int
gc_is_buffered(const void *ptr)
{
    return ((reference_overhead *)ptr)[-1].buffered;
}

static inline void
gc_set_color(const void *ptr, GC_Color color)
{
    ((reference_overhead *)ptr)[-1].color = color;
}

static inline GC_Color
gc_get_color(const void *ptr)
{
    return ((reference_overhead *)ptr)[-1].color;
}

typedef enum Memory_Type {
    M_AST_POOL, M_AST, M_PROGRAM, M_PVAL, M_NETWORK, M_STRING, M_VERBDEF,
    M_LIST, M_PREP, M_PROPDEF, M_OBJECT_TABLE, M_OBJECT, M_FLOAT, M_INT,
    M_STREAM, M_NAMES, M_ENV, M_TASK, M_PATTERN,

    M_BYTECODES, M_FORK_VECTORS, M_LIT_LIST,
    M_PROTOTYPE, M_CODE_GEN, M_DISASSEMBLE, M_DECOMPILE,

    M_RT_STACK, M_RT_ENV, M_BI_FUNC_DATA, M_VM,

    M_REF_ENTRY, M_REF_TABLE, M_VC_ENTRY, M_VC_TABLE, M_STRING_PTRS,
    M_INTERN_POINTER, M_INTERN_ENTRY, M_INTERN_HUNK,

    M_TREE, M_NODE, M_TRAV,

    M_ANON, /* anonymous object */

    /* to be used when no more specific type applies */
    M_STRUCT, M_ARRAY,

    Sizeof_Memory_Type

} Memory_Type;

extern void myfree(void *where, Memory_Type type);
extern void *mymalloc(unsigned size, Memory_Type type);
extern void *myrealloc(void *where, unsigned size, Memory_Type type);

/* A MOO string: a handle on reference-counted, immutable character data
 * allocated with `M_STRING'.  The data is valid UTF-8 (see utf8.h).  It
 * is preceded by a header holding its length in characters, its length
 * in bytes and the reference count, and followed by a NUL.
 *
 * MOO code sees characters: `length()' is `chars()', and an index is
 * turned into a byte offset with `str_offset()'.  When `chars()' equals
 * `bytes()' the string is ASCII and the two are the same.
 *
 * `Str' is a plain value, like `Var': copying the handle does not take a
 * reference.  Use `str_ref()' and `free_str()'.  It never converts
 * implicitly to or from `const char *', so a pointer that is not a heap
 * string cannot be passed where one is required.
 *
 * A null `Str' (`p == 0') stands for "no string" where a holder allows
 * it.
 */
struct Str {
    const char *p;

    /* The characters, `bytes()' of them, followed by a NUL. */
    const char *data() const { return p; }

    /* The length in bytes. */
    int bytes() const { return ((const int *) p)[-2]; }

    /* The length in characters. */
    int chars() const { return ((const int *) p)[-3]; }

    /* Is every character one byte? */
    bool is_ascii() const { return chars() == bytes(); }

    /* The string as C text, cut at the first NUL if it contains one.
     * For log lines and messages only; anything that acts on the text
     * uses `data()' and `bytes()', or `str_c_text()'.
     */
    const char *c_trunc() const { return p; }

    bool is_null() const { return p == 0; }

    /* The same string object (not the same contents). */
    bool same(Str other) const { return p == other.p; }

    static Str null() { Str s; s.p = 0; return s; }
};

/* Borrowed character data: a pointer and a length in bytes, valid only
 * as long as whatever it was made from.  Functions that only read a
 * string take a `StrView', so they accept a `Str', a C string or part of
 * either.  The data need not be followed by a NUL.
 */
struct StrView {
    const char *p;
    int len;

    StrView(Str s) : p(s.p), len(s.p ? s.bytes() : 0) {}
    StrView(const char *cstr) : p(cstr), len(cstr ? (int) strlen(cstr) : 0) {}
    StrView(const char *ptr, int length) : p(ptr), len(length) {}
    StrView(const std::string& s) : p(s.data()), len((int) s.size()) {}

    const char *data() const { return p; }
    int bytes() const { return len; }
    bool has_nul() const { return len > 0 && memchr(p, '\0', len) != 0; }
};

/* The string as C text for a C interface that cannot take a NUL: null if
 * the string contains one.  The result lives as long as the string.
 */
static inline const char *
str_c_text(Str s)
{
    return memchr(s.p, '\0', s.bytes()) ? 0 : s.p;
}

/* A new string holding a copy of the C string `s'.  A null pointer gives
 * the empty string.
 */
extern Str str_dup(const char *s);

/* A new string holding a copy of `len' bytes at `p'. */
extern Str str_new(const char *p, int len);
static inline Str
str_new(StrView v)
{
    return str_new(v.p, v.len);
}

/* Building a string in place: `str_alloc(len)' returns an uninitialized
 * buffer for `len' bytes, already NUL-terminated at `[len]'.  Fill it,
 * then turn it into a string with `str_seal()'.  The buffer must not be
 * written to afterwards.
 *
 * `str_seal()' is where every string gets checked: bytes that are not
 * valid UTF-8 are taken as Latin-1 and converted (so the string may end
 * up in a different buffer).  Code that knows it wrote valid UTF-8 and
 * how many characters uses `str_seal_valid()' and skips the check.
 */
extern char *str_alloc(int len);
extern Str str_seal(char *buffer);
static inline Str
str_seal_valid(char *buffer, int chars)
{
    Str s;
    s.p = buffer;
    ((int *) buffer)[-3] = chars;
    return s;
}

/* The string in a buffer that `str_seal()' or `str_seal_valid()' was
 * already applied to.
 */
static inline Str
str_sealed(char *buffer)
{
    Str s;
    s.p = buffer;
    return s;
}

/* The byte offset of character number `n', counting from 0, for `n' from
 * 0 to `chars()'.  Stepping through a string by index, in either
 * direction, takes constant time per step.
 */
extern int str_offset_slow(Str s, int n);
static inline int
str_offset(Str s, int n)
{
    return s.is_ascii() ? n : str_offset_slow(s, n);
}

static inline Str
str_ref(Str s)
{
    addref(s.p);
    return s;
}

extern void str_destroy(Str s);
static inline void
free_str(Str s)
{
    if (delref(s.p) == 0)
	str_destroy(s);
}

#endif				/* Storage_h */
