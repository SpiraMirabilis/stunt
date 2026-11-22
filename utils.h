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

#ifndef Utils_h
#define Utils_h 1

#include "my-stdio.h"

#include "config.h"
#include "execute.h"
#include "streams.h"

#undef MAX
#undef MIN
#define MAX(A, B) ((A) > (B) ? (A) : (B))
#define MIN(A, B) ((A) < (B) ? (A) : (B))

#define Arraysize(x) (sizeof(x) / sizeof(*x))

/* For C strings (option names, keywords and the like). */
extern int mystrcasecmp(const char *, const char *);
extern int mystrncasecmp(const char *, const char *, int);

/* Comparing MOO strings by content.  The `case' versions ignore the case
 * of letters, as MOO's `==' does.  The ordering functions return a
 * negative, zero or positive number; a string sorts before any longer
 * string that starts with it.
 */
extern int str_cmp(StrView, StrView);
extern int str_casecmp(StrView, StrView);
extern int str_casecmp(Str, Str);
extern bool str_eq(StrView, StrView);
extern bool str_caseeq(StrView, StrView);

/* Does `s' start with `prefix'? */
extern bool str_has_prefix(StrView s, StrView prefix, int case_matters);

/* If `s' starts with `prefix', the number of bytes of `s' that the
 * prefix covers (which, ignoring case, need not be the length of
 * `prefix'); otherwise -1.
 */
extern int str_prefix_bytes(StrView s, StrView prefix, int case_matters);

/* Does `word' match one of the space-separated names in `verb', each of
 * which may contain `*' as described for verb names?
 */
extern int verbcasecmp(StrView verb, StrView word);

/* A hash that is the same for strings that differ only in case. */
extern unsigned str_hash(StrView);

extern void complex_free_var(Var);
extern Var complex_var_ref(Var);
extern Var complex_var_dup(Var);
extern int var_refcount(Var);

extern void aux_free(Var);

static inline void
free_var(Var v)
{
    if (v.is_complex())
	complex_free_var(v);
}

static inline Var
var_ref(Var v)
{
    if (v.is_complex())
	return complex_var_ref(v);
    else
	return v;
}

static inline Var
var_dup(Var v)
{
    if (v.is_complex())
	return complex_var_dup(v);
    else
	return v;
}

extern int is_true(Var v);
extern int compare(Var lhs, Var rhs, int case_matters);
extern int equality(Var lhs, Var rhs, int case_matters);

extern void stream_add_strsub(Stream *, StrView source, StrView what, StrView with, int case_counts);
extern int strindex(StrView source, StrView what, int case_counts);
extern int strrindex(StrView source, StrView what, int case_counts);

extern Stream *strtr(StrView source, StrView from, StrView to, int case_counts);

extern Var get_system_property(const char *);
extern Objid get_system_object(const char *);

extern int value_bytes(Var);

extern void stream_add_raw_bytes_to_clean(Stream *, const char *buffer, int buflen);
extern const char *raw_bytes_to_clean(const char *buffer, int buflen);
extern const char *clean_to_raw_bytes(StrView binary, int *rawlen);

extern void stream_add_raw_bytes_to_binary(Stream *, const char *buffer, int buflen);
extern const char *raw_bytes_to_binary(const char *buffer, int buflen);
extern const char *binary_to_raw_bytes(StrView binary, int *rawlen);
extern const char *binary_to_raw_bytes(Var binary_or_bytes, int *rawlen);

extern Var anonymizing_var_ref(Var v, Objid progr);
				/* To be used in places where you
				 * need to copy (via `var_ref()') a
				 * value and also need to ensure that
				 * _if_ it's an anonymous object it
				 * remains anonymous for
				 * non-wizards/owners.
				 */

#endif
