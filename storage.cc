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

#include "my-stdlib.h"

#include "config.h"
#include "list.h"
#include "options.h"
#include "server.h"
#include "storage.h"
#include "structures.h"
#include "utils.h"

static unsigned alloc_num[Sizeof_Memory_Type];

static inline int
refcount_overhead(Memory_Type type)
{
    /* These are the only allocation types that are addref()'d.
     * As long as we're living on the wild side, avoid getting the
     * refcount slot for allocations that won't need it.
     */
    switch (type) {
    /* deal with systems with picky alignment issues */
    case M_FLOAT:
	return MAX(sizeof(int), sizeof(double *));
    case M_LIST:
#ifdef MEMO_VALUE_BYTES
	return MAX(sizeof(int), sizeof(Var *)) * 2;
#else
	return MAX(sizeof(int), sizeof(Var *));
#endif /* MEMO_VALUE_BYTES */
    case M_TREE:
#ifdef MEMO_VALUE_BYTES
	return MAX(sizeof(int), sizeof(rbtree *)) * 2;
#else
	return MAX(sizeof(int), sizeof(rbtree *));
#endif /* MEMO_VALUE_BYTES */
    case M_TRAV:
	return MAX(sizeof(int), sizeof(rbtrav *));
    case M_STRING:
	/* the length in bytes, then the reference count (see `Str') */
	return sizeof(int) * 2;
    case M_ANON:
	return MAX(sizeof(int), sizeof(struct AnonObject *));
    default:
	return 0;
    }
}

void *
mymalloc(unsigned size, Memory_Type type)
{
    char *memptr;
    char msg[100];
    int offs;

    if (size == 0)		/* For queasy systems */
	size = 1;

    offs = refcount_overhead(type);
    memptr = (char *) malloc(offs + size);
    if (!memptr) {
	sprintf(msg, "memory allocation (size %u) failed!", size);
	panic(msg);
    }
    alloc_num[type]++;

    if (offs) {
	memptr += offs;
	((reference_overhead *)memptr)[-1].count = 1;
#ifdef ENABLE_GC
	((reference_overhead *)memptr)[-1].buffered = 0;
	((reference_overhead *)memptr)[-1].color = (type == M_ANON) ? GC_BLACK : GC_GREEN;
#endif /* ENABLE_GC */
	if (type == M_STRING)
	    ((int *) memptr)[-2] = size - 1;
#ifdef MEMO_VALUE_BYTES
	if (type == M_LIST)
	    ((int *) memptr)[-2] = 0;
	if (type == M_TREE)
	    ((int *) memptr)[-2] = 0;
#endif /* MEMO_VALUE_BYTES */
    }
    return memptr;
}

char *
str_alloc(int len)
{
    char *r = (char *) mymalloc(len + 1, M_STRING);

    r[len] = '\0';
    return r;
}

Str
str_new(const char *p, int len)
{
    if (len == 0) {
	static Str emptystring;

	if (emptystring.is_null())
	    emptystring = str_seal(str_alloc(0));
	return str_ref(emptystring);
    } else {
	char *r = str_alloc(len);

	memcpy(r, p, len);
	return str_seal(r);
    }
}

Str
str_dup(const char *s)
{
    return str_new(s, s ? strlen(s) : 0);
}

void *
myrealloc(void *ptr, unsigned size, Memory_Type type)
{
    int offs = refcount_overhead(type);
    static char msg[100];

    ptr = realloc((char *) ptr - offs, size + offs);
    if (!ptr) {
	sprintf(msg, "memory re-allocation (size %u) failed!", size);
	panic(msg);
    }

    return (char *) ptr + offs;
}

void
myfree(void *ptr, Memory_Type type)
{
    alloc_num[type]--;

    free((char *) ptr - refcount_overhead(type));
}
