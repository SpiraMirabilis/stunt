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

#ifndef Program_H
#define Program_H

#include "structures.h"
#include "version.h"

typedef unsigned char Byte;

typedef struct {
    Byte numbytes_label, numbytes_literal, numbytes_fork, numbytes_var_name,
     numbytes_stack;
    Byte *vector;
    unsigned size;
    unsigned max_stack;
} Bytecodes;

typedef struct {
    DB_Version version;
    unsigned first_lineno;
    unsigned ref_count;

    Bytecodes main_vector;

    unsigned num_literals;
    Var *literals;

    unsigned fork_vectors_size;
    Bytecodes *fork_vectors;

    unsigned num_var_names;
    Str *var_names;

    unsigned cached_lineno;
    unsigned cached_lineno_pc;
    int cached_lineno_vec;

    /* The text this program was compiled from, exactly as it was
     * written, if that was kept: lines that each end in a newline.  A
     * program without it (`has_source' false) is listed by decompiling.
     */
    bool has_source;
    Str source;

    /* For a program with source: `line_map[n - 1]' is the line of the
     * source that line N of the decompiled listing was written on.
     * Null if the two could not be matched up; line numbers are then
     * those of the decompiled listing.
     */
    unsigned num_lines;
    unsigned *line_map;
} Program;

#define MAIN_VECTOR 	-1	/* As opposed to an index into fork_vectors */

extern Program *new_program(void);
extern Program *null_program(void);
extern Program *unloadable_program(void);
extern Program *program_ref(Program *);
extern int program_bytes(Program *);
extern void free_program(Program *);

/* True if verbs keep the text they are programmed with. */
extern bool keep_verb_source(void);

#endif				/* !Program_H */
