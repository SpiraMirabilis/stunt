/******************************************************************************
  Copyright (c) 1995, 1996 Xerox Corporation.  All rights reserved.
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

/*****************************************************************************
 * Serialization of server state in the textual DB format.
 *
 * A DbReader / DbWriter wraps a stdio FILE.  Any FILE works, so in-memory
 * serialization is available through fmemopen()/open_memstream().  Modules
 * with persistent state (tasks, connections, etc.) receive the reader or
 * writer as a parameter rather than using global state.
 *****************************************************************************/

#ifndef DBIO_h
#define DBIO_h 1

#include <stdexcept>
#include <string>

#include "my-stdio.h"

#include "program.h"
#include "streams.h"
#include "structures.h"
#include "version.h"

class dbio_failed: public std::exception
{
public:
    dbio_failed() throw() {}
    virtual ~dbio_failed() throw() {}
    virtual const char* what() const throw() {
	return "dbio failed";
    }
};
				/* Raised by DbWriter in case of failure
				 * (e.g., running out of disk space for the
				 * dump).
				 */

/* Base64 with padding (in flatfile_db_json.cc).  The decoder returns
 * false if its input is not valid. */
extern std::string b64_encode(const unsigned char *s, size_t len);
extern bool b64_decode(const std::string& in, std::string& out);

class DbReader
{
public:
    explicit DbReader(FILE *f, DB_Version version = DBV_Prehistory);
    ~DbReader();

    DB_Version version() const { return _version; }
    void set_version(DB_Version v) { _version = v; }
				/* What DB-format version are we reading? */

    void read_line(char *s, int n);
				/* Reads at most N-1 characters through the
				 * next newline into S, terminating S with a
				 * null.  (Like the `fgets()' function.)
				 */

    int scanf(const char *format, ...);
				/* Supports only %d, %u and %c directives. */

    int read_num();
    Objid read_objid();
    double read_float();

    StrView read_string();
				/* The returned string is in private storage of
				 * the reader, valid until the next read, so
				 * the caller should str_dup() it if it is to
				 * persist.
				 */

    Str read_string_intern();
				/* The returned string is duplicated
				 * and possibly interned in a db-load
				 * string intern table.
				 */

    Var read_var();
				/* The reader retains no references to the
				 * returned value, so freeing it is entirely
				 * the responsibility of the caller.
				 */

    static Program *parse_source(const char *text, int len,
				 DB_Version version,
				 const char *(*fmtr) (void *), void *data);
				/* Compiles a program from its source, kept
				 * with the program; errors are logged as
				 * read_program() does. */
    Program *read_program(DB_Version version,
			  const char *(*fmtr) (void *),
			  void *data);
				/* FMTR is called with DATA to produce a human-
				 * understandable identifier for the program
				 * being read, for use in any error/warning
				 * messages.  If FMTR is null, then DATA should
				 * be the required string.
				 */

    FILE *file() const { return _in; }
    long tell() const { return ftell(_in); }

private:
    DbReader(const DbReader&);
    DbReader& operator=(const DbReader&);

    FILE *_in;
    DB_Version _version;
    Stream *_str;
    char _buffer[1024];
};

/* NOTE: All DbWriter output routines throw `dbio_failed' if they are unable
 * to write all of the requested output (e.g., because there is no more space
 * on disk).  The DB module catches this exception and retries the DB dump
 * after performing appropriate notifications, waiting, and/or fixes.  Callers
 * should thus be prepared for any call to these routines to fail to return
 * normally.
 */
class DbWriter
{
public:
    explicit DbWriter(FILE *f) : _out(f) {}

    void printf(const char *format, ...)
	__attribute__ ((format (printf, 2, 3)));

    void write_num(int);
    void write_objid(Objid);
    void write_float(double);

    void write_string(StrView);
				/* A newline or NUL in the string is written
				 * in a form that needs DBV_Unicode.
				 */

    bool needs_unicode() const { return _needs_unicode; }
    void set_needs_unicode() { _needs_unicode = true; }
				/* Has anything been written that only a
				 * reader of DBV_Unicode or later understands?
				 */

    bool needs_source() const { return _needs_source; }
    void set_needs_source() { _needs_source = true; }
				/* The same for DBV_Source: a program
				 * written as its source.
				 */

    void write_var(Var);

    void write_program(Program *);
    void write_forked_program(Program *prog, int f_index);
    void write_source(const char *text, int len);
				/* A program in the form of its source, whole
				 * lines of text (see read_program()). */

    FILE *file() const { return _out; }

private:
    DbWriter(const DbWriter&);
    DbWriter& operator=(const DbWriter&);

    FILE *_out;
    bool _needs_unicode = false;
    bool _needs_source = false;
};

#endif				/* !DBIO_h */
