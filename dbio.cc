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

#include <string>

#include "my-ctype.h"
#include <float.h>
#include "my-stdarg.h"
#include "my-stdio.h"
#include "my-stdlib.h"

#include "database.h"
#include "dbio.h"
#include "list.h"
#include "log.h"
#include "map.h"
#include "numbers.h"
#include "parser.h"
#include "server.h"
#include "storage.h"
#include "streams.h"
#include "structures.h"
#include "str_intern.h"
#include "unparse.h"
#include "version.h"


/*********** Input ***********/

DbReader::DbReader(FILE *f, DB_Version version)
    : _in(f), _version(version), _str(0)
{
    _buffer[0] = '\0';
}

DbReader::~DbReader()
{
    if (_str)
	free_stream(_str);
}

void
DbReader::read_line(char *s, int n)
{
    fgets(s, n, _in);
}

int
DbReader::scanf(const char *format,...)
{
    va_list args;
    int count;
    const char *ptr;

    va_start(args, format);
    /* The following line would be nice, but unfortunately those darlings on
     * the ANSI C committee apparently didn't feel it worthwhile to include
     * support for functions wrapping `scanf' *even though* they included
     * symmetric such support for functions wrapping `printf'.  (*sigh*)
     * Fortunately, we only use a small fraction of the full functionality of
     * scanf in the server, so it's not unbearably unpleasant to have to
     * reimplement it here.
     */
    /*  count = vfscanf(input, format, args);  */

    count = 0;
    for (ptr = format; *ptr; ptr++) {
	int c, n, *ip;
	unsigned *up;
	char *cp;

	if (isspace(*ptr)) {
	    do
		c = fgetc(_in);
	    while (isspace(c));
	    ungetc(c, _in);
	} else if (*ptr != '%') {
	    do
		c = fgetc(_in);
	    while (isspace(c));

	    if (c == EOF) {
		va_end(args);
		return count ? count : EOF;
	    } else if (c != *ptr) {
		ungetc(c, _in);
		va_end(args);
		return count;
	    }
	} else
	    switch (*++ptr) {
	    case 'd':
		ip = va_arg(args, int *);
		n = fscanf(_in, "%d", ip);
		goto finish;
	    case 'u':
		up = va_arg(args, unsigned *);
		n = fscanf(_in, "%u", up);
		goto finish;
	    case 'c':
		cp = va_arg(args, char *);
		n = fscanf(_in, "%c", cp);
	      finish:
		if (n == 1)
		    count++;
		else if (n == 0) {
		    va_end(args);
		    return count;
		} else {	/* n == EOF */
		    va_end(args);
		    return count ? count : EOF;
		}
		break;
	    default:
		panic("DBIO_SCANF: Unsupported directive!");
	    }
    }

    va_end(args);

    return count;
}

int
DbReader::read_num()
{
    char s[20];
    char *p;
    int i;

    fgets(s, 20, _in);
    i = strtol(s, &p, 10);
    if (isspace(*s) || *p != '\n')
	errlog("DBIO_READ_NUM: Bad number: \"%s\" at file pos. %ld\n",
	       s, ftell(_in));
    return i;
}

double
DbReader::read_float()
{
    char s[40];
    char *p;
    double d;

    fgets(s, 40, _in);
    d = strtod(s, &p);
    if (isspace(*s) || *p != '\n')
	errlog("DBIO_READ_FLOAT: Bad number: \"%s\" at file pos. %ld\n",
	       s, ftell(_in));
    return d;
}

Objid
DbReader::read_objid()
{
    return read_num();
}

StrView
DbReader::read_string()
{
    int len, used_stream = 0;

    if (_str == 0)
	_str = new_stream(1024);

  try_again:
    fgets(_buffer, sizeof(_buffer), _in);
    len = strlen(_buffer);
    if (len == sizeof(_buffer) - 1 && _buffer[len - 1] != '\n') {
	stream_add_string(_str, _buffer);
	used_stream = 1;
	goto try_again;
    }
    if (len > 0 && _buffer[len - 1] == '\n')
	_buffer[--len] = '\0';

    char *line = _buffer;

    if (used_stream) {
	stream_add_string(_str, _buffer);
	len = stream_length(_str);
	line = reset_stream(_str);
    }

    /* Since DBV_Unicode a newline inside a string is written as the
     * bytes C0 8A and a NUL as C0 80 (see DbWriter::write_string()).
     */
    if (_version >= DBV_Unicode && memchr(line, 0xC0, len)) {
	int from, to = 0;

	for (from = 0; from < len; from++) {
	    unsigned char c = line[from];

	    if (c == 0xC0 && from + 1 < len
		&& ((unsigned char) line[from + 1] == 0x8A
		    || (unsigned char) line[from + 1] == 0x80))
		c = ((unsigned char) line[++from] == 0x8A) ? '\n' : '\0';
	    line[to++] = c;
	}
	len = to;
	line[len] = '\0';
    }

    return StrView(line, len);
}

Str
DbReader::read_string_intern()
{
    return str_intern(read_string());
}

Var
DbReader::read_var()
{
    Var r;
    int i, l = read_num();

    if (l == (int) TYPE_ANY && _version == DBV_Prehistory)
	l = TYPE_NONE;		/* Old encoding for VM's empty temp register
				 * and any as-yet unassigned variables.
				 */
    r.type = (var_type) l;
    switch (l) {
    case TYPE_CLEAR:
    case TYPE_NONE:
	break;
    case _TYPE_STR:
	r.v.str = read_string_intern();
	r.type = TYPE_STR;
	break;
    case _TYPE_BYTES:
	{
	    /* one line of base64 */
	    StrView line = read_string();
	    std::string raw;

	    if (!b64_decode(std::string(line.p, line.len), raw)) {
		errlog("READ_VAR: Invalid base64 in a bytes value\n");
		raw.clear();
	    }
	    r = bytes_new(raw.data(), raw.size());
	}
	break;
    case TYPE_OBJ:
    case TYPE_ERR:
    case TYPE_INT:
    case TYPE_CATCH:
    case TYPE_FINALLY:
    case TYPE_COLOR:
	r.v.num = read_num();
	break;
    case _TYPE_FLOAT:
	r = new_float(read_float());
	break;
    case _TYPE_MAP:
	l = read_num();
	r = new_map();
	for (i = 0; i < l; i++) {
	    Var key, value;
	    key = read_var();
	    value = read_var();
	    r = mapinsert(r, key, value);
	}
	break;
    case _TYPE_LIST:
	l = read_num();
	r = new_list(l);
	for (i = 0; i < l; i++)
	    r.v.list[i + 1] = read_var();
	break;
    case _TYPE_ITER:
	r = read_var();
	break;
    case _TYPE_ANON:
	r = db->read_anonymous(*this);
	break;
    default:
	errlog("DBIO_READ_VAR: Unknown type (%d) at DB file pos. %ld\n",
	       l, ftell(_in));
	r = zero;
	break;
    }
    return r;
}

struct program_read_state {
    FILE *in;
    char prev_char;
    const char *(*fmtr) (void *);
    void *data;
};

static const char *
program_name(program_read_state *s)
{
    if (!s->fmtr)
	return (const char *)s->data;
    else
	return (*s->fmtr) (s->data);
}

static void
my_error(void *data, const char *msg)
{
    errlog("PARSER: Error in %s:\n", program_name((program_read_state *)data));
    errlog("           %s\n", msg);
}

static void
my_warning(void *data, const char *msg)
{
    oklog("PARSER: Warning in %s:\n", program_name((program_read_state *)data));
    oklog("           %s\n", msg);
}

static int
my_getc(void *data)
{
    program_read_state *s = (program_read_state *)data;
    int c;

    c = fgetc(s->in);
    if (c == '.' && s->prev_char == '\n') {
	/* end-of-verb marker in DB */
	c = fgetc(s->in);	/* skip next newline */
	return EOF;
    }
    if (c == EOF)
	my_error(data, "Unexpected EOF");
    s->prev_char = c;
    return c;
}

static Parser_Client parser_client =
{my_error, my_warning, my_getc};

/* The source of a program, read from memory. */
struct source_read_state : program_read_state {
    const char *p, *end;
};

static int
source_getc(void *data)
{
    source_read_state *s = (source_read_state *) data;

    return s->p < s->end ? (unsigned char) *s->p++ : EOF;
}

static Parser_Client source_client =
{my_error, my_warning, source_getc};

/* A program is stored in one of two forms.  One that has no source is
 * its decompiled listing, followed by a line with just a dot; no line
 * of a listing starts with a dot.  One that has its source (since
 * DBV_Source) is
 *
 *     .src <number of lines>
 *
 * followed by that many lines, each written as a string is, so that
 * any text can be stored: a line of source may start with a dot.
 */
Program *
DbReader::read_program(DB_Version version, const char *(*fmtr) (void *),
		       void *data)
{
    if (_version >= DBV_Source) {
	int c = fgetc(_in);

	if (c != '.')
	    ungetc(c, _in);
	else {
	    source_read_state s;
	    std::string text;
	    int nlines;
	    char nl;

	    s.in = _in;
	    s.prev_char = '\n';
	    s.fmtr = fmtr;
	    s.data = data;

	    c = fgetc(_in);
	    if (c == '\n') {	/* no source, and an empty listing */
		s.p = s.end = 0;
		return parse_program(version, source_client, &s);
	    }
	    ungetc(c, _in);
	    if (fscanf(_in, "src %d%c", &nlines, &nl) != 2
		|| nl != '\n' || nlines < 0) {
		my_error(&s, "Bad program header");
		return 0;
	    }
	    for (int i = 0; i < nlines; i++) {
		StrView line = read_string();

		text.append(line.p, line.len);
		text += '\n';
	    }
	    return parse_source(text.data(), text.size(), version, fmtr,
				data);
	}
    }

    program_read_state s;

    s.in = _in;
    s.prev_char = '\n';
    s.fmtr = fmtr;
    s.data = data;
    return parse_program(version, parser_client, &s);
}


/*********** Output ***********/

void
DbWriter::printf(const char *format,...)
{
    va_list args;
    int r;

    va_start(args, format);
    r = vfprintf(_out, format, args);
    va_end(args);
    if (r < 0)
	throw dbio_failed();
}

void
DbWriter::write_num(int n)
{
    printf("%d\n", n);
}

void
DbWriter::write_float(double d)
{
    static const char *fmt = 0;
    static char buffer[10];

    if (!fmt) {
	sprintf(buffer, "%%.%dg\n", DBL_DIG + 4);
	fmt = buffer;
    }
    printf(fmt, d);
}

void
DbWriter::write_objid(Objid oid)
{
    write_num(oid);
}

/* A string is written as its bytes on one line.  A newline or a NUL
 * inside it cannot be written that way; they become the two-byte
 * sequences C0 8A and C0 80, which never occur in UTF-8 text.  Only a
 * reader of format version DBV_Unicode or later decodes them, so writing
 * one makes the dump need that version.
 */
void
DbWriter::write_string(StrView s)
{
    const char *p = s.p, *end = s.p + s.len;

    while (p < end) {
	const char *q = p;

	while (q < end && *q != '\n' && *q != '\0') {
	    if (*q & 0x80)	/* not ASCII: say how it is encoded */
		_needs_unicode = true;
	    q++;
	}
	if (q > p && fwrite(p, 1, q - p, _out) != (size_t) (q - p))
	    throw dbio_failed();
	if (q < end) {
	    if (fputs(*q == '\n' ? "\xC0\x8A" : "\xC0\x80", _out) == EOF)
		throw dbio_failed();
	    _needs_unicode = true;
	    q++;
	}
	p = q;
    }
    if (putc('\n', _out) == EOF)
	throw dbio_failed();
}

static int
write_map_entry(Var key, Var value, void *data, int first)
{
    DbWriter *w = (DbWriter *)data;

    w->write_var(key);
    w->write_var(value);
    return 0;
}

void
DbWriter::write_var(Var v)
{
    int i;

    /* don't write out the iterator */
    if (v.type == TYPE_ITER) {
	var_pair pair;
	iterget(v, &pair)
	    ? write_var(pair.a)
	    : write_var(clear);
	return;
    }

    write_num((int) v.type & TYPE_DB_MASK);

    switch ((int) v.type) {
    case TYPE_CLEAR:
    case TYPE_NONE:
	break;
    case TYPE_STR:
	write_string(v.v.str);
	break;
    case TYPE_BYTES:
	{
	    /* servers before DBV_Unicode do not know this type */
	    std::string b64 = b64_encode((const unsigned char *) v.v.str.data(),
					 v.v.str.bytes());

	    _needs_unicode = true;
	    write_string(StrView(b64.data(), b64.size()));
	}
	break;
    case TYPE_OBJ:
    case TYPE_ERR:
    case TYPE_INT:
    case TYPE_CATCH:
    case TYPE_FINALLY:
	write_num(v.v.num);
	break;
    case TYPE_COLOR:
	/* servers before DBV_Source do not know this type */
	set_needs_source();
	write_num(v.v.num);
	break;
    case TYPE_FLOAT:
	write_float(*v.v.fnum);
	break;
    case TYPE_MAP:
	write_num(maplength(v));
	mapforeach(v, write_map_entry, this);
	break;
    case TYPE_LIST:
	write_num(v.v.list[0].v.num);
	for (i = 0; i < v.v.list[0].v.num; i++)
	    write_var(v.v.list[i + 1]);
	break;
    case TYPE_ANON:
	db->write_anonymous(*this, v);
	break;
    default:
	errlog("DBIO_WRITE_VAR: Unknown type (%d)\n", (int)v.type);
	break;
    }
}

static void
receiver(void *data, const char *line)
{
    DbWriter *w = (DbWriter *) data;

    for (const char *p = line; *p; p++)
	if (*p & 0x80) {	/* a string literal that is not ASCII */
	    w->set_needs_unicode();
	    break;
	}
    w->printf("%s\n", line);
}

Program *
DbReader::parse_source(const char *text, int len, DB_Version version,
		       const char *(*fmtr) (void *), void *data)
{
    source_read_state s;

    s.in = 0;
    s.prev_char = '\n';
    s.fmtr = fmtr;
    s.data = data;
    s.p = text;
    s.end = text + len;
    return parse_program_with_source(version, source_client, &s);
}

void
DbWriter::write_source(const char *p, int len)
{
    /* See DbReader::read_program(). */
    const char *end = p + len;
    int nlines = 0;

    for (const char *q = p; q < end; q++)
	if (*q == '\n')
	    nlines++;
    set_needs_source();
    printf(".src %d\n", nlines);
    while (p < end) {
	const char *nl = (const char *) memchr(p, '\n', end - p);

	if (!nl)		/* (every source ends in a newline) */
	    nl = end;
	write_string(StrView{p, (int) (nl - p)});
	p = nl < end ? nl + 1 : end;
    }
}

void
DbWriter::write_program(Program * program)
{
    if (program->has_source) {
	write_source(program->source.data(), program->source.bytes());
	return;
    }
    unparse_program(program, receiver, this, 1, 0, MAIN_VECTOR);
    printf(".\n");
}

void
DbWriter::write_forked_program(Program * program, int f_index)
{
    unparse_program(program, receiver, this, 1, 0, f_index);
    printf(".\n");
}
