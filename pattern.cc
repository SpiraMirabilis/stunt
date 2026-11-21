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

#include "my-ctype.h"
#include "my-stdlib.h"
#include "my-string.h"

#include "config.h"
#include "pattern.h"
#include "storage.h"
#include "streams.h"
#include "utf8.h"

extern "C" {
#include "regexpr.h"
}

static char casefold[256];

static void
init_casefold_once(void)
{
    if (casefold[1] != 1) {
	int i;

	for (i = 0; i < 256; i++)
	    casefold[i] = isupper(i) ? tolower(i) : i;
    }
}

static const char *
translate_pattern(StrView pattern, int *tpatlen)
{
    /* Translate a MOO pattern into a more standard syntax.  Effectively, this
     * just involves converting from `%' escapes into `\' escapes.
     */

    static Stream *s = 0;
    const char *p = pattern.p, *end = pattern.p + pattern.len;
    char c;

    /* The next byte of the pattern; stops at the end. */
#define NEXT()	(p < end ? *p++ : (p = end + 1, '\0'))

    if (!s)
	s = new_stream(100);

    while (p < end) {
	switch (c = *p++) {
	case '%':
	    if (p >= end)
		goto fail;
	    c = *p++;
	    if (c && strchr(".*+?[^$|()123456789bB<>wW", c))
		stream_add_char(s, '\\');
	    stream_add_char(s, c);
	    break;
	case '\\':
	    stream_add_string(s, "\\\\");
	    break;
	case '[':
	    /* Any '%' or '\' characters inside a charset should be copied
	     * over without translation. */
	    stream_add_char(s, c);
	    c = NEXT();
	    if (c == '^') {
		stream_add_char(s, c);
		c = NEXT();
	    }
	    /* This is the only place a ']' can appear and not be the end of
	     * the charset. */
	    if (c == ']') {
		stream_add_char(s, c);
		c = NEXT();
	    }
	    while (p <= end && c != ']') {
		stream_add_char(s, c);
		c = NEXT();
	    }
	    if (p > end)
		goto fail;
	    else
		stream_add_char(s, c);
	    break;
	default:
	    stream_add_char(s, c);
	    break;
	}
    }

#undef NEXT

    *tpatlen = stream_length(s);
    return reset_stream(s);

  fail:
    reset_stream(s);
    return 0;
}

#define MOO_SYNTAX	(RE_CONTEXT_INDEP_OPS)

/* Case is ignored like this: the regular expression code folds ASCII
 * letters itself, in the pattern and in the text, through the `casefold'
 * table.  For other characters, the pattern is folded here before it is
 * compiled, and `match_pattern()' searches a folded copy of the text.
 * Folding never changes the number of characters, so positions counted in
 * characters are the same in the copy.
 */
static std::string
fold_pattern(StrView pattern)
{
    std::string out;
    int i = 0, n;

    while (i < pattern.len) {
	unsigned char c = pattern.p[i];

	if (c < 0x80) {
	    /* ASCII is left alone; a letter after `%' is an operator */
	    out.push_back(c);
	    i++;
	} else {
	    char buf[4];
	    unsigned cp = unicode_fold(utf8_decode(pattern.p + i, &n));

	    out.append(buf, utf8_encode(cp, buf));
	    i += n;
	}
    }
    return out;
}

static bool
is_ascii(StrView s)
{
    return utf8_ascii_prefix(s.p, s.len) == s.len;
}

Pattern
new_pattern(StrView pattern, int case_matters)
{
    int tpatlen = -1;
    std::string folded;

    if (!case_matters && !is_ascii(pattern)) {
	folded = fold_pattern(pattern);
	pattern = folded;
    }

    const char *tpattern = translate_pattern(pattern, &tpatlen);
    regexp_t buf = (regexp_t)mymalloc(sizeof(*buf), M_PATTERN);
    Pattern p;

    init_casefold_once();

    buf->buffer = 0;
    buf->allocated = 0;
    buf->translate = case_matters ? 0 : casefold;
    re_set_syntax(MOO_SYNTAX);

    if (tpattern
	&& !re_compile_pattern((char *)tpattern, tpatlen, buf)) {
	buf->fastmap = (char *)mymalloc(256 * sizeof(char), M_PATTERN);
	re_compile_fastmap(buf);
	p.ptr = buf;
    } else {
	if (buf->buffer)
	    free(buf->buffer);
	myfree(buf, M_PATTERN);
	p.ptr = 0;
    }

    return p;
}

Match_Result
match_pattern(Pattern p, StrView string, Match_Indices * indices,
	      int is_reverse)
{
    regexp_t buf = (regexp_t)p.ptr;
    bool ascii = is_ascii(string);
    std::string folded;
    int i;
    struct re_registers regs;

    if (!ascii && buf->translate) {
	folded = utf8_fold(string.p, string.len);
	string = folded;
    }

    int len = string.len;

    switch (re_search(buf, (char *) string.p, len,
		      is_reverse ? len : 0,
		      is_reverse ? -len : len,
		      &regs)) {
    default:
	for (i = 0; i < 10; i++) {
	    /* Convert from 0-based open interval, in bytes, to a 1-based
	     * closed one, in characters.  A group that took no part in
	     * the match is {0, -1}.
	     */
	    if (!ascii && regs.start[i] >= 0) {
		regs.start[i] = utf8_count(string.p, regs.start[i]);
		regs.end[i] = utf8_count(string.p, regs.end[i]);
	    }
	    indices[i].start = regs.start[i] + 1;
	    indices[i].end = regs.end[i];
	}
	return MATCH_SUCCEEDED;
    case -1:
	return MATCH_FAILED;
    case -2:
	return MATCH_ABORTED;
    }
}

void
free_pattern(Pattern p)
{
    regexp_t buf = (regexp_t)p.ptr;

    if (buf) {
	free(buf->buffer);
	myfree(buf->fastmap, M_PATTERN);
	myfree(buf, M_PATTERN);
    }
}
