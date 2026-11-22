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

#include <assert.h>
#include <unordered_map>

#include "my-ctype.h"
#include "my-stdio.h"
#include "my-string.h"

#include "config.h"
#include "database.h"
#include "dbio.h"
#include "garbage.h"
#include "list.h"
#include "log.h"
#include "map.h"
#include "match.h"
#include "numbers.h"
#include "quota.h"
#include "server.h"
#include "storage.h"
#include "streams.h"
#include "structures.h"
#include "utf8.h"
#include "utils.h"

static const char ascii[] =
"\000\001\002\003\004\005\006\007\010\011\012\013\014\015\016\017"
"\020\021\022\023\024\025\026\027\030\031\032\033\034\035\036\037"
"\040\041\042\043\044\045\046\047\050\051\052\053\054\055\056\057"
"\060\061\062\063\064\065\066\067\070\071\072\073\074\075\076\077"
"\100\101\102\103\104\105\106\107\110\111\112\113\114\115\116\117"
"\120\121\122\123\124\125\126\127\130\131\132\133\134\135\136\137"
"\140\141\142\143\144\145\146\147\150\151\152\153\154\155\156\157"
"\160\161\162\163\164\165\166\167\170\171\172\173\174\175\176\177";

/*
 * These versions of strcasecmp() and strncasecmp() depend on ASCII.
 * We implement them here because neither one is in the ANSI standard.
 */

static const char cmap[] =
"\000\001\002\003\004\005\006\007\010\011\012\013\014\015\016\017"
"\020\021\022\023\024\025\026\027\030\031\032\033\034\035\036\037"
"\040\041\042\043\044\045\046\047\050\051\052\053\054\055\056\057"
"\060\061\062\063\064\065\066\067\070\071\072\073\074\075\076\077"
"\100\141\142\143\144\145\146\147\150\151\152\153\154\155\156\157"
"\160\161\162\163\164\165\166\167\170\171\172\133\134\135\136\137"
"\140\141\142\143\144\145\146\147\150\151\152\153\154\155\156\157"
"\160\161\162\163\164\165\166\167\170\171\172\173\174\175\176\177"
"\200\201\202\203\204\205\206\207\210\211\212\213\214\215\216\217"
"\220\221\222\223\224\225\226\227\230\231\232\233\234\235\236\237"
"\240\241\242\243\244\245\246\247\250\251\252\253\254\255\256\257"
"\260\261\262\263\264\265\266\267\270\271\272\273\274\275\276\277"
"\300\301\302\303\304\305\306\307\310\311\312\313\314\315\316\317"
"\320\321\322\323\324\325\326\327\330\331\332\333\334\335\336\337"
"\340\341\342\343\344\345\346\347\350\351\352\353\354\355\356\357"
"\360\361\362\363\364\365\366\367\370\371\372\373\374\375\376\377";

int
mystrcasecmp(const char *ss, const char *tt)
{
    register const unsigned char *s = (const unsigned char *) ss;
    register const unsigned char *t = (const unsigned char *) tt;

    if (s == t) {
	return 0;
    }
    while (cmap[*s] == cmap[*t++]) {
	if (!*s++)
	    return 0;
    }
    return (cmap[*s] - cmap[*--t]);
}

int
mystrncasecmp(const char *ss, const char *tt, int n)
{
    const unsigned char *s = (const unsigned char *) ss;
    const unsigned char *t = (const unsigned char *) tt;

    if (!n || ss == tt)
	return 0;
    while (cmap[*s] == cmap[*t++]) {
	if (!*s++ || !--n)
	    return 0;
    }
    return (cmap[*s] - cmap[*--t]);
}

int
str_cmp(StrView a, StrView b)
{
    /* UTF-8 sorts by bytes the way its characters sort by code */
    int n = a.len < b.len ? a.len : b.len;
    int r = n ? memcmp(a.p, b.p, n) : 0;

    return r ? r : a.len - b.len;
}

/* The case-folded character at `p'; `*len' receives its length in bytes. */
static inline unsigned
folded_char(const unsigned char *p, int *len)
{
    if (*p < 0x80) {
	*len = 1;
	return cmap[*p];
    }
    return unicode_fold(utf8_decode((const char *) p, len));
}

/* The rest of `str_casecmp()': the strings are equal, ignoring case, up
 * to byte `i', where one of them has a character outside ASCII.
 */
static int __attribute__((noinline))
casecmp_folded(StrView a, StrView b, int i)
{
    const unsigned char *s = (const unsigned char *) a.p;
    const unsigned char *t = (const unsigned char *) b.p;
    int j;

    /* Compare from the start of that character.  The bytes before it are
     * the same or ASCII, so it starts at the same place in both strings.
     */
    while (i > 0 && !utf8_is_start(s[i]))
	i--;
    j = i;
    while (i < a.len && j < b.len) {
	int m, k;
	unsigned c = folded_char(s + i, &m);
	unsigned d = folded_char(t + j, &k);

	if (c != d)
	    return c < d ? -1 : 1;
	i += m;
	j += k;
    }
    /* at most one of them has anything left */
    return (a.len - i) - (b.len - j);
}

int
str_casecmp(StrView a, StrView b)
{
    const unsigned char *s = (const unsigned char *) a.p;
    const unsigned char *t = (const unsigned char *) b.p;
    const unsigned char *end = s + (a.len < b.len ? a.len : b.len);

    for (; s < end; s++, t++) {
	unsigned c = *s, d = *t;

	if (c != d) {
	    if ((c | d) >= 0x80)
		return casecmp_folded(a, b, s - (const unsigned char *) a.p);
	    if (cmap[c] != cmap[d])
		return cmap[c] - cmap[d];
	}
    }
    return a.len - b.len;
}

static int __attribute__((noinline))
casecmp_folded_strs(Str a, Str b, int i)
{
    return casecmp_folded(a, b, i);
}

/* The same for two strings.  This is what `==' and map keys use, and
 * loading a database with large maps spends much of its time here, so it
 * is written to stay small: nothing is kept across the loop but the two
 * pointers.
 */
int
str_casecmp(Str a, Str b)
{
    int n = a.bytes() < b.bytes() ? a.bytes() : b.bytes();

    for (int i = 0; i < n; i++) {
	unsigned char c = a.p[i], d = b.p[i];

	if (c != d) {
	    if ((c | d) & 0x80)
		return casecmp_folded_strs(a, b, i);
	    if (cmap[c] != cmap[d])
		return cmap[c] - cmap[d];
	}
    }
    return a.bytes() - b.bytes();
}

bool
str_eq(StrView a, StrView b)
{
    return a.len == b.len && (a.p == b.p || memcmp(a.p, b.p, a.len) == 0);
}

bool
str_caseeq(StrView a, StrView b)
{
    return str_casecmp(a, b) == 0;
}

int
str_prefix_bytes(StrView s, StrView prefix, int case_matters)
{
    if (case_matters)
	return (prefix.len <= s.len
		&& memcmp(s.p, prefix.p, prefix.len) == 0) ? prefix.len : -1;

    const unsigned char *t = (const unsigned char *) s.p;
    const unsigned char *u = (const unsigned char *) prefix.p;
    int i = 0, j = 0;

    while (j < prefix.len) {
	int m, n;

	if (i >= s.len)
	    return -1;
	if (folded_char(t + i, &m) != folded_char(u + j, &n))
	    return -1;
	i += m;
	j += n;
    }
    return i;
}

bool
str_has_prefix(StrView s, StrView prefix, int case_matters)
{
    return str_prefix_bytes(s, prefix, case_matters) >= 0;
}

int
verbcasecmp(StrView verb, StrView word)
{
    const unsigned char *v = (const unsigned char *) verb.p;
    const unsigned char *vend = v + verb.len;
    const unsigned char *wstart = (const unsigned char *) word.p;
    const unsigned char *wend = wstart + word.len;
    const unsigned char *w;
    enum {
	none, inner, end
    } star;

    if (verb.p == word.p && verb.len == word.len) {
	return 1;
    }
    while (v < vend) {
	w = wstart;
	star = none;
	while (1) {
	    int m, n;

	    while (v < vend && *v == '*') {
		v++;
		star = (v == vend || *v == ' ') ? end : inner;
	    }
	    if (v == vend || *v == ' ' || w == wend
		|| folded_char(w, &m) != folded_char(v, &n))
		break;
	    w += m;
	    v += n;
	}
	if (w == wend ? (star != none || v == vend || *v == ' ')
	    : (star == end))
	    return 1;
	while (v < vend && *v != ' ')
	    v++;
	while (v < vend && *v == ' ')
	    v++;
    }
    return 0;
}

unsigned
str_hash(StrView s)
{
    const unsigned char *p = (const unsigned char *) s.p;
    unsigned ans = 0;
    int i = 0, n;

    /* strings that differ only in case must hash alike */
    while (i < s.len) {
	ans = (ans << 3) + (ans >> 28) + folded_char(p + i, &n);
	i += n;
    }
    return ans;
}

/* Used by the cyclic garbage collector to free values that entered
 * the buffer of possible roots, but subsequently had their refcount
 * drop to zero.  Roughly corresponds to `Free' in Bacon and Rajan.
 */
void
aux_free(Var v)
{
    switch ((int) v.type) {
    case TYPE_LIST:
	myfree(v.v.list, M_LIST);
	break;
    case TYPE_MAP:
	myfree(v.v.tree, M_TREE);
	break;
    case TYPE_ANON:
	assert(db->object_has_flag2(v, FLAG_INVALID));
	db->free_anonymous_object(v.v.anon);
	break;
    }
}

#ifdef ENABLE_GC
/* Corresponds to `Decrement' and `Release' in Bacon and Rajan. */
void
complex_free_var(Var v)
{
    switch ((int) v.type) {
    case TYPE_STR:
    case TYPE_BYTES:
	if (!v.v.str.is_null())
	    free_str(v.v.str);
	break;
    case TYPE_FLOAT:
	if (delref(v.v.fnum) == 0)
	    myfree(v.v.fnum, M_FLOAT);
	break;
    case TYPE_LIST:
	if (delref(v.v.list) == 0) {
	    destroy_list(v);
	    gc_set_color(v.v.list, GC_BLACK);
	    if (!gc_is_buffered(v.v.list))
		myfree(v.v.list, M_LIST);
	}
	else
	    gc_possible_root(v);
	break;
    case TYPE_MAP:
	if (delref(v.v.tree) == 0) {
	    destroy_map(v);
	    gc_set_color(v.v.tree, GC_BLACK);
	    if (!gc_is_buffered(v.v.tree))
		myfree(v.v.tree, M_TREE);
	}
	else
	    gc_possible_root(v);
	break;
    case TYPE_ITER:
	if (delref(v.v.trav) == 0)
	    destroy_iter(v);
	break;
    case TYPE_ANON:
	/* The first time an anonymous object's reference count drops
	 * to zero, it isn't immediately destroyed/freed.  Instead, it
	 * is queued up to be "recycled" (to have its `recycle' verb
	 * called) -- this has the effect of (perhaps temporarily)
	 * creating a new reference to the object, as well as setting
	 * the recycled flag and (eventually) the invalid flag.
	 */
	if (v.v.anon) {
	    if (delref(v.v.anon) == 0) {
		if (db->object_has_flag2(v, FLAG_RECYCLED)) {
		    gc_set_color(v.v.anon, GC_BLACK);
		    if (!gc_is_buffered(v.v.anon))
			db->free_anonymous_object(v.v.anon);
		}
		else if (db->object_has_flag2(v, FLAG_INVALID)) {
		    incr_quota(db->object_owner2(v));
		    db->destroy_anonymous_object(v.v.anon);
		    gc_set_color(v.v.anon, GC_BLACK);
		    if (!gc_is_buffered(v.v.anon))
			db->free_anonymous_object(v.v.anon);
		}
		else {
		    queue_anonymous_object(v);
		}
	    }
	    else {
		gc_possible_root(v);
	    }
	}
	break;
    }
}
#else
void
complex_free_var(Var v)
{
    switch ((int) v.type) {
    case TYPE_STR:
    case TYPE_BYTES:
	if (!v.v.str.is_null())
	    free_str(v.v.str);
	break;
    case TYPE_FLOAT:
	if (delref(v.v.fnum) == 0)
	    myfree(v.v.fnum, M_FLOAT);
	break;
    case TYPE_LIST:
	if (delref(v.v.list) == 0)
	    destroy_list(v);
	break;
    case TYPE_MAP:
	if (delref(v.v.tree) == 0)
	    destroy_map(v);
	break;
    case TYPE_ITER:
	if (delref(v.v.trav) == 0)
	    destroy_iter(v);
	break;
    case TYPE_ANON:
	if (v.v.anon && delref(v.v.anon) == 0) {
	    if (db->object_has_flag2(v, FLAG_RECYCLED)) {
		db->free_anonymous_object(v.v.anon);
	    }
	    else if (db->object_has_flag2(v, FLAG_INVALID)) {
		incr_quota(db->object_owner2(v));
		db->destroy_anonymous_object(v.v.anon);
		db->free_anonymous_object(v.v.anon);
	    }
	    else {
		queue_anonymous_object(v);
	    }
	}
	break;
    }
}
#endif

#ifdef ENABLE_GC
/* Corresponds to `Increment' in Bacon and Rajan. */
Var
complex_var_ref(Var v)
{
    switch ((int) v.type) {
    case TYPE_STR:
    case TYPE_BYTES:
	addref(v.v.str.p);
	break;
    case TYPE_FLOAT:
	addref(v.v.fnum);
	break;
    case TYPE_LIST:
	addref(v.v.list);
	break;
    case TYPE_MAP:
	addref(v.v.tree);
	break;
    case TYPE_ITER:
	addref(v.v.trav);
	break;
    case TYPE_ANON:
	if (v.v.anon) {
	    addref(v.v.anon);
	    if (gc_get_color(v.v.anon) != GC_BLACK)
		gc_set_color(v.v.anon, GC_BLACK);
	}
	break;
    }
    return v;
}
#else
Var
complex_var_ref(Var v)
{
    switch ((int) v.type) {
    case TYPE_STR:
    case TYPE_BYTES:
	addref(v.v.str.p);
	break;
    case TYPE_FLOAT:
	addref(v.v.fnum);
	break;
    case TYPE_LIST:
	addref(v.v.list);
	break;
    case TYPE_MAP:
	addref(v.v.tree);
	break;
    case TYPE_ITER:
	addref(v.v.trav);
	break;
    case TYPE_ANON:
	if (v.v.anon)
	    addref(v.v.anon);
	break;
    }
    return v;
}
#endif

Var
complex_var_dup(Var v)
{
    switch ((int) v.type) {
    case TYPE_STR:
    case TYPE_BYTES:
	v.v.str = str_ref(v.v.str);
	break;
    case TYPE_FLOAT:
	v = new_float(*v.v.fnum);
	break;
    case TYPE_LIST:
	v = list_dup(v);
	break;
    case TYPE_MAP:
	v = map_dup(v);
	break;
    case TYPE_ITER:
	v = iter_dup(v);
	break;
    case TYPE_ANON:
	panic("cannot var_dup() anonymous objects\n");
	break;
    }
    return v;
}

/* could be inlined and use complex_etc like the others, but this should
 * usually be called in a context where we already konw the type.
 */
int
var_refcount(Var v)
{
    switch ((int) v.type) {
    case TYPE_STR:
    case TYPE_BYTES:
	return refcount(v.v.str.p);
	break;
    case TYPE_LIST:
	return refcount(v.v.list);
	break;
    case TYPE_MAP:
	return refcount(v.v.tree);
	break;
    case TYPE_ITER:
	return refcount(v.v.trav);
	break;
    case TYPE_FLOAT:
	return refcount(v.v.fnum);
	break;
    case TYPE_ANON:
	if (v.v.anon)
	    return refcount(v.v.anon);
	break;
    }
    return 1;
}

int
is_true(Var v)
{
    return ((v.type == TYPE_INT && v.v.num != 0)
	    || (v.type == TYPE_FLOAT && *v.v.fnum != 0.0)
	    || ((v.type == TYPE_STR || v.type == TYPE_BYTES)
		&& !v.v.str.is_null() && v.v.str.bytes() != 0)
	    || (v.type == TYPE_LIST && v.v.list[0].v.num != 0)
	    || (v.type == TYPE_MAP && !mapempty(v)));
}

/* What is the sound of the comparison:
 *   [1 -> 2] < [2 -> 1]
 * I don't know either; therefore, I do not compare maps
 * (nor other collection types, for the time being).
 */
int
compare(Var lhs, Var rhs, int case_matters)
{
    if (lhs.type == rhs.type) {
	switch (lhs.type) {
	case TYPE_INT:
	    return lhs.v.num - rhs.v.num;
	case TYPE_OBJ:
	    return lhs.v.obj - rhs.v.obj;
	case TYPE_ERR:
	    return lhs.v.err - rhs.v.err;
	case TYPE_COLOR:
	    /* (an order for map keys; `<' does not compare colours) */
	    return (int) lhs.v.color - (int) rhs.v.color;
	case TYPE_STR:
	    if (lhs.v.str.same(rhs.v.str))
		return 0;
	    else if (case_matters)
		return str_cmp(lhs.v.str, rhs.v.str);
	    else
		return str_casecmp(lhs.v.str, rhs.v.str);
	case TYPE_BYTES:
	    {
		/* bytes compare exactly, as unsigned values */
		int ll = lhs.v.str.bytes(), rl = rhs.v.str.bytes();
		int c = memcmp(lhs.v.str.data(), rhs.v.str.data(),
			       ll < rl ? ll : rl);

		return c ? c : ll - rl;
	    }
	case TYPE_FLOAT:
	    if (lhs.v.fnum == rhs.v.fnum)
		return 0;
	    else
		return *(lhs.v.fnum) - *(rhs.v.fnum);
	default:
	    panic("COMPARE: Invalid value type");
	}
    }
    return lhs.type - rhs.type;
}

int
equality(Var lhs, Var rhs, int case_matters)
{
    if (lhs.type == rhs.type) {
	switch (lhs.type) {
	case TYPE_CLEAR:
	    return 1;
	case TYPE_NONE:
	    return 1;
	case TYPE_INT:
	    return lhs.v.num == rhs.v.num;
	case TYPE_OBJ:
	    return lhs.v.obj == rhs.v.obj;
	case TYPE_ERR:
	    return lhs.v.err == rhs.v.err;
	case TYPE_COLOR:
	    return lhs.v.color == rhs.v.color;
	case TYPE_STR:
	    if (lhs.v.str.same(rhs.v.str))
		return 1;
	    else if (case_matters)
		return str_eq(lhs.v.str, rhs.v.str);
	    else
		return str_caseeq(lhs.v.str, rhs.v.str);
	case TYPE_BYTES:
	    return lhs.v.str.bytes() == rhs.v.str.bytes()
		&& !memcmp(lhs.v.str.data(), rhs.v.str.data(),
			   lhs.v.str.bytes());
	case TYPE_FLOAT:
	    if (lhs.v.fnum == rhs.v.fnum)
		return 1;
	    else
		return *(lhs.v.fnum) == *(rhs.v.fnum);
	case TYPE_LIST:
	    return listequal(lhs, rhs, case_matters);
	case TYPE_MAP:
	    return mapequal(lhs, rhs, case_matters);
	case TYPE_ANON:
	    return lhs.v.anon == rhs.v.anon;
	default:
	    panic("EQUALITY: Unknown value type");
	}
    }
    return 0;
}

void
stream_add_strsub(Stream *str, StrView source, StrView what, StrView with, int case_counts)
{
    const char *s = source.p, *end = source.p + source.len;

    while (s < end) {
	int n = str_prefix_bytes(StrView(s, end - s), what, case_counts);

	if (n >= 0 && what.len > 0) {
	    stream_add_str(str, with);
	    s += n;
	} else {
	    /* copy one whole character */
	    n = utf8_char_bytes(*s);
	    if (n > end - s)
		n = end - s;
	    stream_add_bytes(str, s, n);
	    s += n;
	}
    }
}

/* The result is in a stream that the next call reuses; take it with
 * `str_from_stream()'.
 *
 * Each character of `from' is replaced by the character at the same
 * position in `to', or removed if `to' is shorter.  Without
 * `case_counts', an ASCII letter in `from' stands for both of its cases,
 * and an ASCII letter in `to' takes the case of the letter it replaces.
 * Any other character in `from' stands for all characters that differ
 * from it only in case, and they are all replaced by the same character.
 */
Stream *
strtr(StrView source, StrView from, StrView to, int case_counts)
{
    /* What each ASCII character becomes, or -1 if it is deleted. */
    int ascii[128];
    /* The same for other characters; when case does not count, keyed by
     * the case-folded character.
     */
    std::unordered_map<unsigned, int> other;
    static Stream *str = 0;
    int i, j, m, n;

    if (!str)
	str = new_stream(100);

    for (i = 0; i < 128; i++)
	ascii[i] = i;

    for (i = j = 0; i < from.len; i += m) {
	unsigned c = utf8_decode(from.p + i, &m);
	int t = -1;

	if (j < to.len) {
	    t = utf8_decode(to.p + j, &n);
	    j += n;
	}
	if (case_counts) {
	    if (c < 128)
		ascii[c] = t;
	    else
		other[c] = t;
	} else if (c < 128 && isalpha(c)) {
	    int lower = (t >= 0 && t < 128) ? tolower(t) : t;

	    ascii[toupper(c)] = (t >= 0 && t < 128) ? toupper(t) : t;
	    ascii[tolower(c)] = lower;
	    /* for the few other characters that fold to this letter */
	    other[tolower(c)] = lower;
	} else {
	    unsigned f = unicode_fold(c);

	    if (c < 128)
		ascii[c] = t;
	    else if (f < 128)
		ascii[f] = ascii[toupper(f)] = t;
	    other[f] = t;
	}
    }

    for (i = 0; i < source.len; i += m) {
	unsigned c = (unsigned char) source.p[i];
	int t;

	if (c < 128) {
	    m = 1;
	    t = ascii[c];
	} else {
	    c = utf8_decode(source.p + i, &m);
	    t = c;
	    if (!other.empty()) {
		auto it = other.find(case_counts ? c : unicode_fold(c));

		if (it != other.end())
		    t = it->second;
	    }
	}
	if (t >= 0) {
	    char buf[4];

	    stream_add_bytes(str, buf, utf8_encode(t, buf));
	}
    }

    return str;
}

/* The byte offset of the first place in `source' where `what' occurs, or
 * -1.
 */
static int
find_first(StrView source, StrView what, int case_counts)
{
    int i = 0;

    while (i <= source.len) {
	if (str_prefix_bytes(StrView(source.p + i, source.len - i), what,
			     case_counts) >= 0)
	    return i;
	if (i == source.len)
	    break;
	i += utf8_char_bytes(source.p[i]);
    }
    return -1;
}

static int
find_last(StrView source, StrView what, int case_counts)
{
    int i = source.len;

    while (1) {
	if (str_prefix_bytes(StrView(source.p + i, source.len - i), what,
			     case_counts) >= 0)
	    return i;
	if (i == 0)
	    return -1;
	do
	    i--;
	while (i > 0 && !utf8_is_start(source.p[i]));
    }
}

int
strindex(StrView source, StrView what, int case_counts)
{
    int i = find_first(source, what, case_counts);

    return i < 0 ? 0 : utf8_count(source.p, i) + 1;
}

int
strrindex(StrView source, StrView what, int case_counts)
{
    int i = find_last(source, what, case_counts);

    return i < 0 ? 0 : utf8_count(source.p, i) + 1;
}

Var
get_system_property(const char *name)
{
    Var value;
    std::optional<PropRef> h;

    if (!db->valid(SYSTEM_OBJECT)) {
	value.type = TYPE_ERR;
	value.v.err = E_INVIND;
	return value;
    }
    h = db->find_property(Var::new_obj(SYSTEM_OBJECT), name, &value);
    if (!h.has_value()) {
	value.type = TYPE_ERR;
	value.v.err = E_PROPNF;
    }
    return value;
}

Objid
get_system_object(const char *name)
{
    Var value;

    value = get_system_property(name);
    if (value.type != TYPE_OBJ) {
	free_var(value);
	return NOTHING;
    } else
	return value.v.obj;
}

int
value_bytes(Var v)
{
    int size = sizeof(Var);

    switch (v.type) {
    case TYPE_STR:
    case TYPE_BYTES:
	size += v.v.str.bytes() + 1;
	break;
    case TYPE_FLOAT:
	size += sizeof(double);
	break;
    case TYPE_LIST:
	size += list_sizeof(v.v.list);
	break;
    case TYPE_MAP:
	size += map_sizeof(v.v.tree);
	break;
    default:
	break;
    }

    return size;
}

void
stream_add_raw_bytes_to_clean(Stream *s, const char *buffer, int buflen)
{
    int i;
    TextDecoder d;

    /* The bytes are UTF-8 text.  Control characters and bytes that
     * are not valid UTF-8 are dropped. */
    text_decoder_reset(&d);
    for (i = 0; i < buflen; i++) {
	unsigned char c = buffer[i];

	if (c >= 0x80) {
	    char out[4];
	    int n = text_decode_high_byte(ENC_UTF8, &d, c, out);

	    if (n)
		stream_add_bytes(s, out, n);
	    continue;
	}
	text_decoder_reset(&d);
	if (isgraph(c) || c == ' ')
	    stream_add_char(s, c);
	/* else
	    drop it */
    }
}

const char *
raw_bytes_to_clean(const char *buffer, int buflen)
{
    static Stream *s = 0;

    if (!s)
	s = new_stream(100);

    stream_add_raw_bytes_to_clean(s, buffer, buflen);

    return reset_stream(s);
}

const char *
clean_to_raw_bytes(StrView buffer, int *buflen)
{
    *buflen = buffer.len;
    return buffer.p;
}

void
stream_add_raw_bytes_to_binary(Stream *s, const char *buffer, int buflen)
{
    int i;

    for (i = 0; i < buflen; i++) {
	unsigned char c = buffer[i];

	if (c != '~' && (isgraph(c) || c == ' '))
	    stream_add_char(s, c);
	else
	    stream_printf(s, "~%02x", (int) c);
    }
}

const char *
raw_bytes_to_binary(const char *buffer, int buflen)
{
    static Stream *s = 0;

    if (!s)
	s = new_stream(100);

    stream_add_raw_bytes_to_binary(s, buffer, buflen);

    return reset_stream(s);
}

const char *
binary_to_raw_bytes(StrView binary, int *buflen)
{
    static Stream *s = 0;
    const char *ptr = binary.p, *end = binary.p + binary.len;

    if (!s)
	s = new_stream(100);
    else
	reset_stream(s);

    while (ptr < end) {
	unsigned char c = *ptr++;

	if (c != '~')
	    stream_add_char(s, c);
	else {
	    int i;
	    char cc = 0;

	    for (i = 1; i <= 2; i++) {
		c = ptr < end ? toupper((unsigned char) *ptr++) : 0;
		if (('0' <= c && c <= '9') || ('A' <= c && c <= 'F'))
		    cc = cc * 16 + (c <= '9' ? c - '0' : c - 'A' + 10);
		else
		    return 0;
	    }

	    stream_add_char(s, cc);
	}
    }

    *buflen = stream_length(s);
    return reset_stream(s);
}

/* The bytes meant by an argument that is either a binary string
 * ("~XX") or a bytes value.  0 for an invalid binary string. */
const char *
binary_to_raw_bytes(Var v, int *buflen)
{
    if (v.type == TYPE_BYTES) {
	*buflen = v.v.str.bytes();
	return v.v.str.data();
    }
    return binary_to_raw_bytes(StrView(v.v.str), buflen);
}

Var
anonymizing_var_ref(Var v, Objid progr)
{
    Var r;

    if (TYPE_ANON != v.type)
	return var_ref(v);

    if (db->valid(progr)
        && (db->is_wizard(progr) || db->object_owner2(v) == progr))
	return var_ref(v);

    r.type = TYPE_ANON;
    r.v.anon = NULL;

    return r;
}
