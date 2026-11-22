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

/*****************************************************************************
 * JSONL dump format for the flat-file database.
 *
 * One JSON record per line, in this order:
 *
 *   {"t":"header","format":"stunt-jsonl","version":1,"db_version":N,
 *    "users":[...]}
 *   {"t":"runtime","pending_finalization":"...","task_queue":"...",
 *    "connections":"..."}
 *   {"t":"object",...} or {"t":"recycled","id":N}   (one per object number)
 *   {"t":"anon",...}                                  (anonymous objects)
 *   {"t":"end"}
 *
 * The runtime record holds state owned by other server modules (see
 * RuntimeState in database.h) as opaque strings in the text dump format.
 * It comes before the objects because task frames may refer to anonymous
 * objects, exactly as in the text format.
 *
 * Object records:
 *
 *   {"t":"object","id":N,"name":S,"flags":N,"owner":N,
 *    "location":V,"contents":V,"parents":V,"children":V,
 *    "verbs":[{"names":S,"owner":N,"flags":N,"dobj":N,"prep":N,"iobj":N,
 *              "code":[S,...] | null}, ...],
 *    "propdefs":[S,...],
 *    "propvals":[{"definer":V,"name":S,"value":V,"owner":N,"perms":N},...]}
 *
 * Property values are identified by (definer, name) rather than by their
 * position in the object's value array, so they map directly onto a
 * relational schema; the loader recomputes positions once the whole
 * hierarchy is known.  Verb code is the decompiled source, one string per
 * line.
 *
 * Values (V): integers are JSON integers, strings are JSON strings (or
 * {"bytes":"<base64>"} if not valid UTF-8), lists are JSON arrays, and
 * everything else is tagged: {"obj":N}, {"err":"E_PERM"}, {"float":1.5},
 * {"b64":"<base64>"} (a value of the bytes type; "bytes" above is a
 * string from a database that predates Unicode strings),
 * {"color":"FFFF00"} or {"color":"yellow"},
 * {"map":[[k,v],...]}, {"anon":N}, {"clear":true}, {"none":true},
 * {"catch":N}, {"finally":N}.  Anonymous object ids are local to the dump
 * and are assigned in the same order as by the text format.
 *****************************************************************************/

#include <float.h>
#include <map>
#include <string>
#include <vector>

#include "color.h"
#include "my-ctype.h"
#include "my-stdio.h"
#include "my-stdlib.h"
#include "my-string.h"

#include "config.h"
#include "dbio.h"
#include "flatfile_db.h"
#include "list.h"
#include "log.h"
#include "map.h"
#include "numbers.h"
#include "storage.h"
#include "streams.h"
#include "str_intern.h"
#include "unparse.h"
#include "utf8.h"
#include "utils.h"
#include "version.h"


static const char *json_format_name = "stunt-jsonl";
static const int json_format_version = 1;


/*********** Generation ***********/

/* A minimal JSON writer producing standard JSON.  (The vendored yajl is
 * modified for MOO's generate_json(): it translates `~XX' sequences into
 * JSON escapes and does not escape raw control characters, which would not
 * round-trip strings exactly.)  Inside an object, strings alternate
 * between keys and values, as with yajl's generator.
 */
class JsonWriter
{
public:
    void begin_object() { pre(); _out += '{'; _st.push_back(Frame(true)); }
    void end_object() { _st.pop_back(); _out += '}'; }
    void begin_array() { pre(); _out += '['; _st.push_back(Frame(false)); }
    void end_array() { _st.pop_back(); _out += ']'; }

    void integer(long n) {
	char buf[32];

	pre();
	snprintf(buf, sizeof(buf), "%ld", n);
	_out += buf;
    }
    void raw_number(const char *s) { pre(); _out += s; }
    void boolean(bool b) { pre(); _out += b ? "true" : "false"; }
    void null() { pre(); _out += "null"; }

    void string(const char *s, size_t len) {
	static const char hex[] = "0123456789abcdef";

	pre();
	_out += '"';
	for (size_t i = 0; i < len; i++) {
	    unsigned char c = s[i];

	    switch (c) {
	    case '"':  _out += "\\\""; break;
	    case '\\': _out += "\\\\"; break;
	    case '\n': _out += "\\n"; break;
	    case '\r': _out += "\\r"; break;
	    case '\t': _out += "\\t"; break;
	    case '\b': _out += "\\b"; break;
	    case '\f': _out += "\\f"; break;
	    default:
		if (c < 0x20) {
		    _out += "\\u00";
		    _out += hex[c >> 4];
		    _out += hex[c & 15];
		} else
		    _out += (char) c;
	    }
	}
	_out += '"';
    }

    const std::string& text() const { return _out; }

private:
    struct Frame {
	explicit Frame(bool o) : object(o), count(0) {}
	bool object;
	int count;
    };

    void pre() {
	if (_st.empty())
	    return;
	Frame& f = _st.back();
	if (f.object && f.count % 2 == 1)
	    _out += ':';
	else if (f.count > 0)
	    _out += ',';
	f.count++;
    }

    std::string _out;
    std::vector<Frame> _st;
};

/* One JSONL record. */
class JsonLine
{
public:
    explicit JsonLine(FILE *f) : _f(f) {}

    JsonWriter& gen() { return _w; }

    void finish() {
	fwrite(_w.text().data(), 1, _w.text().size(), _f);
	fputc('\n', _f);
	if (ferror(_f))
	    throw dbio_failed();
    }

private:
    JsonWriter _w;
    FILE *_f;
};

static void
gen_key(JsonWriter& g, const char *key)
{
    g.string(key, strlen(key));
}

static void
gen_int(JsonWriter& g, long n)
{
    g.integer(n);
}

/* Returns true iff S[0..LEN) is well-formed UTF-8 (no overlong forms,
 * surrogates or code points above U+10FFFF).
 */
static int
valid_utf8(const unsigned char *s, size_t len)
{
    size_t i = 0;

    while (i < len) {
	unsigned char c = s[i];
	size_t n;
	unsigned long cp, min;

	if (c < 0x80) {
	    i++;
	    continue;
	} else if ((c & 0xE0) == 0xC0) {
	    n = 1, cp = c & 0x1F, min = 0x80;
	} else if ((c & 0xF0) == 0xE0) {
	    n = 2, cp = c & 0x0F, min = 0x800;
	} else if ((c & 0xF8) == 0xF0) {
	    n = 3, cp = c & 0x07, min = 0x10000;
	} else
	    return 0;
	if (len - i <= n)
	    return 0;
	for (size_t k = 1; k <= n; k++) {
	    if ((s[i + k] & 0xC0) != 0x80)
		return 0;
	    cp = (cp << 6) | (s[i + k] & 0x3F);
	}
	if (cp < min || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF))
	    return 0;
	i += n + 1;
    }

    return 1;
}

static const char b64_alphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

std::string
b64_encode(const unsigned char *s, size_t len)
{
    std::string out;
    size_t i;

    for (i = 0; i + 2 < len; i += 3) {
	unsigned long v = (s[i] << 16) | (s[i + 1] << 8) | s[i + 2];
	out += b64_alphabet[(v >> 18) & 63];
	out += b64_alphabet[(v >> 12) & 63];
	out += b64_alphabet[(v >> 6) & 63];
	out += b64_alphabet[v & 63];
    }
    if (i < len) {
	unsigned long v = s[i] << 16;
	if (i + 1 < len)
	    v |= s[i + 1] << 8;
	out += b64_alphabet[(v >> 18) & 63];
	out += b64_alphabet[(v >> 12) & 63];
	out += (i + 1 < len) ? b64_alphabet[(v >> 6) & 63] : '=';
	out += '=';
    }

    return out;
}

/* Returns false if IN is not valid (padded) base64. */
bool
b64_decode(const std::string& in, std::string& out)
{
    unsigned long v = 0;
    int bits = 0;
    size_t i, pad = 0;

    if (in.size() % 4 != 0)
	return false;
    out.clear();
    for (i = 0; i < in.size(); i++) {
	char c = in[i];
	const char *p;

	if (c == '=') {
	    if (i + 2 < in.size() || ++pad > 2)
		return false;
	    continue;
	}
	if (pad || !(p = strchr(b64_alphabet, c)) || !c)
	    return false;
	v = (v << 6) | (p - b64_alphabet);
	bits += 6;
	if (bits >= 8) {
	    bits -= 8;
	    out += (char) ((v >> bits) & 0xFF);
	}
    }

    return true;
}

/* Writes a MOO string: a JSON string if it is valid UTF-8, otherwise
 * {"bytes":"<base64>"}.
 */
static void
gen_moo_string(JsonWriter& g, StrView str)
{
    const char *s = str.p ? str.p : "";
    size_t len = str.len;

    if (valid_utf8((const unsigned char *) s, len))
	g.string(s, len);
    else {
	std::string b64 = b64_encode((const unsigned char *) s, len);

	g.begin_object();
	gen_key(g, "bytes");
	g.string(b64.data(), b64.size());
	g.end_object();
    }
}

static void
gen_tagged_int(JsonWriter& g, const char *tag, long n)
{
    g.begin_object();
    gen_key(g, tag);
    gen_int(g, n);
    g.end_object();
}

static void
gen_tagged_true(JsonWriter& g, const char *tag)
{
    g.begin_object();
    gen_key(g, tag);
    g.boolean(true);
    g.end_object();
}

struct map_gen_data {
    const FlatFileDatabase::AnonResolver *anon;
    JsonWriter *g;
};

/* Writes value V.  Anonymous objects are written as the ids ANON returns.
 * This does not depend on the database's state (other than through ANON)
 * and allocates nothing through mymalloc(), so it may run on another
 * thread while V is kept alive (and therefore unchanged) by a reference.
 */
static void
gen_value(JsonWriter& g, Var v, const FlatFileDatabase::AnonResolver& anon)
{
    switch ((int) v.type) {
    case TYPE_ITER:
	{
	    /* As in DbWriter::write_var(): don't write out the iterator. */
	    var_pair pair;
	    gen_value(g, iterget(v, &pair) ? pair.a : clear, anon);
	}
	break;
    case TYPE_INT:
	gen_int(g, v.v.num);
	break;
    case TYPE_STR:
	gen_moo_string(g, v.v.str);
	break;
    case TYPE_COLOR:
	{
	    Stream *s = new_stream(16);

	    color_add_name(s, v.v.color);
	    g.begin_object();
	    gen_key(g, "color");
	    g.string(stream_contents(s), stream_length(s));
	    g.end_object();
	    free_stream(s);
	}
	break;
    case TYPE_BYTES:
	{
	    std::string b64 = b64_encode((const unsigned char *) v.v.str.data(),
					 v.v.str.bytes());

	    g.begin_object();
	    gen_key(g, "b64");
	    g.string(b64.data(), b64.size());
	    g.end_object();
	}
	break;
    case TYPE_OBJ:
	gen_tagged_int(g, "obj", v.v.obj);
	break;
    case TYPE_ERR:
	g.begin_object();
	gen_key(g, "err");
	gen_key(g, error_name(v.v.err));
	g.end_object();
	break;
    case TYPE_FLOAT:
	{
	    char buffer[64];

	    snprintf(buffer, sizeof(buffer), "%.*g", DBL_DIG + 4, *v.v.fnum);
	    g.begin_object();
	    gen_key(g, "float");
	    g.raw_number(buffer);
	    g.end_object();
	}
	break;
    case TYPE_LIST:
	g.begin_array();
	for (int i = 1; i <= v.v.list[0].v.num; i++)
	    gen_value(g, v.v.list[i], anon);
	g.end_array();
	break;
    case TYPE_MAP:
	{
	    map_gen_data d = { &anon, &g };

	    g.begin_object();
	    gen_key(g, "map");
	    g.begin_array();
	    mapforeach(v, [](Var key, Var value, void *data, int first) -> int {
		    map_gen_data *d = (map_gen_data *) data;

		    d->g->begin_array();
		    gen_value(*d->g, key, *d->anon);
		    gen_value(*d->g, value, *d->anon);
		    d->g->end_array();
		    return 0;
		}, &d);
	    g.end_array();
	    g.end_object();
	}
	break;
    case TYPE_ANON:
	gen_tagged_int(g, "anon", anon(v));
	break;
    case TYPE_CLEAR:
	gen_tagged_true(g, "clear");
	break;
    case TYPE_NONE:
	gen_tagged_true(g, "none");
	break;
    case TYPE_CATCH:
	gen_tagged_int(g, "catch", v.v.num);
	break;
    case TYPE_FINALLY:
	gen_tagged_int(g, "finally", v.v.num);
	break;
    default:
	errlog("JSON_GEN_VALUE: Unknown type (%d)\n", (int) v.type);
	g.null();
	break;
    }
}

void
FlatFileDatabase::json_gen_value(JsonWriter& g, Var v)
{
    gen_value(g, v, [this](Var a) { return anon_ref_id(a); });
}

/* The order of an object's property value slots: its own propdefs, then
 * those of each valid ancestor, in the order find_property() searches.
 */
void
FlatFileDatabase::priv_property_layout(Object *o,
				       std::vector<std::pair<Object *, int> >& out)
{
    Var ancestor, ancestors = this->ancestors(object_var(o), false);
    int i, ai, ac;

    out.clear();
    for (i = 0; i < o->propdefs.cur_length; i++)
	out.push_back(std::make_pair(o, i));
    FOR_EACH(ancestor, ancestors, ai, ac) {
	if (!is_valid(ancestor))
	    continue;
	Object *t = priv_dereference(ancestor);
	for (i = 0; i < t->propdefs.cur_length; i++)
	    out.push_back(std::make_pair(t, i));
    }
    free_var(ancestors);
}

/* Writes one object record.  Values are written in the same order as by
 * ng_write_object() (location, contents, parents, children, property
 * values), so anonymous objects get the same dump ids in both formats.
 */
void
FlatFileDatabase::json_write_object(FILE *f, Objid oid, int anonymous)
{
    JsonLine line(f);
    JsonWriter& g = line.gen();
    Object *o;
    int i;

    g.begin_object();
    gen_key(g, "t");
    if (!valid(oid)) {
	gen_key(g, "recycled");
	gen_key(g, "id");
	gen_int(g, oid);
	g.end_object();
	line.finish();
	return;
    }
    o = priv_find_object(oid);

    gen_key(g, anonymous ? "anon" : "object");
    gen_key(g, "id");
    gen_int(g, oid);
    gen_key(g, "name");
    gen_moo_string(g, o->name);
    gen_key(g, "flags");
    gen_int(g, o->flags);
    gen_key(g, "owner");
    gen_int(g, o->owner);
    gen_key(g, "location");
    json_gen_value(g, o->location);
    gen_key(g, "contents");
    json_gen_value(g, o->contents);
    gen_key(g, "parents");
    json_gen_value(g, o->parents);
    gen_key(g, "children");
    json_gen_value(g, o->children);

    gen_key(g, "verbs");
    g.begin_array();
    for (i = 0; i < o->nverbdefs; i++) {
	Verbdef *v = &o->verbdefs[i];
	unsigned short perms = (unsigned short) v->perms;

	g.begin_object();
	gen_key(g, "names");
	gen_moo_string(g, v->name);
	gen_key(g, "owner");
	gen_int(g, v->owner);
	gen_key(g, "flags");
	gen_int(g, perms & PERMMASK);
	gen_key(g, "dobj");
	gen_int(g, (perms >> DOBJSHIFT) & OBJMASK);
	gen_key(g, "prep");
	gen_int(g, v->prep);
	gen_key(g, "iobj");
	gen_int(g, (perms >> IOBJSHIFT) & OBJMASK);
	if (perms & ~0xFF) {
	    /* Bits outside the known fields; preserved for fidelity. */
	    gen_key(g, "extra_perms");
	    gen_int(g, perms & ~0xFF);
	}
	if (v->program) {
	    bool written;
	    std::string source = verb_source(o, i, &written);
	    size_t start = 0, nl;

	    /* "source" is the text as it was written, "code" the listing
	     * made from the program. */
	    gen_key(g, written ? "source" : "code");
	    g.begin_array();
	    for (; (nl = source.find('\n', start)) != std::string::npos;
		 start = nl + 1)
		gen_moo_string(g, StrView(source.substr(start, nl - start)));
	    g.end_array();
	} else {
	    gen_key(g, "code");
	    g.null();
	}
	g.end_object();
    }
    g.end_array();

    gen_key(g, "propdefs");
    g.begin_array();
    for (i = 0; i < o->propdefs.cur_length; i++)
	gen_moo_string(g, o->propdefs.l[i].name);
    g.end_array();

    std::vector<std::pair<Object *, int> > layout;
    bool unloaded = !values_loaded(o);

    need_propvals(o);
    priv_property_layout(o, layout);
    if (layout.size() != o->nval) {
	errlog("JSON_WRITE_OBJECT: #%d has %u property values but %u "
	       "property slots\n", oid, o->nval, (unsigned) layout.size());
	throw dbio_failed();
    }

    gen_key(g, "propvals");
    g.begin_array();
    for (i = 0; i < (int) o->nval; i++) {
	Object *definer = layout[i].first;
	Pval *p = &o->propval[i];

	g.begin_object();
	gen_key(g, "definer");
	/* Anonymous objects cannot be parents, so only an anonymous
	 * object itself can be the anonymous definer of its properties.
	 * (During a dump it carries its dump id, so object_var() would
	 * wrongly call it a permanent object.)
	 */
	if (anonymous && definer == o)
	    gen_tagged_int(g, "anon", oid);
	else
	    gen_tagged_int(g, "obj", definer->id);
	gen_key(g, "name");
	gen_moo_string(g, definer->propdefs.l[layout[i].second].name);
	gen_key(g, "value");
	json_gen_value(g, p->var);
	gen_key(g, "owner");
	gen_int(g, p->owner);
	gen_key(g, "perms");
	gen_int(g, p->perms);
	g.end_object();
    }
    g.end_array();
    if (unloaded)
	unfault_propvals(o);

    g.end_object();
    line.finish();
}

/* Runs a RuntimeState writer into memory, returning the text it wrote. */
static std::string
capture_runtime(const std::function<void(DbWriter&)>& write)
{
    char *buf = 0;
    size_t size = 0;
    FILE *mem = open_memstream(&buf, &size);
    std::string result;

    if (!mem)
	throw dbio_failed();
    try {
	DbWriter w(mem);
	write(w);
    } catch (...) {
	fclose(mem);
	free(buf);
	throw;
    }
    fclose(mem);
    result.assign(buf, size);
    free(buf);

    return result;
}

int
FlatFileDatabase::write_json_file(FILE *f, const char *reason)
{
    Objid oid;
    Objid last_oid = last_used_objid(), max_oid = -1;
    Objid last_permanent = last_oid;

    try {
	{
	    JsonLine line(f);
	    JsonWriter& g = line.gen();

	    g.begin_object();
	    gen_key(g, "t");
	    gen_key(g, "header");
	    gen_key(g, "format");
	    gen_key(g, json_format_name);
	    gen_key(g, "version");
	    gen_int(g, json_format_version);
	    gen_key(g, "db_version");
	    gen_int(g, current_db_version);
	    gen_key(g, "users");
	    g.begin_array();
	    for (int i = 1; i <= all_users_list.v.list[0].v.num; i++)
		gen_int(g, all_users_list.v.list[i].v.obj);
	    g.end_array();
	    g.end_object();
	    line.finish();
	}

	oklog("%s: Writing values pending finalization, tasks and "
	      "connections ...\n", reason);
	{
	    std::string pending = capture_runtime(runtime.write_pending_finalization);
	    std::string tasks = capture_runtime(runtime.write_task_queue);
	    std::string conns = capture_runtime(runtime.write_connections);
	    JsonLine line(f);
	    JsonWriter& g = line.gen();

	    g.begin_object();
	    gen_key(g, "t");
	    gen_key(g, "runtime");
	    gen_key(g, "pending_finalization");
	    gen_moo_string(g, StrView(pending));
	    gen_key(g, "task_queue");
	    gen_moo_string(g, StrView(tasks));
	    gen_key(g, "connections");
	    gen_moo_string(g, StrView(conns));
	    g.end_object();
	    line.finish();
	}

	while (last_oid > max_oid) {
	    oklog("%s: Writing %d objects ...\n", reason, last_oid - max_oid);
	    for (oid = max_oid + 1; oid <= last_oid; oid++) {
		json_write_object(f, oid, oid > last_permanent);
		if ((oid + 1) % 10000 == 0 || oid == last_oid)
		    oklog("%s: Done writing %d objects ...\n", reason, oid + 1);
	    }
	    max_oid = last_oid;
	    last_oid = last_used_objid();
	}

	{
	    JsonLine line(f);
	    JsonWriter& g = line.gen();

	    g.begin_object();
	    gen_key(g, "t");
	    gen_key(g, "end");
	    g.end_object();
	    line.finish();
	}
    }
    catch (dbio_failed& exception) {
	return 0;
    }

    return 1;
}


/*********** Parsing ***********/

/* A parsed JSON value.  Numbers keep their source text so that floats are
 * converted exactly as the text loader converts them.
 */
struct JNode {
    enum Kind { NUL, BOOL, NUM, STR, ARR, OBJ } kind = NUL;
    bool b = false;
    std::string text;		/* NUM: number text; STR: string bytes */
    std::vector<JNode> items;	/* ARR */
    std::vector<std::pair<std::string, JNode> > fields;	/* OBJ */

    const JNode *get(const char *key) const {
	for (size_t i = 0; i < fields.size(); i++)
	    if (fields[i].first == key)
		return &fields[i].second;
	return 0;
    }
};

/* Thrown for malformed input; the message describes the problem. */
class json_load_error
{
public:
    explicit json_load_error(const std::string& m) : message(m) {}
    std::string message;
};

/* A recursive-descent parser for one line of standard JSON.  String
 * escapes are decoded to UTF-8 (\uXXXX including surrogate pairs); other
 * bytes are taken as they are.  Numbers keep their source text.
 */
class JsonParser
{
public:
    JsonParser(const char *s, size_t len) : _p(s), _end(s + len) {}

    void parse(JNode& out) {
	value(out, 0);
	ws();
	if (_p != _end)
	    fail("trailing characters");
    }

private:
    const char *_p, *_end;

    void fail(const char *what) {
	throw json_load_error(std::string("invalid JSON: ") + what);
    }
    void ws() {
	while (_p < _end && (*_p == ' ' || *_p == '\t' || *_p == '\r' || *_p == '\n'))
	    _p++;
    }
    bool lit(const char *w) {
	size_t n = strlen(w);
	if ((size_t) (_end - _p) >= n && !memcmp(_p, w, n)) {
	    _p += n;
	    return true;
	}
	return false;
    }

    void value(JNode& out, int depth) {
	if (depth > 1000)
	    fail("nested too deeply");
	ws();
	if (_p >= _end)
	    fail("unexpected end of line");
	switch (*_p) {
	case '{':
	    out.kind = JNode::OBJ;
	    _p++;
	    ws();
	    if (_p < _end && *_p == '}') {
		_p++;
		return;
	    }
	    for (;;) {
		std::string key;
		ws();
		if (_p >= _end || *_p != '"')
		    fail("expected a key");
		string(key);
		ws();
		if (_p >= _end || *_p++ != ':')
		    fail("expected ':'");
		out.fields.push_back(std::make_pair(key, JNode()));
		value(out.fields.back().second, depth + 1);
		ws();
		if (_p < _end && *_p == ',') {
		    _p++;
		    continue;
		}
		if (_p < _end && *_p == '}') {
		    _p++;
		    return;
		}
		fail("expected ',' or '}'");
	    }
	case '[':
	    out.kind = JNode::ARR;
	    _p++;
	    ws();
	    if (_p < _end && *_p == ']') {
		_p++;
		return;
	    }
	    for (;;) {
		out.items.push_back(JNode());
		value(out.items.back(), depth + 1);
		ws();
		if (_p < _end && *_p == ',') {
		    _p++;
		    continue;
		}
		if (_p < _end && *_p == ']') {
		    _p++;
		    return;
		}
		fail("expected ',' or ']'");
	    }
	case '"':
	    out.kind = JNode::STR;
	    string(out.text);
	    return;
	case 't':
	    if (!lit("true"))
		fail("bad literal");
	    out.kind = JNode::BOOL;
	    out.b = true;
	    return;
	case 'f':
	    if (!lit("false"))
		fail("bad literal");
	    out.kind = JNode::BOOL;
	    out.b = false;
	    return;
	case 'n':
	    if (!lit("null"))
		fail("bad literal");
	    out.kind = JNode::NUL;
	    return;
	default:
	    number(out);
	}
    }

    void number(JNode& out) {
	const char *start = _p;

	if (_p < _end && *_p == '-')
	    _p++;
	if (_p >= _end || !isdigit((unsigned char) *_p))
	    fail("bad number");
	while (_p < _end && isdigit((unsigned char) *_p))
	    _p++;
	if (_p < _end && *_p == '.') {
	    _p++;
	    if (_p >= _end || !isdigit((unsigned char) *_p))
		fail("bad number");
	    while (_p < _end && isdigit((unsigned char) *_p))
		_p++;
	}
	if (_p < _end && (*_p == 'e' || *_p == 'E')) {
	    _p++;
	    if (_p < _end && (*_p == '+' || *_p == '-'))
		_p++;
	    if (_p >= _end || !isdigit((unsigned char) *_p))
		fail("bad number");
	    while (_p < _end && isdigit((unsigned char) *_p))
		_p++;
	}
	out.kind = JNode::NUM;
	out.text.assign(start, _p - start);
    }

    unsigned hex4() {
	unsigned v = 0;

	if (_end - _p < 4)
	    fail("bad \\u escape");
	for (int i = 0; i < 4; i++) {
	    char c = *_p++;
	    v <<= 4;
	    if (c >= '0' && c <= '9')
		v |= c - '0';
	    else if (c >= 'a' && c <= 'f')
		v |= c - 'a' + 10;
	    else if (c >= 'A' && c <= 'F')
		v |= c - 'A' + 10;
	    else
		fail("bad \\u escape");
	}
	return v;
    }

    static void put_utf8(std::string& out, unsigned long cp) {
	if (cp < 0x80)
	    out += (char) cp;
	else if (cp < 0x800) {
	    out += (char) (0xC0 | (cp >> 6));
	    out += (char) (0x80 | (cp & 0x3F));
	} else if (cp < 0x10000) {
	    out += (char) (0xE0 | (cp >> 12));
	    out += (char) (0x80 | ((cp >> 6) & 0x3F));
	    out += (char) (0x80 | (cp & 0x3F));
	} else {
	    out += (char) (0xF0 | (cp >> 18));
	    out += (char) (0x80 | ((cp >> 12) & 0x3F));
	    out += (char) (0x80 | ((cp >> 6) & 0x3F));
	    out += (char) (0x80 | (cp & 0x3F));
	}
    }

    void string(std::string& out) {
	_p++;			/* opening quote */
	out.clear();
	for (;;) {
	    if (_p >= _end)
		fail("unterminated string");
	    char c = *_p++;
	    if (c == '"')
		return;
	    if ((unsigned char) c < 0x20)
		fail("control character in string");
	    if (c != '\\') {
		out += c;
		continue;
	    }
	    if (_p >= _end)
		fail("unterminated string");
	    switch (*_p++) {
	    case '"':  out += '"'; break;
	    case '\\': out += '\\'; break;
	    case '/':  out += '/'; break;
	    case 'b':  out += '\b'; break;
	    case 'f':  out += '\f'; break;
	    case 'n':  out += '\n'; break;
	    case 'r':  out += '\r'; break;
	    case 't':  out += '\t'; break;
	    case 'u': {
		unsigned long cp = hex4();
		if (cp >= 0xD800 && cp <= 0xDBFF) {
		    if (!lit("\\u"))
			fail("unpaired surrogate");
		    unsigned long lo = hex4();
		    if (lo < 0xDC00 || lo > 0xDFFF)
			fail("unpaired surrogate");
		    cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
		} else if (cp >= 0xDC00 && cp <= 0xDFFF)
		    fail("unpaired surrogate");
		put_utf8(out, cp);
		break;
	    }
	    default:
		fail("bad escape");
	    }
	}
    }
};

static void
parse_line(const char *line, size_t len, JNode& out)
{
    out = JNode();
    JsonParser(line, len).parse(out);
}

static const JNode&
need(const JNode& n, const char *key)
{
    const JNode *v = n.get(key);

    if (!v)
	throw json_load_error(std::string("missing field \"") + key + "\"");
    return *v;
}

static long
as_int(const JNode& n)
{
    char *end;
    long v;

    if (n.kind != JNode::NUM)
	throw json_load_error("expected an integer");
    v = strtol(n.text.c_str(), &end, 10);
    if (*end != '\0')
	throw json_load_error("expected an integer, got " + n.text);
    return v;
}

/* Returns N from {"obj":N} or {"anon":N} without creating a value (and so
 * without touching any reference counts).
 */
static long
tagged_id(const JNode& n)
{
    if (n.kind == JNode::OBJ && n.fields.size() == 1
	&& (n.fields[0].first == "obj" || n.fields[0].first == "anon"))
	return as_int(n.fields[0].second);
    throw json_load_error("expected {\"obj\":N} or {\"anon\":N}");
}

static long
int_field(const JNode& n, const char *key)
{
    return as_int(need(n, key));
}

/* Returns the bytes of a MOO string value (a JSON string or
 * {"bytes":...}).
 */
static std::string
as_moo_string(const JNode& n)
{
    if (n.kind == JNode::STR)
	return n.text;
    if (n.kind == JNode::OBJ) {
	const JNode *b = n.get("bytes");
	if (b && b->kind == JNode::STR) {
	    std::string r;

	    if (!b64_decode(b->text, r))
		throw json_load_error("invalid base64 in \"bytes\"");
	    return r;
	}
    }
    throw json_load_error("expected a string");
}

static Str
interned(const std::string& s)
{
    return str_intern(s);
}

Var
FlatFileDatabase::json_value(const JNode& n)
{
    Var r;

    switch (n.kind) {
    case JNode::NUM:
	r.type = TYPE_INT;
	r.v.num = as_int(n);
	return r;
    case JNode::STR:
	r.type = TYPE_STR;
	r.v.str = interned(n.text);
	return r;
    case JNode::ARR:
	r = new_list(n.items.size());
	for (size_t i = 0; i < n.items.size(); i++)
	    r.v.list[i + 1] = json_value(n.items[i]);
	return r;
    case JNode::OBJ:
	if (n.fields.size() == 1) {
	    const std::string& tag = n.fields[0].first;
	    const JNode& v = n.fields[0].second;

	    if (tag == "obj") {
		r.type = TYPE_OBJ;
		r.v.obj = as_int(v);
		return r;
	    } else if (tag == "err") {
		int e;

		if (v.kind != JNode::STR || (e = parse_error(v.text.c_str())) < 0)
		    throw json_load_error("invalid error value");
		r.type = TYPE_ERR;
		r.v.err = (enum error) e;
		return r;
	    } else if (tag == "float") {
		if (v.kind != JNode::NUM)
		    throw json_load_error("invalid float value");
		return new_float(strtod(v.text.c_str(), 0));
	    } else if (tag == "map") {
		if (v.kind != JNode::ARR)
		    throw json_load_error("invalid map value");
		r = new_map();
		for (size_t i = 0; i < v.items.size(); i++) {
		    const JNode& kv = v.items[i];

		    if (kv.kind != JNode::ARR || kv.items.size() != 2)
			throw json_load_error("invalid map entry");
		    Var key = json_value(kv.items[0]);
		    Var value = json_value(kv.items[1]);
		    r = mapinsert(r, key, value);
		}
		return r;
	    } else if (tag == "anon") {
		return anon_from_ref_id(as_int(v));
	    } else if (tag == "clear") {
		r.type = TYPE_CLEAR;
		return r;
	    } else if (tag == "none") {
		r.type = TYPE_NONE;
		return r;
	    } else if (tag == "catch" || tag == "finally") {
		r.type = tag == "catch" ? TYPE_CATCH : TYPE_FINALLY;
		r.v.num = as_int(v);
		return r;
	    } else if (tag == "bytes") {
		r.type = TYPE_STR;
		r.v.str = interned(as_moo_string(n));
		return r;
	    } else if (tag == "color") {
		uint32_t c;

		if (v.kind != JNode::STR
		    || !color_parse(v.text.data(), v.text.size(), &c))
		    throw json_load_error("invalid colour value");
		r.type = TYPE_COLOR;
		r.v.color = c;
		return r;
	    } else if (tag == "b64") {
		std::string raw;

		if (v.kind != JNode::STR || !b64_decode(v.text, raw))
		    throw json_load_error("invalid base64 in \"b64\"");
		return bytes_new(raw.data(), raw.size());
	    }
	}
	throw json_load_error("unrecognized tagged value");
    default:
	throw json_load_error("unexpected JSON value");
    }
}

/* The DB format version of the runtime-state text being loaded: the
 * version recorded in the file it came from.  (Text written before
 * DBV_Unicode must not have its strings decoded.)
 */
static DB_Version runtime_text_version = current_db_version;

/* Is DB format version V one whose JSONL and SQLite files we can load?
 * Remembers it for the runtime-state text.
 */
bool
FlatFileDatabase::accept_stored_db_version(long long v)
{
    if (v < DBV_Anon || v > current_db_version)
	return false;
    runtime_text_version = (DB_Version) v;
    return true;
}

/* Runs a RuntimeState reader over TEXT.  Returns its result. */
static int
replay_runtime(const std::function<int(DbReader&)>& read,
	       const std::string& text)
{
    FILE *mem;
    int ok;

    if (text.empty())
	mem = fmemopen((void *) "", 1, "r");	/* fmemopen rejects size 0 */
    else
	mem = fmemopen((void *) text.data(), text.size(), "r");
    if (!mem)
	return 0;
    {
	DbReader r(mem, runtime_text_version);
	ok = read(r);
    }
    fclose(mem);

    return ok;
}

struct verb_name_data {
    Objid oid;
    int index;
};

static const char *
fmt_json_verb_name(void *data)
{
    verb_name_data *d = (verb_name_data *) data;
    static Stream *s = 0;

    if (!s)
	s = new_stream(40);
    stream_printf(s, "#%d:%d", d->oid, d->index);

    return reset_stream(s);
}

/* Fills in object O from record REC.  Property values are returned in
 * PENDING, to be placed once the whole hierarchy has been loaded.
 */
void
FlatFileDatabase::json_read_object(const JNode& rec, Object *o,
				   std::vector<PendingPropval>& pending)
{
    o->name = interned(as_moo_string(need(rec, "name")));
    o->flags = int_field(rec, "flags");
    o->owner = int_field(rec, "owner");
    o->location = json_value(need(rec, "location"));
    o->contents = json_value(need(rec, "contents"));
    o->parents = json_value(need(rec, "parents"));
    o->children = json_value(need(rec, "children"));

    const JNode& verbs = need(rec, "verbs");
    if (verbs.kind != JNode::ARR)
	throw json_load_error("\"verbs\" is not an array");
    o->nverbdefs = verbs.items.size();
    o->verbdefs = 0;
    if (o->nverbdefs > 0) {
	o->verbdefs = (Verbdef *) mymalloc(o->nverbdefs * sizeof(Verbdef), M_VERBDEF);
	for (int i = 0; i < o->nverbdefs; i++) {
	    o->verbdefs[i].name = Str::null();
	    o->verbdefs[i].program = 0;
	}
    }
    for (int i = 0; i < o->nverbdefs; i++) {
	const JNode& vn = verbs.items[i];
	Verbdef *v = &o->verbdefs[i];
	long perms = (int_field(vn, "flags") & PERMMASK)
		     | ((int_field(vn, "dobj") & OBJMASK) << DOBJSHIFT)
		     | ((int_field(vn, "iobj") & OBJMASK) << IOBJSHIFT);

	if (vn.get("extra_perms"))
	    perms |= int_field(vn, "extra_perms");
	v->name = interned(as_moo_string(need(vn, "names")));
	v->owner = int_field(vn, "owner");
	v->perms = (short) perms;
	v->prep = int_field(vn, "prep");

	const JNode *written = vn.get("source");
	const JNode& code = written ? *written : need(vn, "code");
	if (code.kind == JNode::ARR) {
	    std::string text;
	    for (size_t k = 0; k < code.items.size(); k++)
		text += as_moo_string(code.items[k]) + "\n";

	    v->program = program_from_source(text, written != nullptr,
					     o->id, i);
	    if (!v->program)
		throw json_load_error("unparsable verb program");
	} else if (written || code.kind != JNode::NUL)
	    throw json_load_error("\"code\" must be an array or null");
    }

    const JNode& propdefs = need(rec, "propdefs");
    if (propdefs.kind != JNode::ARR)
	throw json_load_error("\"propdefs\" is not an array");
    int n = propdefs.items.size();
    o->propdefs.cur_length = n;
    o->propdefs.max_length = n;
    o->propdefs.l = n ? (Propdef *) mymalloc(n * sizeof(Propdef), M_PROPDEF) : 0;
    for (int i = 0; i < n; i++) {
	o->propdefs.l[i] = priv_new_propdef(interned(as_moo_string(propdefs.items[i])));
#define CHECK_PROP_NAME(PROPERTY, property) str_caseeq(o->propdefs.l[i].name, #property) ||
	if (BUILTIN_PROPERTIES(CHECK_PROP_NAME) 0)
	    oklog("DB_WARNING: Property #%d.%s has a reserved name\n", o->id, o->propdefs.l[i].name.c_trunc());
#undef CHECK_PROP_NAME
    }

    const JNode& propvals = need(rec, "propvals");
    if (propvals.kind != JNode::ARR)
	throw json_load_error("\"propvals\" is not an array");
    PendingPropval p;
    p.object = o;
    for (size_t i = 0; i < propvals.items.size(); i++) {
	const JNode& pv = propvals.items[i];

	p.definer = tagged_id(need(pv, "definer"));
	p.name = as_moo_string(need(pv, "name"));
	p.value = json_value(need(pv, "value"));
	p.owner = int_field(pv, "owner");
	p.perms = int_field(pv, "perms");
	pending.push_back(p);
    }
    o->nval = 0;
    o->propval = 0;
}

/* Places property values by (definer, name) once the hierarchy is known.
 * Returns false (after logging) if they do not match the object's slots.
 */
/* What property names are matched by while loading: the name with case
 * folded, as property lookup ignores case.  A stored name that is not
 * UTF-8 is converted the way `str_new()' converts it.
 */
static std::string
property_name_key(StrView name)
{
    if (!utf8_validate(name.p, name.len, 0)) {
	std::string converted = utf8_from_latin1(name.p, name.len);

	return utf8_fold(converted.data(), converted.size());
    }
    return utf8_fold(name.p, name.len);
}

bool
FlatFileDatabase::json_place_propvals(Object *o,
				      std::vector<PendingPropval>& pending,
				      size_t begin, size_t end)
{
    std::vector<std::pair<Object *, int> > layout;
    std::map<std::pair<Object *, std::string>, int> slot_of;
    Objid oid = o->id;

    /* While loading, objects[] is indexed by dump id for permanent and
     * anonymous objects alike (anonymous objects' own `id' is NOTHING),
     * so definers are matched by Object pointer.
     */
    priv_property_layout(o, layout);
    for (size_t i = 0; i < layout.size(); i++) {
	Str pname = layout[i].first->propdefs.l[layout[i].second].name;
	std::string name = property_name_key(pname);
	slot_of[std::make_pair(layout[i].first, name)] = i;
    }

    if (end - begin != layout.size()) {
	errlog("READ_JSON_FILE: #%d has %u property values but %u property "
	       "slots.\n", oid, (unsigned) (end - begin), (unsigned) layout.size());
	return false;
    }

    o->nval = layout.size();
    o->propval = o->nval ? (Pval *) mymalloc(o->nval * sizeof(Pval), M_PVAL) : 0;
    std::vector<bool> filled(o->nval, false);

    for (size_t i = begin; i < end; i++) {
	PendingPropval& p = pending[i];
	std::string name = property_name_key(p.name);

	Object *definer = (p.definer >= 0 && p.definer < max_objects)
			  ? objects[p.definer] : 0;
	auto it = slot_of.find(std::make_pair(definer, name));
	if (it == slot_of.end() || filled[it->second]) {
	    errlog("READ_JSON_FILE: #%d has an unexpected value for property "
		   "\"%s\" defined on #%d.\n", oid, p.name.c_str(), p.definer);
	    return false;
	}
	Pval *slot = &o->propval[it->second];
	slot->var = p.value;
	slot->owner = p.owner;
	slot->perms = p.perms;
	slot->cache = 0;
	p.value.type = TYPE_NONE;	/* now owned by the slot */
	filled[it->second] = true;
    }

    return true;
}

static bool
read_line(FILE *f, std::string& out)
{
    char *buf = 0;
    size_t cap = 0;
    ssize_t n = getline(&buf, &cap, f);

    if (n < 0) {
	free(buf);
	return false;
    }
    if (n > 0 && buf[n - 1] == '\n')
	n--;
    out.assign(buf, n);
    free(buf);
    return true;
}

int
FlatFileDatabase::read_json_file(FILE *f)
{
    std::string line;
    JNode rec;
    long lineno = 0;
    std::vector<PendingPropval> pending;
    /* (object, first pending index, end pending index) */
    std::vector<std::pair<Object *, std::pair<size_t, size_t> > > loaded;
    bool ended = false;

    try {
	/* Header. */
	if (!read_line(f, line))
	    throw json_load_error("empty file");
	lineno++;
	parse_line(line.data(), line.size(), rec);
	if (rec.kind != JNode::OBJ
	    || as_moo_string(need(rec, "t")) != "header"
	    || as_moo_string(need(rec, "format")) != json_format_name)
	    throw json_load_error("not a stunt-jsonl header");
	if (int_field(rec, "version") != json_format_version)
	    throw json_load_error("unsupported stunt-jsonl version");
	if (!accept_stored_db_version(int_field(rec, "db_version")))
	    throw json_load_error("unsupported db_version");

	const JNode& users = need(rec, "users");
	if (users.kind != JNode::ARR)
	    throw json_load_error("\"users\" is not an array");
	Var user_list = new_list(users.items.size());
	for (size_t i = 0; i < users.items.size(); i++) {
	    user_list.v.list[i + 1].type = TYPE_OBJ;
	    user_list.v.list[i + 1].v.obj = as_int(users.items[i]);
	}
	priv_set_all_users(user_list);

	/* Runtime state. */
	if (!read_line(f, line))
	    throw json_load_error("missing runtime record");
	lineno++;
	parse_line(line.data(), line.size(), rec);
	if (as_moo_string(need(rec, "t")) != "runtime")
	    throw json_load_error("expected the runtime record");
	oklog("LOADING: Reading values pending finalization ...\n");
	if (!replay_runtime(runtime.read_pending_finalization,
			    as_moo_string(need(rec, "pending_finalization"))))
	    throw json_load_error("can't read values pending finalization");
	oklog("LOADING: Reading forked and suspended tasks ...\n");
	if (!replay_runtime(runtime.read_task_queue,
			    as_moo_string(need(rec, "task_queue"))))
	    throw json_load_error("can't read task queue");
	oklog("LOADING: Reading list of formerly active connections ...\n");
	if (!replay_runtime(runtime.read_connections,
			    as_moo_string(need(rec, "connections"))))
	    throw json_load_error("can't read active connections");

	/* Objects. */
	oklog("LOADING: Reading objects ...\n");
	while (read_line(f, line)) {
	    lineno++;
	    parse_line(line.data(), line.size(), rec);
	    std::string t = as_moo_string(need(rec, "t"));
	    Objid oid = (t == "end") ? NOTHING : int_field(rec, "id");
	    Object *o;

	    if (t == "end") {
		ended = true;
		break;
	    } else if (t == "recycled") {
		if (oid != num_objects)
		    throw json_load_error("object ids out of order");
		priv_new_recycled_object();
		continue;
	    } else if (t == "object") {
		if (oid != num_objects)
		    throw json_load_error("object ids out of order");
		o = priv_new_object();
		priv_assign_nonce(o);
	    } else if (t == "anon") {
		/* Anonymous objects are created when first referenced, and
		 * every reference precedes the object's own record.
		 */
		if (oid < num_objects || !(o = priv_find_object(oid)))
		    throw json_load_error("anonymous object not referenced "
					  "before its record");
	    } else
		throw json_load_error("unknown record type \"" + t + "\"");

	    size_t begin = pending.size();
	    json_read_object(rec, o, pending);
	    loaded.push_back(std::make_pair(o, std::make_pair(begin, pending.size())));
	    if (loaded.size() % 10000 == 0)
		oklog("LOADING: Done reading %u objects ...\n", (unsigned) loaded.size());
	}
	if (!ended)
	    throw json_load_error("truncated file (no end record)");
	oklog("LOADING: Done reading %u objects ...\n", (unsigned) loaded.size());
    }
    catch (json_load_error& e) {
	errlog("READ_JSON_FILE: line %ld: %s\n", lineno, e.message.c_str());
	for (size_t i = 0; i < pending.size(); i++)
	    free_var(pending[i].value);
	return 0;
    }

    if (!ng_validate_hierarchies()) {
	errlog("READ_JSON_FILE: Errors in object hierarchies.\n");
	return 0;
    }

    bool ok = true;
    for (size_t i = 0; i < loaded.size() && ok; i++)
	ok = json_place_propvals(loaded[i].first, pending,
				 loaded[i].second.first, loaded[i].second.second);
    for (size_t i = 0; i < pending.size(); i++)
	free_var(pending[i].value);	/* only those not placed */
    if (!ok)
	return 0;

    priv_after_load();

    return 1;
}


/*********** Helpers for other backends ***********/

std::string
FlatFileDatabase::json_encode_value(Var v)
{
    JsonWriter g;

    json_gen_value(g, v);
    return g.text();
}

std::string
FlatFileDatabase::json_encode_value(Var v, const AnonResolver& anon)
{
    JsonWriter g;

    gen_value(g, v, anon);
    return g.text();
}

bool
FlatFileDatabase::json_decode_value(const std::string& text, Var *out)
{
    JNode n;

    try {
	parse_line(text.data(), text.size(), n);
	*out = json_value(n);
    } catch (json_load_error& e) {
	errlog("JSON_DECODE_VALUE: %s\n", e.message.c_str());
	return false;
    }
    return true;
}

static void
append_line(void *data, const char *line)
{
    std::string *s = (std::string *) data;

    *s += line;
    *s += '\n';
}

std::string
FlatFileDatabase::program_source(Program *program)
{
    std::string text;

    unparse_program(program, append_line, &text, 1, 0, MAIN_VECTOR);
    return text;
}

Program *
FlatFileDatabase::program_from_source(const std::string& source, bool written,
				      Objid oid, int index)
{
    if (written) {
	verb_name_data d = { oid, index };

	return DbReader::parse_source(source.data(), source.size(),
				      current_db_version, fmt_json_verb_name,
				      &d);
    }

    std::string text = source + ".\n";
    FILE *mem = fmemopen((void *) text.data(), text.size(), "r");
    Program *program;

    if (!mem)
	return 0;
    verb_name_data d = { oid, index };
    {
	DbReader r(mem, current_db_version);
	program = r.read_program(current_db_version, fmt_json_verb_name, &d);
    }
    fclose(mem);

    return program;
}

std::string
FlatFileDatabase::capture_runtime_text(const std::function<void(DbWriter&)>& write)
{
    return capture_runtime(write);
}

int
FlatFileDatabase::replay_runtime_text(const std::function<int(DbReader&)>& read,
				      const std::string& text)
{
    return replay_runtime(read, text);
}
