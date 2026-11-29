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
 * The JSON encoding of values that the SQLite backend stores (its schema is
 * in sqlite_store.cc), and helpers shared with the other backends and with
 * the moo-jsonl dump format (flatfile_db_jsonl.cc), which has an encoding of
 * its own.
 *
 * Values: integers are JSON integers, strings are JSON strings (or
 * {"bytes":"<base64>"} if not valid UTF-8), lists are JSON arrays, and
 * everything else is tagged: {"obj":N}, {"err":"E_PERM"}, {"float":1.5},
 * {"b64":"<base64>"} (a value of the bytes type; "bytes" above is a
 * string from a database that predates Unicode strings),
 * {"color":"FFFF00"} or {"color":"yellow"},
 * {"map":[[k,v],...]}, {"anon":N}, {"clear":true}, {"none":true},
 * {"catch":N}, {"finally":N}.  How anonymous objects are numbered is up to
 * the caller (see AnonResolver).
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
#include "json_lines.h"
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



/*********** Generation ***********/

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


/*********** Parsing ***********/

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
