/******************************************************************************
 * The moo-jsonl dump format, version 3: a JSON Lines interchange format
 * shared with mooR, ToastStunt and other MOO servers.  README.jsonl
 * describes it as this server writes and reads it; the specification, its
 * JSON Schema and test fixtures live in the mooR repository
 * (crates/jsonl).
 *
 * One JSON record per line:
 *
 *   {"t":"header","format":"moo-jsonl","version":3,
 *    "source":{"server":"stunt","version":V,"dialect":"stunt"},
 *    "features":[...],"max_object":N,"players":[ObjRef,...]}
 *   {"t":"object",...}              one per existing object
 *   {"t":"runtime","server":"stunt","version":V,"data":{...}}
 *   {"t":"object",...}              anonymous objects that only the
 *                                   runtime state refers to
 *   {"t":"end","objects":N}
 *
 * Nothing positional is stored: flags, permissions, argument specifiers,
 * prepositions and errors are names, and property values are keyed by
 * definer and name.  An object record holds the properties the object
 * defines and, as `overrides', the inherited ones whose value is set or
 * whose owner or permissions differ from the baseline: the definer's own
 * owner and permissions, except that a property with `c' is owned by the
 * object's owner.  Contents and children are derived from locations and
 * parents; `contents' and `children' arrays only give their order.
 *
 * Values: integers, strings and lists are JSON's own; the rest are
 * single-key objects: {"obj":N}, {"anon":N} or {"anon":null} (an invalid
 * anonymous object), {"float":N}, {"err":"E_PERM"}, {"map":[[k,v],...]},
 * {"bytes":"<base64>"}, {"color":"FFFF00"} and {"none":true}.  N in
 * {"anon":N} is the anonymous object's slot in the object table during
 * the dump less (max_object + 1), so the runtime text, which records slots
 * as the text format does, shares the numbering.
 *
 * The runtime record holds the queue of tasks and the other state owned
 * by other server modules (see RuntimeState in database.h) as the text
 * dump format writes it.  Another server ignores the record.
 *
 * The header's `features' lists the optional kinds of data the dump uses,
 * so that a reader can refuse it at once.  When reading, what this server
 * cannot represent (booleans, waifs and more) fails the load unless
 * MOO_JSONL_POLICY=substitute is in the environment, which replaces what
 * it can (a boolean by 1 or 0, a waif by #-1, ...) and logs how often.
 * The `last_move' of objects is not kept.
 *****************************************************************************/

#include <errno.h>
#include <limits.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#include <algorithm>
#include <cmath>
#include <functional>
#include <limits>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "config.h"
#ifdef ENABLE_ZLIB
#include <zlib.h>
#endif

#include "color.h"
#include "dbio.h"
#include "flatfile_db.h"
#include "json_lines.h"
#include "list.h"
#include "log.h"
#include "map.h"
#include "numbers.h"
#include "preps.h"
#include "storage.h"
#include "streams.h"
#include "str_intern.h"
#include "unparse.h"
#include "utf8.h"
#include "utils.h"
#include "version.h"

static const char *const format_name = "moo-jsonl";
static const int format_version = 3;
static const char *const our_server = "stunt";

static const struct {
    int flag;
    const char *name;
} flag_names[] = {
    {FLAG_USER, "player"},
    {FLAG_PROGRAMMER, "programmer"},
    {FLAG_WIZARD, "wizard"},
    {FLAG_READ, "read"},
    {FLAG_WRITE, "write"},
    {FLAG_FERTILE, "fertile"},
    {FLAG_ANONYMOUS, "anonymous"},
};

static const struct {
    int bit;
    char letter;
} verb_perm_letters[] = {
    {VF_READ, 'r'}, {VF_WRITE, 'w'}, {VF_EXEC, 'x'}, {VF_DEBUG, 'd'},
}, prop_perm_letters[] = {
    {PF_READ, 'r'}, {PF_WRITE, 'w'}, {PF_CHOWN, 'c'},
};

static const char *const arg_spec_names[] = {"none", "any", "this"};
				/* ASPEC_NONE, ASPEC_ANY, ASPEC_THIS */

static bool
is_valid_utf8(const std::string& s)
{
    return utf8_validate(s.data(), (int) s.size(), 0);
}


/*********** Writing ***********/

/* Thrown for something that cannot be written; the message says what. */
class jsonl_write_error
{
public:
    explicit jsonl_write_error(const std::string& m) : message(m) {}
    std::string message;
};

/* Where the finished dump goes: the dump file, compressed or not. */
class JsonlSink
{
public:
    virtual ~JsonlSink() {}
    virtual void write(const char *p, size_t n) = 0;
    virtual void close() = 0;
};

class JsonlFileSink : public JsonlSink
{
public:
    explicit JsonlFileSink(FILE *f) : _f(f) {}
    void write(const char *p, size_t n) override {
	if (n && fwrite(p, 1, n, _f) != n)
	    throw dbio_failed();
    }
    void close() override {
	if (fflush(_f) != 0 || ferror(_f))
	    throw dbio_failed();
    }
private:
    FILE *_f;
};

#ifdef ENABLE_ZLIB
class JsonlGzipSink : public JsonlSink
{
public:
    explicit JsonlGzipSink(FILE *f) {
	int fd = dup(fileno(f));

	_z = fd < 0 ? nullptr : gzdopen(fd, "wb6");
	if (!_z) {
	    if (fd >= 0)
		::close(fd);
	    throw dbio_failed();
	}
    }
    ~JsonlGzipSink() override { if (_z) gzclose(_z); }
    void write(const char *p, size_t n) override {
	while (n > 0) {
	    unsigned chunk = n > (1u << 30) ? (1u << 30) : (unsigned) n;

	    if (gzwrite(_z, p, chunk) != (int) chunk)
		throw dbio_failed();
	    p += chunk;
	    n -= chunk;
	}
    }
    void close() override {
	int r = gzclose(_z);

	_z = nullptr;
	if (r != Z_OK)
	    throw dbio_failed();
    }
private:
    gzFile _z;
};
#endif

class FlatFileDatabase::JsonlOut
{
public:
    JsonlOut(FlatFileDatabase& db, Objid last_permanent, FILE *body)
	: db(db), base(last_permanent + 1), body(body) {}

    FlatFileDatabase& db;
    const Objid base;		/* the first anonymous object's slot */
    FILE *body;			/* the records after the header */
    long objects = 0;		/* object records written */
    long anonymous = 0;		/* of which anonymous objects */
    std::set<std::string> features;

    /* The owners and permissions of the slots of the properties each
     * object defines, which are the baselines of its descendants'. */
    std::unordered_map<Object *, std::vector<std::pair<Objid, short> > >
	own_slots;

    void line(JsonWriter& g) {
	const std::string& t = g.text();

	if (fwrite(t.data(), 1, t.size(), body) != t.size()
	    || fputc('\n', body) == EOF)
	    throw dbio_failed();
    }

    static void key(JsonWriter& g, const char *k) { g.string(k, strlen(k)); }

    void string(JsonWriter& g, StrView s) {
	const char *p = s.p ? s.p : "";

	if (utf8_validate(p, (int) s.len, 0))
	    g.string(p, s.len);
	else {
	    /* Strings are Unicode since DBV_Unicode; convert any older one
	     * as str_new() would. */
	    std::string u = utf8_from_latin1(p, (int) s.len);

	    g.string(u.data(), u.size());
	}
    }
    void string(JsonWriter& g, const std::string& s) {
	string(g, StrView(s.data(), s.size()));
    }

    void obj(JsonWriter& g, Objid o) {
	if (o < INT32_MIN || o > INT32_MAX)
	    throw jsonl_write_error("object number #" + std::to_string((long long) o)
				    + " does not fit in 32 bits");
	g.begin_object();
	key(g, "obj");
	g.integer((long) o);
	g.end_object();
    }

    void tagged_string(JsonWriter& g, const char *tag, const char *s, size_t n) {
	g.begin_object();
	key(g, tag);
	g.string(s, n);
	g.end_object();
    }

    struct map_data {
	JsonlOut *out;
	JsonWriter *g;
    };

    void value(JsonWriter& g, Var v);
    void object(Objid slot, bool anonymous);
    void anonymous_objects(Objid& done);
    void runtime_record(const std::string& pending, const std::string& tasks,
			const std::string& conns);
    const std::vector<std::pair<Objid, short> >& own_slots_of(Object *d);
};

void
FlatFileDatabase::JsonlOut::value(JsonWriter& g, Var v)
{
    switch ((int) v.type) {
    case TYPE_ITER:
	{
	    /* As DbWriter::write_var(): not the iterator itself. */
	    var_pair pair;

	    if (iterget(v, &pair))
		value(g, pair.a);
	    else
		value(g, none);
	}
	break;
    case TYPE_INT:
	g.integer((long) v.v.num);
	break;
    case TYPE_STR:
	string(g, StrView(v.v.str));
	break;
    case TYPE_OBJ:
	obj(g, v.v.obj);
	break;
    case TYPE_ANON:
	features.insert("anon");
	g.begin_object();
	key(g, "anon");
	if (db.is_valid(v))
	    g.integer((long) (db.priv_anon_dump_id(v) - base));
	else
	    g.null();
	g.end_object();
	break;
    case TYPE_ERR:
	g.begin_object();
	key(g, "err");
	key(g, error_name(v.v.err));
	g.end_object();
	break;
    case TYPE_FLOAT:
	{
	    char buf[64];

	    if (!std::isfinite(*v.v.fnum))
		throw jsonl_write_error("a float that is not finite");
	    features.insert("float");
	    snprintf(buf, sizeof(buf), "%.17g", *v.v.fnum);
	    g.begin_object();
	    key(g, "float");
	    g.raw_number(buf);
	    g.end_object();
	}
	break;
    case TYPE_LIST:
	g.begin_array();
	for (Num i = 1; i <= v.v.list[0].v.num; i++)
	    value(g, v.v.list[i]);
	g.end_array();
	break;
    case TYPE_MAP:
	{
	    map_data d = { this, &g };

	    features.insert("map");
	    g.begin_object();
	    key(g, "map");
	    g.begin_array();
	    mapforeach(v, [](Var k, Var val, void *data, int first) -> int {
		    map_data *d = (map_data *) data;

		    d->g->begin_array();
		    d->out->value(*d->g, k);
		    d->out->value(*d->g, val);
		    d->g->end_array();
		    return 0;
		}, &d);
	    g.end_array();
	    g.end_object();
	}
	break;
    case TYPE_BYTES:
	{
	    std::string b64 = b64_encode((const unsigned char *) v.v.str.data(),
					 v.v.str.bytes());

	    features.insert("bytes");
	    tagged_string(g, "bytes", b64.data(), b64.size());
	}
	break;
    case TYPE_COLOR:
	{
	    Stream *s = new_stream(16);

	    features.insert("color");
	    color_add_name(s, v.v.color);
	    tagged_string(g, "color", stream_contents(s), stream_length(s));
	    free_stream(s);
	}
	break;
    case TYPE_NONE:
	g.begin_object();
	key(g, "none");
	g.boolean(true);
	g.end_object();
	break;
    default:
	/* Clear values and the markers of the interpreter's stack are
	 * not stored in objects. */
	errlog("JSONL: Writing a value of type %d as no value\n", (int) v.type);
	value(g, none);
	break;
    }
}

const std::vector<std::pair<Objid, short> >&
FlatFileDatabase::JsonlOut::own_slots_of(Object *d)
{
    auto it = own_slots.find(d);

    if (it != own_slots.end())
	return it->second;

    std::vector<std::pair<Objid, short> >& slots = own_slots[d];
    bool unloaded = !values_loaded(d);

    db.need_propvals(d);
    for (int i = 0; i < d->propdefs.cur_length && i < (int) d->nval; i++)
	slots.push_back(std::make_pair(d->propval[i].owner,
				       d->propval[i].perms));
    if (unloaded)
	db.unfault_propvals(d);
    return slots;
}

static std::string
perm_string(int perms, bool verb)
{
    std::string s;

    if (verb) {
	for (auto& l : verb_perm_letters)
	    if (perms & l.bit)
		s += l.letter;
    } else {
	for (auto& l : prop_perm_letters)
	    if (perms & l.bit)
		s += l.letter;
    }
    return s;
}

/* Writes the record of the object in SLOT (an anonymous one if
 * ANONYMOUS).
 */
void
FlatFileDatabase::JsonlOut::object(Objid slot, bool anonymous)
{
    Object *o = db.priv_find_object(slot);
    JsonWriter g;
    int i;

    g.begin_object();
    key(g, "t");
    key(g, "object");
    key(g, "id");
    if (anonymous) {
	features.insert("anon");
	g.begin_object();
	key(g, "anon");
	g.integer((long) (slot - base));
	g.end_object();
    } else
	obj(g, slot);

    key(g, "name");
    string(g, StrView(o->name));

    key(g, "flags");
    g.begin_array();
    for (auto& f : flag_names)
	if (o->flags & (1 << f.flag)) {
	    if (f.flag == FLAG_ANONYMOUS)
		features.insert("anonymous_flag");
	    key(g, f.name);
	}
    g.end_array();

    key(g, "owner");
    obj(g, o->owner);
    key(g, "location");
    obj(g, o->location.type == TYPE_OBJ ? o->location.v.obj : NOTHING);

    key(g, "parents");
    g.begin_array();
    if (o->parents.type == TYPE_LIST) {
	if (o->parents.v.list[0].v.num > 1)
	    features.insert("multiple_inheritance");
	for (Num k = 1; k <= o->parents.v.list[0].v.num; k++)
	    obj(g, o->parents.v.list[k].v.obj);
    } else if (o->parents.type == TYPE_OBJ && o->parents.v.obj != NOTHING)
	obj(g, o->parents.v.obj);
    g.end_array();

    /* Only the order of these is not derived from the other objects. */
    if (!anonymous) {
	if (o->contents.type == TYPE_LIST && o->contents.v.list[0].v.num > 1) {
	    key(g, "contents");
	    g.begin_array();
	    for (Num k = 1; k <= o->contents.v.list[0].v.num; k++)
		obj(g, o->contents.v.list[k].v.obj);
	    g.end_array();
	}
	if (o->children.type == TYPE_LIST && o->children.v.list[0].v.num > 1) {
	    key(g, "children");
	    g.begin_array();
	    for (Num k = 1; k <= o->children.v.list[0].v.num; k++)
		obj(g, o->children.v.list[k].v.obj);
	    g.end_array();
	}
    }

    key(g, "verbs");
    g.begin_array();
    for (i = 0; i < o->nverbdefs; i++) {
	Verbdef *v = &o->verbdefs[i];
	unsigned short perms = (unsigned short) v->perms;
	StrView names(v->name);
	int dobj = (perms >> DOBJSHIFT) & OBJMASK;
	int iobj = (perms >> IOBJSHIFT) & OBJMASK;
	size_t k = 0, len = names.len;

	g.begin_object();
	key(g, "names");
	g.begin_array();
	while (k < len) {
	    size_t start;

	    while (k < len && names.p[k] == ' ')
		k++;
	    for (start = k; k < len && names.p[k] != ' '; k++)
		;
	    if (k > start)
		string(g, StrView(names.p + start, k - start));
	}
	g.end_array();
	key(g, "owner");
	obj(g, v->owner);
	key(g, "perms");
	string(g, perm_string(perms, true));
	key(g, "args");
	g.begin_array();
	key(g, arg_spec_names[dobj < 3 ? dobj : 0]);
	key(g, arg_spec_names[iobj < 3 ? iobj : 0]);
	g.end_array();
	key(g, "prep");
	key(g, unparse_prep((db_prep_spec) v->prep));

	if (v->program) {
	    bool written;
	    std::string source = db.verb_source(o, i, &written);
	    size_t start = 0, nl;

	    key(g, "code");
	    g.begin_array();
	    for (; (nl = source.find('\n', start)) != std::string::npos;
		 start = nl + 1)
		string(g, source.substr(start, nl - start));
	    if (start < source.size())
		string(g, source.substr(start));
	    g.end_array();
	    key(g, "code_form");
	    key(g, written ? "source" : "listing");
	} else {
	    key(g, "code");
	    g.null();
	    key(g, "code_form");
	    g.null();
	}
	g.end_object();
    }
    g.end_array();

    std::vector<std::pair<Object *, int> > layout;
    bool unloaded = !values_loaded(o);
    int own = o->propdefs.cur_length;

    db.need_propvals(o);
    db.priv_property_layout(o, layout);
    if (layout.size() != o->nval)
	throw jsonl_write_error("#" + std::to_string((long long) slot) + " has "
				+ std::to_string(o->nval) + " property values but "
				+ std::to_string(layout.size()) + " property slots");

    key(g, "properties");
    g.begin_array();
    for (i = 0; i < own; i++) {
	Pval *p = &o->propval[i];

	g.begin_object();
	key(g, "name");
	string(g, StrView(o->propdefs.l[i].name));
	key(g, "owner");
	obj(g, p->owner);
	key(g, "perms");
	string(g, perm_string(p->perms, false));
	if (p->var.type != TYPE_CLEAR) {
	    key(g, "value");
	    value(g, p->var);
	}
	g.end_object();
    }
    g.end_array();

    key(g, "overrides");
    g.begin_array();
    for (i = own; i < (int) o->nval; i++) {
	Object *d = layout[i].first;
	int j = layout[i].second;
	Pval *p = &o->propval[i];
	const std::vector<std::pair<Objid, short> >& slots = own_slots_of(d);
	if (j >= (int) slots.size())
	    throw jsonl_write_error("#" + std::to_string((long long) d->id)
				    + " has fewer property values than properties");
	short base_perms = slots[j].second;
	Objid base_owner = (base_perms & PF_CHOWN) ? o->owner : slots[j].first;
	bool clear = p->var.type == TYPE_CLEAR;

	if (clear && p->owner == base_owner && p->perms == base_perms)
	    continue;
	g.begin_object();
	key(g, "definer");
	obj(g, d->id);
	key(g, "name");
	string(g, StrView(d->propdefs.l[j].name));
	if (p->owner != base_owner) {
	    key(g, "owner");
	    obj(g, p->owner);
	}
	if (p->perms != base_perms) {
	    key(g, "perms");
	    string(g, perm_string(p->perms, false));
	}
	if (!clear) {
	    key(g, "value");
	    value(g, p->var);
	}
	g.end_object();
    }
    g.end_array();
    if (unloaded)
	db.unfault_propvals(o);

    g.end_object();
    line(g);
    objects++;
    if (anonymous)
	this->anonymous++;
}

/* Writes the anonymous objects found since slot DONE (writing them can
 * find more) and advances DONE.
 */
void
FlatFileDatabase::JsonlOut::anonymous_objects(Objid& done)
{
    Objid last;

    while ((last = db.last_used_objid()) > done) {
	for (Objid slot = done + 1; slot <= last; slot++)
	    if (db.valid(slot))
		object(slot, true);
	done = last;
    }
}

void
FlatFileDatabase::JsonlOut::runtime_record(const std::string& pending,
					   const std::string& tasks,
					   const std::string& conns)
{
    JsonWriter g;
    const std::pair<const char *, const std::string *> texts[] = {
	{"pending_finalization", &pending},
	{"task_queue", &tasks},
	{"connections", &conns},
    };

    g.begin_object();
    key(g, "t");
    key(g, "runtime");
    key(g, "server");
    key(g, our_server);
    key(g, "version");
    key(g, server_version);
    key(g, "data");
    g.begin_object();
    key(g, "db_version");
    g.integer(current_db_version);
    for (auto& t : texts) {
	key(g, t.first);
	if (is_valid_utf8(*t.second))
	    g.string(t.second->data(), t.second->size());
	else {
	    std::string b64 = b64_encode((const unsigned char *) t.second->data(),
					 t.second->size());

	    tagged_string(g, "bytes", b64.data(), b64.size());
	}
    }

    g.end_object();
    g.end_object();
    line(g);
}

static bool
ends_with(const char *s, const char *suffix)
{
    size_t n = strlen(s), m = strlen(suffix);

    return n >= m && !strcmp(s + n - m, suffix);
}

int
FlatFileDatabase::write_jsonl_file(FILE *f, const char *reason)
{
    Objid last_permanent = last_used_objid();
    std::string body_name = std::string(dump_db_name) + ".#jsonl#";
    FILE *body = fopen(body_name.c_str(), "w+");
    int ok = 1;

    /* The header lists the features the dump uses, which are known only
     * once everything else has been written: that goes into a scratch
     * file first. */
    if (body)
	unlink(body_name.c_str());
    else if (!(body = tmpfile())) {
	log_perror("Opening a scratch file for the JSONL dump");
	return 0;
    }

    JsonlOut out(*this, last_permanent, body);

    try {
	Objid oid, done;

	oklog("%s: Writing %d objects ...\n", reason, last_permanent + 1);
	for (oid = 0; oid <= last_permanent; oid++) {
	    if (valid(oid))
		out.object(oid, false);
	    if ((oid + 1) % 10000 == 0 || oid == last_permanent)
		oklog("%s: Done writing %d objects ...\n", reason, oid + 1);
	}
	done = last_permanent;
	out.anonymous_objects(done);

	oklog("%s: Writing values pending finalization, tasks and "
	      "connections ...\n", reason);
	std::string pending = capture_runtime_text(runtime.write_pending_finalization);
	std::string tasks = capture_runtime_text(runtime.write_task_queue);
	std::string conns = capture_runtime_text(runtime.write_connections);
	out.runtime_record(pending, tasks, conns);
	out.anonymous_objects(done);
	if (out.anonymous)
	    oklog("%s: Wrote %ld anonymous object%s\n", reason, out.anonymous,
		  out.anonymous == 1 ? "" : "s");

	{
	    JsonWriter g;

	    g.begin_object();
	    JsonlOut::key(g, "t");
	    JsonlOut::key(g, "end");
	    JsonlOut::key(g, "objects");
	    g.integer(out.objects);
	    g.end_object();
	    out.line(g);
	}

	/* The players: those in the list that are players, then any other
	 * players there are. */
	std::vector<Objid> players;
	std::unordered_set<Objid> listed;

	for (Num k = 1; k <= all_users_list.v.list[0].v.num; k++) {
	    Objid p = all_users_list.v.list[k].v.obj;

	    if (p >= 0 && p <= last_permanent && valid(p)
		&& (objects[p]->flags & (1 << FLAG_USER)) && listed.insert(p).second)
		players.push_back(p);
	}
	for (oid = 0; oid <= last_permanent; oid++)
	    if (valid(oid) && (objects[oid]->flags & (1 << FLAG_USER))
		&& listed.insert(oid).second)
		players.push_back(oid);
	if ((Num) players.size() != all_users_list.v.list[0].v.num)
	    errlog("%s: The list of players did not match the objects with "
		   "the player flag; writing %d players\n", reason,
		   (int) players.size());

	JsonWriter g;

	g.begin_object();
	JsonlOut::key(g, "t");
	JsonlOut::key(g, "header");
	JsonlOut::key(g, "format");
	JsonlOut::key(g, format_name);
	JsonlOut::key(g, "version");
	g.integer(format_version);
	JsonlOut::key(g, "source");
	g.begin_object();
	JsonlOut::key(g, "server");
	JsonlOut::key(g, our_server);
	JsonlOut::key(g, "version");
	JsonlOut::key(g, server_version);
	JsonlOut::key(g, "dialect");
	JsonlOut::key(g, our_server);
	g.end_object();
	JsonlOut::key(g, "features");
	g.begin_array();
	for (auto& feature : out.features)
	    JsonlOut::key(g, feature.c_str());
	g.end_array();
	JsonlOut::key(g, "max_object");
	g.integer((long) last_permanent);
	JsonlOut::key(g, "players");
	g.begin_array();
	for (Objid p : players)
	    out.obj(g, p);
	g.end_array();
	g.end_object();

	std::unique_ptr<JsonlSink> sink;

	if (ends_with(dump_db_name, ".gz")) {
#ifdef ENABLE_ZLIB
	    sink.reset(new JsonlGzipSink(f));
#else
	    errlog("%s: Built without zlib; writing %s uncompressed\n",
		   reason, dump_db_name);
#endif
	}
	if (!sink)
	    sink.reset(new JsonlFileSink(f));

	char buf[65536];
	size_t n;

	sink->write(g.text().data(), g.text().size());
	sink->write("\n", 1);
	if (fflush(body) != 0 || fseek(body, 0, SEEK_SET) != 0)
	    throw dbio_failed();
	while ((n = fread(buf, 1, sizeof(buf), body)) > 0)
	    sink->write(buf, n);
	if (ferror(body))
	    throw dbio_failed();
	sink->close();
    }
    catch (jsonl_write_error& e) {
	errlog("%s: Cannot write the JSONL dump: %s\n", reason, e.message.c_str());
	ok = 0;
    }
    catch (dbio_failed&) {
	ok = 0;
    }
    fclose(body);

    return ok;
}


/*********** Reading ***********/

/* Lines of the input, which may be compressed with gzip. */
class JsonlSource
{
public:
    JsonlSource() {}
    ~JsonlSource() {
#ifdef ENABLE_ZLIB
	if (_z)
	    gzclose(_z);
#endif
	if (_f)
	    fclose(_f);
    }

    bool open(const char *path) {
	unsigned char magic[2] = {0, 0};
	FILE *f = fopen(path, "rb");

	if (!f)
	    return false;
	size_t n = fread(magic, 1, 2, f);
	if (n == 2 && magic[0] == 0x1f && magic[1] == 0x8b) {
	    fclose(f);
#ifdef ENABLE_ZLIB
	    _z = gzopen(path, "rb");
	    return _z != nullptr;
#else
	    errlog("LOADING: %s is compressed, and this server was built "
		   "without zlib\n", path);
	    return false;
#endif
	}
	rewind(f);
	_f = f;
	return true;
    }

    /* The next line without its newline; false at the end. */
    bool next(std::string& out) {
	out.clear();
	for (;;) {
	    if (_pos == _len && !fill())
		return !out.empty();
	    const char *start = _buf + _pos;
	    const char *nl = (const char *) memchr(start, '\n', _len - _pos);

	    if (nl) {
		out.append(start, nl - start);
		_pos += nl - start + 1;
		return true;
	    }
	    out.append(start, _len - _pos);
	    _pos = _len;
	}
    }

    bool failed() const { return _error; }

private:
    bool fill() {
	_pos = 0;
#ifdef ENABLE_ZLIB
	if (_z) {
	    int n = gzread(_z, _buf, sizeof(_buf));

	    if (n < 0)
		_error = true;
	    _len = n > 0 ? n : 0;
	    return _len > 0;
	}
#endif
	_len = fread(_buf, 1, sizeof(_buf), _f);
	if (_len == 0 && ferror(_f))
	    _error = true;
	return _len > 0;
    }

    FILE *_f = nullptr;
#ifdef ENABLE_ZLIB
    gzFile _z = nullptr;
#endif
    char _buf[65536];
    size_t _pos = 0, _len = 0;
    bool _error = false;
};

static const JNode&
need(const JNode& n, const char *key)
{
    const JNode *v = n.kind == JNode::OBJ ? n.get(key) : nullptr;

    if (!v)
	throw json_load_error(std::string("missing \"") + key + "\"");
    return *v;
}

static JNode *
get_mut(JNode& n, const char *key)
{
    for (auto& f : n.fields)
	if (f.first == key)
	    return &f.second;
    return nullptr;
}

/* Is N, if present, something other than null? */
static bool
given(const JNode *n)
{
    return n && n->kind != JNode::NUL;
}

static const std::string&
as_string(const JNode& n, const char *what)
{
    if (n.kind != JNode::STR)
	throw json_load_error(std::string(what) + " is not a string");
    return n.text;
}

/* N as a 64-bit integer, as the format has them. */
static int64_t
as_int64(const JNode& n, const char *what)
{
    char *end;
    long long v;

    if (n.kind != JNode::NUM || n.text.find_first_of(".eE") != std::string::npos)
	throw json_load_error(std::string(what) + " is not an integer");
    errno = 0;
    v = strtoll(n.text.c_str(), &end, 10);
    if (errno == ERANGE || *end != '\0')
	throw json_load_error(std::string(what) + " is out of range: " + n.text);
    return v;
}

/* N as an integer of this server, which has 32 bits. */
static int64_t
as_int(const JNode& n, const char *what)
{
    int64_t v = as_int64(n, what);

    if (v < std::numeric_limits<Num>::min() || v > std::numeric_limits<Num>::max())
	throw json_load_error(std::string(what) + " is out of range: " + n.text);
    return v;
}

static const JNode&
as_array(const JNode& n, const char *what)
{
    if (n.kind != JNode::ARR)
	throw json_load_error(std::string(what) + " is not an array");
    return n;
}

/* The tag and contents of a single-key object, or false. */
static bool
tagged(const JNode& n, const std::string **tag, const JNode **v)
{
    if (n.kind != JNode::OBJ || n.fields.size() != 1)
	return false;
    *tag = &n.fields[0].first;
    *v = &n.fields[0].second;
    return true;
}

static Objid
as_obj_number(const JNode& v, const char *what)
{
    int64_t n = as_int(v, what);

    if (n < INT32_MIN || n > INT32_MAX)
	throw json_load_error(std::string(what) + " does not fit in 32 bits");
    return (Objid) n;
}

/* N from {"obj":N}. */
static Objid
as_objref(const JNode& n, const char *what)
{
    const std::string *tag;
    const JNode *v;

    if (tagged(n, &tag, &v) && *tag == "obj")
	return as_obj_number(*v, what);
    if (tagged(n, &tag, &v) && *tag == "uuobj")
	throw json_load_error(std::string(what) + " is a UUID object, which "
			      "Stunt does not have (feature uuobjid)");
    throw json_load_error(std::string(what) + " is not {\"obj\":N}");
}

/* The fold of a property name, by which properties are matched. */
static std::string
name_key(const std::string& name)
{
    return utf8_fold(name.data(), (int) name.size());
}

static int
parse_perms(const std::string& s, bool verb, bool *clobber)
{
    int perms = 0;

    for (char c : s) {
	bool found = false;

	if (verb) {
	    for (auto& l : verb_perm_letters)
		if (c == l.letter)
		    perms |= l.bit, found = true;
	} else {
	    for (auto& l : prop_perm_letters)
		if (c == l.letter)
		    perms |= l.bit, found = true;
	    if (c == 'o' && clobber) {
		*clobber = true;
		found = true;
	    }
	}
	if (!found)
	    throw json_load_error(std::string("unknown permission '") + c
				  + "' in \"" + s + "\"");
    }
    return perms;
}

class FlatFileDatabase::JsonlIn
{
public:
    JsonlIn(FlatFileDatabase& db, bool substitute)
	: db(db), substitute(substitute) {}

    FlatFileDatabase& db;
    const bool substitute;
    std::map<std::string, long> substitutions;
    Objid max_object = -1;
    Objid base = 0;		/* the slot of anonymous object 0 */

    /* A property value or override, placed once everything is loaded. */
    struct Prop {
	bool own;
	Objid definer;		/* of an override */
	std::string name;
	bool has_owner = false, has_perms = false;
	Objid owner = NOTHING;
	short perms = 0;
	bool has_value = false;
	Var value;

	Prop() { value.type = TYPE_NONE; }
    };

    /* An object record. */
    struct Rec {
	Object *o;
	Objid slot;
	bool anonymous;
	bool has_contents = false, has_children = false;
	std::vector<Objid> contents, children;	/* the hints */
	std::vector<Prop> props;	/* those it defines first, in order */
	std::vector<std::pair<Objid, short> > own;
				/* the owners and permissions of those */
    };
    std::vector<Rec> recs;
    std::unordered_map<Object *, size_t> rec_of;

    std::vector<char> numbered_seen;
    std::vector<Var> anon_holds;	/* by anonymous id, for those with records */

    std::vector<Objid> players;
    std::unique_ptr<JNode> runtime_data;

    /* WHAT cannot be loaded as it is.  Under `fail' throws; under
     * `substitute' counts KIND, and the caller replaces it. */
    void substitution(const std::string& kind, const std::string& what) {
	if (!substitute)
	    throw json_load_error(what + " (" + kind + "; with "
				  "MOO_JSONL_POLICY=substitute in the "
				  "environment, it would be replaced)");
	substitutions[kind]++;
    }

    Var value(const JNode& n);
    Var anonymous(int64_t id);
    void header(const JNode& rec);
    void object_record(JNode& rec);
    void verbs(const JNode& list, Object *o, Objid slot);
    void props(JNode& rec, Rec& r);
    void finish_hierarchy(void);
    void finish_players(void);
    void finish_props(void);
    void finish_runtime(void);
    void check_anonymous(void);
    void release(void);
};

/* The anonymous object with dump id ID (a new reference). */
Var
FlatFileDatabase::JsonlIn::anonymous(int64_t id)
{
    if (id < 0 || id > (int64_t) INT32_MAX - base)
	throw json_load_error("anonymous object id out of range: "
			      + std::to_string((long long) id));
    return db.priv_anon_from_dump_id(base + (Objid) id);
}

Var
FlatFileDatabase::JsonlIn::value(const JNode& n)
{
    const std::string *tagp;
    const JNode *vp;
    Var r;

    switch (n.kind) {
    case JNode::NUM:
	{
	    int64_t v = as_int64(n, "an integer");

	    /* ToastStunt's are 64 bits, and it sets #0.maxint and
	     * #0.minint to its own limits. */
	    if (v < std::numeric_limits<Num>::min()
		|| v > std::numeric_limits<Num>::max()) {
		substitution("integer_out_of_range", "the integer " + n.text
			     + " does not fit in 32 bits");
		v = v < 0 ? std::numeric_limits<Num>::min()
			  : std::numeric_limits<Num>::max();
	    }
	    return Var::new_int((Num) v);
	}
    case JNode::BOOL:
	substitution("bool", "a boolean is not a value this server has");
	return Var::new_int(n.b ? 1 : 0);
    case JNode::STR:
	if (!is_valid_utf8(n.text))
	    throw json_load_error("a string is not valid UTF-8");
	r.type = TYPE_STR;
	r.v.str = str_intern(n.text);
	return r;
    case JNode::ARR:
	r = new_list(n.items.size());
	for (size_t i = 0; i < n.items.size(); i++)
	    r.v.list[i + 1] = value(n.items[i]);
	return r;
    case JNode::OBJ:
	break;
    default:
	throw json_load_error("null is not a value");
    }

    if (!tagged(n, &tagp, &vp))
	throw json_load_error("a value object must have exactly one key");
    const std::string& tag = *tagp;
    const JNode& v = *vp;

    if (tag == "obj")
	return Var::new_obj(as_obj_number(v, "an object number"));
    if (tag == "anon") {
	if (v.kind == JNode::NUL) {
	    r.type = TYPE_ANON;
	    r.v.anon = nullptr;
	    return r;
	}
	return anonymous(as_int(v, "an anonymous object id"));
    }
    if (tag == "float") {
	if (v.kind != JNode::NUM)
	    throw json_load_error("a float is not a number");
	double d = strtod(v.text.c_str(), 0);
	if (!std::isfinite(d))
	    throw json_load_error("a float is out of range: " + v.text);
	return new_float(d);
    }
    if (tag == "err") {
	std::string name;
	bool payload = false;

	if (v.kind == JNode::STR)
	    name = v.text;
	else if (v.kind == JNode::OBJ) {
	    name = as_string(need(v, "name"), "an error's name");
	    payload = given(v.get("msg")) || given(v.get("value"));
	} else
	    throw json_load_error("an error is neither a name nor an object");
	int e = parse_error(name.c_str());
	r.type = TYPE_ERR;
	if (e < 0) {
	    substitution("custom_errors", "the error " + name + " is not one Stunt has");
	    r.v.err = E_NONE;
	} else {
	    if (payload)
		substitution("error_payloads", "the error " + name + " has a message or value");
	    r.v.err = (enum error) e;
	}
	return r;
    }
    if (tag == "map") {
	as_array(v, "a map");
	r = new_map();
	for (auto& kv : v.items) {
	    Var key, old;

	    if (kv.kind != JNode::ARR || kv.items.size() != 2)
		throw json_load_error("a map entry is not a [key, value] pair");
	    key = value(kv.items[0]);
	    if (key.type == TYPE_LIST || key.type == TYPE_MAP
		|| key.type == TYPE_NONE || key.type == TYPE_CLEAR) {
		free_var(key);
		free_var(r);
		throw json_load_error("a map key is a list, a map or no value");
	    }
	    if (key.type == TYPE_ANON) {
		/* Anonymous objects cannot be map keys here. */
		free_var(key);
		substitution("map_key_anonymous",
			     "a map has an anonymous object as a key");
		continue;
	    }
	    if (maplookup(r, key, &old, 0))
		substitution("map_key_collision", "a map has two keys that are equal as Stunt compares them");	/* the last one stays */
	    r = mapinsert(r, key, value(kv.items[1]));
	}
	return r;
    }
    if (tag == "bytes") {
	std::string raw;

	if (v.kind != JNode::STR || !b64_decode(v.text, raw))
	    throw json_load_error("invalid base64 in \"bytes\"");
	return bytes_new(raw.data(), raw.size());
    }
    if (tag == "color") {
	uint32_t c;
	const std::string& s = as_string(v, "a colour");
	size_t skip = !s.empty() && s[0] == '#';

	if (!color_parse(s.data() + skip, (int) (s.size() - skip), &c))
	    throw json_load_error("invalid colour \"" + s + "\"");
	r.type = TYPE_COLOR;
	r.v.color = c;
	return r;
    }
    if (tag == "waif") {
	substitution("waif", "a waif is not a value this server has");
	return Var::new_obj(NOTHING);
    }
    if (tag == "sym") {
	substitution("symbol", "the symbol " + as_string(v, "a symbol") + " is not a Stunt value");
	r.type = TYPE_STR;
	r.v.str = str_intern(as_string(v, "a symbol"));
	return r;
    }
    if (tag == "none") {
	r.type = TYPE_NONE;
	return r;
    }
    if (tag == "uuobj")
	throw json_load_error("UUID objects cannot be represented (feature uuobjid)");
    if (tag == "flyweight")
	throw json_load_error("flyweights cannot be represented (feature flyweight)");
    if (tag == "lambda")
	throw json_load_error("lambdas cannot be represented (feature lambda)");
    throw json_load_error("unknown value tag \"" + tag + "\"");
}

static const std::set<std::string> supported_features = {
    "anon", "anonymous_flag", "bytes", "color", "float", "map",
    "multiple_inheritance",
};
static const std::set<std::string> substitutable_features = {
    "bool", "clobber", "custom_errors", "error_payloads", "native_verbs",
    "symbol", "waif",
};

void
FlatFileDatabase::JsonlIn::header(const JNode& rec)
{
    if (rec.kind != JNode::OBJ || !rec.get("t") || rec.get("t")->text != "header")
	throw json_load_error("the first record is not a header");
    if (as_string(need(rec, "format"), "\"format\"") != format_name)
	throw json_load_error("not a moo-jsonl file");
    if (as_int(need(rec, "version"), "\"version\"") != format_version)
	throw json_load_error("unsupported moo-jsonl version " + need(rec, "version").text);

    const JNode *source = rec.get("source");
    if (source && source->kind == JNode::OBJ) {
	const JNode *server = source->get("server");
	const JNode *version = source->get("version");
	const JNode *dialect = source->get("dialect");

	oklog("LOADING: (written by %s %s, dialect %s)\n",
	      server && server->kind == JNode::STR ? server->text.c_str() : "?",
	      version && version->kind == JNode::STR ? version->text.c_str() : "?",
	      dialect && dialect->kind == JNode::STR ? dialect->text.c_str() : "?");
    }

    const JNode *features = rec.get("features");
    if (features) {
	for (auto& f : as_array(*features, "\"features\"").items) {
	    const std::string& name = as_string(f, "a feature");

	    if (supported_features.count(name))
		continue;
	    if (substitutable_features.count(name)) {
		if (!substitute)
		    throw json_load_error("the dump uses " + name + ", which "
					  "Stunt does not have (with "
					  "MOO_JSONL_POLICY=substitute in the "
					  "environment, it would be replaced)");
	    } else if (name == "uuobjid" || name == "flyweight"
		       || name == "lambda" || name == "named_preposition")
		throw json_load_error("the dump uses " + name + ", which "
				      "Stunt does not have");
	    else if (!substitute)
		throw json_load_error("the dump uses the unknown feature " + name);
	    else
		errlog("LOADING: The dump uses the unknown feature %s\n",
		       name.c_str());
	}
    }

    int64_t m = as_int(need(rec, "max_object"), "\"max_object\"");
    if (m < -1 || m >= INT32_MAX)
	throw json_load_error("\"max_object\" is out of range");
    max_object = (Objid) m;
    base = max_object + 1;

    for (auto& p : as_array(need(rec, "players"), "\"players\"").items)
	players.push_back(as_objref(p, "a player"));
}

void
FlatFileDatabase::JsonlIn::verbs(const JNode& list, Object *o, Objid slot)
{
    o->nverbdefs = list.items.size();
    o->verbdefs = nullptr;
    if (o->nverbdefs > 0) {
	o->verbdefs = (Verbdef *) mymalloc(o->nverbdefs * sizeof(Verbdef), M_VERBDEF);
	for (int i = 0; i < o->nverbdefs; i++) {
	    o->verbdefs[i].name = Str::null();
	    o->verbdefs[i].program = nullptr;
	}
    }
    for (int i = 0; i < o->nverbdefs; i++) {
	const JNode& vn = list.items[i];
	Verbdef *v = &o->verbdefs[i];
	std::string names;

	if (vn.kind != JNode::OBJ)
	    throw json_load_error("a verb is not an object");
	for (auto& n : as_array(need(vn, "names"), "a verb's \"names\"").items) {
	    const std::string& s = as_string(n, "a verb name");

	    if (!is_valid_utf8(s))
		throw json_load_error("a verb name is not valid UTF-8");
	    if (!names.empty())
		names += ' ';
	    names += s;
	}
	v->name = str_intern(names);
	v->owner = as_objref(need(vn, "owner"), "a verb's owner");

	int perms = parse_perms(as_string(need(vn, "perms"), "a verb's \"perms\""),
				true, nullptr);
	const JNode& args = as_array(need(vn, "args"), "a verb's \"args\"");
	int spec[2];

	if (args.items.size() != 2)
	    throw json_load_error("a verb's \"args\" is not [dobj, iobj]");
	for (int k = 0; k < 2; k++) {
	    const std::string& s = as_string(args.items[k], "an argument specifier");

	    for (spec[k] = 0; spec[k] < 3 && s != arg_spec_names[spec[k]]; spec[k]++)
		;
	    if (spec[k] == 3)
		throw json_load_error("unknown argument specifier \"" + s + "\"");
	}
	v->perms = (short) (perms | (spec[0] << DOBJSHIFT) | (spec[1] << IOBJSHIFT));

	const std::string& prep = as_string(need(vn, "prep"), "a verb's \"prep\"");
	if (prep == "any")
	    v->prep = PREP_ANY;
	else if (prep == "none")
	    v->prep = PREP_NONE;
	else {
	    db_prep_spec p = match_prep(prep.c_str());

	    if (p < 0 || strcasecmp(unparse_prep(p), prep.c_str()))
		throw json_load_error("unknown preposition \"" + prep + "\"");
	    v->prep = p;
	}

	/* The program. */
	const JNode *native = vn.get("native");
	const JNode *code = vn.get("code");
	const JNode *form = vn.get("code_form");

	if (given(native)) {
	    substitution("native_verbs", "verb " + std::to_string(i) + " (" + names + ") is native code");
	    v->program = db.program_from_source("", false, slot, i);
	} else if (given(code)) {
	    std::string text;
	    bool written = given(form) && as_string(*form, "\"code_form\"") == "source";

	    if (given(form) && !written && form->text != "listing")
		throw json_load_error("unknown \"code_form\" \"" + form->text + "\"");
	    for (auto& l : as_array(*code, "a verb's \"code\"").items) {
		const std::string& s = as_string(l, "a line of code");

		if (!is_valid_utf8(s))
		    throw json_load_error("a line of code is not valid UTF-8");
		text += s;
		text += '\n';
	    }
	    v->program = db.program_from_source(text, written, slot, i);
	    if (!v->program) {
		errlog("LOADING: Cannot compile verb %d (%s) of %s%d\n",
		       i, names.c_str(), slot >= base ? "anonymous object " : "#",
		       slot >= base ? slot - base : slot);
		substitution("unparsable_verbs", "verb " + std::to_string(i) + " (" + names + ") does not compile");
		v->program = db.program_from_source("", false, slot, i);
	    }
	}
	/* else unprogrammed */
    }
}

void
FlatFileDatabase::JsonlIn::props(JNode& rec, Rec& r)
{
    Object *o = r.o;
    std::unordered_set<std::string> seen;
    JNode *list;

    /* The properties it defines, in order. */
    list = get_mut(rec, "properties");
    std::vector<JNode *> own;
    if (list) {
	as_array(*list, "\"properties\"");
	for (auto& p : list->items)
	    own.push_back(&p);
    }
    o->propdefs.cur_length = o->propdefs.max_length = own.size();
    o->propdefs.l = own.empty() ? nullptr
	: (Propdef *) mymalloc(own.size() * sizeof(Propdef), M_PROPDEF);

    auto read_slot = [this](JNode& pn, Prop& p, bool own) {
	JNode *owner = get_mut(pn, "owner");
	JNode *perms = get_mut(pn, "perms");
	JNode *value = get_mut(pn, "value");

	if (own || given(owner)) {
	    p.owner = as_objref(own ? need(pn, "owner") : *owner, "a property's owner");
	    p.has_owner = true;
	}
	if (own || given(perms)) {
	    bool clobber = false;

	    p.perms = (short) parse_perms(as_string(own ? need(pn, "perms") : *perms,
						    "a property's \"perms\""),
					  false, &clobber);
	    p.has_perms = true;
	    if (clobber)
		substitution("clobber", "a property has the permission o");
	}
	if (value) {
	    const std::string *tag;
	    const JNode *v;

	    if (tagged(*value, &tag, &v) && *tag == "none")
		throw json_load_error("a property's value is {\"none\":true}; "
				      "a clear property has no \"value\"");
	    p.has_value = true;
	    p.value = this->value(*value);
	}
    };

    for (size_t i = 0; i < own.size(); i++) {
	JNode& pn = *own[i];
	Prop p;

	if (pn.kind != JNode::OBJ)
	    throw json_load_error("a property is not an object");
	p.own = true;
	p.definer = NOTHING;
	p.name = as_string(need(pn, "name"), "a property's name");
	if (!is_valid_utf8(p.name))
	    throw json_load_error("a property name is not valid UTF-8");
	if (!seen.insert(name_key(p.name)).second)
	    throw json_load_error("the property \"" + p.name + "\" is defined twice");
	o->propdefs.l[i] = db.priv_new_propdef(str_intern(p.name));
#define CHECK_PROP_NAME(PROPERTY, property) str_caseeq(o->propdefs.l[i].name, #property) ||
	if (BUILTIN_PROPERTIES(CHECK_PROP_NAME) 0)
	    oklog("DB_WARNING: Property %s has a reserved name\n", p.name.c_str());
#undef CHECK_PROP_NAME
	read_slot(pn, p, true);
	r.own.push_back(std::make_pair(p.owner, p.perms));
	r.props.push_back(std::move(p));
    }

    list = get_mut(rec, "overrides");
    if (list && as_array(*list, "\"overrides\"").kind == JNode::ARR)
	for (auto& pn : list->items) {
	    Prop p;

	    if (pn.kind != JNode::OBJ)
		throw json_load_error("an override is not an object");
	    p.own = false;
	    p.definer = as_objref(need(pn, "definer"), "an override's definer");
	    p.name = as_string(need(pn, "name"), "an override's name");
	    read_slot(pn, p, false);
	    if (p.has_owner || p.has_perms || p.has_value)
		r.props.push_back(std::move(p));
	    /* else only metadata, which Stunt does not have */
	}
}

static std::vector<Objid>
objref_list(const JNode& n, const char *what)
{
    std::vector<Objid> out;

    for (auto& i : as_array(n, what).items)
	out.push_back(as_objref(i, what));
    return out;
}

void
FlatFileDatabase::JsonlIn::object_record(JNode& rec)
{
    const JNode& idn = need(rec, "id");
    const std::string *tag;
    const JNode *v;
    Object *o;
    Objid slot;
    bool anon;

    if (!tagged(idn, &tag, &v))
	throw json_load_error("\"id\" is not an object reference");
    if (*tag == "obj") {
	slot = as_obj_number(*v, "\"id\"");
	if (slot < 0 || slot > max_object)
	    throw json_load_error("#" + std::to_string((long long) slot)
				  + " is not between #0 and max_object");
	if (numbered_seen[slot])
	    throw json_load_error("two records for #" + std::to_string((long long) slot));
	numbered_seen[slot] = 1;

	/* Allocated in its own slot (see priv_anon_from_dump_id()).  Its
	 * nonce is older than any anonymous object's, which get theirs in
	 * priv_after_load(). */
	int saved = db.num_objects;
	db.num_objects = slot;
	o = db.priv_new_object();
	db.num_objects = saved;
	db.priv_assign_nonce(o);
	anon = false;
    } else if (*tag == "anon") {
	if (v->kind == JNode::NUL)
	    throw json_load_error("{\"anon\":null} is not the id of a record");
	int64_t id = as_int(*v, "\"id\"");
	Var hold = anonymous(id);

	if ((size_t) id < anon_holds.size() && anon_holds[id].type == TYPE_ANON) {
	    free_var(hold);
	    throw json_load_error("two records for anonymous object "
				  + std::to_string((long long) id));
	}
	if ((size_t) id >= anon_holds.size())
	    anon_holds.resize(id + 1, none);
	anon_holds[id] = hold;
	slot = base + (Objid) id;
	o = db.objects[slot];
	anon = true;
    } else if (*tag == "uuobj")
	throw json_load_error("a UUID object cannot be represented (feature uuobjid)");
    else
	throw json_load_error("\"id\" is not an object reference");

    Rec r;
    r.o = o;
    r.slot = slot;
    r.anonymous = anon;

    const std::string& name = as_string(need(rec, "name"), "\"name\"");
    if (!is_valid_utf8(name))
	throw json_load_error("\"name\" is not valid UTF-8");
    o->name = str_intern(name);

    o->flags = 0;
    for (auto& f : as_array(need(rec, "flags"), "\"flags\"").items) {
	const std::string& s = as_string(f, "a flag");
	bool found = false;

	for (auto& fl : flag_names)
	    if (s == fl.name)
		o->flags |= 1 << fl.flag, found = true;
	if (!found)
	    substitution("object_flag:" + s, "the object flag \"" + s + "\" is not one Stunt has");
    }

    o->owner = as_objref(need(rec, "owner"), "\"owner\"");
    Objid location = as_objref(need(rec, "location"), "\"location\"");
    if (anon && location != NOTHING) {
	errlog("LOADING: Anonymous object %d cannot have a location\n",
	       slot - base);
	substitution("anonymous_location", "an anonymous object has a location");
	location = NOTHING;
    }
    o->location = Var::new_obj(location);

    std::vector<Objid> parents = objref_list(need(rec, "parents"), "a parent");
    if (parents.empty())
	o->parents = var_ref(nothing);
    else if (parents.size() == 1)
	o->parents = Var::new_obj(parents[0]);
    else {
	o->parents = new_list(parents.size());
	for (size_t i = 0; i < parents.size(); i++)
	    o->parents.v.list[i + 1] = Var::new_obj(parents[i]);
    }
    o->contents = new_list(0);
    o->children = new_list(0);

    const JNode *hint;
    if (given(hint = rec.get("contents"))) {
	r.contents = objref_list(*hint, "an entry of \"contents\"");
	r.has_contents = true;
    }
    if (given(hint = rec.get("children"))) {
	r.children = objref_list(*hint, "an entry of \"children\"");
	r.has_children = true;
    }

    /* (This server keeps no `last_move'.) */

    o->propdefs.cur_length = o->propdefs.max_length = 0;
    o->propdefs.l = nullptr;
    o->nval = 0;
    o->propval = nullptr;
    o->nverbdefs = 0;
    o->verbdefs = nullptr;

    const JNode *verbs_n = rec.get("verbs");
    if (verbs_n)
	verbs(as_array(*verbs_n, "\"verbs\""), o, slot);
    props(rec, r);

    rec_of[o] = recs.size();
    recs.push_back(std::move(r));
}

/* Orders DERIVED (members in ascending order) by HINT: the members it
 * names first, in its order, then the rest.
 */
static Var
ordered_list(const std::vector<Objid>& derived,
	     const std::vector<Objid>* hint, Objid of, const char *what)
{
    std::vector<Objid> order;

    if (hint) {
	std::unordered_set<Objid> members(derived.begin(), derived.end()), used;
	int ignored = 0;

	for (Objid h : *hint)
	    if (members.count(h) && used.insert(h).second)
		order.push_back(h);
	    else
		ignored++;
	if (ignored)
	    errlog("LOADING: Ignored %d entr%s of #%d.%s that do%s not "
		   "belong there\n", ignored, ignored == 1 ? "y" : "ies", of,
		   what, ignored == 1 ? "es" : "");
	for (Objid d : derived)
	    if (!used.count(d))
		order.push_back(d);
    } else
	order = derived;

    Var r = new_list(order.size());
    for (size_t i = 0; i < order.size(); i++)
	r.v.list[i + 1] = Var::new_obj(order[i]);
    return r;
}

void
FlatFileDatabase::JsonlIn::finish_hierarchy(void)
{
    std::vector<std::vector<Objid> > contents(base), children(base);
    Var parent;
    int i, c;

    for (Objid oid = 0; oid < base; oid++) {
	Object *o = db.objects[oid];

	if (!o)
	    continue;
	if (o->parents.type == TYPE_LIST) {
	    FOR_EACH(parent, o->parents, i, c)
		if (parent.v.obj >= 0 && parent.v.obj < base && db.objects[parent.v.obj])
		    children[parent.v.obj].push_back(oid);
	} else if (o->parents.v.obj >= 0 && o->parents.v.obj < base
		   && db.objects[o->parents.v.obj])
	    children[o->parents.v.obj].push_back(oid);
	Objid l = o->location.v.obj;
	if (l >= 0 && l < base && db.objects[l])
	    contents[l].push_back(oid);
    }
    for (Rec& r : recs) {
	if (r.anonymous)
	    continue;	/* anonymous objects are nobody's children */
	free_var(r.o->contents);
	free_var(r.o->children);
	r.o->contents = ordered_list(contents[r.slot],
				     r.has_contents ? &r.contents : nullptr,
				     r.slot, "contents");
	r.o->children = ordered_list(children[r.slot],
				     r.has_children ? &r.children : nullptr,
				     r.slot, "children");
    }
}

void
FlatFileDatabase::JsonlIn::finish_players(void)
{
    std::vector<Objid> list;
    std::unordered_set<Objid> listed;
    bool mismatch = false;

    for (Objid p : players) {
	bool exists = p >= 0 && p < base && db.objects[p];

	if (!exists || !listed.insert(p).second) {
	    mismatch = true;
	    continue;
	}
	if (!(db.objects[p]->flags & (1 << FLAG_USER))) {
	    mismatch = true;
	    if (!substitute)
		continue;
	    db.objects[p]->flags |= 1 << FLAG_USER;
	}
	list.push_back(p);
    }
    for (Objid oid = 0; oid < base; oid++)
	if (db.objects[oid] && (db.objects[oid]->flags & (1 << FLAG_USER))
	    && listed.insert(oid).second) {
	    mismatch = true;
	    list.push_back(oid);
	}
    if (mismatch)
	substitution("player_list_repair", "the header's players are not the objects with the player flag");

    Var users = new_list(list.size());
    for (size_t k = 0; k < list.size(); k++)
	users.v.list[k + 1] = Var::new_obj(list[k]);
    db.priv_set_all_users(users);
}

void
FlatFileDatabase::JsonlIn::finish_props(void)
{
    std::vector<std::pair<Object *, int> > layout;

    for (Rec& r : recs) {
	Object *o = r.o;
	std::map<std::pair<Object *, std::string>, int> slot_of;
	Objid shown = r.anonymous ? r.slot - base : r.slot;
	const char *kind = r.anonymous ? "anonymous object " : "#";

	db.priv_property_layout(o, layout);
	o->nval = layout.size();
	o->propval = o->nval ? (Pval *) mymalloc(o->nval * sizeof(Pval), M_PVAL) : nullptr;
	for (size_t i = 0; i < layout.size(); i++) {
	    Object *d = layout[i].first;
	    int j = layout[i].second;
	    Pval *slot = &o->propval[i];

	    StrView name(d->propdefs.l[j].name);

	    slot_of[std::make_pair(d, name_key(std::string(name.p, name.len)))] = i;
	    slot->var.type = TYPE_CLEAR;
	    slot->cache = 0;
	    if (d == o) {
		slot->owner = r.own[j].first;
		slot->perms = r.own[j].second;
	    } else {
		/* The baseline: the definer's own slot, owned by this
		 * object's owner if it has `c'. */
		auto it = rec_of.find(d);

		if (it == rec_of.end() || j >= (int) recs[it->second].own.size())
		    throw json_load_error("an ancestor of " + std::string(kind)
					  + std::to_string((long long) shown)
					  + " has no record");
		const std::pair<Objid, short>& own = recs[it->second].own[j];

		slot->perms = own.second;
		slot->owner = (own.second & PF_CHOWN) ? o->owner : own.first;
	    }
	}

	for (Prop& p : r.props) {
	    int i;

	    if (p.own)
		i = slot_of[std::make_pair(o, name_key(p.name))];
	    else {
		Object *d = (p.definer >= 0 && p.definer < base)
			    ? db.objects[p.definer] : nullptr;
		auto it = slot_of.find(std::make_pair(d, name_key(p.name)));

		if (!d || d == o || it == slot_of.end()) {
		    errlog("LOADING: %s%d has an override of \"%s\" "
			   "from #%d, which it does not inherit\n",
			   kind, shown, p.name.c_str(), p.definer);
		    substitution("override_not_inherited", "an override of a property the object does not inherit");
		    free_var(p.value);
		    p.value.type = TYPE_NONE;
		    continue;
		}
		i = it->second;
	    }

	    Pval *slot = &o->propval[i];
	    if (p.has_owner)
		slot->owner = p.owner;
	    if (p.has_perms)
		slot->perms = p.perms;
	    if (p.has_value) {
		slot->var = p.value;
		p.value.type = TYPE_NONE;	/* now the slot's */
	    }
	}
	r.props.clear();
	r.props.shrink_to_fit();
    }
}

void
FlatFileDatabase::JsonlIn::finish_runtime(void)
{
    if (!runtime_data)
	return;

    const JNode *version = runtime_data->get("db_version");
    const std::pair<const char *, const std::function<int(DbReader&)> *> texts[] = {
	{"pending_finalization", &db.runtime.read_pending_finalization},
	{"task_queue", &db.runtime.read_task_queue},
	{"connections", &db.runtime.read_connections},
    };
    bool any = false;

    for (auto& t : texts)
	any = any || given(runtime_data->get(t.first));
    if (!any)
	return;
    if (!given(version) || !db.accept_stored_db_version(as_int(*version, "\"db_version\"")))
	throw json_load_error("the runtime record's db_version is missing or "
			      "not one this server reads");

    for (auto& t : texts) {
	const JNode *n = runtime_data->get(t.first);
	std::string text;
	const std::string *tag;
	const JNode *v;

	if (!given(n))
	    continue;
	if (n->kind == JNode::STR)
	    text = n->text;
	else if (!tagged(*n, &tag, &v) || *tag != "bytes" || v->kind != JNode::STR
		 || !b64_decode(v->text, text))
	    throw json_load_error(std::string("the runtime record's ") + t.first
				  + " is neither a string nor bytes");
	oklog("LOADING: Reading %s ...\n",
	      !strcmp(t.first, "pending_finalization") ? "values pending finalization"
	      : !strcmp(t.first, "task_queue") ? "forked and suspended tasks"
	      : "list of formerly active connections");
	if (!replay_runtime_text(*t.second, text))
	    throw json_load_error(std::string("cannot read the runtime record's ")
				  + t.first);
    }
}

/* Every anonymous object referred to must have its record. */
void
FlatFileDatabase::JsonlIn::check_anonymous(void)
{
    for (Objid slot = base; slot < db.max_objects; slot++) {
	size_t id = slot - base;

	if (db.objects[slot]
	    && (id >= anon_holds.size() || anon_holds[id].type != TYPE_ANON))
	    throw json_load_error("anonymous object " + std::to_string(id)
				  + " is referred to but has no record");
    }
}

/* Drops the references the loader holds to anonymous objects. */
void
FlatFileDatabase::JsonlIn::release(void)
{
    for (Var& a : anon_holds)
	free_var(a);
    anon_holds.clear();
}

int
FlatFileDatabase::read_jsonl_file(void)
{
    const char *policy = getenv("MOO_JSONL_POLICY");
    bool substitute = policy && !strcasecmp(policy, "substitute");
    JsonlSource src;
    JsonlIn in(*this, substitute);
    std::string line;
    JNode rec;
    long lineno = 0, objects_seen = 0;
    bool ended = false;

    if (policy && !substitute && strcasecmp(policy, "fail"))
	errlog("LOADING: MOO_JSONL_POLICY is neither \"fail\" nor \"substitute\"; "
	       "using \"fail\"\n");
    if (!src.open(input_db_name)) {
	errlog("READ_JSONL_FILE: Cannot open %s\n", input_db_name);
	return 0;
    }

    try {
	/* The header. */
	do {
	    if (!src.next(line))
		throw json_load_error("no header");
	    lineno++;
	} while (line.find_first_not_of(" \t\r") == std::string::npos);
	rec = JNode();
	JsonParser(line.data(), line.size()).parse(rec);
	in.header(rec);

	in.numbered_seen.assign(in.base, 0);
	extend(in.base + 1);
	num_objects = in.base;

	oklog("LOADING: Reading objects ...\n");
	while (src.next(line)) {
	    lineno++;
	    if (line.find_first_not_of(" \t\r") == std::string::npos)
		continue;
	    if (ended)
		throw json_load_error("a record after the end record");
	    rec = JNode();
	    JsonParser(line.data(), line.size()).parse(rec);
	    if (rec.kind != JNode::OBJ)
		throw json_load_error("a record is not an object");
	    const std::string& t = as_string(need(rec, "t"), "\"t\"");

	    if (t == "object") {
		in.object_record(rec);
		if (++objects_seen % 10000 == 0)
		    oklog("LOADING: Done reading %ld objects ...\n", objects_seen);
	    } else if (t == "runtime") {
		if (in.runtime_data)
		    throw json_load_error("a second runtime record");
		const JNode *server = rec.get("server");
		JNode *data = get_mut(rec, "data");

		if (server && server->kind == JNode::STR && server->text == our_server
		    && data && data->kind == JNode::OBJ)
		    in.runtime_data.reset(new JNode(std::move(*data)));
		else {
		    oklog("LOADING: Ignoring the runtime state of %s\n",
			  server && server->kind == JNode::STR
			  ? server->text.c_str() : "another server");
		    in.runtime_data.reset(new JNode());	/* (seen) */
		}
	    } else if (t == "end") {
		if (as_int(need(rec, "objects"), "\"objects\"") != objects_seen)
		    throw json_load_error("the end record counts "
					  + need(rec, "objects").text + " objects, "
					  "but there are " + std::to_string(objects_seen));
		ended = true;
	    } else if (t == "header")
		throw json_load_error("a second header");
	    else
		throw json_load_error("unknown record type \"" + t + "\"");
	}
	if (src.failed())
	    throw json_load_error("cannot read the file");
	if (!ended)
	    throw json_load_error("truncated file (no end record)");
	oklog("LOADING: Done reading %ld objects ...\n", objects_seen);
	lineno = 0;

	if (in.runtime_data && in.runtime_data->kind != JNode::OBJ)
	    in.runtime_data.reset();
	in.check_anonymous();
	in.finish_hierarchy();
    }
    catch (json_load_error& e) {
	if (lineno)
	    errlog("READ_JSONL_FILE: line %ld: %s\n", lineno, e.message.c_str());
	else
	    errlog("READ_JSONL_FILE: %s\n", e.message.c_str());
	return 0;
    }

    if (!ng_validate_hierarchies()) {
	errlog("READ_JSONL_FILE: Errors in object hierarchies.\n");
	return 0;
    }

    try {
	in.finish_players();
	in.finish_props();
	in.finish_runtime();
	in.check_anonymous();
    }
    catch (json_load_error& e) {
	errlog("READ_JSONL_FILE: %s\n", e.message.c_str());
	return 0;
    }

    priv_after_load();
    in.release();

    if (!in.substitutions.empty()) {
	std::string summary;

	for (auto& s : in.substitutions)
	    summary += (summary.empty() ? "" : ", ") + s.first + " "
		       + std::to_string(s.second);
	oklog("LOADING: Substituted what Stunt cannot represent: %s\n",
	      summary.c_str());
    }

    return 1;
}
