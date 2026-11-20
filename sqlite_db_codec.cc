/*****************************************************************************
 * The SQLite database backend: schema, value codec, and reading and
 * writing whole objects.  See sqlite_db.h for the schema.
 *****************************************************************************/

#include <time.h>

#include <map>
#include <string>
#include <vector>

#include "my-string.h"

#include "dbio.h"
#include "list.h"
#include "log.h"
#include "map.h"
#include "numbers.h"
#include "sqlite_db.h"
#include "storage.h"
#include "str_intern.h"
#include "utils.h"
#include "version.h"

static const int schema_version = 1;
static const char *codec_name = "json-1";

/* Verb permission bits that hold the dobj and iobj argument specs. */
#define ARGSPEC_BITS ((OBJMASK << DOBJSHIFT) | (OBJMASK << IOBJSHIFT))


/*********** Schema ***********/

bool
SqliteDatabase::create_schema(void)
{
    return exec(
	"CREATE TABLE meta ("
	"  key TEXT PRIMARY KEY,"
	"  value);"
	"CREATE TABLE runtime ("
	"  id INTEGER PRIMARY KEY CHECK (id = 1),"
	"  pending_finalization BLOB NOT NULL,"
	"  task_queue BLOB NOT NULL,"
	"  connections BLOB NOT NULL);"
	"CREATE TABLE objects ("
	"  id INTEGER PRIMARY KEY,"
	"  name BLOB NOT NULL,"
	"  flags INTEGER NOT NULL,"
	"  owner INTEGER NOT NULL,"
	"  location INTEGER NOT NULL,"
	"  contents TEXT NOT NULL,"
	"  parents TEXT NOT NULL,"
	"  children TEXT NOT NULL);"
	"CREATE TABLE propdefs ("
	"  object INTEGER NOT NULL,"
	"  idx INTEGER NOT NULL,"
	"  name BLOB NOT NULL,"
	"  PRIMARY KEY (object, idx));"
	"CREATE TABLE verbs ("
	"  object INTEGER NOT NULL,"
	"  idx INTEGER NOT NULL,"
	"  names BLOB NOT NULL,"
	"  owner INTEGER NOT NULL,"
	"  flags INTEGER NOT NULL,"
	"  dobj INTEGER NOT NULL,"
	"  prep INTEGER NOT NULL,"
	"  iobj INTEGER NOT NULL,"
	"  code BLOB,"
	"  PRIMARY KEY (object, idx));"
	"CREATE TABLE propvals ("
	"  object INTEGER NOT NULL,"
	"  definer INTEGER NOT NULL,"
	"  name BLOB NOT NULL,"
	"  owner INTEGER NOT NULL,"
	"  perms INTEGER NOT NULL,"
	"  type INTEGER NOT NULL,"
	"  value,"
	"  PRIMARY KEY (object, definer, name));");
}

sqlite3_int64
SqliteDatabase::meta_int(const char *key, sqlite3_int64 dflt)
{
    Stmt s(this, "SELECT value FROM meta WHERE key = ?");

    s.bind_text(1, key);
    if (s.step() == SQLITE_ROW)
	return s.col_int(0);
    return dflt;
}

bool
SqliteDatabase::check_schema(void)
{
    Stmt s(this, "SELECT value FROM meta WHERE key = 'codec'");
    std::string codec;

    if (meta_int("schema_version", -1) != schema_version) {
	errlog("SQLITE: Unsupported schema version %lld (expected %d)\n",
	       (long long) meta_int("schema_version", -1), schema_version);
	return false;
    }
    if (s.step() == SQLITE_ROW)
	codec = s.col_blob(0);
    if (codec != codec_name) {
	errlog("SQLITE: Unsupported value codec \"%s\" (expected \"%s\")\n",
	       codec.c_str(), codec_name);
	return false;
    }
    if (meta_int("db_version", -1) != current_db_version) {
	errlog("SQLITE: Unsupported db_version %lld (expected %d)\n",
	       (long long) meta_int("db_version", -1), current_db_version);
	return false;
    }

    return true;
}


/*********** Values ***********/

/* Binds the type code of V to column TYPE_COL and its value to the next
 * column.  Iterators are stored as their current value, as in the text
 * format.
 */
void
SqliteDatabase::bind_value(Stmt& s, int type_col, Var v)
{
    if (v.type == TYPE_ITER) {
	var_pair pair;

	bind_value(s, type_col, iterget(v, &pair) ? pair.a : clear);
	return;
    }

    s.bind_int(type_col, (int) v.type & TYPE_DB_MASK);

    switch ((int) v.type) {
    case TYPE_CLEAR:
    case TYPE_NONE:
	s.bind_null(type_col + 1);
	break;
    case TYPE_INT:
    case TYPE_OBJ:
    case TYPE_ERR:
    case TYPE_CATCH:
    case TYPE_FINALLY:
	s.bind_int(type_col + 1, v.v.num);
	break;
    case TYPE_STR:
	s.bind_blob(type_col + 1, v.v.str, strlen(v.v.str));
	break;
    case TYPE_FLOAT:
	s.bind_double(type_col + 1, *v.v.fnum);
	break;
    case TYPE_ANON:
	s.bind_int(type_col + 1, anon_ref_id(v));
	break;
    case TYPE_LIST:
    case TYPE_MAP:
	{
	    struct timespec t0, t1;

	    clock_gettime(CLOCK_MONOTONIC, &t0);
	    std::string json = json_encode_value(v);
	    clock_gettime(CLOCK_MONOTONIC, &t1);
	    encode_seconds += (t1.tv_sec - t0.tv_sec)
			      + (t1.tv_nsec - t0.tv_nsec) / 1e9;
	    s.bind_text(type_col + 1, json);
	}
	break;
    default:
	errlog("SQLITE: Unknown type (%d) in value\n", (int) v.type);
	s.bind_int(type_col, (int) TYPE_CLEAR & TYPE_DB_MASK);
	s.bind_null(type_col + 1);
	break;
    }
}

/* Returns a new reference to the value in columns TYPE_COL and the one
 * after it, or a value of type TYPE_NONE (after logging) if it cannot be
 * decoded.
 */
Var
SqliteDatabase::column_value(Stmt& s, int type_col)
{
    Var v;
    int type = (int) s.col_int(type_col);

    v.type = TYPE_NONE;
    switch (type) {
    case TYPE_CLEAR:
	v.type = TYPE_CLEAR;
	break;
    case TYPE_NONE:
	break;
    case TYPE_INT:
    case TYPE_OBJ:
    case TYPE_ERR:
    case TYPE_CATCH:
    case TYPE_FINALLY:
	v.type = (var_type) type;
	v.v.num = (int32) s.col_int(type_col + 1);
	break;
    case _TYPE_STR:
	v.type = TYPE_STR;
	v.v.str = str_dup(s.col_blob(type_col + 1).c_str());
	break;
    case _TYPE_FLOAT:
	v = new_float(s.col_double(type_col + 1));
	break;
    case _TYPE_ANON:
	v = anon_from_ref_id((Objid) s.col_int(type_col + 1));
	break;
    case _TYPE_LIST:
    case _TYPE_MAP:
	if (!json_decode_value(s.col_blob(type_col + 1), &v))
	    v.type = TYPE_NONE;
	break;
    default:
	errlog("SQLITE: Unknown type (%d) in stored value\n", type);
	break;
    }

    return v;
}


/*********** Objects ***********/

/* The row id of object O: its object number, or minus its anonymous
 * object number.
 */
sqlite3_int64
SqliteDatabase::rowid_of(Object *o)
{
    if (o->id > NOTHING)
	return o->id;

    auto it = anon_numbers.find(o);
    return it == anon_numbers.end() ? 0 : -it->second;
}

bool
SqliteDatabase::write_object_row(Object *o, sqlite3_int64 rowid)
{
    Stmt s(this, "INSERT OR REPLACE INTO objects (id, name, flags, owner,"
		 " location, contents, parents, children)"
		 " VALUES (?, ?, ?, ?, ?, ?, ?, ?)");

    s.bind_int(1, rowid);
    s.bind_blob(2, o->name, strlen(o->name));
    s.bind_int(3, o->flags);
    s.bind_int(4, o->owner);
    s.bind_int(5, o->location.v.obj);
    s.bind_text(6, json_encode_value(o->contents));
    s.bind_text(7, json_encode_value(o->parents));
    s.bind_text(8, json_encode_value(o->children));
    return s.done();
}

bool
SqliteDatabase::write_verb(Object *o, sqlite3_int64 rowid, int i)
{
    Stmt s(this, "INSERT OR REPLACE INTO verbs (object, idx, names, owner,"
		 " flags, dobj, prep, iobj, code)"
		 " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)");
    Verbdef *v = &o->verbdefs[i];
    unsigned short perms = (unsigned short) v->perms;

    s.bind_int(1, rowid);
    s.bind_int(2, i);
    s.bind_blob(3, v->name, strlen(v->name));
    s.bind_int(4, v->owner);
    s.bind_int(5, perms & ~ARGSPEC_BITS);
    s.bind_int(6, (perms >> DOBJSHIFT) & OBJMASK);
    s.bind_int(7, v->prep);
    s.bind_int(8, (perms >> IOBJSHIFT) & OBJMASK);
    if (v->program) {
	std::string code = program_source(v->program);
	s.bind_blob(9, code.data(), code.size());
    } else
	s.bind_null(9);
    return s.done();
}

bool
SqliteDatabase::write_propdef(Object *o, sqlite3_int64 rowid, int i)
{
    Stmt s(this, "INSERT OR REPLACE INTO propdefs (object, idx, name)"
		 " VALUES (?, ?, ?)");
    const char *name = o->propdefs.l[i].name;

    s.bind_int(1, rowid);
    s.bind_int(2, i);
    s.bind_blob(3, name, strlen(name));
    return s.done();
}

/* The definer and propdef index of each of O's property value slots. */
bool
SqliteDatabase::property_layout(Object *o, sqlite3_int64 rowid,
				std::vector<std::pair<Object *, int> >& layout)
{
    priv_property_layout(o, layout);
    if (layout.size() != o->nval) {
	errlog("SQLITE: Object %lld has %u property values but %u property "
	       "slots\n", (long long) rowid, o->nval, (unsigned) layout.size());
	return false;
    }
    return true;
}

bool
SqliteDatabase::write_propval(Object *o, sqlite3_int64 rowid, unsigned i,
			      std::vector<std::pair<Object *, int> >& layout)
{
    Stmt s(this, "INSERT OR REPLACE INTO propvals (object, definer, name,"
		 " owner, perms, type, value)"
		 " VALUES (?, ?, ?, ?, ?, ?, ?)");
    Object *definer = layout[i].first;
    const char *name = definer->propdefs.l[layout[i].second].name;
    Pval *p = &o->propval[i];

    s.bind_int(1, rowid);
    s.bind_int(2, definer == o ? rowid : rowid_of(definer));
    s.bind_blob(3, name, strlen(name));
    s.bind_int(4, p->owner);
    s.bind_int(5, p->perms);
    bind_value(s, 6, p->var);
    return s.done();
}

/* Deletes the rows holding the given parts of object ROWID. */
bool
SqliteDatabase::delete_rows(sqlite3_int64 rowid, unsigned parts)
{
    bool ok = true;

    if (parts & CH_OBJECT) {
	Stmt s(this, "DELETE FROM objects WHERE id = ?");
	s.bind_int(1, rowid);
	ok = ok && s.done();
    }
    if (parts & CH_VERBS) {
	Stmt s(this, "DELETE FROM verbs WHERE object = ?");
	s.bind_int(1, rowid);
	ok = ok && s.done();
    }
    if (parts & CH_PROPDEFS) {
	Stmt s(this, "DELETE FROM propdefs WHERE object = ?");
	s.bind_int(1, rowid);
	ok = ok && s.done();
    }
    if (parts & CH_PROPVALS) {
	Stmt s(this, "DELETE FROM propvals WHERE object = ?");
	s.bind_int(1, rowid);
	ok = ok && s.done();
    }
    return ok;
}

/* Writes all of object O's rows.  Any old rows must have been deleted. */
bool
SqliteDatabase::write_object(Object *o, sqlite3_int64 rowid)
{
    std::vector<std::pair<Object *, int> > layout;

    if (!write_object_row(o, rowid))
	return false;
    for (int i = 0; i < o->nverbdefs; i++)
	if (!write_verb(o, rowid, i))
	    return false;
    for (int i = 0; i < o->propdefs.cur_length; i++)
	if (!write_propdef(o, rowid, i))
	    return false;
    if (!property_layout(o, rowid, layout))
	return false;
    for (unsigned i = 0; i < o->nval; i++)
	if (!write_propval(o, rowid, i, layout))
	    return false;
    return true;
}

/* Fills in object O, which must be newly allocated, from the rows for
 * ROWID.  Property values are returned in PENDING, to be placed once the
 * whole hierarchy has been loaded.
 */
bool
SqliteDatabase::read_object(Object *o, sqlite3_int64 rowid,
			    std::vector<PendingPropval>& pending)
{
    Objid oid_for_messages = (Objid) rowid;

    o->name = 0;
    o->verbdefs = 0;
    o->nverbdefs = 0;
    o->propdefs.cur_length = o->propdefs.max_length = 0;
    o->propdefs.l = 0;
    o->propval = 0;
    o->nval = 0;

    {
	Stmt s(this, "SELECT name, flags, owner, location, contents, parents,"
		     " children FROM objects WHERE id = ?");

	s.bind_int(1, rowid);
	if (s.step() != SQLITE_ROW) {
	    errlog("SQLITE: No row for object %lld\n", (long long) rowid);
	    return false;
	}
	o->name = str_intern(s.col_blob(0).c_str());
	o->flags = (int) s.col_int(1);
	o->owner = (Objid) s.col_int(2);
	o->location = Var::new_obj((Objid) s.col_int(3));
	if (!json_decode_value(s.col_blob(4), &o->contents)
	    || !json_decode_value(s.col_blob(5), &o->parents)
	    || !json_decode_value(s.col_blob(6), &o->children)) {
	    errlog("SQLITE: Bad hierarchy values for object %lld\n",
		   (long long) rowid);
	    return false;
	}
    }

    {
	Stmt s(this, "SELECT names, owner, flags, dobj, prep, iobj, code"
		     " FROM verbs WHERE object = ? ORDER BY idx");
	std::vector<Verbdef> verbs;
	std::vector<std::string> code;
	std::vector<bool> has_code;
	int rc;

	s.bind_int(1, rowid);
	while ((rc = s.step()) == SQLITE_ROW) {
	    Verbdef v;
	    long perms = (s.col_int(2) & ~ARGSPEC_BITS)
			 | ((s.col_int(3) & OBJMASK) << DOBJSHIFT)
			 | ((s.col_int(5) & OBJMASK) << IOBJSHIFT);

	    v.name = str_intern(s.col_blob(0).c_str());
	    v.owner = (Objid) s.col_int(1);
	    v.perms = (short) perms;
	    v.prep = (short) s.col_int(4);
	    v.program = 0;
	    verbs.push_back(v);
	    has_code.push_back(!s.col_null(6));
	    code.push_back(s.col_blob(6));
	}
	if (rc != SQLITE_DONE) {
	    db_error("reading verbs");
	    for (size_t i = 0; i < verbs.size(); i++)
		free_str(verbs[i].name);
	    return false;
	}

	o->nverbdefs = verbs.size();
	if (o->nverbdefs) {
	    o->verbdefs = (Verbdef *) mymalloc(o->nverbdefs * sizeof(Verbdef),
					       M_VERBDEF);
	    for (int i = 0; i < o->nverbdefs; i++)
		o->verbdefs[i] = verbs[i];
	}
	for (int i = 0; i < o->nverbdefs; i++) {
	    if (!has_code[i])
		continue;
	    o->verbdefs[i].program = program_from_source(code[i],
							 oid_for_messages, i);
	    if (!o->verbdefs[i].program) {
		errlog("SQLITE: Unparsable program for verb %d of object "
		       "%lld\n", i, (long long) rowid);
		return false;
	    }
	}
    }

    {
	Stmt s(this, "SELECT name FROM propdefs WHERE object = ? ORDER BY idx");
	std::vector<std::string> names;
	int rc;

	s.bind_int(1, rowid);
	while ((rc = s.step()) == SQLITE_ROW)
	    names.push_back(s.col_blob(0));
	if (rc != SQLITE_DONE) {
	    db_error("reading propdefs");
	    return false;
	}

	int n = names.size();
	o->propdefs.cur_length = o->propdefs.max_length = n;
	if (n)
	    o->propdefs.l = (Propdef *) mymalloc(n * sizeof(Propdef), M_PROPDEF);
	for (int i = 0; i < n; i++) {
	    const char *name = str_intern(names[i].c_str());

	    o->propdefs.l[i] = priv_new_propdef(name);
	    free_str(name);
#define CHECK_PROP_NAME(PROPERTY, property) !mystrcasecmp(o->propdefs.l[i].name, #property) ||
	    if (BUILTIN_PROPERTIES(CHECK_PROP_NAME) 0)
		oklog("DB_WARNING: Property #%lld.%s has a reserved name\n",
		      (long long) rowid, o->propdefs.l[i].name);
#undef CHECK_PROP_NAME
	}
    }

    {
	Stmt s(this, "SELECT definer, name, owner, perms, type, value"
		     " FROM propvals WHERE object = ?");
	PendingPropval p;
	int rc;

	p.object = o;
	s.bind_int(1, rowid);
	while ((rc = s.step()) == SQLITE_ROW) {
	    sqlite3_int64 definer = s.col_int(0);

	    if (definer >= 0)
		p.definer = (Objid) definer;
	    else {
		auto it = anon_slot.find(-definer);
		p.definer = it == anon_slot.end() ? NOTHING : it->second;
	    }
	    p.name = s.col_blob(1);
	    p.owner = (int) s.col_int(2);
	    p.perms = (int) s.col_int(3);
	    p.value = column_value(s, 4);
	    if (p.value.type == TYPE_NONE && s.col_int(4) != TYPE_NONE) {
		errlog("SQLITE: Bad value for property \"%s\" of object %lld\n",
		       p.name.c_str(), (long long) rowid);
		return false;
	    }
	    pending.push_back(p);
	}
	if (rc != SQLITE_DONE) {
	    db_error("reading property values");
	    return false;
	}
    }

    return true;
}


/*********** Database-wide state ***********/

std::string
SqliteDatabase::meta_fingerprint(void)
{
    return std::to_string(last_used_objid()) + " "
	   + std::to_string(next_anon) + " " + json_encode_value(all_users_list);
}

/* Writes the meta table, unless FORCE is false and it hasn't changed. */
bool
SqliteDatabase::write_meta(bool force)
{
    std::string fp = meta_fingerprint();

    if (!force && fp == last_meta)
	return true;
    if (!audit_pass)
	last_meta = fp;

    Stmt s(this, "INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)");

    s.bind_text(1, "schema_version");
    s.bind_int(2, schema_version);
    if (!s.done())
	return false;
    s.bind_text(1, "codec");
    s.bind_text(2, codec_name);
    if (!s.done())
	return false;
    s.bind_text(1, "db_version");
    s.bind_int(2, current_db_version);
    if (!s.done())
	return false;
    s.bind_text(1, "last_used_objid");
    s.bind_int(2, last_used_objid());
    if (!s.done())
	return false;
    s.bind_text(1, "users");
    s.bind_text(2, json_encode_value(all_users_list));
    if (!s.done())
	return false;
    s.bind_text(1, "next_anon");
    s.bind_int(2, next_anon);
    return s.done();
}

bool
SqliteDatabase::write_runtime(const std::string& pending,
			      const std::string& tasks,
			      const std::string& conns)
{
    Stmt s(this, "INSERT OR REPLACE INTO runtime (id, pending_finalization,"
		 " task_queue, connections) VALUES (1, ?, ?, ?)");

    s.bind_blob(1, pending.data(), pending.size());
    s.bind_blob(2, tasks.data(), tasks.size());
    s.bind_blob(3, conns.data(), conns.size());
    return s.done();
}

/* Loads the whole database into memory, in the same way as the JSONL
 * loader: runtime state first, then the permanent objects in order, then
 * the anonymous objects that turned out to be referenced.  Anonymous
 * objects are given temporary slots in the object table past the last
 * permanent object while loading.
 */
bool
SqliteDatabase::load_db(void)
{
    std::vector<PendingPropval> pending;
    std::vector<std::pair<Object *, std::pair<size_t, size_t> > > loaded;
    std::vector<sqlite3_int64> anon_rows;
    Objid last;
    bool ok = true;

    if (!check_schema())
	return false;

    last = (Objid) meta_int("last_used_objid", -1);
    next_anon = meta_int("next_anon", 1);

    {
	Stmt s(this, "SELECT value FROM meta WHERE key = 'users'");
	Var users;

	if (s.step() != SQLITE_ROW
	    || !json_decode_value(s.col_blob(0), &users)
	    || users.type != TYPE_LIST) {
	    errlog("SQLITE: Missing or bad user list\n");
	    return false;
	}
	priv_set_all_users(users);
    }

    {
	Stmt s(this, "SELECT -id FROM objects WHERE id < 0 ORDER BY id DESC");

	while (s.step() == SQLITE_ROW)
	    anon_rows.push_back(s.col_int(0));
	for (size_t i = 0; i < anon_rows.size(); i++)
	    anon_slot[anon_rows[i]] = last + 1 + (Objid) i;
    }

    sqlite_io = true;

    {
	Stmt s(this, "SELECT pending_finalization, task_queue, connections"
		     " FROM runtime WHERE id = 1");

	if (s.step() != SQLITE_ROW) {
	    errlog("SQLITE: Missing runtime state\n");
	    ok = false;
	} else {
	    oklog("LOADING: Reading values pending finalization ...\n");
	    if (!replay_runtime_text(runtime.read_pending_finalization,
				     s.col_blob(0))) {
		errlog("SQLITE: Can't read values pending finalization\n");
		ok = false;
	    }
	    oklog("LOADING: Reading forked and suspended tasks ...\n");
	    if (ok && !replay_runtime_text(runtime.read_task_queue,
					   s.col_blob(1))) {
		errlog("SQLITE: Can't read task queue\n");
		ok = false;
	    }
	    oklog("LOADING: Reading list of formerly active connections ...\n");
	    if (ok && !replay_runtime_text(runtime.read_connections,
					   s.col_blob(2))) {
		errlog("SQLITE: Can't read active connections\n");
		ok = false;
	    }
	}
    }

    if (ok) {
	Stmt s(this, "SELECT id FROM objects WHERE id >= 0 ORDER BY id");
	int rc;

	oklog("LOADING: Reading objects ...\n");
	while (ok && (rc = s.step()) == SQLITE_ROW) {
	    Objid oid = (Objid) s.col_int(0);
	    Object *o;

	    if (oid > last) {
		errlog("SQLITE: Object #%d is past the last used object "
		       "number #%d\n", oid, last);
		ok = false;
		break;
	    }
	    while (num_objects < oid)
		priv_new_recycled_object();
	    o = priv_new_object();
	    priv_assign_nonce(o);

	    size_t begin = pending.size();
	    ok = read_object(o, oid, pending);
	    loaded.push_back(std::make_pair(o, std::make_pair(begin, pending.size())));
	    if (loaded.size() % 10000 == 0)
		oklog("LOADING: Done reading %u objects ...\n",
		      (unsigned) loaded.size());
	}
	if (ok && rc != SQLITE_DONE) {
	    db_error("reading objects");
	    ok = false;
	}
	while (ok && num_objects <= last)
	    priv_new_recycled_object();
    }

    /* Anonymous objects, until no more turn out to be referenced. */
    std::vector<bool> anon_loaded(anon_rows.size(), false);
    size_t nanon = 0;
    for (bool progress = true; ok && progress; ) {
	progress = false;
	for (size_t i = 0; ok && i < anon_rows.size(); i++) {
	    Objid slot = last + 1 + (Objid) i;

	    if (anon_loaded[i] || slot >= max_objects || !objects[slot])
		continue;

	    size_t begin = pending.size();
	    ok = read_object(objects[slot], -anon_rows[i], pending);
	    loaded.push_back(std::make_pair(objects[slot],
					    std::make_pair(begin, pending.size())));
	    anon_loaded[i] = true;
	    nanon++;
	    progress = true;
	}
    }
    if (ok)
	oklog("LOADING: Done reading %u objects (%u anonymous) ...\n",
	      (unsigned) loaded.size(), (unsigned) nanon);
    if (ok && nanon < anon_rows.size())
	oklog("LOADING: Ignoring %u unreferenced anonymous objects\n",
	      (unsigned) (anon_rows.size() - nanon));

    sqlite_io = false;

    if (ok && !ng_validate_hierarchies()) {
	errlog("SQLITE: Errors in object hierarchies.\n");
	ok = false;
    }

    for (size_t i = 0; i < loaded.size() && ok; i++)
	ok = json_place_propvals(loaded[i].first, pending,
				 loaded[i].second.first,
				 loaded[i].second.second);
    for (size_t i = 0; i < pending.size(); i++)
	free_var(pending[i].value);	/* only those not placed */

    if (ok) {
	for (size_t i = 0; i < anon_rows.size(); i++)
	    if (anon_loaded[i])
		anon_numbers[objects[last + 1 + (Objid) i]] = anon_rows[i];
	    else
		deleted_rows.insert(-anon_rows[i]);	/* garbage */
	priv_after_load();
    }
    anon_slot.clear();

    return ok;
}
