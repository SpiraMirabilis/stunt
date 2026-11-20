/*****************************************************************************
 * The SQLite database backend: connections, schema, the value codec,
 * loading, and running batches.  See sqlite_db.h.
 *
 * Everything under "Writing" may run on the writer thread: it uses only
 * the batch and its connection, and does not log, allocate through
 * mymalloc() or touch reference counts.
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

static double
now_seconds(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}


/*********** Connections and statements ***********/

bool
SqlConn::open(const char *path, bool create)
{
    int flags = SQLITE_OPEN_READWRITE | (create ? SQLITE_OPEN_CREATE : 0);

    error.clear();
    if (sqlite3_open_v2(path, &h, flags, nullptr) != SQLITE_OK) {
	error = std::string("cannot open ") + path + ": "
		+ (h ? sqlite3_errmsg(h) : "out of memory");
	close();
	return false;
    }
    sqlite3_busy_timeout(h, 5000);
    if (!exec("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;")) {
	close();
	return false;
    }
    return true;
}

void
SqlConn::close(void)
{
    for (auto& s : stmts)
	sqlite3_finalize(s.second);
    stmts.clear();
    busy.clear();
    if (h) {
	sqlite3_close(h);
	h = nullptr;
    }
}

void
SqlConn::fail(const char *what)
{
    if (error.empty())
	error = std::string(what) + ": "
		+ (h ? sqlite3_errmsg(h) : "database not open");
}

bool
SqlConn::exec(const char *sql)
{
    char *msg = nullptr;

    if (sqlite3_exec(h, sql, nullptr, nullptr, &msg) != SQLITE_OK) {
	if (error.empty())
	    error = std::string("executing `") + std::string(sql).substr(0, 60)
		    + "': " + (msg ? msg : sqlite3_errmsg(h));
	sqlite3_free(msg);
	return false;
    }
    return true;
}

Stmt::Stmt(SqlConn& conn, const char *sql)
    : c(conn), st(nullptr), owned(false)
{
    auto it = c.stmts.find(sql);

    if (it != c.stmts.end() && !c.busy.count(it->second))
	st = it->second;
    else {
	if (sqlite3_prepare_v2(c.h, sql, -1, &st, nullptr) != SQLITE_OK) {
	    c.fail("preparing a statement");
	    st = nullptr;
	    return;
	}
	if (it == c.stmts.end())
	    c.stmts[sql] = st;
	else
	    owned = true;	/* the cached one is in use */
    }
    if (!owned)
	c.busy.insert(st);
}

Stmt::~Stmt()
{
    if (!st)
	return;
    if (owned)
	sqlite3_finalize(st);
    else {
	sqlite3_reset(st);
	sqlite3_clear_bindings(st);
	c.busy.erase(st);
    }
}

bool
Stmt::done(void)
{
    int rc = step();

    if (st)
	sqlite3_reset(st);
    if (rc != SQLITE_DONE) {
	c.fail("executing a statement");
	return false;
    }
    return true;
}


/*********** Schema ***********/

bool
SqliteDatabase::create_schema(SqlConn& c)
{
    return c.exec(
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
    Stmt s(conn, "SELECT value FROM meta WHERE key = ?");

    s.bind_text(1, key);
    if (s.step() == SQLITE_ROW)
	return s.col_int(0);
    return dflt;
}

bool
SqliteDatabase::check_schema(void)
{
    Stmt s(conn, "SELECT value FROM meta WHERE key = 'codec'");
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


/*********** Reading ***********/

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
	Stmt s(conn, "SELECT name, flags, owner, location, contents, parents,"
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
	Stmt s(conn, "SELECT names, owner, flags, dobj, prep, iobj, code"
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
	    errlog("SQLITE: Error reading verbs: %s\n", sqlite3_errmsg(conn.h));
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
	Stmt s(conn, "SELECT name FROM propdefs WHERE object = ? ORDER BY idx");
	std::vector<std::string> names;
	int rc;

	s.bind_int(1, rowid);
	while ((rc = s.step()) == SQLITE_ROW)
	    names.push_back(s.col_blob(0));
	if (rc != SQLITE_DONE) {
	    errlog("SQLITE: Error reading propdefs: %s\n", sqlite3_errmsg(conn.h));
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
	Stmt s(conn, "SELECT definer, name, owner, perms, type, value"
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
	    errlog("SQLITE: Error reading property values: %s\n", sqlite3_errmsg(conn.h));
	    return false;
	}
    }

    return true;
}



/*********** Loading ***********/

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
	Stmt s(conn, "SELECT value FROM meta WHERE key = 'users'");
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
	Stmt s(conn, "SELECT -id FROM objects WHERE id < 0 ORDER BY id DESC");

	while (s.step() == SQLITE_ROW)
	    anon_rows.push_back(s.col_int(0));
	for (size_t i = 0; i < anon_rows.size(); i++)
	    anon_slot[anon_rows[i]] = last + 1 + (Objid) i;
    }

    sqlite_io = true;

    {
	Stmt s(conn, "SELECT pending_finalization, task_queue, connections"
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
	Stmt s(conn, "SELECT id FROM objects WHERE id >= 0 ORDER BY id");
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
	    errlog("SQLITE: Error reading objects: %s\n", sqlite3_errmsg(conn.h));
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


/*********** Writing (may run on the writer thread) ***********/

/* Binds the type code of V to column TYPE_COL and its value to the next
 * column.  Iterators have already been replaced by their current value,
 * and B.anon_refs holds the numbers of the anonymous objects V refers to.
 */
void
SqliteDatabase::bind_value(Stmt& s, int type_col, Var v, Batch& b)
{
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
	{
	    auto it = b.anon_refs.find(v.v.anon);
	    s.bind_int(type_col + 1, it == b.anon_refs.end() ? NOTHING
							     : it->second);
	}
	break;
    case TYPE_LIST:
    case TYPE_MAP:
	{
	    double t0 = now_seconds();
	    std::string json = json_encode_value(v, [&b](Var a) -> Objid {
		    auto it = b.anon_refs.find(a.v.anon);
		    return it == b.anon_refs.end() ? NOTHING : it->second;
		});
	    b.encode_seconds += now_seconds() - t0;
	    s.bind_text(type_col + 1, json);
	}
	break;
    default:
	/* Can't happen: build_batch() only takes storable values. */
	s.bind_int(type_col, (int) TYPE_CLEAR & TYPE_DB_MASK);
	s.bind_null(type_col + 1);
	break;
    }
}

/* Runs batch B as one transaction on connection C, recording the outcome
 * in B.  On failure the transaction is rolled back.
 */
bool
SqliteDatabase::run_batch(SqlConn& c, Batch& b)
{
    double t0 = now_seconds();
    bool ok;

    c.bytes = 0;
    c.error.clear();
    b.encode_seconds = 0;

    ok = c.exec("BEGIN IMMEDIATE");
    if (ok && b.full)
	ok = c.exec("DELETE FROM meta; DELETE FROM runtime;"
		    " DELETE FROM objects; DELETE FROM propdefs;"
		    " DELETE FROM verbs; DELETE FROM propvals;");

    /* Stored references to anonymous objects that became invalid now
     * mean an invalid object, which is how a full rewrite stores them.
     */
    for (sqlite3_int64 n : b.gone_anons) {
	if (!ok)
	    break;
	std::string tag = "{\"anon\":" + std::to_string(n) + "}";
	Stmt s(c, "UPDATE propvals SET value = CASE WHEN type = ?1 THEN -1"
		  " ELSE replace(value, ?2, '{\"anon\":-1}') END"
		  " WHERE (type = ?1 AND value = ?3)"
		  " OR (type IN (?4, ?5) AND instr(value, ?2) > 0)");

	s.bind_int(1, _TYPE_ANON);
	s.bind_text(2, tag.c_str());
	s.bind_int(3, n);
	s.bind_int(4, _TYPE_LIST);
	s.bind_int(5, _TYPE_MAP);
	ok = s.done();
    }

    if (ok && b.write_runtime) {
	Stmt s(c, "INSERT OR REPLACE INTO runtime (id, pending_finalization,"
		  " task_queue, connections) VALUES (1, ?, ?, ?)");

	for (int i = 0; i < 3; i++)
	    s.bind_blob(i + 1, b.runtime[i].data(), b.runtime[i].size());
	ok = s.done();
    }

    for (const Batch::Delete& d : b.deletes) {
	if (ok && (d.parts & CH_OBJECT)) {
	    Stmt s(c, "DELETE FROM objects WHERE id = ?");
	    s.bind_int(1, d.rowid);
	    ok = s.done();
	}
	if (ok && (d.parts & CH_VERBS)) {
	    Stmt s(c, "DELETE FROM verbs WHERE object = ?");
	    s.bind_int(1, d.rowid);
	    ok = s.done();
	}
	if (ok && (d.parts & CH_PROPDEFS)) {
	    Stmt s(c, "DELETE FROM propdefs WHERE object = ?");
	    s.bind_int(1, d.rowid);
	    ok = s.done();
	}
	if (ok && (d.parts & CH_PROPVALS)) {
	    Stmt s(c, "DELETE FROM propvals WHERE object = ?");
	    s.bind_int(1, d.rowid);
	    ok = s.done();
	}
    }

    for (size_t i = 0; ok && i < b.objs.size(); i++) {
	const Batch::ObjRow& r = b.objs[i];
	Stmt s(c, "INSERT OR REPLACE INTO objects (id, name, flags, owner,"
		  " location, contents, parents, children)"
		  " VALUES (?, ?, ?, ?, ?, ?, ?, ?)");
	auto none = [](Var) -> Objid { return NOTHING; };

	s.bind_int(1, r.id);
	s.bind_blob(2, r.name, strlen(r.name));
	s.bind_int(3, r.flags);
	s.bind_int(4, r.owner);
	s.bind_int(5, r.location);
	s.bind_text(6, json_encode_value(r.contents, none));
	s.bind_text(7, json_encode_value(r.parents, none));
	s.bind_text(8, json_encode_value(r.children, none));
	ok = s.done();
    }

    for (size_t i = 0; ok && i < b.verbs.size(); i++) {
	const Batch::VerbRow& r = b.verbs[i];
	Stmt s(c, "INSERT OR REPLACE INTO verbs (object, idx, names, owner,"
		  " flags, dobj, prep, iobj, code)"
		  " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)");

	s.bind_int(1, r.object);
	s.bind_int(2, r.idx);
	s.bind_blob(3, r.names, strlen(r.names));
	s.bind_int(4, r.owner);
	s.bind_int(5, r.flags);
	s.bind_int(6, r.dobj);
	s.bind_int(7, r.prep);
	s.bind_int(8, r.iobj);
	if (r.has_code)
	    s.bind_blob(9, r.code.data(), r.code.size());
	else
	    s.bind_null(9);
	ok = s.done();
    }

    for (size_t i = 0; ok && i < b.propdefs.size(); i++) {
	const Batch::PropdefRow& r = b.propdefs[i];
	Stmt s(c, "INSERT OR REPLACE INTO propdefs (object, idx, name)"
		  " VALUES (?, ?, ?)");

	s.bind_int(1, r.object);
	s.bind_int(2, r.idx);
	s.bind_blob(3, r.name, strlen(r.name));
	ok = s.done();
    }

    for (size_t i = 0; ok && i < b.propvals.size(); i++) {
	const Batch::PropvalRow& r = b.propvals[i];
	Stmt s(c, "INSERT OR REPLACE INTO propvals (object, definer, name,"
		  " owner, perms, type, value)"
		  " VALUES (?, ?, ?, ?, ?, ?, ?)");

	s.bind_int(1, r.object);
	s.bind_int(2, r.definer);
	s.bind_blob(3, r.name, strlen(r.name));
	s.bind_int(4, r.owner);
	s.bind_int(5, r.perms);
	bind_value(s, 6, r.value, b);
	ok = s.done();
    }

    if (ok && b.write_meta) {
	Stmt s(c, "INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)");

	for (auto& m : b.meta_int) {
	    s.bind_text(1, m.first.c_str());
	    s.bind_int(2, m.second);
	    if (!(ok = s.done()))
		break;
	}
	for (auto& m : b.meta_text) {
	    if (!ok)
		break;
	    s.bind_text(1, m.first.c_str());
	    s.bind_text(2, m.second);
	    ok = s.done();
	}
    }

    if (ok)
	ok = c.exec("COMMIT");
    if (!ok)
	c.exec("ROLLBACK");
    if (ok && b.checkpoint)
	c.exec("PRAGMA wal_checkpoint(TRUNCATE)");	/* best effort */

    b.ok = ok;
    b.error = c.error;
    b.bytes = c.bytes;
    b.write_seconds = now_seconds() - t0;
    return ok;
}
