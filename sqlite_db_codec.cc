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
#include "server.h"
#include "sqlite_db.h"
#include "storage.h"
#include "str_intern.h"
#include "utils.h"
#include "version.h"

/* Schema version 1 had no propvals.has_anon and could hold lists and maps
 * as JSON.  A version 1 database is loaded in full and rewritten.
 */
const int SqliteDatabase::schema_version = 2;

/* The value codec.  Lists and maps were first stored as JSON ("json-1");
 * now they are stored in the binary format below ("bin-1").  The two can
 * be told apart by their first byte, so a database may contain both.
 */
const char *const SqliteDatabase::codec_name = "bin-1";
static const char *old_codec_name = "json-1";
static const unsigned char BIN_V1 = 0x01;	/* JSON starts with [ or { */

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
	/* Is `code' the text as it was written (1), or rebuilt from
	 * the program (0)?  The last column: ALTER TABLE adds it there
	 * to a database from before DBV_Source.
	 */
	"  written INTEGER NOT NULL DEFAULT 0,"
	"  PRIMARY KEY (object, idx));"
	"CREATE TABLE propvals ("
	"  object INTEGER NOT NULL,"
	"  definer INTEGER NOT NULL,"
	"  name BLOB NOT NULL,"
	"  owner INTEGER NOT NULL,"
	"  perms INTEGER NOT NULL,"
	"  type INTEGER NOT NULL,"
	"  value,"
	"  has_anon INTEGER NOT NULL DEFAULT 0,"
	"  PRIMARY KEY (object, definer, name));"
	/* The values that refer to anonymous objects. */
	"CREATE INDEX propvals_anon ON propvals (object) WHERE has_anon;");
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

/* Checks that we can read the database on `conn'.  *OLD_FORMAT is set if
 * it is in an older format, which has to be rewritten.
 */
bool
SqliteDatabase::check_schema(bool *old_format)
{
    Stmt s(conn, "SELECT value FROM meta WHERE key = 'codec'");
    std::string codec;
    sqlite3_int64 version = meta_int("schema_version", -1);

    if (version != schema_version && version != 1) {
	errlog("SQLITE: Unsupported schema version %lld (expected %d)\n",
	       (long long) version, schema_version);
	return false;
    }
    *old_format = version != schema_version;
    if (s.step() == SQLITE_ROW)
	codec = s.col_blob(0);
    if (codec != codec_name
	&& !(*old_format && codec == old_codec_name)) {
	errlog("SQLITE: Unsupported value codec \"%s\" (expected \"%s\")\n",
	       codec.c_str(), codec_name);
	return false;
    }
    if (!accept_stored_db_version(meta_int("db_version", -1))) {
	errlog("SQLITE: Unsupported db_version %lld (expected %d)\n",
	       (long long) meta_int("db_version", -1), current_db_version);
	return false;
    }

    /* A database from before strings were UTF-8 may hold other bytes.
     * Strings are converted as they are loaded, but then what is in
     * memory no longer matches what is stored; for property names that
     * is fatal, because stored values are found by name.  So such a
     * database is loaded whole and rewritten once, like the other old
     * formats, and from then on everything stored is UTF-8.
     */
    if (meta_int("db_version", -1) < DBV_Unicode)
	*old_format = true;

    return true;
}


/* Brings a database of an earlier `db_version' that needs no rewriting
 * up to the current one, in place: DBV_Source added `verbs.written'.
 */
bool
SqliteDatabase::upgrade_db_version(void)
{
    if (meta_int("db_version", -1) >= current_db_version)
	return true;

    bool has_written = false;
    {
	Stmt s(conn, "SELECT 1 FROM pragma_table_info('verbs')"
		     " WHERE name = 'written'");

	has_written = s.step() == SQLITE_ROW;
    }
    bool ok = conn.exec("BEGIN");

    if (ok && !has_written)
	ok = conn.exec("ALTER TABLE verbs"
		       " ADD COLUMN written INTEGER NOT NULL DEFAULT 0");
    if (ok) {
	Stmt s(conn, "UPDATE meta SET value = ? WHERE key = 'db_version'");

	s.bind_int(1, current_db_version);
	ok = s.done();
    }
    ok = ok && conn.exec("COMMIT");
    if (!ok)
	errlog("SQLITE: Upgrading the database: %s\n", conn.error.c_str());
    has_written_col = -1;
    return ok;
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
    case TYPE_COLOR:
    case TYPE_CATCH:
    case TYPE_FINALLY:
	v.type = (var_type) type;
	v.v.num = (int32) s.col_int(type_col + 1);
	break;
    case _TYPE_STR:
	v.type = TYPE_STR;
	v.v.str = str_new(s.col_blob(type_col + 1));
	break;
    case _TYPE_BYTES:
	{
	    std::string blob = s.col_blob(type_col + 1);

	    v = bytes_new(blob.data(), blob.size());
	}
	break;
    case _TYPE_FLOAT:
	v = new_float(s.col_double(type_col + 1));
	break;
    case _TYPE_ANON:
	v = anon_from_ref_id((Objid) s.col_int(type_col + 1));
	break;
    case _TYPE_LIST:
    case _TYPE_MAP:
	{
	    std::string blob = s.col_blob(type_col + 1);
	    bool ok = (!blob.empty() && (unsigned char) blob[0] == BIN_V1)
		      ? bin_decode_value(blob, &v)
		      : json_decode_value(blob, &v);

	    if (!ok)
		v.type = TYPE_NONE;
	}
	break;
    default:
	errlog("SQLITE: Unknown type (%d) in stored value\n", type);
	break;
    }

    return v;
}



/* The binary format of a value: a type code (as in the text format) in
 * one byte, followed by
 *   int, obj, anon (number), catch, finally   zigzag varint
 *   err                                       varint
 *   str                                       varint length, then bytes
 *   float                                     8 bytes, little-endian IEEE
 *   list                                      varint count, then values
 *   map                                       varint count, then keys and
 *                                             values alternately
 *   clear, none                               nothing
 * A stored value is BIN_V1 followed by one encoded value.
 */

static bool
get_varint(const unsigned char *&p, const unsigned char *end, uint64_t *out)
{
    uint64_t v = 0;
    int shift = 0;

    while (p < end && shift < 64) {
	unsigned char c = *p++;

	v |= (uint64_t) (c & 0x7F) << shift;
	if (!(c & 0x80)) {
	    *out = v;
	    return true;
	}
	shift += 7;
    }
    return false;
}

static bool
get_svarint(const unsigned char *&p, const unsigned char *end, int64_t *out)
{
    uint64_t u;

    if (!get_varint(p, end, &u))
	return false;
    *out = (int64_t) (u >> 1) ^ -(int64_t) (u & 1);
    return true;
}

/* Decodes one value at P (advancing P) into *OUT, a new reference.
 * Returns false (with nothing stored) if the data is malformed.
 */
bool
SqliteDatabase::bin_get(const unsigned char *&p, const unsigned char *end,
			Var *out, int depth)
{
    Var v;
    int64_t n;
    uint64_t u;

    if (p >= end || depth > 1000)
	return false;

    int tag = *p++;

    switch (tag) {
    case TYPE_CLEAR:
	v.type = TYPE_CLEAR;
	break;
    case TYPE_NONE:
	v.type = TYPE_NONE;
	break;
    case TYPE_INT:
    case TYPE_OBJ:
    case TYPE_CATCH:
    case TYPE_FINALLY:
	if (!get_svarint(p, end, &n))
	    return false;
	v.type = (var_type) tag;
	v.v.num = (Num) n;
	break;
    case TYPE_ERR:
	if (!get_varint(p, end, &u))
	    return false;
	v.type = TYPE_ERR;
	v.v.err = (enum error) u;
	break;
    case _TYPE_STR:
	{
	    if (!get_varint(p, end, &u) || u > (uint64_t) (end - p))
		return false;
	    std::string str((const char *) p, (size_t) u);
	    p += u;
	    v.type = TYPE_STR;
	    v.v.str = str_new(str);
	}
	break;
    case TYPE_COLOR:
	if (!get_varint(p, end, &u))
	    return false;
	v.type = TYPE_COLOR;
	v.v.color = (uint32_t) u;
	break;
    case _TYPE_BYTES:
	if (!get_varint(p, end, &u) || u > (uint64_t) (end - p))
	    return false;
	v = bytes_new((const char *) p, (int) u);
	p += u;
	break;
    case _TYPE_FLOAT:
	{
	    uint64_t bits = 0;
	    double d;

	    if (end - p < 8)
		return false;
	    for (int i = 0; i < 8; i++)
		bits |= (uint64_t) p[i] << (8 * i);
	    p += 8;
	    memcpy(&d, &bits, sizeof(d));
	    v = new_float(d);
	}
	break;
    case _TYPE_ANON:
	if (!get_svarint(p, end, &n))
	    return false;
	v = anon_from_ref_id((Objid) n);
	break;
    case _TYPE_LIST:
	{
	    /* Every element takes at least one byte. */
	    if (!get_varint(p, end, &u) || u > (uint64_t) (end - p))
		return false;
	    int count = (int) u;

	    v = new_list(count);
	    for (int i = 1; i <= count; i++) {
		if (!bin_get(p, end, &v.v.list[i], depth + 1)) {
		    for (int k = i; k <= count; k++)
			v.v.list[k] = Var::new_int(0);
		    free_var(v);
		    return false;
		}
	    }
	}
	break;
    case _TYPE_MAP:
	{
	    if (!get_varint(p, end, &u) || u > (uint64_t) (end - p) / 2)
		return false;
	    v = new_map();
	    for (uint64_t i = 0; i < u; i++) {
		Var key, value;

		if (!bin_get(p, end, &key, depth + 1))
		    goto bad_map;
		if (!bin_get(p, end, &value, depth + 1)) {
		    free_var(key);
		    goto bad_map;
		}
		v = mapinsert(v, key, value);
	    }
	    break;
	  bad_map:
	    free_var(v);
	    return false;
	}
    default:
	return false;
    }

    *out = v;
    return true;
}

/* Decodes a stored value in the binary format into *OUT, a new reference.
 * Returns false (after logging) if it is malformed.
 */
bool
SqliteDatabase::bin_decode_value(const std::string& blob, Var *out)
{
    const unsigned char *p = (const unsigned char *) blob.data();
    const unsigned char *end = p + blob.size();
    Var v;

    if (p < end && *p == BIN_V1) {
	p++;
	if (bin_get(p, end, &v, 0)) {
	    if (p == end) {
		*out = v;
		return true;
	    }
	    free_var(v);
	}
    }
    errlog("SQLITE: Malformed stored value (%u bytes)\n",
	   (unsigned) blob.size());
    return false;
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
    o->name = Str::null();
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
	o->name = str_intern(s.col_blob(0));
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
	Stmt s(conn, "SELECT names, owner, flags, dobj, prep, iobj,"
		     " code IS NOT NULL FROM verbs WHERE object = ? ORDER BY idx");
	std::vector<Verbdef> verbs;
	int rc;

	s.bind_int(1, rowid);
	while ((rc = s.step()) == SQLITE_ROW) {
	    Verbdef v;
	    long perms = (s.col_int(2) & ~ARGSPEC_BITS)
			 | ((s.col_int(3) & OBJMASK) << DOBJSHIFT)
			 | ((s.col_int(5) & OBJMASK) << IOBJSHIFT);

	    v.name = str_intern(s.col_blob(0));
	    v.owner = (Objid) s.col_int(1);
	    v.perms = (short) perms;
	    v.prep = (short) s.col_int(4);
	    v.program = s.col_int(6) ? unloaded_program : 0;
	    verbs.push_back(v);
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
    }
    /* Programs are loaded on demand, except those of anonymous objects. */
    if (!lazy || rowid < 0)
	for (int i = 0; i < o->nverbdefs; i++)
	    if (o->verbdefs[i].program == unloaded_program
		&& !load_program(o, i, rowid))
		return false;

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
	    Str name = str_intern(names[i]);

	    o->propdefs.l[i] = priv_new_propdef(name);
	    free_str(name);
#define CHECK_PROP_NAME(PROPERTY, property) str_caseeq(o->propdefs.l[i].name, #property) ||
	    if (BUILTIN_PROPERTIES(CHECK_PROP_NAME) 0)
		oklog("DB_WARNING: Property #%lld.%s has a reserved name\n",
		      (long long) rowid, o->propdefs.l[i].name.c_trunc());
#undef CHECK_PROP_NAME
	}
    }

    /* Property values are loaded on demand, except those of anonymous
     * objects.
     */
    if (lazy && rowid >= 0) {
	o->unloaded = true;
	return true;
    }
    return read_propvals(o, rowid, pending);
}

/* Appends the stored property values of object O, stored as ROWID, to
 * PENDING, to be placed by json_place_propvals().  With SKIP_LARGE, large
 * values (which don't refer to anonymous objects) are not read, and are
 * given as values of type TYPE_UNLOADED.
 */
bool
SqliteDatabase::read_propvals(Object *o, sqlite3_int64 rowid,
			      std::vector<PendingPropval>& pending,
			      bool skip_large)
{
    {
	/* length() of a blob doesn't read it.  (Strings are stored as
	 * blobs.)
	 */
#define LARGE "(NOT has_anon AND type IN (2, 4, 10, 13) AND length(value) > ?2)"
	Stmt s(conn, skip_large
		     ? "SELECT definer, name, owner, perms, type,"
		       " CASE WHEN " LARGE " THEN NULL ELSE value END, " LARGE
		       " FROM propvals WHERE object = ?1"
		     : "SELECT definer, name, owner, perms, type, value"
		       " FROM propvals WHERE object = ?");
#undef LARGE
	PendingPropval p;
	int rc;

	static_assert(_TYPE_BYTES == 13, "type codes in the query above");
	static_assert(_TYPE_STR == 2 && _TYPE_LIST == 4 && _TYPE_MAP == 10,
		      "type codes in the query above");
	p.object = o;
	s.bind_int(1, rowid);
	if (skip_large)
	    s.bind_int(2, large_value);
	while ((rc = s.step()) == SQLITE_ROW) {
	    sqlite3_int64 definer = s.col_int(0);

	    if (definer >= 0)
		p.definer = (Objid) definer;
	    else {		/* only while loading */
		auto it = anon_slot.find(-definer);
		p.definer = it == anon_slot.end() ? NOTHING : it->second;
	    }
	    p.name = s.col_blob(1);
	    p.owner = (int) s.col_int(2);
	    p.perms = (int) s.col_int(3);
	    if (skip_large && s.col_int(6)) {
		p.value.type = TYPE_UNLOADED;
		p.value.v.num = 0;
		pending.push_back(p);
		continue;
	    }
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



/* Reads the stored source of verb INDEX of the object stored as ROWID. */
bool
SqliteDatabase::read_code(sqlite3_int64 rowid, int index, std::string *source,
			  bool *written)
{
    /* A database from before DBV_Source that is only being read (for
     * text or JSONL output) has no `written' column.
     */
    if (has_written_col < 0) {
	Stmt c(conn, "SELECT 1 FROM pragma_table_info('verbs')"
		     " WHERE name = 'written'");

	has_written_col = c.step() == SQLITE_ROW;
    }

    Stmt s(conn, has_written_col
	   ? "SELECT code, written FROM verbs WHERE object = ? AND idx = ?"
	   : "SELECT code, 0 FROM verbs WHERE object = ? AND idx = ?");

    s.bind_int(1, rowid);
    s.bind_int(2, index);
    if (s.step() != SQLITE_ROW || s.col_null(0)) {
	errlog("SQLITE: Cannot read the code of verb %d of object %lld%s%s\n",
	       index, (long long) rowid, conn.h ? ": " : "",
	       conn.h ? sqlite3_errmsg(conn.h) : "");
	return false;
    }
    *source = s.col_blob(0);
    *written = s.col_int(1) != 0;
    return true;
}

/* Loads the unloaded program of verb INDEX of O, which is stored as ROWID.
 * On failure (after logging) the program stays unloaded.
 */
bool
SqliteDatabase::load_program(Object *o, int index, sqlite3_int64 rowid)
{
    std::string source;
    bool written;

    if (!read_code(rowid, index, &source, &written))
	return false;

    Program *program = program_from_source(source, written, (Objid) rowid,
					   index);

    if (!program) {
	errlog("SQLITE: Unparsable program for verb %d of object %lld\n",
	       index, (long long) rowid);
	return false;
    }
    o->verbdefs[index].program = program;
    if (o->id > NOTHING) {
	size_t n = program_bytes(program);

	o->program_bytes += n;
	cache_bytes += n;
	cache_loads++;
    }
    return true;
}

/* Adds a reference to each anonymous object V refers to to OUT, once.
 * *UNSTORABLE is set if V refers to one without a number, which is stored
 * as an invalid object without identity.
 */
void
SqliteDatabase::collect_anons(Var v, std::vector<Var>& out, bool *unstorable)
{
    switch ((int) v.type) {
    case TYPE_ANON:
	if (!v.v.anon)
	    break;
	if (!loading && !anon_numbers.count(v.v.anon)) {
	    *unstorable = true;
	    break;
	}
	for (Var& have : out)
	    if (have.v.anon == v.v.anon)
		return;
	out.push_back(var_ref(v));
	break;
    case TYPE_LIST:
	for (int i = 1; i <= v.v.list[0].v.num; i++)
	    if (v.v.list[i].is_collection())
		collect_anons(v.v.list[i], out, unstorable);
	break;
    case TYPE_MAP:
	{
	    struct ctx { SqliteDatabase *db; std::vector<Var> *out; bool *bad; }
		d = { this, &out, unstorable };

	    mapforeach(v, [](Var key, Var value, void *data, int) -> int {
		    ctx *d = (ctx *) data;

		    if (key.is_collection())
			d->db->collect_anons(key, *d->out, d->bad);
		    if (value.is_collection())
			d->db->collect_anons(value, *d->out, d->bad);
		    return 0;
		}, &d);
	}
	break;
    }
}

void
SqliteDatabase::release_pins(Object *o)
{
    auto it = anon_pins.find(o);

    if (it == anon_pins.end())
	return;

    std::vector<Var> pins;

    pins.swap(it->second);
    anon_pins.erase(it);
    for (Var& v : pins)
	free_var(v);
}

/* While loading: pins the anonymous objects that the stored values of
 * permanent objects, all still unloaded, refer to.
 */
bool
SqliteDatabase::read_anon_pins(void)
{
    Stmt s(conn, "SELECT object, type, value FROM propvals"
		 " WHERE has_anon AND object >= 0");
    int rc;

    while ((rc = s.step()) == SQLITE_ROW) {
	Objid oid = (Objid) s.col_int(0);
	Var v = column_value(s, 1);
	bool unused = false;

	if (v.type == TYPE_NONE || oid >= num_objects || !objects[oid]) {
	    errlog("SQLITE: Bad stored value of object #%d\n", oid);
	    free_var(v);
	    return false;
	}
	collect_anons(v, anon_pins[objects[oid]], &unused);
	free_var(v);
    }
    if (rc != SQLITE_DONE) {
	errlog("SQLITE: Error reading property values: %s\n",
	       sqlite3_errmsg(conn.h));
	return false;
    }
    return true;
}

/* Loads the property values of O, which are unloaded. */
void
SqliteDatabase::load_values(Object *o, bool skip_large)
{
    static bool failing = false;
    std::vector<PendingPropval> pending;
    bool was_io = sqlite_io;
    bool ok;

    sqlite_io = true;
    ok = read_propvals(o, rowid_of(o), pending, skip_large)
	 && json_place_propvals(o, pending, 0, pending.size());
    sqlite_io = was_io;
    for (size_t i = 0; i < pending.size(); i++)
	free_var(pending[i].value);	/* only those not placed */

    o->unloaded = false;
    o->unloaded_values = 0;
    if (!ok) {
	o->nval = 0;
	o->propval = 0;
	if (!failing) {
	    failing = true;
	    panic("SQLITE: Cannot load the property values of an object");
	}
	return;
    }
    for (unsigned i = 0; i < o->nval; i++)
	if (o->propval[i].var.type == TYPE_UNLOADED)
	    o->unloaded_values++;

    /* The values now hold the references. */
    release_pins(o);
    charge_values(o);
    cache_loads++;
}

void
SqliteDatabase::fault_slots(Object *o)
{
    load_values(o, true);
}

void
SqliteDatabase::fault_propvals(Object *o)
{
    if (o->unloaded)
	load_values(o, false);
    else
	for (unsigned i = 0; i < o->nval && o->unloaded_values; i++)
	    if (o->propval[i].var.type == TYPE_UNLOADED)
		fault_value(o, i);
}

/* Loads the value in slot SLOT of O, which was left out or unloaded as a
 * large one.
 */
void
SqliteDatabase::fault_value(Object *o, int slot)
{
    static bool failing = false;
    std::vector<std::pair<Object *, int> > layout;
    sqlite3_int64 rowid = rowid_of(o);
    Pval *p = &o->propval[slot];
    bool was_io = sqlite_io;
    Var v;

    v.type = TYPE_NONE;
    priv_property_layout(o, layout);
    sqlite_io = true;
    if ((size_t) slot < layout.size() && layout.size() == o->nval) {
	Stmt s(conn, "SELECT type, value FROM propvals"
		     " WHERE object = ? AND definer = ? AND name = ?");
	Object *definer = layout[slot].first;
	Str name = definer->propdefs.l[layout[slot].second].name;

	s.bind_int(1, rowid);
	s.bind_int(2, definer == o ? rowid : rowid_of(definer));
	s.bind_blob(3, name.data(), name.bytes());
	if (s.step() == SQLITE_ROW)
	    v = column_value(s, 0);
	else
	    errlog("SQLITE: Cannot read property \"%s\" of object %lld%s%s\n",
		   name.c_trunc(), (long long) rowid, conn.h ? ": " : "",
		   conn.h ? sqlite3_errmsg(conn.h) : "");
    }
    sqlite_io = was_io;

    o->unloaded_values--;
    if (v.type == TYPE_NONE) {
	p->var = clear;
	if (!failing) {
	    failing = true;
	    panic("SQLITE: Cannot load a property value of an object");
	}
	return;
    }

    size_t n = value_bytes(v) - sizeof(Var);

    p->var = v;
    p->cache |= PV_LARGE | PV_REFERENCED;
    o->has_large = true;
    o->value_bytes += n;
    cache_bytes += n;
    cache_loads++;
}

/* Brings what permanent object O is charged for its loaded values (or
 * programs) up to date, and marks the large ones among them.
 */
void
SqliteDatabase::charge_values(Object *o)
{
    size_t n = 0;

    if (o->id == NOTHING)
	return;
    o->has_large = false;
    if (!o->unloaded) {
	n = o->nval * sizeof(Pval);
	for (unsigned i = 0; i < o->nval; i++) {
	    Pval *p = &o->propval[i];
	    size_t bytes = value_bytes(p->var);

	    n += bytes;
	    if ((is_strlike(p->var) || p->var.is_collection())
		&& p->var.type != TYPE_ANON
		&& bytes > (size_t) large_value) {
		p->cache |= PV_LARGE;
		o->has_large = true;
	    } else
		p->cache &= ~PV_LARGE;
	}
    }
    cache_bytes += n - o->value_bytes;
    o->value_bytes = n;
}

void
SqliteDatabase::charge_programs(Object *o)
{
    size_t n = 0;

    if (o->id == NOTHING)
	return;
    for (int i = 0; i < o->nverbdefs; i++) {
	Program *p = o->verbdefs[i].program;

	if (p && p != unloaded_program)
	    n += program_bytes(p);
    }
    cache_bytes += n - o->program_bytes;
    o->program_bytes = n;
}

void
SqliteDatabase::charge_everything(void)
{
    for (int i = 0; i < num_objects; i++)
	if (objects[i]) {
	    charge_values(objects[i]);
	    charge_programs(objects[i]);
	}
}

/* Unloads the property values of permanent object O, which must be
 * unchanged since they were loaded or last committed.  Returns false if
 * they are (or must stay) loaded.
 */
bool
SqliteDatabase::unload_propvals(Object *o)
{
    std::vector<Var> pins;
    bool unstorable = false;

    if (o->unloaded || o->id == NOTHING)
	return false;

    for (unsigned i = 0; i < o->nval; i++)
	if (o->propval[i].var.is_collection())
	    collect_anons(o->propval[i].var, pins, &unstorable);
    if (unstorable) {
	/* Reloading would replace the object referred to by another. */
	for (Var& v : pins)
	    free_var(v);
	return false;
    }

    if (!pins.empty())
	anon_pins[o].swap(pins);
    for (unsigned i = 0; i < o->nval; i++)
	free_var(o->propval[i].var);
    if (o->propval)
	myfree(o->propval, M_PVAL);
    o->propval = 0;
    o->nval = 0;
    o->unloaded = true;
    o->unloaded_values = 0;
    charge_values(o);
    return true;
}

/* Unloads the loaded value in slot SLOT of permanent object O, which must
 * be unchanged like for unload_propvals().  Returns false if it must stay
 * loaded: values that refer to anonymous objects go with their object.
 */
bool
SqliteDatabase::evict_value(Object *o, unsigned slot)
{
    Pval *p = &o->propval[slot];
    std::vector<Var> pins;
    bool unstorable = false;

    if (p->var.type == TYPE_UNLOADED)
	return false;
    if (p->var.is_collection())
	collect_anons(p->var, pins, &unstorable);
    if (unstorable || !pins.empty()) {
	for (Var& v : pins)
	    free_var(v);
	p->cache &= ~PV_LARGE;
	return false;
    }

    size_t n = value_bytes(p->var) - sizeof(Var);

    if (n > o->value_bytes)
	n = o->value_bytes;
    free_var(p->var);
    p->var.type = TYPE_UNLOADED;
    p->var.v.num = 0;
    o->unloaded_values++;
    o->value_bytes -= n;
    cache_bytes -= n;
    return true;
}

/* Unloads the large values of O that haven't been read since the last
 * call, or with ALL all of them.
 */
void
SqliteDatabase::evict_large(Object *o, bool all)
{
    bool any = false, left = false;

    if (!o->unloaded)
	for (unsigned i = 0; i < o->nval; i++) {
	    Pval *p = &o->propval[i];

	    if (!(p->cache & PV_LARGE) || p->var.type == TYPE_UNLOADED)
		continue;
	    if (!all && (p->cache & PV_REFERENCED)) {
		p->cache &= ~PV_REFERENCED;
		left = true;
	    } else if (evict_value(o, i))
		any = true;
	}
    o->has_large = left;
    if (any)
	cache_evictions++;
}

/* Whether what is loaded of object O is certain to be on disk. */
bool
SqliteDatabase::evictable(Object *o)
{
    return o->id > NOTHING && !dirty.count(o)
	   && !(in_flight && in_flight->work_parts.count(o));
}

void
SqliteDatabase::evict_object(Object *o)
{
    bool any = !o->unloaded && unload_propvals(o);

    for (int i = 0; i < o->nverbdefs; i++) {
	Verbdef *v = &o->verbdefs[i];

	if (v->program && v->program != unloaded_program) {
	    free_program(v->program);
	    v->program = unloaded_program;
	    any = true;
	}
    }
    charge_programs(o);
    if (any)
	cache_evictions++;
}

/* Unloads what the cache limit (or the test mode) calls for.  Called
 * between tasks.
 */
void
SqliteDatabase::evict(void)
{
    bool over = cache_limit && cache_bytes > cache_limit;
    bool idle = cache_seconds
		&& time(0) - last_idle_sweep >= (time_t) idle_interval;

    if (!tracking || !conn.is_open()
	|| (evict_mode == EVICT_BUDGET && !over && !idle))
	return;

    /* A renumbering changes how everything is stored, and a change to an
     * object's propdefs how its descendants' values are; those are only
     * marked as changed when the batch is built.
     */
    if (everything_changed || (in_flight && in_flight->full))
	return;
    for (auto& d : dirty)
	if (d.second.parts & CH_PROPDEFS)
	    return;

    if (evict_mode != EVICT_BUDGET) {
	for (int i = 0; i < num_objects; i++) {
	    Object *o = objects[i];

	    if (!o || !evictable(o))
		continue;
	    if (evict_mode == EVICT_RANDOM) {
		evict_random = evict_random * 1103515245u + 12345u;
		if (evict_random & 0x10000)
		    continue;
		if (evict_random & 0x20000) {
		    evict_large(o, true);
		    continue;
		}
	    }
	    evict_object(o);
	}
	return;
    }

    if (idle) {
	evict_idle();
	return;
    }

    for (int steps = 2 * num_objects; steps > 0 && cache_bytes > cache_limit;
	 steps--) {
	if (++clock_hand >= num_objects)
	    clock_hand = 0;

	Object *o = objects[clock_hand];

	if (!o || !(o->value_bytes || o->program_bytes) || !evictable(o))
	    continue;
	if (o->has_large)
	    evict_large(o, false);
	if (o->referenced)
	    o->referenced = false;
	else
	    evict_object(o);
    }
}

/* Unloads what has not been used the last `idle_sweeps' times this was
 * called.  An object's count stops at 255 once there is nothing more to
 * unload.
 */
void
SqliteDatabase::evict_idle(void)
{
    last_idle_sweep = time(0);

    for (int i = 0; i < num_objects; i++) {
	Object *o = objects[i];

	if (!o)
	    continue;

	if (o->has_large && !o->unloaded && evictable(o)) {
	    bool any = false, left = false;

	    for (unsigned k = 0; k < o->nval; k++) {
		Pval *p = &o->propval[k];

		if (!(p->cache & PV_LARGE) || p->var.type == TYPE_UNLOADED)
		    continue;
		if (p->cache & PV_REFERENCED)
		    p->cache = PV_LARGE;
		else if (p->cache / PV_IDLE_1 < PV_IDLE_MAX)
		    p->cache += PV_IDLE_1;
		if (p->cache / PV_IDLE_1 >= idle_sweeps && evict_value(o, k))
		    any = true;
		else if (p->cache & PV_LARGE)
		    left = true;
	    }
	    o->has_large = left;
	    if (any)
		cache_evictions++;
	}

	if (o->referenced) {
	    o->referenced = false;
	    o->idle = 0;
	} else if (o->idle < 254)
	    o->idle++;
	if (o->idle != 255 && o->idle >= idle_sweeps && evictable(o)) {
	    evict_object(o);
	    o->idle = 255;
	}
    }
}

void
SqliteDatabase::fault_program(Object *o, int index)
{
    load_program(o, index, rowid_of(o));
}

std::string
SqliteDatabase::stored_source(Object *o, int index, bool *written)
{
    std::string source;

    *written = false;
    read_code(rowid_of(o), index, &source, written);
    return source;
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

    sqlite_io = loading = true;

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

    if (ok && lazy)
	ok = read_anon_pins();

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

    sqlite_io = loading = false;

    if (ok && !ng_validate_hierarchies()) {
	errlog("SQLITE: Errors in object hierarchies.\n");
	ok = false;
    }

    for (size_t i = 0; i < loaded.size() && ok; i++)
	if (!loaded[i].first->unloaded)
	    ok = json_place_propvals(loaded[i].first, pending,
				     loaded[i].second.first,
				     loaded[i].second.second);
    for (size_t i = 0; i < pending.size(); i++)
	free_var(pending[i].value);	/* only those not placed */

    if (ok) {
	for (size_t i = 0; i < anon_rows.size(); i++)
	    if (anon_loaded[i]) {
		Object *o = objects[last + 1 + (Objid) i];

		anon_numbers[o] = anon_rows[i];
		anon_by_number[anon_rows[i]] = o;
	    } else
		deleted_rows.insert(-anon_rows[i]);	/* garbage */
	priv_after_load();
    }
    anon_slot.clear();

    return ok;
}


/*********** Writing (may run on the writer thread) ***********/

static void
put_varint(std::string& o, uint64_t v)
{
    while (v >= 0x80) {
	o += (char) (v | 0x80);
	v >>= 7;
    }
    o += (char) v;
}

static void
put_svarint(std::string& o, int64_t v)
{
    put_varint(o, ((uint64_t) v << 1) ^ (uint64_t) (v >> 63));
}

struct bin_map_data {
    std::string *o;
    const FlatFileDatabase::AnonResolver *anon;
};

/* Appends V in the binary format (see bin_get()).  Like the JSON encoder,
 * this depends only on V and ANON, and allocates nothing through
 * mymalloc().
 */
static void
bin_put(std::string& o, Var v, const FlatFileDatabase::AnonResolver& anon)
{
    int type = (int) v.type;

    switch (type) {
    case TYPE_INT:
    case TYPE_OBJ:
    case TYPE_ERR:
    case TYPE_COLOR:
    case TYPE_CATCH:
    case TYPE_FINALLY:
    case TYPE_STR:
    case TYPE_BYTES:
    case TYPE_FLOAT:
    case TYPE_LIST:
    case TYPE_MAP:
    case TYPE_ANON:
    case TYPE_CLEAR:
    case TYPE_NONE:
	break;
    default:			/* iterators are resolved beforehand */
	type = TYPE_CLEAR;
	break;
    }
    o += (char) (type & TYPE_DB_MASK);

    switch (type) {
    case TYPE_INT:
    case TYPE_OBJ:
    case TYPE_CATCH:
    case TYPE_FINALLY:
	put_svarint(o, v.v.num);
	break;
    case TYPE_ERR:
	put_varint(o, (uint64_t) v.v.err);
	break;
    case TYPE_COLOR:
	put_varint(o, (uint64_t) v.v.color);
	break;
    case TYPE_STR:
    case TYPE_BYTES:
	{
	    size_t len = v.v.str.bytes();

	    put_varint(o, len);
	    o.append(v.v.str.data(), len);
	}
	break;
    case TYPE_FLOAT:
	{
	    uint64_t bits;

	    memcpy(&bits, v.v.fnum, sizeof(bits));
	    for (int i = 0; i < 8; i++)
		o += (char) (bits >> (8 * i));
	}
	break;
    case TYPE_LIST:
	put_varint(o, v.v.list[0].v.num);
	for (int i = 1; i <= v.v.list[0].v.num; i++)
	    bin_put(o, v.v.list[i], anon);
	break;
    case TYPE_MAP:
	{
	    bin_map_data d = { &o, &anon };

	    put_varint(o, maplength(v));
	    mapforeach(v, [](Var key, Var value, void *data, int) -> int {
		    bin_map_data *d = (bin_map_data *) data;

		    bin_put(*d->o, key, *d->anon);
		    bin_put(*d->o, value, *d->anon);
		    return 0;
		}, &d);
	}
	break;
    case TYPE_ANON:
	put_svarint(o, anon(v));
	break;
    }
}

/* Binds the type code of V to column TYPE_COL and its value to the next
 * column.  Iterators have already been replaced by their current value,
 * and B.anon_refs holds the numbers of the anonymous objects V refers to.
 * Returns whether the stored value refers to an anonymous object by number.
 */
bool
SqliteDatabase::bind_value(Stmt& s, int type_col, Var v, Batch& b)
{
    bool has_anon = false;

    s.bind_int(type_col, (int) v.type & TYPE_DB_MASK);

    switch ((int) v.type) {
    case TYPE_CLEAR:
    case TYPE_NONE:
	s.bind_null(type_col + 1);
	break;
    case TYPE_INT:
    case TYPE_OBJ:
    case TYPE_ERR:
    case TYPE_COLOR:
    case TYPE_CATCH:
    case TYPE_FINALLY:
	s.bind_int(type_col + 1, v.v.num);
	break;
    case TYPE_STR:
    case TYPE_BYTES:
	s.bind_blob(type_col + 1, v.v.str.data(), v.v.str.bytes());
	break;
    case TYPE_FLOAT:
	s.bind_double(type_col + 1, *v.v.fnum);
	break;
    case TYPE_ANON:
	{
	    auto it = b.anon_refs.find(v.v.anon);
	    Objid n = it == b.anon_refs.end() ? NOTHING : it->second;

	    s.bind_int(type_col + 1, n);
	    has_anon = n != NOTHING;
	}
	break;
    case TYPE_LIST:
    case TYPE_MAP:
	{
	    double t0 = now_seconds();
	    std::string enc(1, (char) BIN_V1);

	    bin_put(enc, v, [&b, &has_anon](Var a) -> Objid {
		    auto it = b.anon_refs.find(a.v.anon);
		    Objid n = it == b.anon_refs.end() ? NOTHING : it->second;

		    if (n != NOTHING)
			has_anon = true;
		    return n;
		});
	    b.encode_seconds += now_seconds() - t0;
	    s.bind_blob(type_col + 1, enc.data(), enc.size());
	}
	break;
    default:
	/* Can't happen: build_batch() only takes storable values. */
	s.bind_int(type_col, (int) TYPE_CLEAR & TYPE_DB_MASK);
	s.bind_null(type_col + 1);
	break;
    }

    return has_anon;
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
	s.bind_blob(2, r.name.data(), r.name.bytes());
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
		  " flags, dobj, prep, iobj, code, written)"
		  " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)");

	s.bind_int(1, r.object);
	s.bind_int(2, r.idx);
	s.bind_blob(3, r.names.data(), r.names.bytes());
	s.bind_int(4, r.owner);
	s.bind_int(5, r.flags);
	s.bind_int(6, r.dobj);
	s.bind_int(7, r.prep);
	s.bind_int(8, r.iobj);
	if (r.has_code)
	    s.bind_blob(9, r.code.data(), r.code.size());
	else
	    s.bind_null(9);
	s.bind_int(10, r.written);
	ok = s.done();
    }

    for (size_t i = 0; ok && i < b.propdefs.size(); i++) {
	const Batch::PropdefRow& r = b.propdefs[i];
	Stmt s(c, "INSERT OR REPLACE INTO propdefs (object, idx, name)"
		  " VALUES (?, ?, ?)");

	s.bind_int(1, r.object);
	s.bind_int(2, r.idx);
	s.bind_blob(3, r.name.data(), r.name.bytes());
	ok = s.done();
    }

    for (size_t i = 0; ok && i < b.propvals.size(); i++) {
	const Batch::PropvalRow& r = b.propvals[i];
	Stmt s(c, "INSERT OR REPLACE INTO propvals (object, definer, name,"
		  " owner, perms, type, value, has_anon)"
		  " VALUES (?, ?, ?, ?, ?, ?, ?, ?)");

	s.bind_int(1, r.object);
	s.bind_int(2, r.definer);
	s.bind_blob(3, r.name.data(), r.name.bytes());
	s.bind_int(4, r.owner);
	s.bind_int(5, r.perms);
	s.bind_int(8, bind_value(s, 6, r.value, b));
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
