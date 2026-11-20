/*****************************************************************************
 * The SQLite database backend: opening, loading, saving and the external
 * interface.  See sqlite_db.h.
 *****************************************************************************/

#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <string>

#include "my-stdio.h"
#include "my-stdlib.h"
#include "my-string.h"

#include "dbio.h"
#include "list.h"
#include "log.h"
#include "sqlite_db.h"
#include "storage.h"
#include "str_intern.h"
#include "utils.h"


/*********** Statements ***********/

SqliteDatabase::Stmt::Stmt(SqliteDatabase *d, const char *sql)
    : db(d), st(nullptr), owned(false)
{
    auto it = db->stmts.find(sql);

    if (it != db->stmts.end() && !db->busy.count(it->second))
	st = it->second;
    else {
	if (sqlite3_prepare_v2(db->dbh, sql, -1, &st, nullptr) != SQLITE_OK) {
	    db->db_error(sql);
	    st = nullptr;
	    return;
	}
	if (it == db->stmts.end())
	    db->stmts[sql] = st;
	else
	    owned = true;	/* the cached one is in use */
    }
    if (!owned)
	db->busy.insert(st);
}

SqliteDatabase::Stmt::~Stmt()
{
    if (!st)
	return;
    if (owned)
	sqlite3_finalize(st);
    else {
	sqlite3_reset(st);
	sqlite3_clear_bindings(st);
	db->busy.erase(st);
    }
}

bool
SqliteDatabase::Stmt::done(void)
{
    int rc = step();

    if (st)
	sqlite3_reset(st);
    if (rc != SQLITE_DONE) {
	db->db_error("executing a statement");
	return false;
    }
    return true;
}

void
SqliteDatabase::db_error(const char *what)
{
    errlog("SQLITE: Error %s: %s\n", what,
	   dbh ? sqlite3_errmsg(dbh) : "database not open");
}

bool
SqliteDatabase::exec(const char *sql)
{
    char *msg = nullptr;

    if (sqlite3_exec(dbh, sql, nullptr, nullptr, &msg) != SQLITE_OK) {
	errlog("SQLITE: Error executing `%.60s': %s\n", sql,
	       msg ? msg : sqlite3_errmsg(dbh));
	sqlite3_free(msg);
	return false;
    }
    return true;
}


/*********** Opening and saving ***********/

SqliteDatabase::~SqliteDatabase()
{
    close_db();
}

bool
SqliteDatabase::open_db(const char *path, bool create)
{
    int flags = SQLITE_OPEN_READWRITE | (create ? SQLITE_OPEN_CREATE : 0);

    if (sqlite3_open_v2(path, &dbh, flags, nullptr) != SQLITE_OK) {
	errlog("SQLITE: Cannot open %s: %s\n", path,
	       dbh ? sqlite3_errmsg(dbh) : "out of memory");
	close_db();
	return false;
    }
    sqlite3_busy_timeout(dbh, 5000);
    if (!exec("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;")) {
	close_db();
	return false;
    }
    return true;
}

void
SqliteDatabase::close_db(void)
{
    for (auto& s : stmts)
	sqlite3_finalize(s.second);
    stmts.clear();
    busy.clear();
    if (dbh) {
	sqlite3_close(dbh);
	dbh = nullptr;
    }
}

/* Replaces the database's contents with the whole in-memory database.
 * Must be called inside a transaction.
 */
bool
SqliteDatabase::write_everything(void)
{
    bool ok;

    ok = exec("DELETE FROM meta; DELETE FROM runtime; DELETE FROM objects;"
	      " DELETE FROM propdefs; DELETE FROM verbs; DELETE FROM propvals;");

    sqlite_io = full_pass = true;
    anon_queue.clear();
    anon_queued.clear();

    std::string rt[3];
    if (ok) {
	rt[0] = capture_runtime_text(runtime.write_pending_finalization);
	rt[1] = capture_runtime_text(runtime.write_task_queue);
	rt[2] = capture_runtime_text(runtime.write_connections);
	ok = write_runtime(rt[0], rt[1], rt[2]);
    }

    Objid last = last_used_objid();
    for (Objid oid = 0; ok && oid <= last; oid++)
	if (valid(oid))
	    ok = write_object(objects[oid], oid);
    for (size_t i = 0; ok && i < anon_queue.size(); i++)
	if (anon_queue[i])
	    ok = write_object(anon_queue[i], -anon_numbers[anon_queue[i]]);
    if (ok)
	ok = write_meta(true);

    sqlite_io = full_pass = false;
    anon_queue.clear();
    anon_queued.clear();

    if (ok && !audit_pass) {
	for (int i = 0; i < 3; i++)
	    last_runtime[i] = rt[i];
	runtime_written = true;
    }

    return ok;
}

/* Writes the whole in-memory database, replacing the current contents,
 * in one transaction.
 */
bool
SqliteDatabase::save_all(const char *reason)
{
    bool ok;

    oklog("%s on %s ...\n", reason, db_path);

    if (!exec("BEGIN IMMEDIATE"))
	return false;
    ok = write_everything();
    if (ok)
	ok = exec("COMMIT");
    if (!ok) {
	exec("ROLLBACK");
	errlog("%s on %s failed\n", reason, db_path);
	return false;
    }
    forget_changes();

    oklog("%s on %s finished (%d objects)\n", reason, db_path,
	  last_used_objid() + 1);
    return true;
}

void
SqliteDatabase::forget_changes(void)
{
    dirty.clear();
    deleted_rows.clear();
    everything_changed = false;
}


/*********** Incremental commits ***********/

void
SqliteDatabase::note_changed(Object *o, unsigned parts)
{
    if (tracking)
	dirty[o].parts |= parts;
}

void
SqliteDatabase::note_changed_slot(Object *o, int slot)
{
    if (tracking)
	dirty[o].slots.insert(slot);
}

void
SqliteDatabase::note_changed_verb(Object *o, int index)
{
    if (tracking)
	dirty[o].verbs.insert(index);
}

void
SqliteDatabase::note_destroyed(Object *o)
{
    if (!tracking)
	return;

    sqlite3_int64 rowid = rowid_of(o);

    if (o->id > NOTHING || rowid != 0)
	deleted_rows.insert(rowid);
    dirty.erase(o);
}

void
SqliteDatabase::note_all_changed(void)
{
    if (tracking)
	everything_changed = true;
}

/* Writes the changes recorded since the last commit, given the current
 * runtime state RT, and commits the transaction begun by the caller.  On
 * failure, the transaction is rolled back and the changes stay recorded
 * for the next attempt.
 */
bool
SqliteDatabase::commit_changes(const std::string *rt)
{
    std::unordered_map<Object *, Dirty> work;
    std::set<sqlite3_int64> deleted = deleted_rows;
    bool ok = true;

    if (everything_changed) {
	ok = write_everything() && exec("COMMIT");
	if (!ok) {
	    exec("ROLLBACK");
	    runtime_written = false;
	    last_meta.clear();
	    return false;
	}
	forget_changes();
	return true;
    }

    /* Anonymous objects that have become invalid (by being recycled, or
     * by changes to their ancestors) are no longer stored, and stored
     * references to them become references to an invalid object, which is
     * how a full rewrite stores them (and how they load).
     */
    std::vector<Object *> gone;
    for (auto& a : anon_numbers)
	if (!anon_still_valid(a.first))
	    gone.push_back(a.first);
    for (Object *o : gone) {
	sqlite3_int64 n = anon_numbers[o];
	std::string tag = "{\"anon\":" + std::to_string(n) + "}";
	Stmt s(this, "UPDATE propvals SET value = CASE WHEN type = ?1 THEN -1"
		     " ELSE replace(value, ?2, '{\"anon\":-1}') END"
		     " WHERE (type = ?1 AND value = ?3)"
		     " OR (type IN (?4, ?5) AND instr(value, ?2) > 0)");

	s.bind_int(1, _TYPE_ANON);
	s.bind_text(2, tag.c_str());
	s.bind_int(3, n);
	s.bind_int(4, _TYPE_LIST);
	s.bind_int(5, _TYPE_MAP);
	ok = ok && s.done();
	deleted.insert(-n);
    }

    /* Changing an object's propdefs (renaming one, in particular) changes
     * the keys of its descendants' property values.
     */
    std::vector<Object *> redefined;
    for (auto& d : dirty)
	if (d.second.parts & CH_PROPDEFS)
	    redefined.push_back(d.first);
    for (Object *o : redefined) {
	Var obj = object_var(o);

	if (TYPE_OBJ == obj.type) {
	    Var kid, kids = descendants(obj, false);
	    int i, c;

	    FOR_EACH(kid, kids, i, c)
		dirty[priv_find_object(kid.v.obj)].parts |= CH_PROPVALS;
	    free_var(kids);
	}
	for (auto& a : anon_numbers) {
	    Var anon;

	    anon.type = TYPE_ANON;
	    anon.v.anon = static_cast<AnonObject *>(a.first);
	    if (a.first != o && anon_still_valid(a.first) && object_isa(anon, obj))
		dirty[a.first].parts |= CH_PROPVALS;
	}
    }

    /* Changes made while writing (none are expected) are left for the
     * next commit.
     */
    work.swap(dirty);
    for (Object *o : gone)
	work.erase(o);

    sqlite_io = true;
    full_pass = false;

    bool rt_changed = !runtime_written || rt[0] != last_runtime[0]
		      || rt[1] != last_runtime[1] || rt[2] != last_runtime[2];
    if (ok && rt_changed)
	ok = write_runtime(rt[0], rt[1], rt[2]);

    for (sqlite3_int64 rowid : deleted)
	if (ok)
	    ok = delete_rows(rowid, CH_ALL);

    for (auto& w : work) {
	Object *o = w.first;
	Dirty& d = w.second;
	sqlite3_int64 rowid = rowid_of(o);

	if (!ok)
	    break;
	if (o->id == NOTHING && rowid == 0)
	    continue;		/* an anonymous object not (yet) stored */

	if ((d.parts & CH_ALL) == CH_ALL) {
	    ok = delete_rows(rowid, CH_ALL) && write_object(o, rowid);
	    continue;
	}
	if (d.parts & CH_OBJECT)
	    ok = write_object_row(o, rowid);
	if (ok && (d.parts & CH_VERBS)) {
	    ok = delete_rows(rowid, CH_VERBS);
	    for (int i = 0; ok && i < o->nverbdefs; i++)
		ok = write_verb(o, rowid, i);
	} else
	    for (int i : d.verbs)
		if (ok && i < o->nverbdefs)
		    ok = write_verb(o, rowid, i);
	if (ok && (d.parts & CH_PROPDEFS)) {
	    ok = delete_rows(rowid, CH_PROPDEFS);
	    for (int i = 0; ok && i < o->propdefs.cur_length; i++)
		ok = write_propdef(o, rowid, i);
	}
	if (ok && ((d.parts & CH_PROPVALS) || !d.slots.empty())) {
	    std::vector<std::pair<Object *, int> > layout;

	    ok = property_layout(o, rowid, layout);
	    if (ok && (d.parts & CH_PROPVALS)) {
		ok = delete_rows(rowid, CH_PROPVALS);
		for (unsigned i = 0; ok && i < o->nval; i++)
		    ok = write_propval(o, rowid, i, layout);
	    } else
		for (int i : d.slots)
		    if (ok && (unsigned) i < o->nval)
			ok = write_propval(o, rowid, i, layout);
	}
    }

    /* Anonymous objects referred to for the first time. */
    for (size_t i = 0; ok && i < anon_queue.size(); i++)
	if (anon_queue[i])
	    ok = write_object(anon_queue[i], -anon_numbers[anon_queue[i]]);

    if (ok)
	ok = write_meta(false);

    sqlite_io = false;

    if (ok)
	ok = exec("COMMIT");

    if (ok) {
	for (Object *o : gone)
	    anon_numbers.erase(o);
	deleted_rows.clear();
	if (rt_changed) {
	    for (int i = 0; i < 3; i++)
		last_runtime[i] = rt[i];
	    runtime_written = true;
	}
    } else {
	exec("ROLLBACK");
	/* Keep everything for the next attempt.  Objects given numbers in
	 * this attempt keep them, but still have to be written.
	 */
	for (auto& w : work) {
	    Dirty& d = dirty[w.first];
	    d.parts |= w.second.parts;
	    d.slots.insert(w.second.slots.begin(), w.second.slots.end());
	    d.verbs.insert(w.second.verbs.begin(), w.second.verbs.end());
	}
	for (Object *o : anon_queue)
	    if (o)
		dirty[o].parts |= CH_ALL;
	last_meta.clear();
    }
    anon_queue.clear();
    anon_queued.clear();

    return ok;
}

static double
now_seconds(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

/* Commits the recorded changes and the runtime state in one transaction. */
bool
SqliteDatabase::commit(const char *reason)
{
    double start = now_seconds();
    size_t nchanged = dirty.size() + deleted_rows.size();
    bool everything = everything_changed;
    bool ok;

    /* The runtime state is captured first, to find out whether there is
     * anything to commit at all.  (It may refer to anonymous objects for
     * the first time, which then have to be written.)
     */
    std::string rt[3];
    sqlite_io = true;
    full_pass = false;
    anon_queue.clear();
    anon_queued.clear();
    rt[0] = capture_runtime_text(runtime.write_pending_finalization);
    rt[1] = capture_runtime_text(runtime.write_task_queue);
    rt[2] = capture_runtime_text(runtime.write_connections);
    sqlite_io = false;

    if (!everything && dirty.empty() && deleted_rows.empty()
	&& anon_queue.empty() && runtime_written && rt[0] == last_runtime[0]
	&& rt[1] == last_runtime[1] && rt[2] == last_runtime[2]
	&& meta_fingerprint() == last_meta) {
	last_commit = now_seconds();
	return true;		/* nothing to do */
    }

    bytes_written = 0;
    encode_seconds = 0;
    ok = exec("BEGIN IMMEDIATE");
    if (ok)
	ok = commit_changes(rt);
    else {
	for (Object *o : anon_queue)
	    if (o)
		dirty[o].parts |= CH_ALL;	/* numbered, but not written */
	anon_queue.clear();
	anon_queued.clear();
    }
    if (!ok) {
	errlog("SQLITE: %s on %s failed; will retry\n", reason, db_path);
	return false;
    }
    last_commit = now_seconds();

    double elapsed = last_commit - start;
    if (elapsed >= 0.25 || bytes_written >= 4 * 1024 * 1024 || audit_mode)
	oklog("SQLITE: %s: %s%u changed objects, %lu bytes in %.3f s "
	      "(%.3f s encoding lists and maps)\n",
	      reason, everything ? "all objects, " : "", (unsigned) nchanged,
	      (unsigned long) bytes_written, elapsed, encode_seconds);

    if (audit_mode && !audit()) {
	errlog("SQLITE: AUDIT FAILED after %s\n", reason);
	audit_failed = true;
    }

    return true;
}

/* Checks that the database matches a full rewrite of the in-memory
 * database, written to a scratch in-memory database.  Rows of anonymous
 * objects that are no longer referenced may remain in the live database
 * (until the objects are freed), so only those are allowed to differ.
 */
bool
SqliteDatabase::audit(void)
{
    sqlite3 *live = dbh;
    auto live_stmts = std::move(stmts);
    auto live_busy = std::move(busy);
    bool ok;

    stmts.clear();
    busy.clear();
    dbh = nullptr;
    if (sqlite3_open(":memory:", &dbh) != SQLITE_OK) {
	errlog("SQLITE: AUDIT: cannot open a scratch database\n");
	ok = false;
    } else {
	audit_pass = true;
	ok = create_schema() && exec("BEGIN") && write_everything()
	     && exec("COMMIT");
	audit_pass = false;
    }

    if (ok) {
	std::string attach = std::string("ATTACH DATABASE '") + db_path
			     + "' AS live";
	ok = exec(attach.c_str());
    }

    static const char *checks[] = {
	"SELECT 'meta', key FROM (SELECT * FROM main.meta EXCEPT SELECT * FROM live.meta"
	" UNION ALL SELECT * FROM live.meta EXCEPT SELECT * FROM main.meta)",
	"SELECT 'runtime', id FROM (SELECT * FROM main.runtime EXCEPT SELECT * FROM live.runtime"
	" UNION ALL SELECT * FROM live.runtime EXCEPT SELECT * FROM main.runtime)",
	"SELECT 'objects', id FROM (SELECT * FROM main.objects EXCEPT SELECT * FROM live.objects"
	" UNION ALL SELECT * FROM (SELECT * FROM live.objects WHERE id >= 0"
	" EXCEPT SELECT * FROM main.objects))",
	"SELECT 'propdefs', object FROM (SELECT * FROM main.propdefs EXCEPT SELECT * FROM live.propdefs"
	" UNION ALL SELECT * FROM (SELECT * FROM live.propdefs WHERE object >= 0"
	" EXCEPT SELECT * FROM main.propdefs))",
	"SELECT 'verbs', object FROM (SELECT * FROM main.verbs EXCEPT SELECT * FROM live.verbs"
	" UNION ALL SELECT * FROM (SELECT * FROM live.verbs WHERE object >= 0"
	" EXCEPT SELECT * FROM main.verbs))",
	"SELECT 'propvals', object FROM (SELECT * FROM main.propvals EXCEPT SELECT * FROM live.propvals"
	" UNION ALL SELECT * FROM (SELECT * FROM live.propvals WHERE object >= 0"
	" EXCEPT SELECT * FROM main.propvals))",
    };
    for (size_t i = 0; ok && i < sizeof(checks) / sizeof(*checks); i++) {
	sqlite3_stmt *st;
	int n = 0;

	if (sqlite3_prepare_v2(dbh, checks[i], -1, &st, nullptr) != SQLITE_OK) {
	    db_error("auditing");
	    ok = false;
	    break;
	}
	while (sqlite3_step(st) == SQLITE_ROW) {
	    if (n++ < 5)
		errlog("SQLITE: AUDIT: %s differs for %s\n",
		       (const char *) sqlite3_column_text(st, 0),
		       (const char *) sqlite3_column_text(st, 1));
	}
	sqlite3_finalize(st);
	if (n)
	    ok = false;
    }

    for (auto& s : stmts)
	sqlite3_finalize(s.second);
    if (dbh)
	sqlite3_close(dbh);
    dbh = live;
    stmts = std::move(live_stmts);
    busy = std::move(live_busy);

    return ok;
}

static void
remove_db_files(const std::string& path)
{
    remove(path.c_str());
    remove((path + "-wal").c_str());
    remove((path + "-shm").c_str());
    remove((path + "-journal").c_str());
}

/* Builds a new SQLite database at db_path from the in-memory database.
 * It is written to a temporary file that then replaces db_path, so a
 * failure leaves any existing file alone.
 */
bool
SqliteDatabase::create_new_db(void)
{
    std::string tmp = std::string(db_path) + ".#new#";

    remove_db_files(tmp);
    if (!open_db(tmp.c_str(), true))
	return false;
    if (!create_schema() || !save_all("CONVERTING")) {
	close_db();
	remove_db_files(tmp);
	return false;
    }
    close_db();

    remove((std::string(db_path) + "-wal").c_str());
    remove((std::string(db_path) + "-shm").c_str());
    if (rename(tmp.c_str(), db_path) != 0) {
	log_perror("Renaming new SQLite database");
	return false;
    }
    return open_db(db_path, false);
}

static bool
same_file(const char *a, const char *b)
{
    struct stat sa, sb;

    return stat(a, &sa) == 0 && stat(b, &sb) == 0
	   && sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino;
}


/*********** Anonymous objects ***********/

/* Like anon_valid(), but without its side effect of flagging an object
 * whose ancestors have changed as invalid.  The flat file only serializes
 * in a forked child or at shutdown, so the flag set there never matters;
 * this backend serializes inside the running server, where it would.
 */
bool
SqliteDatabase::anon_still_valid(Object *o)
{
    if (!o || priv_object_has_flag(o, FLAG_INVALID))
	return false;

    Var parent, parents = o->parents;
    int i, c;

    if (TYPE_LIST == parents.type) {
	FOR_EACH(parent, parents, i, c)
	    if (!valid(parent.v.obj) || objects[parent.v.obj]->nonce > o->nonce)
		return false;
    } else if (NOTHING != parents.v.obj
	       && (!valid(parents.v.obj)
		   || objects[parents.v.obj]->nonce > o->nonce))
	return false;

    return true;
}

/* While reading or writing the SQLite database, anonymous objects are
 * referred to by their persistent numbers; otherwise (text and JSONL
 * dumps) by dump ids, as in the flat file.
 */

Objid
SqliteDatabase::anon_ref_id(Var v)
{
    if (!sqlite_io)
	return FlatFileDatabase::anon_ref_id(v);
    Object *o = v.v.anon;

    if (!anon_still_valid(o))
	return NOTHING;

    auto it = anon_numbers.find(o);
    sqlite3_int64 n;

    if (it == anon_numbers.end()) {
	if (audit_pass) {
	    errlog("SQLITE: AUDIT: a stored value refers to an anonymous "
		   "object that was never stored\n");
	    audit_failed = true;
	    return NOTHING;
	}
	n = next_anon++;
	anon_numbers[o] = n;
    } else {
	n = it->second;
	if (!full_pass)
	    return (Objid) n;	/* already stored */
    }
    if (anon_queued.insert(o).second)
	anon_queue.push_back(o);

    return (Objid) n;
}

Var
SqliteDatabase::anon_from_ref_id(Objid id)
{
    if (!sqlite_io)
	return FlatFileDatabase::anon_from_ref_id(id);
    if (id == NOTHING)
	return FlatFileDatabase::anon_from_ref_id(NOTHING);

    auto it = anon_slot.find(id);

    /* No row means it was invalid when last written. */
    return FlatFileDatabase::anon_from_ref_id(it == anon_slot.end()
					      ? NOTHING : it->second);
}

Var
SqliteDatabase::read_anonymous(DbReader& reader)
{
    if (!sqlite_io)
	return FlatFileDatabase::read_anonymous(reader);
    return anon_from_ref_id(reader.read_num());
}

void
SqliteDatabase::write_anonymous(DbWriter& writer, Var v)
{
    if (!sqlite_io)
	FlatFileDatabase::write_anonymous(writer, v);
    else
	writer.write_num(anon_ref_id(v));
}

void
SqliteDatabase::free_anonymous_object(AnonObject *obj)
{
    auto it = anon_numbers.find(obj);

    if (it != anon_numbers.end()) {
	if (tracking)
	    deleted_rows.insert(-it->second);
	anon_numbers.erase(it);
    }
    dirty.erase(obj);
    if (anon_queued.erase(obj)) {
	for (size_t i = 0; i < anon_queue.size(); i++)
	    if (anon_queue[i] == obj)
		anon_queue[i] = nullptr;
    }
    FlatFileDatabase::free_anonymous_object(obj);
}


/*********** External interface ***********/

const char *
SqliteDatabase::usage_string(void)
{
    return "input-db-file output-db-file";
}

int
SqliteDatabase::set_dump_format(const char *format)
{
    if (!strcmp(format, "sqlite")) {
	flat_mode = false;
	return 1;
    }
    if (!FlatFileDatabase::set_dump_format(format))
	return 0;
    flat_mode = true;
    return 1;
}

int
SqliteDatabase::initialize(int *pargc, char ***pargv)
{
    if (*pargc < 2)
	return 0;

    input_is_sqlite = !strcmp(select_backend((*pargv)[0], nullptr), "sqlite");
    if (!input_is_sqlite) {
	/* Text or JSONL, which the flat file loads. */
	if (!FlatFileDatabase::initialize(pargc, pargv))
	    return 0;
    } else {
	input_db_name = str_dup((*pargv)[0]);
	dump_db_name = str_dup((*pargv)[1]);
	*pargc -= 2;
	*pargv += 2;
	if (access(input_db_name, R_OK | W_OK) != 0) {
	    fprintf(stderr, "Cannot open input database file: %s\n",
		    input_db_name);
	    return 0;
	}
    }
    db_path = dump_db_name;

    const char *interval = getenv("MOO_SQLITE_COMMIT_INTERVAL");
    if (interval && *interval) {
	commit_interval = atof(interval);
	if (commit_interval < 0)
	    commit_interval = 0;
    }
    audit_mode = getenv("MOO_SQLITE_AUDIT") != nullptr;

    struct stat st;
    if (!flat_mode && stat(db_path, &st) == 0 && !S_ISREG(st.st_mode)) {
	fprintf(stderr, "The SQLite database must be a regular file: %s\n",
		db_path);
	return 0;
    }

    return 1;
}

int
SqliteDatabase::load(void)
{
    bool in_place = false;

    if (!input_is_sqlite) {
	if (!FlatFileDatabase::load())
	    return 0;
    } else {
	bool ok;

	in_place = !flat_mode && same_file(input_db_name, dump_db_name);

	str_intern_open(0);
	oklog("LOADING: %s\n", input_db_name);
	oklog("LOADING: (SQLite format)\n");
	ok = open_db(input_db_name, false) && load_db();
	str_intern_close();
	if (!ok) {
	    close_db();
	    errlog("DB_LOAD: Cannot load database!\n");
	    return 0;
	}
	if (!in_place)
	    close_db();
	oklog("LOADING: %s done, will dump new database on %s\n",
	      input_db_name, dump_db_name);
    }

    if (flat_mode)
	return 1;
    if (!in_place && !create_new_db())
	return 0;

    oklog("SQLITE: committing changes to %s every %g s%s\n", db_path,
	  commit_interval, audit_mode ? " (audit mode)" : "");
    tracking = true;
    last_commit = now_seconds();
    return 1;
}

bool
SqliteDatabase::checkpoints_fork(void)
{
    return flat_mode ? FlatFileDatabase::checkpoints_fork() : false;
}

int
SqliteDatabase::flush(enum db_flush_type type)
{
    if (flat_mode)
	return FlatFileDatabase::flush(type);

    switch (type) {
    case FLUSH_IF_FULL:
    case FLUSH_ONE_SECOND:
	if (now_seconds() - last_commit < commit_interval)
	    return 1;
	return commit("COMMIT");
    case FLUSH_ALL_NOW:
	if (!commit("CHECKPOINTING"))
	    return 0;
	exec("PRAGMA wal_checkpoint(TRUNCATE)");
	return 1;
    case FLUSH_PANIC:
	/* Don't put possibly inconsistent state into the database;
	 * write a text dump next to it instead.
	 */
	return dump_database(DUMP_PANIC);
    }

    return 0;
}

int32
SqliteDatabase::disk_size(void)
{
    struct stat st;

    if (flat_mode)
	return FlatFileDatabase::disk_size();
    if (stat(db_path, &st) < 0)
	return -1;
    return st.st_size;
}

void
SqliteDatabase::shutdown(void)
{
    if (flat_mode) {
	FlatFileDatabase::shutdown();
	return;
    }

    oklog("DUMPING on %s ...\n", db_path);
    if (commit("DUMPING"))
	oklog("DUMPING on %s finished\n", db_path);
    if (audit_mode)
	oklog("SQLITE: audit %s\n", audit_failed ? "FAILED" : "passed");
    tracking = false;
    close_db();

    free_str(input_db_name);
    free_str(dump_db_name);
    input_db_name = dump_db_name = nullptr;
    db_path = nullptr;
}
