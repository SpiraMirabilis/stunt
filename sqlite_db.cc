/*****************************************************************************
 * The SQLite database backend: opening, loading, saving and the external
 * interface.  See sqlite_db.h.
 *****************************************************************************/

#include <sys/stat.h>
#include <unistd.h>

#include <string>

#include "my-stdio.h"
#include "my-string.h"

#include "dbio.h"
#include "log.h"
#include "sqlite_db.h"
#include "storage.h"
#include "str_intern.h"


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

    ok = exec("DELETE FROM meta; DELETE FROM runtime; DELETE FROM objects;"
	      " DELETE FROM propdefs; DELETE FROM verbs; DELETE FROM propvals;");

    sqlite_io = full_pass = true;
    anon_queue.clear();
    anon_queued.clear();

    if (ok) {
	oklog("%s: Writing values pending finalization, tasks and "
	      "connections ...\n", reason);
	ok = write_runtime();
    }

    Objid last = last_used_objid();
    if (ok)
	oklog("%s: Writing %d objects ...\n", reason, last + 1);
    for (Objid oid = 0; ok && oid <= last; oid++)
	if (valid(oid))
	    ok = write_object(objects[oid], oid);
    for (size_t i = 0; ok && i < anon_queue.size(); i++)
	if (anon_queue[i])
	    ok = write_object(anon_queue[i], -anon_numbers[anon_queue[i]]);
    if (ok)
	oklog("%s: Done writing %d objects (%u anonymous) ...\n", reason,
	      last + 1, (unsigned) anon_queue.size());
    if (ok)
	ok = write_meta();

    sqlite_io = full_pass = false;
    anon_queue.clear();
    anon_queued.clear();

    if (ok)
	ok = exec("COMMIT");
    if (!ok) {
	exec("ROLLBACK");
	errlog("%s on %s failed\n", reason, db_path);
	return false;
    }

    oklog("%s on %s finished\n", reason, db_path);
    return true;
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

/* While reading or writing the SQLite database, anonymous objects are
 * referred to by their persistent numbers; otherwise (text and JSONL
 * dumps) by dump ids, as in the flat file.
 */

Objid
SqliteDatabase::anon_ref_id(Var v)
{
    if (!sqlite_io)
	return FlatFileDatabase::anon_ref_id(v);
    if (!is_valid(v))
	return NOTHING;

    Object *o = v.v.anon;
    auto it = anon_numbers.find(o);
    sqlite3_int64 n;

    if (it == anon_numbers.end()) {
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
    anon_numbers.erase(obj);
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

    if (flat_mode || in_place)
	return 1;

    return create_new_db();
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
	return 1;
    case FLUSH_ALL_NOW:
	return save_all("CHECKPOINTING");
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

    save_all("DUMPING");
    close_db();

    free_str(input_db_name);
    free_str(dump_db_name);
    input_db_name = dump_db_name = nullptr;
    db_path = nullptr;
}
