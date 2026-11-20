/*****************************************************************************
 * The SQLite database backend.
 *
 * The object graph lives in memory exactly as in the flat-file backend,
 * whose semantics this class inherits unchanged.  Instead of dumping
 * the whole graph to a text file, it persists it to an SQLite database.
 *
 * Schema (see sqlite_db_codec.cc):
 *   meta(key, value)            schema/codec/db versions, last used objid,
 *                               users, next anonymous object number
 *   runtime(id = 1, ...)        values pending finalization, the task queue
 *                               and active connections, as DbWriter text
 *   objects(id, ...)            one row per object; id < 0 is the
 *                               anonymous object number -id
 *   propdefs(object, idx, name)
 *   verbs(object, idx, ...)     with the (decompiled) source code
 *   propvals(object, definer, name, owner, perms, type, value)
 *
 * Property values (and values in general) use a hybrid encoding: `type' is
 * the type code of the text format, and `value' holds an INTEGER (int, obj,
 * err, anonymous object number or -1 for an invalid one), a REAL (float), a
 * BLOB (string, byte-exact) or NULL (clear); lists and maps are TEXT in the
 * tagged JSON of the JSONL format.
 *
 * Anonymous objects get a persistent number the first time a value written
 * to the database refers to them, and are stored like other objects.
 *
 * This header is private to the sqlite_db*.cc files.
 *****************************************************************************/

#ifndef SqliteDatabase_h
#define SqliteDatabase_h 1

#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include <sqlite3.h>

#include "flatfile_db.h"

class SqliteDatabase : public FlatFileDatabase
{
public:
    SqliteDatabase() {}
    virtual ~SqliteDatabase();

    const char *usage_string(void) override;
    int initialize(int *pargc, char ***pargv) override;
    int load(void) override;
    int flush(enum db_flush_type type) override;
    bool checkpoints_fork(void) override;
    int32 disk_size(void) override;
    void shutdown(void) override;
    int set_dump_format(const char *format) override;

    Var read_anonymous(DbReader& reader) override;
    void write_anonymous(DbWriter& writer, Var v) override;
    void free_anonymous_object(AnonObject *obj) override;

protected:
    Objid anon_ref_id(Var v) override;
    Var anon_from_ref_id(Objid id) override;

private:
    /* A prepared statement, reset when it goes out of scope.  Statements
     * are cached by the address of their SQL text, which must therefore
     * be a string literal.
     */
    class Stmt
    {
    public:
	Stmt(SqliteDatabase *d, const char *sql);
	~Stmt();

	void bind_int(int i, sqlite3_int64 v) { sqlite3_bind_int64(st, i, v); }
	void bind_double(int i, double v) { sqlite3_bind_double(st, i, v); }
	void bind_null(int i) { sqlite3_bind_null(st, i); }
	void bind_text(int i, const char *t) {
	    sqlite3_bind_text(st, i, t, -1, SQLITE_TRANSIENT);
	}
	void bind_text(int i, const std::string& t) {
	    sqlite3_bind_text64(st, i, t.data(), t.size(), SQLITE_TRANSIENT,
				SQLITE_UTF8);
	}
	void bind_blob(int i, const void *p, size_t n) {
	    sqlite3_bind_blob64(st, i, p, n, SQLITE_TRANSIENT);
	}

	int step(void) { return st ? sqlite3_step(st) : SQLITE_ERROR; }
	bool done(void);	/* steps a statement that returns no rows,
				 * then resets it for reuse */

	sqlite3_int64 col_int(int i) { return sqlite3_column_int64(st, i); }
	double col_double(int i) { return sqlite3_column_double(st, i); }
	bool col_null(int i) {
	    return sqlite3_column_type(st, i) == SQLITE_NULL;
	}
	std::string col_blob(int i) {
	    const void *p = sqlite3_column_blob(st, i);
	    int n = sqlite3_column_bytes(st, i);
	    return p ? std::string((const char *) p, n) : std::string();
	}

    private:
	SqliteDatabase *db;
	sqlite3_stmt *st;
	bool owned;		/* prepared just for this use */
    };
    friend class Stmt;

    /* Opening and closing (sqlite_db.cc) */
    bool open_db(const char *path, bool create);
    void close_db(void);
    bool exec(const char *sql);
    bool create_new_db(void);
    bool save_all(const char *reason);

    /* Schema and codec (sqlite_db_codec.cc) */
    bool create_schema(void);
    bool check_schema(void);
    void bind_value(Stmt& s, int type_col, Var v);
    Var column_value(Stmt& s, int type_col);
    bool write_meta(void);
    bool write_runtime(void);
    bool write_object(Object *o, sqlite3_int64 rowid);
    bool read_object(Object *o, sqlite3_int64 rowid,
		     std::vector<PendingPropval>& pending);
    bool load_db(void);
    sqlite3_int64 rowid_of(Object *o);
    sqlite3_int64 meta_int(const char *key, sqlite3_int64 dflt);

    void db_error(const char *what);

    /* Files and mode. */
    char *db_path = nullptr;		/* the SQLite database we write */
    bool input_is_sqlite = false;
    bool flat_mode = false;		/* writing text or JSONL instead */
    sqlite3 *dbh = nullptr;
    std::unordered_map<const char *, sqlite3_stmt *> stmts;
    std::unordered_set<sqlite3_stmt *> busy;

    /* Anonymous objects. */
    std::unordered_map<Object *, sqlite3_int64> anon_numbers;
    sqlite3_int64 next_anon = 1;
    bool sqlite_io = false;		/* reading or writing the database,
					 * as opposed to a text dump */
    bool full_pass = false;		/* writing every object */
    std::unordered_set<Object *> anon_queued;
    std::vector<Object *> anon_queue;	/* referenced, still to write */

    /* While loading: anonymous object number -> load slot. */
    std::unordered_map<sqlite3_int64, Objid> anon_slot;
};

#endif				/* !SqliteDatabase_h */
