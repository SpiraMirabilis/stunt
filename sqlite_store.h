/*****************************************************************************
 * SQLite storage driver (`SqliteStore : public DbStore`).
 *
 * Implements the SQLite v2 schema and `bin-1` value codec under PagedDatabase.
 *****************************************************************************/

#ifndef SqliteStore_h
#define SqliteStore_h 1

#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include <sqlite3.h>

#include "db_store.h"
#include "paged_db.h"

class SqlConn
{
public:
    ~SqlConn() { close(); }

    bool open(const char *path, bool create, bool readonly = false);
    void close(void);
    bool is_open(void) const { return h != nullptr; }
    bool exec(const char *sql);
    void fail(const char *what);

    sqlite3 *h = nullptr;
    std::unordered_map<const char *, sqlite3_stmt *> stmts;
    std::unordered_set<sqlite3_stmt *> busy;
    size_t bytes = 0;
    std::string error;
};

class SqlStmt
{
public:
    SqlStmt(SqlConn& c, const char *sql);
    ~SqlStmt();

    void bind_int(int i, sqlite3_int64 v) { sqlite3_bind_int64(st, i, v); }
    void bind_double(int i, double v) { sqlite3_bind_double(st, i, v); }
    void bind_null(int i) { sqlite3_bind_null(st, i); }
    void bind_text(int i, const char *t) {
	sqlite3_bind_text(st, i, t, -1, SQLITE_TRANSIENT);
    }
    void bind_text(int i, const std::string& t) {
	c.bytes += t.size();
	sqlite3_bind_text64(st, i, t.data(), t.size(), SQLITE_TRANSIENT,
			    SQLITE_UTF8);
    }
    void bind_blob(int i, const void *p, size_t n) {
	c.bytes += n;
	sqlite3_bind_blob64(st, i, p, n, SQLITE_TRANSIENT);
    }

    int step(void) { return st ? sqlite3_step(st) : SQLITE_ERROR; }
    bool done(void);

    sqlite3_int64 col_int(int i) { return sqlite3_column_int64(st, i); }
    double col_double(int i) { return sqlite3_column_double(st, i); }
    bool col_null(int i) { return sqlite3_column_type(st, i) == SQLITE_NULL; }
    std::string col_blob(int i) {
	const void *p = sqlite3_column_blob(st, i);
	int n = sqlite3_column_bytes(st, i);
	return p ? std::string((const char *) p, n) : std::string();
    }

private:
    SqlConn& c;
    sqlite3_stmt *st;
    bool owned;
};

class SqliteStore : public DbStore
{
public:
    SqliteStore() {}
    virtual ~SqliteStore();

    const char *log_tag() const override { return "SQLITE"; }
    const char *format_name() const override { return "sqlite"; }
    long default_large_value() const override { return 16384; }
    const char *const *sidecar_suffixes() const override;

    bool open_reader(const char *path, bool create, bool readonly,
		     std::string& err) override;
    void close_reader() override;
    bool is_reader_open() const override { return conn.is_open(); }
    bool open_writer(const char *path, std::string& err) override;
    void close_writer() override;
    bool create_schema(std::string& err) override;
    bool check_schema(bool *old_format) override;
    bool upgrade_db_version() override;
    bool copy_db(const char *from, const std::string& to) override;
    void remove_files(const std::string& path) override;
    int32 disk_size(const char *path) override;

    bool load_db(PagedDatabase& db, bool lazy) override;

    bool fault_propvals(PagedDatabase& db, Object *o, int64_t rowid,
			bool skip_large) override;
    bool fault_single_value(PagedDatabase& db, Object *o, int64_t rowid,
			    int slot, Var *out) override;
    bool read_verb_source(int64_t rowid, int index, std::string *source,
			  bool *written) override;
    bool load_verb_program(PagedDatabase& db, Object *o, int64_t rowid,
			   int index, Program **out) override;

    bool run_batch(DbBatch& b) override;
    bool run_batch_init(DbBatch& b) override;
    bool audit_compare(PagedDatabase& db, const char *live_path,
		       DbBatch& full_batch) override;

private:
    static bool create_schema_on(SqlConn& c);
    sqlite3_int64 meta_int(const char *key, sqlite3_int64 dflt);
    Var column_value(PagedDatabase& db, SqlStmt& s, int type_col);
    bool bin_get(PagedDatabase& db, const unsigned char *&p,
		 const unsigned char *end, Var *out, int depth);
    bool bin_decode_value(PagedDatabase& db, const std::string& blob, Var *out);
    bool read_object(PagedDatabase& db, Object *o, sqlite3_int64 rowid,
		     bool lazy,
		     std::vector<FlatFileDatabase::PendingPropval>& pending);
    bool read_propvals(PagedDatabase& db, Object *o, sqlite3_int64 rowid,
		       std::vector<FlatFileDatabase::PendingPropval>& pending,
		       bool skip_large);
    bool read_anon_pins(PagedDatabase& db);
    static bool bind_value(SqlStmt& s, int type_col, Var v, DbBatch& b);
    static bool run_batch_on(SqlConn& c, DbBatch& b);

    SqlConn conn;
    SqlConn wconn;
    int has_written_col = -1;
};

#endif				/* !SqliteStore_h */
