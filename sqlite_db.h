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
 *   propvals(object, definer, name, owner, perms, type, value, has_anon)
 *
 * Property values (and values in general) use a hybrid encoding: `type' is
 * the type code of the text format, and `value' holds an INTEGER (int, obj,
 * err, anonymous object number or -1 for an invalid one), a REAL (float), a
 * BLOB (string, byte-exact) or NULL (clear); lists and maps are a BLOB in
 * a compact binary format.  `has_anon' is set if the value refers to an
 * anonymous object by number.
 *
 * A database is always used in place.  If the output file is not the input
 * file, the input is first copied to it; a text or JSONL input, or an
 * SQLite database in an older format, is loaded in full and written out as
 * a new database.
 *
 * Anonymous objects get a persistent number the first time a value written
 * to the database refers to them, and are stored like other objects.  Once
 * one becomes invalid its row is deleted, but references to it keep its
 * number; a number without a row loads as an invalid object.
 *
 * Changes are written incrementally.  The change hooks of FlatFileDatabase
 * record which parts of which objects changed.  At most once per commit
 * interval (MOO_SQLITE_COMMIT_INTERVAL seconds, default 1), flush(), which
 * runs between tasks, takes a snapshot of the changed rows and the runtime
 * state as a Batch: scalars are copied, and strings and values are held by
 * reference, which (since values are copy-on-write) keeps them unchanged.
 * A writer thread then encodes the batch and commits it in one transaction
 * while the server carries on.  One batch is in flight at a time; changes
 * made meanwhile go into the next one.  So each commit is a consistent
 * snapshot, and the main thread's cost is proportional to the number of
 * changed rows, not their size.
 *
 * Verb programs are loaded lazily: loading an object reads its verbs
 * without their code, which is read and compiled when the program is first
 * needed (see fault_program() in flatfile_db.h).  Writing such a verb
 * out again copies the stored source.  The main thread reads through its
 * own connection, which WAL mode lets it do while the writer commits.  A
 * verb whose program is unloaded is unchanged since it was read or last
 * committed, and (see delete_verb()) still at the same position, so the
 * committed row is current.  Anonymous objects are always loaded in full,
 * as is everything when the database is being written as text or JSONL.
 *
 * Property values are loaded lazily too, an object at a time: start-up
 * reads only the objects, their propdefs and their verbs.  An object whose
 * values are unloaded is unchanged, and so is its property layout (see
 * need_propvals() in flatfile_db.h), so again the committed rows are
 * current.  Values on disk may hold the only references to an anonymous
 * object, which the reference count in memory then doesn't include; so
 * each object with unloaded values holds a reference (in `anon_pins') to
 * every anonymous object its stored values refer to.  `has_anon' is what
 * finds those values at start-up without decoding all the others.
 * unload_propvals() is the inverse of loading.
 *
 * Large values (strings, lists and maps stored in more than `large_value'
 * bytes, MOO_SQLITE_LARGE_VALUE) are left out when an object's values are
 * loaded, unless they refer to anonymous objects: so the pins above are
 * unaffected.  Their slots hold a value of type TYPE_UNLOADED until the
 * value itself is read (fault_value()), and loaded large values (PV_LARGE,
 * judged by their size in memory) are unloaded one by one, with a second
 * chance bit of their own (evict_large()).
 *
 * With a cache limit ($server_options.sqlite_cache_mb, or by default
 * MOO_SQLITE_CACHE_MB; megabytes), flush() unloads values and programs
 * again while the loaded ones take more than that, choosing by a clock
 * (second chance) sweep over the objects.  Only what is certain to be on
 * disk as it is in memory is unloaded: never an object with uncommitted
 * changes or in the batch in flight, and nothing at all while a change is
 * pending that affects the stored form of objects not themselves marked
 * as changed.  Unloading happens only in flush(), that is, between tasks.
 * MOO_SQLITE_EVICT=all or =random[:seed] unloads all (or a random half)
 * of what it can at every flush(), for testing.
 *
 * The alternative to a limit is an idle time
 * ($server_options.sqlite_cache_seconds, MOO_SQLITE_CACHE_SECONDS):
 * evict_idle() then looks at every object a few times per idle time and
 * unloads what was not used the last `idle_sweeps' times it looked, under
 * the same conditions.  Nothing records when something was used: objects
 * and large values count the looks since (`Object::idle', PV_IDLE_*).
 *
 * The writer thread only reads batches and talks to SQLite.  Everything
 * else (reference counts, anonymous objects, logging, mymalloc()) stays on
 * the main thread, which also releases a batch once it is done.
 *
 * With MOO_SQLITE_AUDIT=1, every batch is waited for and the database then
 * compared with a full rewrite of the in-memory database; with
 * MOO_SQLITE_AUDIT=final, commits stay concurrent and the comparison is
 * made once, at shutdown (for testing).
 *
 * This header is private to the sqlite_db*.cc files.
 *****************************************************************************/

#ifndef SqliteDatabase_h
#define SqliteDatabase_h 1

#include <condition_variable>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include <sqlite3.h>

#include "flatfile_db.h"

/* An SQLite connection with a cache of prepared statements.  A connection
 * is used by one thread at a time.  Errors are recorded in `error' rather
 * than logged, since the writer thread must not log.
 */
class SqlConn
{
public:
    ~SqlConn() { close(); }

    bool open(const char *path, bool create);
    void close(void);
    bool is_open(void) const { return h != nullptr; }
    bool exec(const char *sql);
    void fail(const char *what);

    sqlite3 *h = nullptr;
    std::unordered_map<const char *, sqlite3_stmt *> stmts;
    std::unordered_set<sqlite3_stmt *> busy;
    size_t bytes = 0;			/* bound so far (statistics) */
    std::string error;			/* the first error since cleared */
};

/* A prepared statement, reset when it goes out of scope.  Statements are
 * cached by the address of their SQL text, which must therefore be a
 * string literal.
 */
class Stmt
{
public:
    Stmt(SqlConn& c, const char *sql);
    ~Stmt();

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
    bool done(void);		/* steps a statement that returns no rows,
				 * then resets it for reuse */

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
    bool owned;			/* prepared just for this use */
};

/* A snapshot of changes to be written in one transaction.  Built and
 * released on the main thread; between those, only read (by the writer).
 * Strings and Vars are references owned by the batch.
 */
struct Batch {
    struct ObjRow {
	sqlite3_int64 id;
	Str name;
	int flags;
	Objid owner, location;
	Var contents, parents, children;
    };
    struct VerbRow {
	sqlite3_int64 object;
	int idx;
	Str names;
	Objid owner;
	int flags, dobj, prep, iobj;
	bool has_code;
	bool written;		/* `code' is the text as it was written */
	std::string code;
    };
    struct PropdefRow {
	sqlite3_int64 object;
	int idx;
	Str name;
    };
    struct PropvalRow {
	sqlite3_int64 object, definer;
	Str name;
	Objid owner;
	int perms;
	Var value;
    };
    struct Delete {
	sqlite3_int64 rowid;
	unsigned parts;			/* CH_* */
    };

    /* What to write, in this order. */
    bool full = false;			/* first delete everything */
    bool write_runtime = false;
    std::string runtime[3];
    std::vector<Delete> deletes;
    std::vector<ObjRow> objs;
    std::vector<VerbRow> verbs;
    std::vector<PropdefRow> propdefs;
    std::vector<PropvalRow> propvals;
    bool write_meta = false;
    std::vector<std::pair<std::string, std::string> > meta_text;
    std::vector<std::pair<std::string, sqlite3_int64> > meta_int;
    bool checkpoint = false;		/* also checkpoint the WAL */

    /* How the writer encodes references to anonymous objects. */
    std::unordered_map<Object *, Objid> anon_refs;

    /* Results, set by whoever runs the batch. */
    bool ok = false;
    std::string error;
    double write_seconds = 0, encode_seconds = 0;
    size_t bytes = 0;

    /* Main-thread bookkeeping for when the batch completes. */
    double snapshot_seconds = 0;
    const char *reason = "";
    size_t nchanged = 0;
    bool everything = false;		/* was everything_changed */
    std::unordered_map<Object *, unsigned> work_parts;
    std::unordered_map<Object *, std::set<int> > work_slots, work_verbs;
    std::set<sqlite3_int64> deleted;
    std::vector<Object *> gone;
    std::vector<Object *> numbered;	/* anonymous objects first numbered */
    std::string meta_fp;
};

class SqliteDatabase : public FlatFileDatabase
{
public:
    SqliteDatabase() {}
    virtual ~SqliteDatabase();

    const char *usage_string(void) override;
    int initialize(int *pargc, char ***pargv) override;
    int load(void) override;
    int flush(enum db_flush_type type) override;
    bool checkpoints_async(void) override;
    int32 disk_size(void) override;
    void shutdown(void) override;
    int set_dump_format(const char *format) override;
    void set_cache_limit(int megabytes, int idle_seconds) override;

    Var read_anonymous(DbReader& reader) override;
    void write_anonymous(DbWriter& writer, Var v) override;
    void free_anonymous_object(AnonObject *obj) override;

protected:
    Objid anon_ref_id(Var v) override;
    Var anon_from_ref_id(Objid id) override;

    void note_changed(Object *o, unsigned parts) override;
    void note_changed_slot(Object *o, int slot) override;
    void note_changed_verb(Object *o, int index) override;
    void note_destroyed(Object *o) override;
    void note_all_changed(void) override;

    void fault_propvals(Object *o) override;
    void fault_slots(Object *o) override;
    void fault_value(Object *o, int slot) override;
    void unfault_propvals(Object *o) override
	{ if (evictable(o)) unload_propvals(o); }
    void fault_program(Object *o, int index) override;
    std::string stored_source(Object *o, int index, bool *written) override;

private:
    /* Lifecycle, batches and the writer thread (sqlite_db.cc) */
    bool create_new_db(void);
    bool copy_db(const char *from, const std::string& to);
    Batch *build_batch(bool full, bool audit);
    void snapshot_object(Batch& b, Object *o, sqlite3_int64 rowid,
			 unsigned parts, const std::set<int> *slots,
			 const std::set<int> *verbs);
    Var snapshot_value(Batch& b, Var v);
    void number_anons(Batch& b, Var v);
    bool finish_batch(Batch *b);
    void forget_in_flight(Object *o);
    void release_batch(Batch *b);
    void submit(Batch *b);
    Batch *reap(bool wait);
    bool commit(const char *reason, bool wait, bool checkpoint);
    bool run_sync(Batch *b, SqlConn& c);
    void writer_main(void);
    bool start_writer(void);
    void stop_writer(void);
    std::string meta_fingerprint(void);
    bool audit(void);

    /* Schema, codec and loading (sqlite_db_codec.cc) */
    static bool create_schema(SqlConn& c);
    bool check_schema(bool *old_format);
    bool upgrade_db_version(void);
    static const int schema_version;
    sqlite3_int64 meta_int(const char *key, sqlite3_int64 dflt);
    Var column_value(Stmt& s, int type_col);
    bool bin_get(const unsigned char *&p, const unsigned char *end, Var *out,
		 int depth);
    bool bin_decode_value(const std::string& blob, Var *out);
    static const char *const codec_name;
    bool read_object(Object *o, sqlite3_int64 rowid,
		     std::vector<PendingPropval>& pending);
    bool read_propvals(Object *o, sqlite3_int64 rowid,
		       std::vector<PendingPropval>& pending,
		       bool skip_large = false);
    bool read_anon_pins(void);
    void collect_anons(Var v, std::vector<Var>& out, bool *unstorable);
    void release_pins(Object *o);
    bool unload_propvals(Object *o);
    void load_values(Object *o, bool skip_large);
    bool evict_value(Object *o, unsigned slot);
    void evict_large(Object *o, bool all);
    void evict_idle(void);
    void charge_values(Object *o);
    void charge_programs(Object *o);
    void charge_everything(void);
    bool evictable(Object *o);
    void evict_object(Object *o);
    void evict(void);
    bool read_code(sqlite3_int64 rowid, int index, std::string *source,
		   bool *written);
    int has_written_col = -1;	/* does `verbs' have `written'?  -1: ask */
    bool load_program(Object *o, int index, sqlite3_int64 rowid);
    bool load_db(void);
    static bool bind_value(Stmt& s, int type_col, Var v, Batch& b);
    static bool run_batch(SqlConn& c, Batch& b);
    sqlite3_int64 rowid_of(Object *o);
    bool anon_still_valid(Object *o);

    /* Files and mode. */
    char *db_path = nullptr;		/* the SQLite database we write */
    bool input_is_sqlite = false;
    bool flat_mode = false;		/* writing text or JSONL instead */
    SqlConn conn;			/* main thread: loading, and reading
					 * what was left unloaded */
    bool lazy = false;			/* leave what we can unloaded */

    /* The writer thread and its connection. */
    std::thread writer;
    SqlConn wconn;
    std::mutex mu;
    std::condition_variable cv;
    Batch *pending = nullptr;		/* handed to the writer */
    Batch *completed = nullptr;		/* finished by the writer */
    bool stopping = false;
    Batch *in_flight = nullptr;		/* submitted and not yet reaped */
    bool checkpoint_wanted = false;

    /* Anonymous objects. */
    std::unordered_map<Object *, sqlite3_int64> anon_numbers;
    std::unordered_set<Object *> anon_retired;	/* numbered, but invalid
					 * and no longer stored */
    sqlite3_int64 next_anon = 1;
    bool sqlite_io = false;		/* reading or writing the database,
					 * as opposed to a text dump */
    bool full_pass = false;		/* writing every object */
    bool audit_pass = false;		/* building the audit copy */
    std::unordered_set<Object *> anon_queued;
    std::vector<Object *> anon_queue;	/* referenced, still to snapshot */

    /* While loading: anonymous object number -> load slot. */
    std::unordered_map<sqlite3_int64, Objid> anon_slot;
    bool loading = false;

    /* The inverse of anon_numbers, for values loaded later. */
    std::unordered_map<sqlite3_int64, Object *> anon_by_number;

    /* For each object whose property values are unloaded, a reference to
     * every anonymous object that the stored values refer to.
     */
    std::unordered_map<Object *, std::vector<Var> > anon_pins;

    /* Changes not yet in a batch. */
    struct Dirty {
	unsigned parts = 0;		/* CH_* */
	std::set<int> slots;		/* property values */
	std::set<int> verbs;
    };
    bool tracking = false;		/* recording changes */
    std::unordered_map<Object *, Dirty> dirty;
    std::set<sqlite3_int64> deleted_rows;
    bool everything_changed = false;
    std::string last_runtime[3];	/* as last committed */
    bool runtime_written = false;
    std::string last_meta;		/* meta_fingerprint() as last written */

    /* The cache: the property values and verb programs of permanent
     * objects that are loaded.  What is unchanged since it was loaded or
     * committed can be unloaded again (see evict()).
     */
    size_t cache_bytes = 0;		/* sum of the objects' *_bytes */
    size_t cache_limit = 0;		/* evict above this; 0 for never */
    int default_cache_mb = 0;		/* MOO_SQLITE_CACHE_MB */
    int default_cache_seconds = 0;	/* MOO_SQLITE_CACHE_SECONDS */
    int cache_seconds = 0;		/* without a limit: unload what has
					 * not been used for this long */
    int idle_interval = 1;		/* seconds between evict_idle()s */
    int idle_sweeps = 1;		/* how many of them make cache_seconds */
    time_t last_idle_sweep = 0;
    bool warned_both = false;
    enum { EVICT_BUDGET, EVICT_ALL, EVICT_RANDOM } evict_mode = EVICT_BUDGET;
    unsigned evict_random = 1;		/* for EVICT_RANDOM */
    int clock_hand = 0;
    long large_value = 16384;		/* values above this many bytes are
					 * loaded and unloaded on their own;
					 * MOO_SQLITE_LARGE_VALUE */
    unsigned long cache_loads = 0, cache_evictions = 0;

    double commit_interval = 1.0;	/* seconds */
    double last_commit = 0;

    /* Audit mode. */
    enum { AUDIT_NONE, AUDIT_EVERY, AUDIT_FINAL } audit_mode = AUDIT_NONE;
    bool audit_failed = false;
};

#endif				/* !SqliteDatabase_h */
