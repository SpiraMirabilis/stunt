/*****************************************************************************
 * Pluggable storage engine interface (`DbStore`) and snapshot batch (`DbBatch`)
 * shared by disk-backed incremental backends (SQLite, libmdbx).
 *****************************************************************************/

#ifndef DbStore_h
#define DbStore_h 1

#include <stdint.h>

#include <set>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "flatfile_db.h"

class PagedDatabase;

/* A snapshot of changes to be written in one transaction.  Built and
 * released on the main thread; between those, only read (by the writer).
 * Strings, Vars, and Programs are references owned by the batch.
 */
struct DbBatch {
    struct VerbMetaSnap {
	Str names;
	Objid owner;
	int flags, dobj, prep, iobj;
	bool has_code;
    };
    struct ObjRow {
	int64_t id;
	Str name;
	int flags;
	Objid owner, location;
	Var contents, parents, children;
	/* Populated when the store packs object headers (e.g. MdbxStore). */
	std::vector<Str> propdefs;
	std::vector<VerbMetaSnap> verbmeta;
    };
    struct VerbRow {
	int64_t object;
	int idx;
	Str names;
	Objid owner;
	int flags, dobj, prep, iobj;
	bool has_code;
	bool written;		/* `code' is the text as it was written */
	std::string code;
	Program *prog = nullptr;/* optional refcounted bytecode for stores that
				 * cache compiled programs; immutable fields only */
    };
    struct PropdefRow {
	int64_t object;
	int idx;
	Str name;
    };
    struct PropvalRow {
	int64_t object, definer;
	Str name;
	Objid owner;
	int perms;
	Var value;
    };
    struct PackedSlot {
	int64_t definer;
	uint32_t propdef_idx;
	Objid owner;
	short perms;
	bool external_unchanged;/* leave existing `largevals' entry alone */
	bool slot_dirty;	/* specifically modified in this batch */
	Var value;		/* TYPE_NONE when external_unchanged */
    };
    struct PropvalPack {
	int64_t object;
	bool replace_all_large;	/* layout changed: drop old `largevals' first */
	uint64_t layout_hash;
	std::vector<PackedSlot> slots;
    };
    struct Delete {
	int64_t rowid;
	unsigned parts;		/* CH_* */
    };

    /* What to write, in this order. */
    bool full = false;		/* first delete everything */
    bool write_runtime = false;
    std::string runtime[3];
    std::vector<Delete> deletes;
    std::vector<ObjRow> objs;
    std::vector<VerbRow> verbs;
    std::vector<PropdefRow> propdefs;
    std::vector<PropvalRow> propvals;
    std::vector<PropvalPack> packed_propvals;
    bool write_meta = false;
    std::vector<std::pair<std::string, std::string> > meta_text;
    std::vector<std::pair<std::string, int64_t> > meta_int;
    Var meta_users = none;	/* refcounted list when write_meta is true */
    bool checkpoint = false;	/* checkpoint WAL / force sync to disk */
    bool recompress_largevals = false;
    bool target_compress = true;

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
    bool everything = false;	/* was everything_changed */
    std::unordered_map<Object *, unsigned> work_parts;
    std::unordered_map<Object *, std::set<int> > work_slots, work_verbs;
    std::set<int64_t> deleted;
    std::vector<Object *> gone;
    std::vector<Object *> numbered;	/* anonymous objects first numbered */
    std::string meta_fp;
};

/* Abstract storage backend owned by PagedDatabase. */
class DbStore
{
public:
    virtual ~DbStore() {}

    virtual const char *log_tag() const = 0;	/* e.g. "SQLITE", "MDBX" */
    virtual const char *format_name() const = 0;/* e.g. "sqlite", "mdbx" */

    /* Capability flags guiding PagedDatabase::snapshot_object(). */
    virtual bool packs_object_header() const { return false; }
    virtual bool packs_propvals() const { return false; }
    virtual bool caches_bytecode() const { return false; }
    virtual long default_large_value() const { return 16384; }

    /* Null-terminated list of sidecar file suffixes next to the DB file
     * (e.g. "-wal", "-shm", "-journal" or "-lck").
     */
    virtual const char *const *sidecar_suffixes() const = 0;

    /* Lifecycle (main thread). */
    virtual bool open_reader(const char *path, bool create, bool readonly,
			     std::string& err) = 0;
    virtual void close_reader() = 0;
    virtual bool is_reader_open() const = 0;
    virtual bool open_writer(const char *path, std::string& err) = 0;
    virtual void close_writer() = 0;
    virtual bool create_schema(std::string& err) = 0;
    virtual bool check_schema(bool *old_format) = 0;
    virtual bool upgrade_db_version() = 0;
    virtual bool copy_db(const char *from, const std::string& to) = 0;
    virtual void remove_files(const std::string& path) = 0;
    virtual int32 disk_size(const char *path) = 0;

    /* Startup loading (main thread). */
    virtual bool load_db(PagedDatabase& db, bool lazy) = 0;

    /* Lazy faulting (main thread). */
    virtual bool fault_propvals(PagedDatabase& db, Object *o, int64_t rowid,
				bool skip_large) = 0;
    virtual bool fault_single_value(PagedDatabase& db, Object *o,
				    int64_t rowid, int slot, Var *out) = 0;
    virtual bool read_verb_source(int64_t rowid, int index,
				  std::string *source, bool *written) = 0;
    virtual bool load_verb_program(PagedDatabase& db, Object *o,
				   int64_t rowid, int index,
				   Program **out) = 0;

    /* Called between tasks in flush() so MVCC stores (libmdbx) can park/reset
     * their read transaction and allow immediate page reclamation.
     */
    virtual void end_read_tick() {}

    /* Optional per-database compression support (libmdbx). */
    virtual bool supports_compression() const { return false; }
    virtual bool default_compression() const { return false; }
    virtual bool compression_enabled() const { return false; }
    virtual void set_compression_pref(bool enabled) { (void) enabled; }
    virtual bool read_stored_compression(bool *out) { (void) out; return false; }

    /* Batch execution.  run_batch() runs on the background writer thread;
     * run_batch_init() runs synchronously on the main thread during
     * create_new_db() before the writer thread starts.
     */
    virtual bool run_batch(DbBatch& b) = 0;
    virtual bool run_batch_init(DbBatch& b) = 0;

    /* Audit (main thread, no batch in flight). */
    virtual bool audit_compare(PagedDatabase& db, const char *live_path,
			       DbBatch& full_batch) = 0;
};

extern DbStore *create_db_store(const char *format);

#endif				/* !DbStore_h */
