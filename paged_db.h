/*****************************************************************************
 * Shared incremental, lazy-loading, disk-backed database class.
 *
 * PagedDatabase inherits the in-memory object graph semantics of
 * FlatFileDatabase and delegates persistence and on-demand reads to a
 * pluggable DbStore (SqliteStore or MdbxStore).  It owns:
 *   - incremental dirty tracking and copy-on-write batch snapshotting
 *   - the background writer thread and async checkpoint completion
 *   - persistent anonymous object numbering, retirement and anon_pins
 *   - memory-budget (clock) and idle-time cache eviction
 *   - cross-format conversion (text / jsonl / sqlite / mdbx)
 *****************************************************************************/

#ifndef PagedDatabase_h
#define PagedDatabase_h 1

#include <stdint.h>

#include <condition_variable>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "db_store.h"
#include "flatfile_db.h"

class PagedDatabase : public FlatFileDatabase
{
public:
    explicit PagedDatabase(const char *default_format);
    virtual ~PagedDatabase();

    const char *usage_string(void) override;
    int initialize(int *pargc, char ***pargv) override;
    int load(void) override;
    int flush(enum db_flush_type type) override;
    bool checkpoints_async(void) override;
    int32 disk_size(void) override;
    bool is_own_file(const char *path) override;
    void shutdown(void) override;
    int set_dump_format(const char *format) override;
    void set_cache_limit(int megabytes, int idle_seconds) override;
    void set_compression(int enabled) override;

    Var read_anonymous(DbReader& reader) override;
    void write_anonymous(DbWriter& writer, Var v) override;
    void free_anonymous_object(AnonObject *obj) override;

    /* Helpers exposed to DbStore implementations (main thread only). */
    int64_t rowid_of(Object *o);
    bool anon_still_valid(Object *o);
    long large_value_threshold() const { return large_value; }
    uint64_t property_layout_hash(Object *o);

    /* Object table / loading helpers for DbStore::load_db(). */
    Object *load_new_permanent_object(Objid oid);
    void load_pad_recycled(Objid up_to);
    Object *load_anon_object_at(Objid slot);
    Object *load_object_by_slot(Objid slot) {
	return (slot >= 0 && slot < max_objects) ? objects[slot] : nullptr;
    }
    int load_num_objects() const { return num_objects; }
    int load_max_objects() const { return max_objects; }
    void load_set_all_users(Var users) { priv_set_all_users(users); }
    int load_replay_runtime(int which, const std::string& text);
    bool load_validate_hierarchies() { return ng_validate_hierarchies(); }
    void load_finish() { priv_after_load(); }
    bool load_place_propvals(Object *o, std::vector<PendingPropval>& pending,
			     size_t begin, size_t end) {
	return json_place_propvals(o, pending, begin, end);
    }
    Propdef load_new_propdef(Str name) { return priv_new_propdef(name); }
    Program *load_compile_source(const std::string& source, bool written,
				 Objid oid, int index) {
	return program_from_source(source, written, oid, index);
    }
    bool load_json_decode(const std::string& text, Var *out) {
	return json_decode_value(text, out);
    }
    static bool load_accept_db_version(long long v) {
	return accept_stored_db_version(v);
    }
    static Program *unloaded_program_sentinel() { return unloaded_program; }

    /* Loading & runtime anonymous object mapping. */
    void set_next_anon(int64_t n) { next_anon = n; }
    int64_t get_next_anon() const { return next_anon; }
    void set_loading_io(bool on) { store_io = loading = on; }
    void register_anon_slot(int64_t anon_num, Objid slot) {
	anon_slot[anon_num] = slot;
    }
    Objid lookup_anon_slot(int64_t anon_num) const {
	auto it = anon_slot.find(anon_num);
	return it == anon_slot.end() ? NOTHING : it->second;
    }
    void finalize_loaded_anons(const std::vector<int64_t>& anon_rows,
			       const std::vector<bool>& anon_loaded,
			       Objid last);
    void clear_anon_slots() { anon_slot.clear(); }
    Var resolve_anon_id(int64_t id) { return anon_from_ref_id((Objid) id); }
    void pin_anon_for_object(Object *o, Var v);
    void collect_anons(Var v, std::vector<Var>& out, bool *unstorable);
    void get_property_layout(Object *o,
			     std::vector<std::pair<Object *, int> >& out) {
	priv_property_layout(o, out);
    }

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
    void unfault_propvals(Object *o) override {
	if (evictable(o))
	    unload_propvals(o);
    }
    void fault_program(Object *o, int index) override;
    std::string stored_source(Object *o, int index, bool *written) override;

private:
    bool create_new_db(void);
    DbBatch *build_batch(bool full, bool audit);
    void snapshot_object(DbBatch& b, Object *o, int64_t rowid,
			 unsigned parts, const std::set<int> *slots,
			 const std::set<int> *verbs);
    Var snapshot_value(DbBatch& b, Var v);
    void number_anons(DbBatch& b, Var v);
    bool finish_batch(DbBatch *b);
    void forget_in_flight(Object *o);
    void release_batch(DbBatch *b);
    void submit(DbBatch *b);
    DbBatch *reap(bool wait);
    bool commit(const char *reason, bool wait, bool checkpoint);
    bool run_sync_init(DbBatch *b);
    void writer_main(void);
    bool start_writer(void);
    void stop_writer(void);
    std::string meta_fingerprint(void);
    bool audit(void);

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
    bool load_program(Object *o, int index, int64_t rowid);

    /* Store & formats. */
    std::string input_format;
    std::string output_format;
    bool flat_mode = false;
    bool lazy = false;
    char *db_path = nullptr;
    std::unique_ptr<DbStore> store;

    /* Writer thread. */
    std::thread writer;
    std::mutex mu;
    std::condition_variable cv;
    DbBatch *pending = nullptr;
    DbBatch *completed = nullptr;
    bool stopping = false;
    DbBatch *in_flight = nullptr;
    bool checkpoint_wanted = false;

    /* Anonymous objects. */
    std::unordered_map<Object *, int64_t> anon_numbers;
    std::unordered_set<Object *> anon_retired;
    int64_t next_anon = 1;
    bool store_io = false;
    bool full_pass = false;
    bool audit_pass = false;
    std::unordered_set<Object *> anon_queued;
    std::vector<Object *> anon_queue;
    std::unordered_map<int64_t, Objid> anon_slot;
    bool loading = false;
    std::unordered_map<int64_t, Object *> anon_by_number;
    std::unordered_map<Object *, std::vector<Var> > anon_pins;

    /* Dirty tracking. */
    struct Dirty {
	unsigned parts = 0;		/* CH_* */
	std::set<int> slots;
	std::set<int> verbs;
    };
    bool tracking = false;
    std::unordered_map<Object *, Dirty> dirty;
    std::set<int64_t> deleted_rows;
    bool everything_changed = false;
    std::string last_runtime[3];
    bool runtime_written = false;
    std::string last_meta;

    /* Compression toggle state (for stores supporting compression). */
    int default_compress = -1;		/* -1: store default, 0/1: env */
    bool recompress_pending = false;
    bool desired_compress = true;
    bool compress_initialized = false;

    /* Cache & eviction. */
    size_t cache_bytes = 0;
    size_t cache_limit = 0;
    int default_cache_mb = 0;
    int default_cache_seconds = 0;
    int cache_seconds = 0;
    int idle_interval = 1;
    int idle_sweeps = 1;
    time_t last_idle_sweep = 0;
    bool warned_both = false;
    enum { EVICT_BUDGET, EVICT_ALL, EVICT_RANDOM } evict_mode = EVICT_BUDGET;
    unsigned evict_random = 1;
    int clock_hand = 0;
    long large_value = 16384;
    bool large_value_overridden = false;
    unsigned long cache_loads = 0, cache_evictions = 0;

    double commit_interval = 1.0;
    double last_commit = 0;

    /* Audit mode. */
    enum { AUDIT_NONE, AUDIT_EVERY, AUDIT_FINAL } audit_mode = AUDIT_NONE;
    bool audit_failed = false;
};

#endif				/* !PagedDatabase_h */
