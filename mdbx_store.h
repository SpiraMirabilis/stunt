/*****************************************************************************
 * libmdbx storage driver (`MdbxStore : public DbStore`).
 *
 * Uses libmdbx's native C++17 API (`mdbx.h++`), dynamic auto-growing
 * geometry, `MDBX_SAFE_NOSYNC` durability with explicit checkpoint/shutdown
 * fsync, packed per-object binary headers & propvals, `bin-2` zero-copy value
 * codec, compiled Program bytecode caching, and optional LZ4 compression for
 * `largevals` (controllable per database via `$server_options.db_compress`).
 *****************************************************************************/

#ifndef MdbxStore_h
#define MdbxStore_h 1

#include "config.h"

#ifdef ENABLE_MDBX

#include <atomic>
#include <stdint.h>
#include <string>
#include <vector>

#include "mdbx/mdbx.h++"

#include "db_store.h"
#include "paged_db.h"

class MdbxStore : public DbStore
{
public:
    MdbxStore();
    virtual ~MdbxStore();

    const char *log_tag() const override { return "MDBX"; }
    const char *format_name() const override { return "mdbx"; }
    bool packs_object_header() const override { return true; }
    bool packs_propvals() const override { return true; }
    bool caches_bytecode() const override { return true; }
    long default_large_value() const override { return 4096; }
    const char *const *sidecar_suffixes() const override;

    bool open_reader(const char *path, bool create, bool readonly,
		     std::string& err) override;
    void close_reader() override;
    bool is_reader_open() const override { return static_cast<bool>(env); }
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

    void end_read_tick() override;

    bool supports_compression() const override {
#ifdef ENABLE_LZ4
	return true;
#else
	return false;
#endif
    }
    bool default_compression() const override { return supports_compression(); }
    bool compression_enabled() const override { return compress_pref.load(); }
    void set_compression_pref(bool enabled) override {
	compress_pref.store(enabled && supports_compression());
    }
    bool read_stored_compression(bool *out) override;

    bool run_batch(DbBatch& b) override;
    bool run_batch_init(DbBatch& b) override;
    bool audit_compare(PagedDatabase& db, const char *live_path,
		       DbBatch& full_batch) override;

private:
    struct Dbis {
	mdbx::map_handle meta;
	mdbx::map_handle runtime;
	mdbx::map_handle objects;
	mdbx::map_handle propvals;
	mdbx::map_handle largevals;
	mdbx::map_handle verbs;
	mdbx::map_handle anon_pins;
    };

    mdbx::txn& ensure_rtxn();
    bool open_dbis(mdbx::txn& tx, bool create);
    bool meta_get_i64(mdbx::txn& tx, const char *key, int64_t *out);
    bool meta_get_str(mdbx::txn& tx, const char *key, std::string *out);
    bool decode_object_blob(PagedDatabase& db, Object *o, int64_t rowid,
			    const uint8_t *data, size_t len, bool lazy);
    bool decode_propvals_blob(PagedDatabase& db, mdbx::txn& tx, Object *o,
			      int64_t rowid, const uint8_t *data, size_t len,
			      bool skip_large);
    bool read_large_slot(PagedDatabase& db, mdbx::txn& tx, int64_t rowid,
			 int64_t definer, uint32_t propdef_idx, Var *out);
    bool run_batch_impl(DbBatch& b);

    mdbx::env_managed env;
    mdbx::txn_managed rtxn;
    bool rtxn_active = false;
    bool is_readonly = false;
    Dbis dbi;

    /* Writer-thread reusable scratch buffers (zero per-value mallocs). */
    std::vector<uint8_t> wbuf;
    std::vector<uint8_t> vbuf;
    std::vector<uint8_t> cbuf;

    /* Main-thread LZ4 decompression scratch buffer. */
    std::vector<uint8_t> rscratch;

    long large_threshold = 4096;
    std::atomic<bool> compress_pref{true};
    mdbx::env::durability durability_mode = mdbx::env::durability::lazy_weak_tail;
    intptr_t max_size_bytes = 16LL * mdbx::env::geometry::GiB;
    bool max_size_overridden = false;
};

#endif				/* ENABLE_MDBX */
#endif				/* !MdbxStore_h */
