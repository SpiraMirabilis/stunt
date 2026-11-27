/*****************************************************************************
 * libmdbx storage driver (`MdbxStore`).  See mdbx_store.h.
 *
 * Binary layout (all multi-byte payload integers little-endian; composite
 * cursor keys big-endian so lexicographic order matches numeric order):
 *
 *   meta(string key -> binary)
 *     "format_version" : i64 (1)
 *     "codec"          : string ("bin-2")
 *     "db_version"     : i64
 *     "last_used_objid": i64
 *     "next_anon"      : i64
 *     "compress"       : i64 (0 or 1)
 *     "users"          : u32 count + i32[count]
 *
 *   runtime(u64: 0|1|2 -> raw bytes)
 *
 *   objects(u64 enc_rowid -> packed header + hierarchies + propdefs + verbmeta)
 *
 *   propvals(u64 enc_rowid -> [u8 ver][u8 flags][u32 nval][u64 layout_hash]
 *                             + nval delta-coded slots)
 *
 *   largevals([be64 enc_rowid][be64 enc_definer][be32 propdef_idx]
 *             -> [u8 lz4_flag][optional u32 raw_len][bin-2 Var])
 *
 *   verbs([be64 enc_rowid][be32 idx]
 *         -> [u8 flags][u32 src_len][source bytes][optional Program bytecode])
 *
 *   anon_pins(u64 oid -> [u32 count][i64 anon_nums...])
 *****************************************************************************/

#include "config.h"

#ifdef ENABLE_MDBX

#include <limits.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#include <algorithm>
#include <map>
#include <string>
#include <vector>

#include "my-stdio.h"
#include "my-stdlib.h"

#include "bin_codec.h"
#include "list.h"
#include "log.h"
#include "mdbx_store.h"
#include "storage.h"
#include "str_intern.h"
#include "utils.h"
#include "version.h"

static constexpr int64_t MDBX_FORMAT_VERSION = 1;
static const char *const MDBX_CODEC_NAME = "bin-2";

static constexpr uint8_t PV_BLOB_VERSION = 1;
static constexpr uint8_t PV_HDR_OWNER    = 0x01;
static constexpr uint8_t PV_HDR_PERMS    = 0x02;
static constexpr uint8_t PV_HDR_CLEAR    = 0x04;
static constexpr uint8_t PV_HDR_EXTERNAL = 0x08;

static constexpr uint8_t VERB_FLAG_WRITTEN  = 0x01;
static constexpr uint8_t VERB_FLAG_BYTECODE = 0x02;

#define ARGSPEC_BITS ((OBJMASK << DOBJSHIFT) | (OBJMASK << IOBJSHIFT))

static double
now_seconds(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

static inline uint64_t
encode_rowid(int64_t rowid)
{
    if (rowid >= 0)
	return (uint64_t) rowid;
    return (1ULL << 63) | (uint64_t) (-rowid);
}

static inline int64_t
decode_rowid(uint64_t k)
{
    if (k & (1ULL << 63))
	return -(int64_t) (k & ~(1ULL << 63));
    return (int64_t) k;
}

static inline void
put_be64(uint8_t *dst, uint64_t v)
{
    for (int i = 7; i >= 0; i--) {
	dst[i] = (uint8_t) (v & 0xFF);
	v >>= 8;
    }
}

static inline void
put_be32(uint8_t *dst, uint32_t v)
{
    dst[0] = (uint8_t) (v >> 24);
    dst[1] = (uint8_t) (v >> 16);
    dst[2] = (uint8_t) (v >> 8);
    dst[3] = (uint8_t) (v & 0xFF);
}

static inline void
make_verb_key(int64_t rowid, uint32_t idx, uint8_t out[12])
{
    put_be64(out, encode_rowid(rowid));
    put_be32(out + 8, idx);
}

static inline void
make_large_key(int64_t rowid, int64_t definer, uint32_t propdef_idx,
	       uint8_t out[20])
{
    put_be64(out, encode_rowid(rowid));
    put_be64(out + 8, encode_rowid(definer));
    put_be32(out + 16, propdef_idx);
}

static inline mdbx::slice
u64_slice(const uint64_t& k)
{
    return mdbx::slice(&k, sizeof(k));
}

static void
encode_obj_list(BinWriter& w, Var v)
{
    if (v.type == TYPE_OBJ) {
	if (v.v.obj == NOTHING) {
	    w.u8(0);		/* NOTHING */
	} else {
	    w.u8(1);		/* single Objid */
	    w.i32(v.v.obj);
	}
    } else if (v.type == TYPE_LIST) {
	uint32_t n = (uint32_t) v.v.list[0].v.num;
	w.u8(2);		/* list of Objid */
	w.len(n);
	for (uint32_t i = 1; i <= n; i++)
	    w.i32(v.v.list[i].v.obj);
    } else {
	w.u8(0);
    }
}

static bool
decode_obj_list(BinReader& r, Var *out)
{
    uint8_t kind;

    if (!r.u8(&kind))
	return false;
    if (kind == 0) {
	*out = Var::new_obj(NOTHING);
	return true;
    }
    if (kind == 1) {
	int32_t oid;
	if (!r.i32(&oid))
	    return false;
	*out = Var::new_obj(oid);
	return true;
    }
    if (kind == 2) {
	uint32_t n;
	if (!r.len(&n) || r.remaining() < (size_t) n * 4)
	    return false;
	Var list = new_list((int) n);
	for (uint32_t i = 1; i <= n; i++) {
	    int32_t oid = NOTHING;
	    r.i32(&oid);
	    list.v.list[i] = Var::new_obj(oid);
	}
	*out = list;
	return true;
    }
    return false;
}

static void
delete_prefix(mdbx::txn_managed& tx, mdbx::map_handle map,
	      const uint8_t *prefix, size_t plen)
{
    auto cur = tx.open_cursor(map);
    mdbx::slice pfx(prefix, plen);
    auto res = cur.lower_bound(pfx, false);

    while (res.done && res.key.size() >= plen
	   && memcmp(res.key.data(), prefix, plen) == 0) {
	cur.erase();
	res = cur.to_next(false);
    }
}


/*********** MdbxStore lifecycle ***********/

/* Silence libmdbx's default NOTICE-level fork/debug messages.  Called early
 * in main() (after libmdbx's own constructor has initialized globals.loglevel
 * and before the server forks helper processes).
 */
void
mdbx_init_logging(void)
{
    mdbx_setup_debug(MDBX_LOG_ERROR, MDBX_DBG_DONTCHANGE, nullptr);
}

MdbxStore::MdbxStore()
{
    mdbx_init_logging();
    compress_pref.store(supports_compression());

    if (const char *s = getenv("MOO_MDBX_SYNC")) {
	if (!strcmp(s, "durable") || !strcmp(s, "full"))
	    durability_mode = mdbx::env::durability::robust_synchronous;
	else if (!strcmp(s, "nometasync"))
	    durability_mode = mdbx::env::durability::half_synchronous_weak_last;
	else if (!strcmp(s, "safe_nosync") || !strcmp(s, "nosync"))
	    durability_mode = mdbx::env::durability::lazy_weak_tail;
    }
#if defined(__SANITIZE_ADDRESS__)
    max_size_bytes = 1LL * mdbx::env::geometry::GiB;
#endif
    if (const char *m = getenv("MOO_MDBX_MAX_MB")) {
	long mb = atol(m);
	if (mb >= 4) {
	    max_size_bytes = (intptr_t) mb * mdbx::env::geometry::MiB;
	    max_size_overridden = true;
	}
    }
    if (const char *lv = getenv("MOO_DB_LARGE_VALUE")) {
	if (*lv && atol(lv) >= 0)
	    large_threshold = atol(lv);
    } else if (const char *lv2 = getenv("MOO_SQLITE_LARGE_VALUE")) {
	if (*lv2 && atol(lv2) >= 0)
	    large_threshold = atol(lv2);
    }
}

MdbxStore::~MdbxStore()
{
    close_writer();
    close_reader();
}

const char *const *
MdbxStore::sidecar_suffixes() const
{
    static const char *const suffixes[] = {
	MDBX_LOCK_SUFFIX, nullptr
    };
    return suffixes;
}

bool
MdbxStore::open_dbis(mdbx::txn& tx, bool create)
{
    auto open_or_create = [&](const char *name, mdbx::key_mode km) {
	return create ? tx.create_map(name, km) : tx.open_map(name, km);
    };

    dbi.meta = open_or_create("meta", mdbx::key_mode::usual);
    dbi.runtime = open_or_create("runtime", mdbx::key_mode::ordinal);
    dbi.objects = open_or_create("objects", mdbx::key_mode::ordinal);
    dbi.propvals = open_or_create("propvals", mdbx::key_mode::ordinal);
    dbi.largevals = open_or_create("largevals", mdbx::key_mode::usual);
    dbi.verbs = open_or_create("verbs", mdbx::key_mode::usual);
    dbi.anon_pins = open_or_create("anon_pins", mdbx::key_mode::ordinal);
    return true;
}

bool
MdbxStore::open_reader(const char *path, bool create, bool readonly,
		       std::string& err)
{
    close_reader();
    is_readonly = readonly;
    try {
	mdbx::env::operate_parameters op;
	op.max_maps = 16;
	op.max_readers = 16;
	op.mode = readonly ? mdbx::env::mode::readonly
			   : mdbx::env::mode::write_file_io;
	op.durability = durability_mode;
	op.reclaiming.lifo = true;

	if (readonly) {
	    env = mdbx::env_managed(path, op, true);
	} else {
	    mdbx::env_managed::create_parameters cp;
	    cp.use_subdirectory = false;
	    cp.file_mode_bits = 0644;
	    cp.geometry.size_lower = 256 * mdbx::env::geometry::KiB;
	    cp.geometry.size_now = mdbx::env::geometry::default_value;
	    cp.geometry.size_upper = max_size_bytes;
	    cp.geometry.growth_step = 4 * mdbx::env::geometry::MiB;
	    cp.geometry.shrink_threshold = 32 * mdbx::env::geometry::MiB;
	    cp.geometry.pagesize = mdbx::env::geometry::default_value;

	    if (create) {
		intptr_t upper = max_size_bytes;
		for (;;) {
		    cp.geometry.size_upper = upper;
		    try {
			env = mdbx::env_managed(path, cp, op, false);
			max_size_bytes = upper;
			break;
		    } catch (const mdbx::error& ex) {
			if (!max_size_overridden && ex.code() == MDBX_TOO_LARGE
			    && upper > 256 * mdbx::env::geometry::MiB) {
			    upper /= 2;
			    continue;
			}
			throw;
		    }
		}
	    } else {
		env = mdbx::env_managed(path, op, true);
		intptr_t upper = max_size_bytes;
		for (;;) {
		    mdbx::env::geometry g;
		    g.size_lower = 256 * mdbx::env::geometry::KiB;
		    g.size_now = mdbx::env::geometry::default_value;
		    g.size_upper = upper;
		    g.growth_step = 4 * mdbx::env::geometry::MiB;
		    g.shrink_threshold = 32 * mdbx::env::geometry::MiB;
		    g.pagesize = mdbx::env::geometry::default_value;
		    try {
			env.set_geometry(g);
			max_size_bytes = upper;
			break;
		    } catch (const mdbx::error& ex) {
			if (!max_size_overridden && ex.code() == MDBX_TOO_LARGE
			    && upper > 256 * mdbx::env::geometry::MiB) {
			    upper /= 2;
			    continue;
			}
			throw;
		    }
		}
	    }
	}

	if (!create) {
	    mdbx::txn& tx = ensure_rtxn();
	    open_dbis(tx, false);
	    end_read_tick();
	}
	return true;
    } catch (const std::exception& e) {
	err = std::string("cannot open ") + path + ": " + e.what();
	close_reader();
	return false;
    }
}

void
MdbxStore::close_reader()
{
    if (rtxn) {
	rtxn.abort();
	rtxn = mdbx::txn_managed();
	rtxn_active = false;
    }
    if (env) {
	try {
	    env.close(false);
	} catch (...) {
	}
    }
}

bool
MdbxStore::open_writer(const char *path, std::string& err)
{
    (void) path;
    if (!env || is_readonly) {
	err = "MDBX environment is not open for writing";
	return false;
    }
    return true;
}

void
MdbxStore::close_writer()
{
    if (env && !is_readonly) {
	try {
	    env.sync_to_disk(true, false);
	} catch (...) {
	}
    }
}

bool
MdbxStore::create_schema(std::string& err)
{
    try {
	auto tx = env.start_write();
	open_dbis(tx, true);
	tx.commit();
	return true;
    } catch (const std::exception& e) {
	err = std::string("creating schema: ") + e.what();
	return false;
    }
}

mdbx::txn&
MdbxStore::ensure_rtxn()
{
    if (!rtxn) {
	rtxn = env.start_read();
	rtxn_active = true;
    } else if (!rtxn_active) {
	rtxn.renew_reading();
	rtxn_active = true;
    }
    return rtxn;
}

void
MdbxStore::end_read_tick()
{
    if (rtxn && rtxn_active) {
	rtxn.reset_reading();
	rtxn_active = false;
    }
}

bool
MdbxStore::meta_get_i64(mdbx::txn& tx, const char *key, int64_t *out)
{
    mdbx::slice val = tx.get(dbi.meta, mdbx::slice(key),
			     mdbx::slice::invalid());
    if (!val || val.size() != 8)
	return false;
    memcpy(out, val.data(), 8);
    return true;
}

bool
MdbxStore::meta_get_str(mdbx::txn& tx, const char *key, std::string *out)
{
    mdbx::slice val = tx.get(dbi.meta, mdbx::slice(key),
			     mdbx::slice::invalid());
    if (!val)
	return false;
    out->assign((const char *) val.data(), val.size());
    return true;
}

bool
MdbxStore::check_schema(bool *old_format)
{
    *old_format = false;
    try {
	mdbx::txn& tx = ensure_rtxn();
	int64_t fver = -1, dbver = -1;
	std::string codec;

	if (!meta_get_i64(tx, "format_version", &fver)
	    || fver != MDBX_FORMAT_VERSION) {
	    errlog("MDBX: Unsupported format version %lld (expected %lld)\n",
		   (long long) fver, (long long) MDBX_FORMAT_VERSION);
	    end_read_tick();
	    return false;
	}
	if (!meta_get_str(tx, "codec", &codec) || codec != MDBX_CODEC_NAME) {
	    errlog("MDBX: Unsupported value codec \"%s\" (expected \"%s\")\n",
		   codec.c_str(), MDBX_CODEC_NAME);
	    end_read_tick();
	    return false;
	}
	if (!meta_get_i64(tx, "db_version", &dbver)
	    || !PagedDatabase::load_accept_db_version(dbver)) {
	    errlog("MDBX: Unsupported db_version %lld (expected %d)\n",
		   (long long) dbver, current_db_version);
	    end_read_tick();
	    return false;
	}
	end_read_tick();
	return true;
    } catch (const std::exception& e) {
	errlog("MDBX: Checking schema: %s\n", e.what());
	end_read_tick();
	return false;
    }
}

bool
MdbxStore::upgrade_db_version()
{
    return true;
}

bool
MdbxStore::read_stored_compression(bool *out)
{
    if (!env)
	return false;
    try {
	mdbx::txn& tx = ensure_rtxn();
	int64_t v = 0;
	bool found = meta_get_i64(tx, "compress", &v);
	end_read_tick();
	if (found)
	    *out = v != 0;
	return found;
    } catch (...) {
	end_read_tick();
	return false;
    }
}

void
MdbxStore::remove_files(const std::string& path)
{
    remove(path.c_str());
    remove((path + MDBX_LOCK_SUFFIX).c_str());
}

bool
MdbxStore::copy_db(const char *from, const std::string& to)
{
    remove_files(to);
    try {
	mdbx::env::operate_parameters op;
	op.max_maps = 16;
	op.max_readers = 16;
	op.mode = mdbx::env::mode::readonly;
	mdbx::env_managed src(from, op, true);
	src.copy(to, true /* compactify */, true /* force_dynamic_size */);
	src.close(true);
	return true;
    } catch (const std::exception& e) {
	errlog("MDBX: Copying %s: %s\n", from, e.what());
	remove_files(to);
	return false;
    }
}

int32
MdbxStore::disk_size(const char *path)
{
    struct stat st;

    if (stat(path, &st) < 0)
	return -1;
    return st.st_size > INT32_MAX ? INT32_MAX : (int32) st.st_size;
}


/*********** Reading & lazy faulting ***********/

bool
MdbxStore::decode_object_blob(PagedDatabase& db, Object *o, int64_t rowid,
			      const uint8_t *data, size_t len, bool lazy)
{
    BinReader r(data, len);
    int32_t flags, owner, location;
    uint32_t npropdefs, nverbs;

    o->name = Str::null();
    o->verbdefs = 0;
    o->nverbdefs = 0;
    o->propdefs.cur_length = o->propdefs.max_length = 0;
    o->propdefs.l = 0;
    o->propval = 0;
    o->nval = 0;
    o->unloaded = lazy && rowid >= 0;

    if (!r.i32(&flags) || !r.i32(&owner) || !r.i32(&location)
	|| !r.str_raw(&o->name, true)
	|| !decode_obj_list(r, &o->contents)
	|| !decode_obj_list(r, &o->parents)
	|| !decode_obj_list(r, &o->children)) {
	errlog("MDBX: Corrupt object header for %lld\n", (long long) rowid);
	return false;
    }
    o->flags = flags;
    o->owner = owner;
    o->location = Var::new_obj(location);

    if (!r.len(&npropdefs))
	return false;
    o->propdefs.cur_length = o->propdefs.max_length = (int) npropdefs;
    if (npropdefs)
	o->propdefs.l = (Propdef *) mymalloc(npropdefs * sizeof(Propdef),
					     M_PROPDEF);
    for (uint32_t i = 0; i < npropdefs; i++) {
	Str pname;
	if (!r.str_raw(&pname, true))
	    return false;
	o->propdefs.l[i] = db.load_new_propdef(pname);
	free_str(pname);
#define CHECK_PROP_NAME(PROPERTY, property) str_caseeq(o->propdefs.l[i].name, #property) ||
	if (BUILTIN_PROPERTIES(CHECK_PROP_NAME) 0)
	    oklog("DB_WARNING: Property #%lld.%s has a reserved name\n",
		  (long long) rowid, o->propdefs.l[i].name.c_trunc());
#undef CHECK_PROP_NAME
    }

    if (!r.len(&nverbs))
	return false;
    o->nverbdefs = (int) nverbs;
    if (nverbs)
	o->verbdefs = (Verbdef *) mymalloc(nverbs * sizeof(Verbdef), M_VERBDEF);
    for (uint32_t i = 0; i < nverbs; i++) {
	int32_t vowner;
	uint16_t vperms, vprep;
	uint8_t has_code;
	Str vnames;

	if (!r.str_raw(&vnames, true) || !r.i32(&vowner)
	    || !r.u16(&vperms) || !r.u16(&vprep) || !r.u8(&has_code))
	    return false;
	o->verbdefs[i].name = vnames;
	o->verbdefs[i].owner = vowner;
	o->verbdefs[i].perms = (short) vperms;
	o->verbdefs[i].prep = (short) vprep;
	o->verbdefs[i].program = has_code
				 ? PagedDatabase::unloaded_program_sentinel()
				 : nullptr;
    }

    if (!lazy || rowid < 0) {
	for (int i = 0; i < o->nverbdefs; i++) {
	    if (o->verbdefs[i].program == PagedDatabase::unloaded_program_sentinel()) {
		Program *p = nullptr;
		if (!load_verb_program(db, o, rowid, i, &p))
		    return false;
		o->verbdefs[i].program = p;
	    }
	}
    }
    return r.eof();
}

bool
MdbxStore::read_large_slot(PagedDatabase& db, mdbx::txn& tx, int64_t rowid,
			   int64_t definer, uint32_t propdef_idx, Var *out)
{
    uint8_t lkey[20];
    make_large_key(rowid, definer, propdef_idx, lkey);

    mdbx::slice val = tx.get(dbi.largevals, mdbx::slice(lkey, sizeof(lkey)),
			     mdbx::slice::invalid());
    if (!val)
	return false;

    const uint8_t *raw_ptr = nullptr;
    size_t raw_len = 0;
    if (!lz4_unwrap_payload((const uint8_t *) val.data(), val.size(),
			    rscratch, raw_ptr, raw_len)) {
	errlog("MDBX: Cannot decompress large value of object %lld\n",
	       (long long) rowid);
	return false;
    }

    BinReader r(raw_ptr, raw_len);
    BinAnonLoader load_anon = [&db](int64_t id) -> Var {
	return db.resolve_anon_id(id);
    };
    if (!bin2_decode_var(r, load_anon, out) || !r.eof()) {
	errlog("MDBX: Corrupt large value of object %lld\n", (long long) rowid);
	return false;
    }
    return true;
}

bool
MdbxStore::decode_propvals_blob(PagedDatabase& db, mdbx::txn& tx, Object *o,
				int64_t rowid, const uint8_t *data, size_t len,
				bool skip_large)
{
    BinReader r(data, len);
    uint8_t ver, flags;
    uint32_t nval;
    uint64_t stored_hash;

    if (!r.u8(&ver) || ver != PV_BLOB_VERSION || !r.u8(&flags)
	|| !r.u32(&nval) || !r.u64(&stored_hash)) {
	errlog("MDBX: Corrupt propvals header for object %lld\n",
	       (long long) rowid);
	return false;
    }

    std::vector<std::pair<Object *, int> > layout;
    db.get_property_layout(o, layout);
    uint64_t expected_hash = 14695981039346656037ULL;
    auto mix = [&](uint64_t x) {
	expected_hash ^= x;
	expected_hash *= 1099511628211ULL;
    };
    mix((uint64_t) layout.size());
    for (const auto& entry : layout) {
	int64_t def_id = entry.first == o ? rowid : db.rowid_of(entry.first);
	mix((uint64_t) def_id);
	mix((uint64_t) (uint32_t) entry.second);
    }

    if (nval != layout.size() || stored_hash != expected_hash) {
	errlog("MDBX: Property layout mismatch for object %lld "
	       "(stored %u slots hash %llx, expected %u slots hash %llx)\n",
	       (long long) rowid, nval, (unsigned long long) stored_hash,
	       (unsigned) layout.size(), (unsigned long long) expected_hash);
	return false;
    }

    o->nval = nval;
    o->propval = nval ? (Pval *) mymalloc(nval * sizeof(Pval), M_PVAL) : 0;

    BinAnonLoader load_anon = [&db](int64_t id) -> Var {
	return db.resolve_anon_id(id);
    };
    Objid prev_owner = NOTHING;
    short prev_perms = 0;

    auto fail_decode = [&](uint32_t decoded) {
	for (uint32_t k = 0; k < decoded; k++)
	    free_var(o->propval[k].var);
	if (o->propval)
	    myfree(o->propval, M_PVAL);
	o->propval = 0;
	o->nval = 0;
	errlog("MDBX: Corrupt propval slot %u of object %lld\n",
	       decoded, (long long) rowid);
	return false;
    };

    for (uint32_t i = 0; i < nval; i++) {
	uint8_t hdr;
	if (!r.u8(&hdr))
	    return fail_decode(i);
	if (hdr & PV_HDR_OWNER) {
	    int32_t own;
	    if (!r.i32(&own))
		return fail_decode(i);
	    prev_owner = own;
	}
	if (hdr & PV_HDR_PERMS) {
	    uint16_t prm;
	    if (!r.u16(&prm))
		return fail_decode(i);
	    prev_perms = (short) prm;
	}

	Pval *slot = &o->propval[i];
	slot->owner = prev_owner;
	slot->perms = prev_perms;
	slot->cache = 0;

	if (hdr & PV_HDR_CLEAR) {
	    slot->var = clear;
	} else if (hdr & PV_HDR_EXTERNAL) {
	    if (skip_large) {
		slot->var.type = TYPE_UNLOADED;
		slot->var.v.num = 0;
		slot->cache = PV_EXTERNAL;
	    } else {
		Object *definer = layout[i].first;
		int64_t def_id = definer == o ? rowid : db.rowid_of(definer);
		if (!read_large_slot(db, tx, rowid, def_id,
				     (uint32_t) layout[i].second, &slot->var))
		    return fail_decode(i);
		slot->cache = PV_EXTERNAL | PV_LARGE;
	    }
	} else {
	    if (!bin2_decode_var(r, load_anon, &slot->var))
		return fail_decode(i);
	}
    }

    if (!r.eof()) {
	for (uint32_t k = 0; k < nval; k++)
	    free_var(o->propval[k].var);
	if (o->propval)
	    myfree(o->propval, M_PVAL);
	o->propval = 0;
	o->nval = 0;
	errlog("MDBX: Trailing bytes in propvals of object %lld\n",
	       (long long) rowid);
	return false;
    }
    return true;
}

bool
MdbxStore::load_db(PagedDatabase& db, bool lazy)
{
    std::vector<Object *> perm_objs;
    std::vector<int64_t> anon_rows;
    Objid last = -1;
    bool ok = true;

    try {
	mdbx::txn& tx = ensure_rtxn();
	int64_t v = -1;

	if (meta_get_i64(tx, "last_used_objid", &v))
	    last = (Objid) v;
	if (meta_get_i64(tx, "next_anon", &v))
	    db.set_next_anon(v);

	{
	    mdbx::slice us = tx.get(dbi.meta, mdbx::slice("users"),
				    mdbx::slice::invalid());
	    if (!us) {
		errlog("MDBX: Missing user list\n");
		end_read_tick();
		return false;
	    }
	    BinReader r((const uint8_t *) us.data(), us.size());
	    uint32_t nusers;
	    if (!r.u32(&nusers) || r.remaining() != (size_t) nusers * 4) {
		errlog("MDBX: Bad user list\n");
		end_read_tick();
		return false;
	    }
	    Var users = new_list((int) nusers);
	    for (uint32_t i = 1; i <= nusers; i++) {
		int32_t oid = NOTHING;
		r.i32(&oid);
		users.v.list[i] = Var::new_obj(oid);
	    }
	    db.load_set_all_users(users);
	}

	/* Collect all anonymous object IDs from the upper half of `objects'. */
	{
	    auto cur = tx.open_cursor(dbi.objects);
	    uint64_t anon_start = 1ULL << 63;
	    auto res = cur.lower_bound(u64_slice(anon_start), false);
	    while (res.done) {
		uint64_t k;
		memcpy(&k, res.key.data(), 8);
		anon_rows.push_back(-decode_rowid(k));
		res = cur.to_next(false);
	    }
	    for (size_t i = 0; i < anon_rows.size(); i++)
		db.register_anon_slot(anon_rows[i], last + 1 + (Objid) i);
	}

	db.set_loading_io(true);

	/* Runtime state (pending finalization, task queue, connections). */
	{
	    static const char *const names[3] = {
		"values pending finalization",
		"forked and suspended tasks",
		"list of formerly active connections"
	    };
	    for (uint64_t i = 0; ok && i < 3; i++) {
		mdbx::slice s = tx.get(dbi.runtime, u64_slice(i),
				       mdbx::slice::invalid());
		if (!s) {
		    errlog("MDBX: Missing runtime state %llu\n",
			   (unsigned long long) i);
		    ok = false;
		    break;
		}
		oklog("LOADING: Reading %s ...\n", names[i]);
		std::string text((const char *) s.data(), s.size());
		if (!db.load_replay_runtime((int) i, text)) {
		    errlog("MDBX: Can't read %s\n", names[i]);
		    ok = false;
		}
	    }
	}

	/* Single sequential scan of all permanent objects (keys 0..last). */
	if (ok) {
	    auto cur = tx.open_cursor(dbi.objects);
	    auto res = cur.to_first(false);

	    oklog("LOADING: Reading objects ...\n");
	    while (ok && res.done) {
		uint64_t k;
		memcpy(&k, res.key.data(), 8);
		if (k & (1ULL << 63))
		    break;		/* reached anonymous objects */
		Objid oid = (Objid) k;
		if (oid > last) {
		    errlog("MDBX: Object #%d is past last_used_objid #%d\n",
			   oid, last);
		    ok = false;
		    break;
		}
		Object *o = db.load_new_permanent_object(oid);
		ok = decode_object_blob(db, o, oid,
					(const uint8_t *) res.value.data(),
					res.value.size(), lazy);
		perm_objs.push_back(o);
		if (perm_objs.size() % 10000 == 0)
		    oklog("LOADING: Done reading %u objects ...\n",
			  (unsigned) perm_objs.size());
		res = cur.to_next(false);
	    }
	    if (ok)
		db.load_pad_recycled(last);
	}

	/* Instant startup pin scan from dedicated `anon_pins' DBI (zero
	 * property value decoding!).
	 */
	if (ok && lazy) {
	    auto cur = tx.open_cursor(dbi.anon_pins);
	    auto res = cur.to_first(false);
	    while (ok && res.done) {
		uint64_t k;
		memcpy(&k, res.key.data(), 8);
		Objid oid = (Objid) k;
		Object *o = db.load_object_by_slot(oid);
		BinReader r((const uint8_t *) res.value.data(),
			    res.value.size());
		uint32_t cnt = 0;

		if (!o || !r.u32(&cnt) || r.remaining() != (size_t) cnt * 8) {
		    errlog("MDBX: Bad anon_pins entry for object #%d\n", oid);
		    ok = false;
		    break;
		}
		for (uint32_t i = 0; i < cnt; i++) {
		    int64_t aid = NOTHING;
		    r.i64(&aid);
		    Var av = db.resolve_anon_id(aid);
		    db.pin_anon_for_object(o, av);
		    free_var(av);
		}
		res = cur.to_next(false);
	    }
	}

	/* Load permanent objects' propvals immediately if !lazy (e.g. when
	 * converting MDBX -> SQLite/text/JSONL), so any anonymous objects
	 * they reference are discovered before the anon loop below.
	 */
	if (ok && !lazy) {
	    for (Object *o : perm_objs) {
		if (!ok)
		    break;
		uint64_t k = encode_rowid(o->id);
		mdbx::slice pv = tx.get(dbi.propvals, u64_slice(k),
					mdbx::slice::invalid());
		if (!pv) {
		    errlog("MDBX: Missing propvals for object #%d\n", o->id);
		    ok = false;
		    break;
		}
		ok = decode_propvals_blob(db, tx, o, o->id,
					  (const uint8_t *) pv.data(),
					  pv.size(), false);
	    }
	}

	/* Load referenced anonymous objects iteratively until fixpoint. */
	std::vector<bool> anon_loaded(anon_rows.size(), false);
	size_t nanon = 0;
	for (bool progress = true; ok && progress; ) {
	    progress = false;
	    for (size_t i = 0; ok && i < anon_rows.size(); i++) {
		Objid slot = last + 1 + (Objid) i;
		Object *ao = db.load_anon_object_at(slot);
		if (anon_loaded[i] || !ao)
		    continue;

		int64_t rowid = -anon_rows[i];
		uint64_t k = encode_rowid(rowid);
		mdbx::slice ob = tx.get(dbi.objects, u64_slice(k),
					mdbx::slice::invalid());
		if (!ob) {
		    errlog("MDBX: Missing anonymous object %lld\n",
			   (long long) rowid);
		    ok = false;
		    break;
		}
		ok = decode_object_blob(db, ao, rowid,
					(const uint8_t *) ob.data(),
					ob.size(), false);
		if (ok) {
		    mdbx::slice pv = tx.get(dbi.propvals, u64_slice(k),
					    mdbx::slice::invalid());
		    if (!pv) {
			errlog("MDBX: Missing propvals for anonymous object %lld\n",
			       (long long) rowid);
			ok = false;
			break;
		    }
		    ok = decode_propvals_blob(db, tx, ao, rowid,
					      (const uint8_t *) pv.data(),
					      pv.size(), false);
		}
		anon_loaded[i] = true;
		nanon++;
		progress = true;
	    }
	}

	if (ok)
	    oklog("LOADING: Done reading %u objects (%u anonymous) ...\n",
		  (unsigned) (perm_objs.size() + nanon), (unsigned) nanon);
	if (ok && nanon < anon_rows.size())
	    oklog("LOADING: Ignoring %u unreferenced anonymous objects\n",
		  (unsigned) (anon_rows.size() - nanon));

	db.set_loading_io(false);

	if (ok && !db.load_validate_hierarchies()) {
	    errlog("MDBX: Errors in object hierarchies.\n");
	    ok = false;
	}

	if (ok) {
	    db.finalize_loaded_anons(anon_rows, anon_loaded, last);
	    db.load_finish();
	}
	db.clear_anon_slots();
	end_read_tick();
	return ok;
    } catch (const std::exception& e) {
	errlog("MDBX: Loading database: %s\n", e.what());
	db.set_loading_io(false);
	db.clear_anon_slots();
	end_read_tick();
	return false;
    }
}

bool
MdbxStore::fault_propvals(PagedDatabase& db, Object *o, int64_t rowid,
			  bool skip_large)
{
    try {
	mdbx::txn& tx = ensure_rtxn();
	uint64_t k = encode_rowid(rowid);
	mdbx::slice pv = tx.get(dbi.propvals, u64_slice(k),
				mdbx::slice::invalid());
	if (!pv) {
	    errlog("MDBX: Missing propvals for object %lld\n",
		   (long long) rowid);
	    return false;
	}
	return decode_propvals_blob(db, tx, o, rowid,
				    (const uint8_t *) pv.data(), pv.size(),
				    skip_large);
    } catch (const std::exception& e) {
	errlog("MDBX: Faulting propvals for object %lld: %s\n",
	       (long long) rowid, e.what());
	return false;
    }
}

bool
MdbxStore::fault_single_value(PagedDatabase& db, Object *o, int64_t rowid,
			      int slot, Var *out)
{
    std::vector<std::pair<Object *, int> > layout;

    db.get_property_layout(o, layout);
    if ((size_t) slot >= layout.size() || layout.size() != o->nval)
	return false;

    try {
	mdbx::txn& tx = ensure_rtxn();
	Object *definer = layout[slot].first;
	int64_t def_id = definer == o ? rowid : db.rowid_of(definer);
	uint32_t pidx = (uint32_t) layout[slot].second;

	/* Fast path: read directly from `largevals'. */
	if (read_large_slot(db, tx, rowid, def_id, pidx, out))
	    return true;

	/* Fallback: if the slot was kept inline in `propvals' (e.g. its
	 * serialized form was below the large-value threshold even though
	 * value_bytes() was above it), extract just slot SLOT from `propvals'.
	 */
	uint64_t k = encode_rowid(rowid);
	mdbx::slice pv = tx.get(dbi.propvals, u64_slice(k),
				mdbx::slice::invalid());
	if (!pv)
	    return false;

	BinReader r((const uint8_t *) pv.data(), pv.size());
	uint8_t ver, flags;
	uint32_t nval;
	uint64_t hash;
	if (!r.u8(&ver) || ver != PV_BLOB_VERSION || !r.u8(&flags)
	    || !r.u32(&nval) || !r.u64(&hash) || (uint32_t) slot >= nval)
	    return false;

	BinAnonLoader load_anon = [&db](int64_t id) -> Var {
	    return db.resolve_anon_id(id);
	};
	for (uint32_t i = 0; i <= (uint32_t) slot; i++) {
	    uint8_t hdr;
	    if (!r.u8(&hdr))
		return false;
	    if (hdr & PV_HDR_OWNER) {
		int32_t dummy;
		if (!r.i32(&dummy))
		    return false;
	    }
	    if (hdr & PV_HDR_PERMS) {
		uint16_t dummy;
		if (!r.u16(&dummy))
		    return false;
	    }
	    Var tmp = clear;
	    if (hdr & PV_HDR_CLEAR) {
		tmp = clear;
	    } else if (hdr & PV_HDR_EXTERNAL) {
		if (i == (uint32_t) slot)
		    return false;
		continue;
	    } else {
		if (!bin2_decode_var(r, load_anon, &tmp))
		    return false;
	    }
	    if (i == (uint32_t) slot) {
		*out = tmp;
		return true;
	    }
	    free_var(tmp);
	}
	return false;
    } catch (const std::exception& e) {
	errlog("MDBX: Faulting property slot %d of object %lld: %s\n",
	       slot, (long long) rowid, e.what());
	return false;
    }
}

bool
MdbxStore::read_verb_source(int64_t rowid, int index, std::string *source,
			    bool *written)
{
    try {
	mdbx::txn& tx = ensure_rtxn();
	uint8_t vkey[12];
	make_verb_key(rowid, (uint32_t) index, vkey);

	mdbx::slice val = tx.get(dbi.verbs, mdbx::slice(vkey, sizeof(vkey)),
				 mdbx::slice::invalid());
	if (!val) {
	    errlog("MDBX: Missing verb %d of object %lld\n",
		   index, (long long) rowid);
	    return false;
	}
	BinReader r((const uint8_t *) val.data(), val.size());
	uint8_t flags;
	uint32_t slen;
	if (!r.u8(&flags) || !r.u32(&slen) || r.remaining() < slen)
	    return false;
	source->assign((const char *) r.cur(), slen);
	*written = (flags & VERB_FLAG_WRITTEN) != 0;
	return true;
    } catch (const std::exception& e) {
	errlog("MDBX: Reading verb %d of object %lld: %s\n",
	       index, (long long) rowid, e.what());
	return false;
    }
}

bool
MdbxStore::load_verb_program(PagedDatabase& db, Object *o, int64_t rowid,
			     int index, Program **out)
{
    (void) o;
    try {
	mdbx::txn& tx = ensure_rtxn();
	uint8_t vkey[12];
	make_verb_key(rowid, (uint32_t) index, vkey);

	mdbx::slice val = tx.get(dbi.verbs, mdbx::slice(vkey, sizeof(vkey)),
				 mdbx::slice::invalid());
	if (!val) {
	    errlog("MDBX: Missing verb %d of object %lld\n",
		   index, (long long) rowid);
	    return false;
	}
	BinReader r((const uint8_t *) val.data(), val.size());
	uint8_t flags;
	uint32_t slen;
	if (!r.u8(&flags) || !r.u32(&slen) || r.remaining() < slen) {
	    errlog("MDBX: Corrupt verb %d of object %lld\n",
		   index, (long long) rowid);
	    return false;
	}
	const char *sptr = (const char *) r.cur();
	r.skip(slen);
	bool written = (flags & VERB_FLAG_WRITTEN) != 0;

	/* Fast path: deserialize cached compiled Program bytecode directly
	 * from mmap, bypassing Bison parsing and codegen.
	 */
	if (flags & VERB_FLAG_BYTECODE) {
	    Program *prog = nullptr;
	    if (bin2_decode_program(r, sptr, slen, written, &prog) && r.eof()) {
		*out = prog;
		return true;
	    }
	    if (prog)
		free_program(prog);
	}

	/* Fallback: compile from canonical stored source. */
	std::string src(sptr, slen);
	Program *prog = db.load_compile_source(src, written, (Objid) rowid,
					       index);
	if (!prog) {
	    errlog("MDBX: Unparsable program for verb %d of object %lld\n",
		   index, (long long) rowid);
	    return false;
	}
	*out = prog;
	return true;
    } catch (const std::exception& e) {
	errlog("MDBX: Loading verb %d of object %lld: %s\n",
	       index, (long long) rowid, e.what());
	return false;
    }
}


/*********** Writing (may run on the writer thread) ***********/

bool
MdbxStore::run_batch_impl(DbBatch& b)
{
    double t0 = now_seconds();
    size_t total_bytes = 0;

    b.encode_seconds = 0;
    b.error.clear();

    try {
	auto tx = env.start_write();

	if (b.full) {
	    tx.clear_map(dbi.meta);
	    tx.clear_map(dbi.runtime);
	    tx.clear_map(dbi.objects);
	    tx.clear_map(dbi.propvals);
	    tx.clear_map(dbi.largevals);
	    tx.clear_map(dbi.verbs);
	    tx.clear_map(dbi.anon_pins);
	}

	if (b.write_runtime) {
	    for (uint64_t i = 0; i < 3; i++) {
		tx.upsert(dbi.runtime, u64_slice(i),
			  mdbx::slice(b.runtime[i].data(), b.runtime[i].size()));
		total_bytes += b.runtime[i].size();
	    }
	}

	for (const DbBatch::Delete& d : b.deletes) {
	    uint64_t ek = encode_rowid(d.rowid);
	    uint8_t pfx[8];
	    put_be64(pfx, ek);

	    if (d.parts & 01)			/* CH_OBJECT */
		tx.erase(dbi.objects, u64_slice(ek));
	    if (d.parts & 010)			/* CH_VERBS */
		delete_prefix(tx, dbi.verbs, pfx, 8);
	    if (d.parts & 04) {			/* CH_PROPVALS */
		tx.erase(dbi.propvals, u64_slice(ek));
		tx.erase(dbi.anon_pins, u64_slice(ek));
		delete_prefix(tx, dbi.largevals, pfx, 8);
	    }
	}

	/* Packed object headers (includes propdefs + verbmeta). */
	for (const DbBatch::ObjRow& r : b.objs) {
	    BinWriter w(wbuf);
	    w.clear();
	    w.i32(r.flags);
	    w.i32(r.owner);
	    w.i32(r.location);
	    w.str_raw(r.name);
	    encode_obj_list(w, r.contents);
	    encode_obj_list(w, r.parents);
	    encode_obj_list(w, r.children);

	    w.len((uint32_t) r.propdefs.size());
	    for (Str s : r.propdefs)
		w.str_raw(s);

	    w.len((uint32_t) r.verbmeta.size());
	    for (const auto& vm : r.verbmeta) {
		uint16_t perms = (uint16_t) ((vm.flags & ~ARGSPEC_BITS)
					     | ((vm.dobj & OBJMASK) << DOBJSHIFT)
					     | ((vm.iobj & OBJMASK) << IOBJSHIFT));
		w.str_raw(vm.names);
		w.i32(vm.owner);
		w.u16(perms);
		w.u16((uint16_t) vm.prep);
		w.u8(vm.has_code ? 1 : 0);
	    }

	    uint64_t ek = encode_rowid(r.id);
	    tx.upsert(dbi.objects, u64_slice(ek),
		      mdbx::slice(w.data(), w.size()));
	    total_bytes += w.size();
	}

	/* Verbs (source + optional compiled bytecode). */
	for (const DbBatch::VerbRow& r : b.verbs) {
	    uint8_t vkey[12];
	    make_verb_key(r.object, (uint32_t) r.idx, vkey);

	    if (!r.has_code) {
		tx.erase(dbi.verbs, mdbx::slice(vkey, sizeof(vkey)));
		continue;
	    }
	    BinWriter w(wbuf);
	    w.clear();
	    uint8_t flags = (r.written ? VERB_FLAG_WRITTEN : 0)
			    | (r.prog ? VERB_FLAG_BYTECODE : 0);
	    w.u8(flags);
	    w.u32((uint32_t) r.code.size());
	    w.bytes(r.code.data(), r.code.size());
	    if (r.prog) {
		double te0 = now_seconds();
		bin2_encode_program(w, r.prog);
		b.encode_seconds += now_seconds() - te0;
	    }
	    tx.upsert(dbi.verbs, mdbx::slice(vkey, sizeof(vkey)),
		      mdbx::slice(w.data(), w.size()));
	    total_bytes += w.size();
	}

	/* Packed propvals + largevals + anon_pins. */
	BinAnonResolver resolve_anon = [&b](Var a) -> int64_t {
	    auto it = b.anon_refs.find(a.v.anon);
	    return it == b.anon_refs.end() ? (int64_t) NOTHING : (int64_t) it->second;
	};
	bool do_compress = b.recompress_largevals ? b.target_compress
						  : compress_pref.load();

	for (const DbBatch::PropvalPack& pack : b.packed_propvals) {
	    double te0 = now_seconds();
	    uint64_t ek = encode_rowid(pack.object);
	    if (pack.replace_all_large && !b.full) {
		uint8_t pfx[8];
		put_be64(pfx, ek);
		delete_prefix(tx, dbi.largevals, pfx, 8);
	    }

	    BinWriter pw(wbuf);
	    pw.clear();
	    pw.u8(PV_BLOB_VERSION);
	    pw.u8(0);
	    pw.u32((uint32_t) pack.slots.size());
	    pw.u64(pack.layout_hash);

	    Objid prev_owner = NOTHING;
	    short prev_perms = 0;
	    std::vector<int64_t> obj_anons;
	    std::vector<int64_t> slot_anons;

	    for (const DbBatch::PackedSlot& ps : pack.slots) {
		uint8_t hdr = 0;
		if (ps.owner != prev_owner)
		    hdr |= PV_HDR_OWNER;
		if (ps.perms != prev_perms)
		    hdr |= PV_HDR_PERMS;

		if (ps.external_unchanged) {
		    hdr |= PV_HDR_EXTERNAL;
		    pw.u8(hdr);
		    if (hdr & PV_HDR_OWNER) {
			pw.i32(ps.owner);
			prev_owner = ps.owner;
		    }
		    if (hdr & PV_HDR_PERMS) {
			pw.u16((uint16_t) ps.perms);
			prev_perms = ps.perms;
		    }
		    continue;
		}

		if (ps.value.type == TYPE_CLEAR) {
		    hdr |= PV_HDR_CLEAR;
		    pw.u8(hdr);
		    if (hdr & PV_HDR_OWNER) {
			pw.i32(ps.owner);
			prev_owner = ps.owner;
		    }
		    if (hdr & PV_HDR_PERMS) {
			pw.u16((uint16_t) ps.perms);
			prev_perms = ps.perms;
		    }
		    if (ps.slot_dirty && !pack.replace_all_large && !b.full) {
			uint8_t lkey[20];
			make_large_key(pack.object, ps.definer,
				       ps.propdef_idx, lkey);
			tx.erase(dbi.largevals, mdbx::slice(lkey, sizeof(lkey)));
		    }
		    continue;
		}

		BinWriter vw(vbuf);
		vw.clear();
		slot_anons.clear();
		bin2_encode_var(vw, ps.value, resolve_anon, &slot_anons);
		for (int64_t aid : slot_anons)
		    obj_anons.push_back(aid);

		bool can_external = pack.object >= 0
				    && slot_anons.empty()
				    && (is_strlike(ps.value)
					|| ps.value.type == TYPE_LIST
					|| ps.value.type == TYPE_MAP)
				    && (long) vw.size() > large_threshold;

		if (can_external) {
		    hdr |= PV_HDR_EXTERNAL;
		    pw.u8(hdr);
		    if (hdr & PV_HDR_OWNER) {
			pw.i32(ps.owner);
			prev_owner = ps.owner;
		    }
		    if (hdr & PV_HDR_PERMS) {
			pw.u16((uint16_t) ps.perms);
			prev_perms = ps.perms;
		    }

		    lz4_wrap_payload(vw.data(), vw.size(), cbuf, do_compress);
		    uint8_t lkey[20];
		    make_large_key(pack.object, ps.definer,
				   ps.propdef_idx, lkey);
		    tx.upsert(dbi.largevals, mdbx::slice(lkey, sizeof(lkey)),
			      mdbx::slice(cbuf.data(), cbuf.size()));
		    total_bytes += cbuf.size();
		} else {
		    pw.u8(hdr);
		    if (hdr & PV_HDR_OWNER) {
			pw.i32(ps.owner);
			prev_owner = ps.owner;
		    }
		    if (hdr & PV_HDR_PERMS) {
			pw.u16((uint16_t) ps.perms);
			prev_perms = ps.perms;
		    }
		    pw.bytes(vw.data(), vw.size());
		    if (ps.slot_dirty && !pack.replace_all_large && !b.full) {
			uint8_t lkey[20];
			make_large_key(pack.object, ps.definer,
				       ps.propdef_idx, lkey);
			tx.erase(dbi.largevals, mdbx::slice(lkey, sizeof(lkey)));
		    }
		}
	    }
	    b.encode_seconds += now_seconds() - te0;

	    tx.upsert(dbi.propvals, u64_slice(ek),
		      mdbx::slice(pw.data(), pw.size()));
	    total_bytes += pw.size();

	    if (pack.object >= 0) {
		if (obj_anons.empty()) {
		    tx.erase(dbi.anon_pins, u64_slice(ek));
		} else {
		    std::sort(obj_anons.begin(), obj_anons.end());
		    obj_anons.erase(std::unique(obj_anons.begin(),
						obj_anons.end()),
				    obj_anons.end());
		    BinWriter aw(vbuf);
		    aw.clear();
		    aw.u32((uint32_t) obj_anons.size());
		    for (int64_t aid : obj_anons)
			aw.i64(aid);
		    tx.upsert(dbi.anon_pins, u64_slice(ek),
			      mdbx::slice(aw.data(), aw.size()));
		    total_bytes += aw.size();
		}
	    }
	}

	/* Background in-place recompression sweep when $server_options.db_compress
	 * changes (runs entirely on the writer thread without loading any Vars!).
	 */
	if (b.recompress_largevals) {
	    std::vector<std::array<uint8_t, 20> > keys_to_rewrite;
	    {
		auto cur = tx.open_cursor(dbi.largevals);
		auto res = cur.to_first(false);
		while (res.done) {
		    if (res.key.size() == 20 && res.value.size() >= 1) {
			uint8_t flag = ((const uint8_t *) res.value.data())[0];
			if ((!b.target_compress && flag == 1)
			    || (b.target_compress && flag == 0)) {
			    std::array<uint8_t, 20> k;
			    memcpy(k.data(), res.key.data(), 20);
			    keys_to_rewrite.push_back(k);
			}
		    }
		    res = cur.to_next(false);
		}
	    }
	    for (const auto& k : keys_to_rewrite) {
		mdbx::slice ks(k.data(), 20);
		mdbx::slice val = tx.get(dbi.largevals, ks,
					 mdbx::slice::invalid());
		if (!val || val.size() < 1)
		    continue;
		const uint8_t *raw_ptr = nullptr;
		size_t raw_len = 0;
		if (!lz4_unwrap_payload((const uint8_t *) val.data(),
					val.size(), vbuf, raw_ptr, raw_len))
		    continue;
		/* If raw_ptr points into val (already uncompressed), copy safe
		 * since lz4_wrap_payload writes into cbuf (separate buffer).
		 */
		lz4_wrap_payload(raw_ptr, raw_len, cbuf, b.target_compress);
		if (cbuf[0] != ((const uint8_t *) val.data())[0]) {
		    tx.upsert(dbi.largevals, ks,
			      mdbx::slice(cbuf.data(), cbuf.size()));
		    total_bytes += cbuf.size();
		}
	    }
	}

	if (b.write_meta || b.recompress_largevals) {
	    auto put_i64 = [&](const char *key, int64_t val) {
		tx.upsert(dbi.meta, mdbx::slice(key),
			  mdbx::slice(&val, sizeof(val)));
	    };
	    put_i64("format_version", MDBX_FORMAT_VERSION);
	    tx.upsert(dbi.meta, mdbx::slice("codec"),
		      mdbx::slice(MDBX_CODEC_NAME));
	    put_i64("compress", do_compress ? 1 : 0);
	    for (const auto& m : b.meta_int)
		put_i64(m.first.c_str(), m.second);
	    if (b.meta_users.type == TYPE_LIST) {
		BinWriter uw(wbuf);
		uw.clear();
		uint32_t n = (uint32_t) b.meta_users.v.list[0].v.num;
		uw.u32(n);
		for (uint32_t i = 1; i <= n; i++)
		    uw.i32(b.meta_users.v.list[i].v.obj);
		tx.upsert(dbi.meta, mdbx::slice("users"),
			  mdbx::slice(uw.data(), uw.size()));
		total_bytes += uw.size();
	    }
	}

	tx.commit();

	if (b.checkpoint)
	    env.sync_to_disk(true, false);

	b.ok = true;
	b.bytes = total_bytes;
	b.write_seconds = now_seconds() - t0;
	return true;
    } catch (const std::exception& e) {
	b.ok = false;
	b.error = e.what();
	b.bytes = total_bytes;
	b.write_seconds = now_seconds() - t0;
	return false;
    }
}

bool
MdbxStore::run_batch(DbBatch& b)
{
    return run_batch_impl(b);
}

bool
MdbxStore::run_batch_init(DbBatch& b)
{
    return run_batch_impl(b);
}


/*********** Audit comparison ***********/

static bool
slice_eq(mdbx::slice a, mdbx::slice b)
{
    return a.size() == b.size()
	   && (a.size() == 0 || memcmp(a.data(), b.data(), a.size()) == 0);
}

static bool
verb_logical_eq(mdbx::slice a, mdbx::slice b)
{
    BinReader ra((const uint8_t *) a.data(), a.size());
    BinReader rb((const uint8_t *) b.data(), b.size());
    uint8_t fa, fb;
    uint32_t la, lb;

    if (!ra.u8(&fa) || !ra.u32(&la) || ra.remaining() < la)
	return false;
    if (!rb.u8(&fb) || !rb.u32(&lb) || rb.remaining() < lb)
	return false;
    return ((fa & VERB_FLAG_WRITTEN) == (fb & VERB_FLAG_WRITTEN))
	   && la == lb && (la == 0 || memcmp(ra.cur(), rb.cur(), la) == 0);
}

static bool
large_logical_eq(mdbx::slice a, mdbx::slice b)
{
    std::vector<uint8_t> sa, sb;
    const uint8_t *pa = nullptr, *pb = nullptr;
    size_t la = 0, lb = 0;

    if (!lz4_unwrap_payload((const uint8_t *) a.data(), a.size(), sa, pa, la))
	return false;
    if (!lz4_unwrap_payload((const uint8_t *) b.data(), b.size(), sb, pb, lb))
	return false;
    return la == lb && (la == 0 || memcmp(pa, pb, la) == 0);
}

bool
MdbxStore::audit_compare(PagedDatabase& db, const char *live_path,
			 DbBatch& full_batch)
{
    (void) db;
    std::string scratch_path = std::string(live_path) + ".#audit#";
    MdbxStore scratch;
    std::string err;

    scratch.set_compression_pref(compress_pref.load());
    scratch.large_threshold = large_threshold;
    scratch.remove_files(scratch_path);
    if (!scratch.open_reader(scratch_path.c_str(), true, false, err)
	|| !scratch.create_schema(err)) {
	errlog("MDBX: AUDIT: cannot create scratch database: %s\n", err.c_str());
	scratch.remove_files(scratch_path);
	return false;
    }

    bool ok = scratch.run_batch_init(full_batch);
    if (!ok)
	errlog("MDBX: AUDIT: writing scratch database: %s\n",
	       full_batch.error.c_str());

    if (ok) {
	try {
	    end_read_tick();
	    auto ltx = env.start_read();
	    auto stx = scratch.env.start_read();

	    auto cmp_dbi = [&](const char *dname, mdbx::map_handle lmap,
			       mdbx::map_handle smap, bool skip_live_anon,
			       bool is_ordinal_rowid, int mode) -> bool {
		/* mode: 0 = exact bytes, 1 = verb logical, 2 = large logical */
		auto eq = [&](mdbx::slice a, mdbx::slice b) {
		    if (mode == 1)
			return verb_logical_eq(a, b);
		    if (mode == 2)
			return large_logical_eq(a, b);
		    return slice_eq(a, b);
		};
		auto key_is_anon = [&](mdbx::slice k) -> bool {
		    if (is_ordinal_rowid && k.size() == 8) {
			uint64_t v;
			memcpy(&v, k.data(), 8);
			return (v & (1ULL << 63)) != 0;
		    }
		    if (!is_ordinal_rowid && k.size() >= 8)
			return (((const uint8_t *) k.data())[0] & 0x80) != 0;
		    return false;
		};

		int diffs = 0;
		/* Every key in scratch must exist and match in live. */
		{
		    auto cur = stx.open_cursor(smap);
		    auto res = cur.to_first(false);
		    while (res.done) {
			mdbx::slice lv = ltx.get(lmap, res.key,
						 mdbx::slice::invalid());
			if (!lv || !eq(res.value, lv)) {
			    if (diffs++ < 5)
				errlog("MDBX: AUDIT: %s differs (scratch->live)\n",
				       dname);
			}
			res = cur.to_next(false);
		    }
		}
		/* Every non-anon key in live must exist in scratch. */
		{
		    auto cur = ltx.open_cursor(lmap);
		    auto res = cur.to_first(false);
		    while (res.done) {
			if (!(skip_live_anon && key_is_anon(res.key))) {
			    mdbx::slice sv = stx.get(smap, res.key,
						     mdbx::slice::invalid());
			    if (!sv) {
				if (diffs++ < 5)
				    errlog("MDBX: AUDIT: %s extra key in live\n",
					   dname);
			    }
			}
			res = cur.to_next(false);
		    }
		}
		return diffs == 0;
	    };

	    ok = cmp_dbi("meta", dbi.meta, scratch.dbi.meta, false, false, 0)
		 && cmp_dbi("runtime", dbi.runtime, scratch.dbi.runtime, false, false, 0)
		 && cmp_dbi("objects", dbi.objects, scratch.dbi.objects, true, true, 0)
		 && cmp_dbi("propvals", dbi.propvals, scratch.dbi.propvals, true, true, 0)
		 && cmp_dbi("largevals", dbi.largevals, scratch.dbi.largevals, true, false, 2)
		 && cmp_dbi("verbs", dbi.verbs, scratch.dbi.verbs, true, false, 1)
		 && cmp_dbi("anon_pins", dbi.anon_pins, scratch.dbi.anon_pins, true, true, 0);
	} catch (const std::exception& e) {
	    errlog("MDBX: AUDIT: %s\n", e.what());
	    ok = false;
	}
    }

    scratch.close_reader();
    scratch.remove_files(scratch_path);
    return ok;
}

#endif				/* ENABLE_MDBX */
