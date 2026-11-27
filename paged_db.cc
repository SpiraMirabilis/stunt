/*****************************************************************************
 * Shared incremental, lazy-loading, disk-backed database implementation.
 * See paged_db.h and db_store.h.
 *****************************************************************************/

#include <pthread.h>
#include <signal.h>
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
#include "map.h"
#include "paged_db.h"
#include "server.h"
#include "storage.h"
#include "str_intern.h"
#include "utils.h"
#include "version.h"

static double
now_seconds(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

static bool
same_file(const char *a, const char *b)
{
    struct stat sa, sb;

    return stat(a, &sa) == 0 && stat(b, &sb) == 0
	   && sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino;
}

static const char *
getenv_db(const char *generic, const char *legacy)
{
    const char *v = getenv(generic);

    if (v && *v)
	return v;
    v = getenv(legacy);
    return (v && *v) ? v : nullptr;
}

PagedDatabase::PagedDatabase(const char *default_format)
    : output_format(default_format ? default_format : "sqlite")
{
}

PagedDatabase::~PagedDatabase()
{
    if (writer.joinable())
	stop_writer();
}


/*********** Change tracking ***********/

void
PagedDatabase::note_changed(Object *o, unsigned parts)
{
    if (tracking)
	dirty[o].parts |= parts;
}

void
PagedDatabase::note_changed_slot(Object *o, int slot)
{
    if (tracking)
	dirty[o].slots.insert(slot);
}

void
PagedDatabase::note_changed_verb(Object *o, int index)
{
    if (tracking)
	dirty[o].verbs.insert(index);
}

void
PagedDatabase::note_destroyed(Object *o)
{
    release_pins(o);
    cache_bytes -= o->value_bytes + o->program_bytes;
    o->value_bytes = o->program_bytes = 0;
    if (!tracking)
	return;

    int64_t rowid = rowid_of(o);

    if (o->id > NOTHING || rowid != 0)
	deleted_rows.insert(rowid);
    dirty.erase(o);
    forget_in_flight(o);
}

void
PagedDatabase::note_all_changed(void)
{
    if (tracking)
	everything_changed = true;
}

void
PagedDatabase::forget_in_flight(Object *o)
{
    DbBatch *b = in_flight;

    if (!b)
	return;
    b->work_parts.erase(o);
    b->work_slots.erase(o);
    b->work_verbs.erase(o);
    for (Object *&g : b->gone)
	if (g == o)
	    g = nullptr;
    for (Object *&n : b->numbered)
	if (n == o)
	    n = nullptr;
}


/*********** Helpers for DbStore ***********/

int64_t
PagedDatabase::rowid_of(Object *o)
{
    if (o->id > NOTHING)
	return o->id;

    auto it = anon_numbers.find(o);
    return it == anon_numbers.end() ? 0 : -it->second;
}

/* FNV-1a 64-bit fingerprint of an object's property slot layout:
 * (definer_rowid, propdef_idx) for every slot in order.
 */
uint64_t
PagedDatabase::property_layout_hash(Object *o)
{
    std::vector<std::pair<Object *, int> > layout;
    uint64_t h = 14695981039346656037ULL;
    auto mix = [&](uint64_t x) {
	h ^= x;
	h *= 1099511628211ULL;
    };

    priv_property_layout(o, layout);
    mix((uint64_t) layout.size());
    for (const auto& entry : layout) {
	int64_t def_id = entry.first == o ? rowid_of(o) : rowid_of(entry.first);
	mix((uint64_t) def_id);
	mix((uint64_t) (uint32_t) entry.second);
    }
    return h;
}

Object *
PagedDatabase::load_new_permanent_object(Objid oid)
{
    while (num_objects < oid)
	priv_new_recycled_object();
    Object *o = priv_new_object();
    priv_assign_nonce(o);
    return o;
}

void
PagedDatabase::load_pad_recycled(Objid up_to)
{
    while (num_objects <= up_to)
	priv_new_recycled_object();
}

Object *
PagedDatabase::load_anon_object_at(Objid slot)
{
    return (slot >= 0 && slot < max_objects) ? objects[slot] : nullptr;
}

int
PagedDatabase::load_replay_runtime(int which, const std::string& text)
{
    return replay_runtime_text(which == 0 ? runtime.read_pending_finalization
			       : which == 1 ? runtime.read_task_queue
			       : runtime.read_connections, text);
}

void
PagedDatabase::finalize_loaded_anons(const std::vector<int64_t>& anon_rows,
				     const std::vector<bool>& anon_loaded,
				     Objid last)
{
    for (size_t i = 0; i < anon_rows.size(); i++) {
	if (anon_loaded[i]) {
	    Object *o = objects[last + 1 + (Objid) i];

	    anon_numbers[o] = anon_rows[i];
	    anon_by_number[anon_rows[i]] = o;
	} else
	    deleted_rows.insert(-anon_rows[i]);	/* garbage */
    }
}

void
PagedDatabase::pin_anon_for_object(Object *o, Var v)
{
    bool unused = false;

    collect_anons(v, anon_pins[o], &unused);
}


/*********** Building batches (main thread) ***********/

void
PagedDatabase::number_anons(DbBatch& b, Var v)
{
    switch ((int) v.type) {
    case TYPE_ANON:
	if (!b.anon_refs.count(v.v.anon))
	    b.anon_refs[v.v.anon] = anon_ref_id(v);
	break;
    case TYPE_LIST:
	for (int i = 1; i <= v.v.list[0].v.num; i++)
	    if (v.v.list[i].is_collection())
		number_anons(b, v.v.list[i]);
	break;
    case TYPE_MAP:
	{
	    std::pair<PagedDatabase *, DbBatch *> d(this, &b);

	    mapforeach(v, [](Var key, Var value, void *data, int) -> int {
		    auto *d = (std::pair<PagedDatabase *, DbBatch *> *) data;

		    if (key.is_collection())
			d->first->number_anons(*d->second, key);
		    if (value.is_collection())
			d->first->number_anons(*d->second, value);
		    return 0;
		}, &d);
	}
	break;
    }
}

Var
PagedDatabase::snapshot_value(DbBatch& b, Var v)
{
    if (v.type == TYPE_ITER) {
	var_pair pair;

	v = iterget(v, &pair) ? pair.a : clear;
    }
    if (v.is_collection())
	number_anons(b, v);
    return var_ref(v);
}

void
PagedDatabase::snapshot_object(DbBatch& b, Object *o, int64_t rowid,
			       unsigned parts, const std::set<int> *slots,
			       const std::set<int> *verbs)
{
    bool all = (parts & CH_ALL) == CH_ALL;
    bool pack_hdr = store && store->packs_object_header();
    bool pack_pv = store && store->packs_propvals();
    bool cache_bc = store && store->caches_bytecode();

    if (!b.full) {
	unsigned del = all ? CH_ALL : (parts & (CH_VERBS | CH_PROPDEFS
						 | CH_PROPVALS));
	if (del)
	    b.deletes.push_back(DbBatch::Delete{rowid, del});
    }

    bool need_hdr = (parts & CH_OBJECT) != 0
		    || (pack_hdr && ((parts & (CH_PROPDEFS | CH_VERBS)) != 0
				     || (verbs && !verbs->empty())));
    if (need_hdr) {
	DbBatch::ObjRow r;

	r.id = rowid;
	r.name = str_ref(o->name);
	r.flags = o->flags;
	r.owner = o->owner;
	r.location = o->location.v.obj;
	r.contents = var_ref(o->contents);
	r.parents = var_ref(o->parents);
	r.children = var_ref(o->children);
	if (pack_hdr) {
	    r.propdefs.reserve(o->propdefs.cur_length);
	    for (int i = 0; i < o->propdefs.cur_length; i++)
		r.propdefs.push_back(str_ref(o->propdefs.l[i].name));
	    r.verbmeta.reserve(o->nverbdefs);
	    for (int i = 0; i < o->nverbdefs; i++) {
		Verbdef *v = &o->verbdefs[i];
		unsigned short perms = (unsigned short) v->perms;
		DbBatch::VerbMetaSnap vm;

		vm.names = str_ref(v->name);
		vm.owner = v->owner;
		vm.flags = perms & ~((OBJMASK << DOBJSHIFT) | (OBJMASK << IOBJSHIFT));
		vm.dobj = (perms >> DOBJSHIFT) & OBJMASK;
		vm.prep = v->prep;
		vm.iobj = (perms >> IOBJSHIFT) & OBJMASK;
		vm.has_code = v->program != nullptr;
		r.verbmeta.push_back(vm);
	    }
	}
	b.objs.push_back(std::move(r));
    }

    auto add_verb = [&](int i) {
	Verbdef *v = &o->verbdefs[i];
	unsigned short perms = (unsigned short) v->perms;
	DbBatch::VerbRow r;

	r.object = rowid;
	r.idx = i;
	r.names = str_ref(v->name);
	r.owner = v->owner;
	r.flags = perms & ~((OBJMASK << DOBJSHIFT) | (OBJMASK << IOBJSHIFT));
	r.dobj = (perms >> DOBJSHIFT) & OBJMASK;
	r.prep = v->prep;
	r.iobj = (perms >> IOBJSHIFT) & OBJMASK;
	r.has_code = v->program != nullptr;
	r.written = false;
	r.prog = nullptr;
	if (r.has_code) {
	    r.code = verb_source(o, i, &r.written);
	    if (cache_bc && v->program != unloaded_program)
		r.prog = program_ref(v->program);
	}
	b.verbs.push_back(std::move(r));
    };
    if (parts & CH_VERBS) {
	for (int i = 0; i < o->nverbdefs; i++)
	    add_verb(i);
    } else if (verbs)
	for (int i : *verbs)
	    if (i < o->nverbdefs)
		add_verb(i);

    if (!pack_hdr && (parts & CH_PROPDEFS))
	for (int i = 0; i < o->propdefs.cur_length; i++)
	    b.propdefs.push_back(DbBatch::PropdefRow{rowid, i,
						     str_ref(o->propdefs.l[i].name)});

    if ((parts & CH_PROPVALS) || (slots && !slots->empty())) {
	std::vector<std::pair<Object *, int> > layout;

	if (parts & CH_PROPVALS)
	    need_propvals(o);
	else
	    need_slots(o);
	priv_property_layout(o, layout);
	if (layout.size() != o->nval) {
	    errlog("%s: Object %lld has %u property values but %u "
		   "property slots; not writing them\n",
		   store ? store->log_tag() : "DB",
		   (long long) rowid, o->nval, (unsigned) layout.size());
	    return;
	}

	if (pack_pv) {
	    DbBatch::PropvalPack pack;
	    uint64_t h = 14695981039346656037ULL;
	    auto mix = [&](uint64_t x) {
		h ^= x;
		h *= 1099511628211ULL;
	    };

	    pack.object = rowid;
	    pack.replace_all_large = (parts & CH_PROPVALS) != 0;
	    pack.slots.reserve(o->nval);
	    mix((uint64_t) o->nval);

	    for (unsigned i = 0; i < o->nval; i++) {
		Object *definer = layout[i].first;
		int64_t def_id = definer == o ? rowid : rowid_of(definer);
		uint32_t pidx = (uint32_t) layout[i].second;
		Pval *p = &o->propval[i];
		bool slot_dirty = pack.replace_all_large
				  || (slots && slots->count((int) i) != 0);
		DbBatch::PackedSlot ps;

		mix((uint64_t) def_id);
		mix((uint64_t) pidx);

		ps.definer = def_id;
		ps.propdef_idx = pidx;
		ps.owner = p->owner;
		ps.perms = p->perms;
		ps.slot_dirty = slot_dirty;
		if (!slot_dirty
		    && (p->var.type == TYPE_UNLOADED
			|| (p->cache & PV_EXTERNAL))) {
		    ps.external_unchanged = true;
		    ps.value = none;
		} else {
		    need_value(o, i);
		    ps.external_unchanged = false;
		    ps.value = snapshot_value(b, p->var);
		}
		pack.slots.push_back(ps);
	    }
	    pack.layout_hash = h;
	    b.packed_propvals.push_back(std::move(pack));
	} else {
	    auto add_propval = [&](unsigned i) {
		Object *definer = layout[i].first;
		Pval *p = &o->propval[i];
		DbBatch::PropvalRow r;

		need_value(o, i);
		r.object = rowid;
		r.definer = definer == o ? rowid : rowid_of(definer);
		r.name = str_ref(definer->propdefs.l[layout[i].second].name);
		r.owner = p->owner;
		r.perms = p->perms;
		r.value = snapshot_value(b, p->var);
		b.propvals.push_back(r);
	    };
	    if (parts & CH_PROPVALS) {
		for (unsigned i = 0; i < o->nval; i++)
		    add_propval(i);
	    } else
		for (int i : *slots)
		    if ((unsigned) i < o->nval)
			add_propval(i);
	}
    }
}

std::string
PagedDatabase::meta_fingerprint(void)
{
    return std::to_string(last_used_objid()) + " "
	   + std::to_string(next_anon) + " " + json_encode_value(all_users_list);
}

DbBatch *
PagedDatabase::build_batch(bool full, bool audit)
{
    double t0 = now_seconds();
    DbBatch *b = new DbBatch;

    b->full = full;
    store_io = true;
    full_pass = full;
    audit_pass = audit;
    anon_queue.clear();
    anon_queued.clear();

    for (int i = 0; i < 3; i++)
	b->runtime[i] = capture_runtime_text(i == 0 ? runtime.write_pending_finalization
					     : i == 1 ? runtime.write_task_queue
					     : runtime.write_connections);

    if (full) {
	if (!audit) {
	    b->everything = everything_changed;
	    everything_changed = false;
	    for (auto& d : dirty) {
		b->work_parts[d.first] = d.second.parts;
		b->work_slots[d.first] = d.second.slots;
		b->work_verbs[d.first] = d.second.verbs;
	    }
	    dirty.clear();
	    b->deleted.swap(deleted_rows);
	}
	b->write_runtime = true;
	Objid last = last_used_objid();
	for (Objid oid = 0; oid <= last; oid++)
	    if (valid(oid)) {
		bool unloaded = !values_loaded(objects[oid]);

		snapshot_object(*b, objects[oid], oid, CH_ALL, nullptr, nullptr);
		if (audit && unloaded && evictable(objects[oid]))
		    unload_propvals(objects[oid]);
	    }
    } else {
	for (auto& a : anon_numbers)
	    if (!anon_retired.count(a.first) && !anon_still_valid(a.first))
		b->gone.push_back(a.first);

	/* For row-oriented stores (SQLite), renaming a propdef changes the
	 * stored key of every descendant's propvals.  For packed stores
	 * (MDBX), propvals are keyed by (definer, propdef_idx) so renames do
	 * not even affect descendants, though keeping this check uniform for
	 * non-packed stores preserves SQLite semantics.
	 */
	if (!store || !store->packs_propvals()) {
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
		    if (a.first != o && anon_still_valid(a.first)
			&& object_isa(anon, obj))
			dirty[a.first].parts |= CH_PROPVALS;
		}
	    }
	}

	std::unordered_map<Object *, Dirty> work;
	work.swap(dirty);
	for (Object *o : b->gone)
	    work.erase(o);
	b->deleted.swap(deleted_rows);
	for (Object *o : b->gone)
	    b->deleted.insert(-anon_numbers[o]);

	b->write_runtime = !runtime_written
			   || b->runtime[0] != last_runtime[0]
			   || b->runtime[1] != last_runtime[1]
			   || b->runtime[2] != last_runtime[2];

	for (int64_t rowid : b->deleted)
	    b->deletes.push_back(DbBatch::Delete{rowid, CH_ALL});

	for (auto& w : work) {
	    Object *o = w.first;
	    Dirty& d = w.second;
	    int64_t rowid = rowid_of(o);

	    if (o->id == NOTHING
		&& (rowid == 0 || anon_retired.count(o) || !anon_still_valid(o)))
		continue;
	    snapshot_object(*b, o, rowid, d.parts, &d.slots, &d.verbs);
	    b->work_parts[o] = d.parts;
	    b->work_slots[o] = std::move(d.slots);
	    b->work_verbs[o] = std::move(d.verbs);
	}
    }

    for (size_t i = 0; i < anon_queue.size(); i++) {
	Object *o = anon_queue[i];

	if (!o)
	    continue;
	if (!full)
	    b->numbered.push_back(o);
	snapshot_object(*b, o, -anon_numbers[o], CH_ALL, nullptr, nullptr);
    }
    anon_queue.clear();
    anon_queued.clear();

    if (!audit && recompress_pending && store && store->supports_compression()) {
	b->recompress_largevals = true;
	b->target_compress = desired_compress;
	recompress_pending = false;
    }

    b->meta_fp = meta_fingerprint();
    if (full || b->meta_fp != last_meta || b->recompress_largevals) {
	b->write_meta = true;
	b->meta_int = {
	    {"db_version", current_db_version},
	    {"last_used_objid", last_used_objid()},
	    {"next_anon", next_anon},
	};
	b->meta_text = {
	    {"users", json_encode_value(all_users_list)},
	};
	b->meta_users = var_ref(all_users_list);
    }

    store_io = full_pass = audit_pass = false;

    b->nchanged = b->work_parts.size() + b->deleted.size();
    b->snapshot_seconds = now_seconds() - t0;

    if (!full && b->deletes.empty() && b->objs.empty() && b->verbs.empty()
	&& b->propdefs.empty() && b->propvals.empty()
	&& b->packed_propvals.empty() && !b->write_runtime && !b->write_meta
	&& b->gone.empty() && !b->recompress_largevals) {
	release_batch(b);
	return nullptr;
    }
    return b;
}

void
PagedDatabase::release_batch(DbBatch *b)
{
    for (auto& r : b->objs) {
	free_str(r.name);
	free_var(r.contents);
	free_var(r.parents);
	free_var(r.children);
	for (Str s : r.propdefs)
	    free_str(s);
	for (auto& vm : r.verbmeta)
	    free_str(vm.names);
    }
    for (auto& r : b->verbs) {
	free_str(r.names);
	if (r.prog)
	    free_program(r.prog);
    }
    for (auto& r : b->propdefs)
	free_str(r.name);
    for (auto& r : b->propvals) {
	free_str(r.name);
	free_var(r.value);
    }
    for (auto& p : b->packed_propvals)
	for (auto& s : p.slots)
	    if (!s.external_unchanged)
		free_var(s.value);
    if (b->meta_users.type != TYPE_NONE)
	free_var(b->meta_users);
    delete b;
}

bool
PagedDatabase::finish_batch(DbBatch *b)
{
    bool ok = b->ok;
    const char *tag = store ? store->log_tag() : "DB";

    if (ok) {
	if (cache_limit || cache_seconds || evict_mode != EVICT_BUDGET)
	    for (auto& w : b->work_parts) {
		charge_values(w.first);
		charge_programs(w.first);
	    }
	for (Object *o : b->gone)
	    if (o)
		anon_retired.insert(o);
	if (b->write_runtime) {
	    for (int i = 0; i < 3; i++)
		last_runtime[i] = b->runtime[i];
	    runtime_written = true;
	}
	if (b->write_meta)
	    last_meta = b->meta_fp;
    } else {
	errlog("%s: %s on %s failed (%s); will retry\n", tag, b->reason,
	       db_path, b->error.c_str());
	for (auto& w : b->work_parts) {
	    Dirty& d = dirty[w.first];
	    d.parts |= w.second;
	    auto s = b->work_slots.find(w.first);
	    if (s != b->work_slots.end())
		d.slots.insert(s->second.begin(), s->second.end());
	    auto v = b->work_verbs.find(w.first);
	    if (v != b->work_verbs.end())
		d.verbs.insert(v->second.begin(), v->second.end());
	}
	for (Object *o : b->numbered)
	    if (o)
		dirty[o].parts |= CH_ALL;
	deleted_rows.insert(b->deleted.begin(), b->deleted.end());
	if (b->everything)
	    everything_changed = true;
	if (b->recompress_largevals)
	    recompress_pending = true;
	last_meta.clear();
    }

    if (b->write_seconds >= 0.25 || b->snapshot_seconds >= 0.05
	|| b->bytes >= 4 * 1024 * 1024 || audit_mode == AUDIT_EVERY)
	oklog("%s: %s: %s%u changed objects, %lu bytes; snapshot %.3f s, "
	      "write %.3f s (%.3f s encoding); %lu loads, %lu evictions\n",
	      tag, b->reason, b->full ? "all objects, " : "",
	      (unsigned) b->nchanged, (unsigned long) b->bytes,
	      b->snapshot_seconds, b->write_seconds, b->encode_seconds,
	      cache_loads, cache_evictions);

    if (b->checkpoint)
	server_checkpoint_finished(ok);

    release_batch(b);
    return ok;
}


/*********** The writer thread ***********/

void
PagedDatabase::writer_main(void)
{
    std::unique_lock<std::mutex> lk(mu);

    for (;;) {
	cv.wait(lk, [this] { return pending != nullptr || stopping; });
	if (pending) {
	    DbBatch *b = pending;

	    pending = nullptr;
	    lk.unlock();
	    store->run_batch(*b);
	    lk.lock();
	    completed = b;
	    cv.notify_all();
	} else
	    break;
    }
}

bool
PagedDatabase::start_writer(void)
{
    std::string err;

    if (!store->open_writer(db_path, err)) {
	errlog("%s: %s\n", store->log_tag(), err.c_str());
	return false;
    }

    sigset_t all, old;
    sigfillset(&all);
    pthread_sigmask(SIG_SETMASK, &all, &old);
    writer = std::thread(&PagedDatabase::writer_main, this);
    pthread_sigmask(SIG_SETMASK, &old, nullptr);
    return true;
}

void
PagedDatabase::stop_writer(void)
{
    {
	std::lock_guard<std::mutex> lk(mu);
	stopping = true;
    }
    cv.notify_all();
    writer.join();
    store->close_writer();
}

void
PagedDatabase::submit(DbBatch *b)
{
    {
	std::lock_guard<std::mutex> lk(mu);
	pending = b;
    }
    in_flight = b;
    cv.notify_all();
}

DbBatch *
PagedDatabase::reap(bool wait)
{
    if (!in_flight)
	return nullptr;

    std::unique_lock<std::mutex> lk(mu);
    if (wait)
	cv.wait(lk, [this] { return completed != nullptr; });
    DbBatch *b = completed;
    if (b) {
	completed = nullptr;
	in_flight = nullptr;
    }
    return b;
}

bool
PagedDatabase::run_sync_init(DbBatch *b)
{
    store->run_batch_init(*b);
    return finish_batch(b);
}

bool
PagedDatabase::commit(const char *reason, bool wait, bool checkpoint)
{
    bool ok = true;

    if (DbBatch *done = reap(wait))
	ok = finish_batch(done);
    if (checkpoint)
	checkpoint_wanted = true;
    if (in_flight)
	return ok;

    DbBatch *b = build_batch(everything_changed, false);

    last_commit = now_seconds();
    if (!b) {
	if (!checkpoint_wanted)
	    return ok;
	b = new DbBatch;
    }
    b->reason = reason;
    if (checkpoint_wanted) {
	b->checkpoint = true;
	checkpoint_wanted = false;
    }
    submit(b);

    if (wait || audit_mode == AUDIT_EVERY) {
	ok = finish_batch(reap(true));
	if (audit_mode == AUDIT_EVERY && !audit()) {
	    errlog("%s: AUDIT FAILED after %s\n", store->log_tag(), reason);
	    audit_failed = true;
	}
    }

    return ok;
}

bool
PagedDatabase::audit(void)
{
    DbBatch *b = build_batch(true, true);
    bool ok = store->audit_compare(*this, db_path, *b);

    release_batch(b);
    return ok && !audit_failed;
}


/*********** Creating the database ***********/

bool
PagedDatabase::create_new_db(void)
{
    std::string tmp = std::string(db_path) + ".#new#";
    std::string err;

    oklog("CONVERTING on %s ...\n", db_path);
    store->remove_files(tmp);
    bool ok = store->open_reader(tmp.c_str(), true, false, err)
	      && store->create_schema(err);
    if (ok) {
	DbBatch *b = build_batch(true, false);

	b->reason = "CONVERTING";
	b->checkpoint = false;
	ok = run_sync_init(b);
    } else
	errlog("%s: %s\n", store->log_tag(), err.c_str());
    store->close_reader();
    if (!ok) {
	store->remove_files(tmp);
	return false;
    }

    /* Clean any stale sidecars of the old db_path before renaming into place. */
    for (const char *const *s = store->sidecar_suffixes(); *s; s++)
	remove((std::string(db_path) + *s).c_str());
    if (rename(tmp.c_str(), db_path) != 0) {
	log_perror("Renaming new database");
	return false;
    }
    for (const char *const *s = store->sidecar_suffixes(); *s; s++)
	remove((tmp + *s).c_str());
    oklog("CONVERTING on %s finished (%d objects)\n", db_path,
	  last_used_objid() + 1);
    return true;
}


/*********** Anonymous objects ***********/

bool
PagedDatabase::anon_still_valid(Object *o)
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

Objid
PagedDatabase::anon_ref_id(Var v)
{
    if (!store_io)
	return FlatFileDatabase::anon_ref_id(v);
    Object *o = v.v.anon;
    auto it = anon_numbers.find(o);
    int64_t n;

    if (it != anon_numbers.end()) {
	n = it->second;
	if (!full_pass || anon_retired.count(o) || !anon_still_valid(o))
	    return (Objid) n;
    } else {
	if (!anon_still_valid(o))
	    return NOTHING;
	if (audit_pass) {
	    errlog("%s: AUDIT: a stored value refers to an anonymous "
		   "object that was never stored\n",
		   store ? store->log_tag() : "DB");
	    audit_failed = true;
	    return NOTHING;
	}
	n = next_anon++;
	anon_numbers[o] = n;
	anon_by_number[n] = o;
    }
    if (anon_queued.insert(o).second)
	anon_queue.push_back(o);

    return (Objid) n;
}

Var
PagedDatabase::anon_from_ref_id(Objid id)
{
    if (!store_io)
	return FlatFileDatabase::anon_from_ref_id(id);
    if (id == NOTHING)
	return FlatFileDatabase::anon_from_ref_id(NOTHING);

    if (loading) {
	auto it = anon_slot.find(id);

	return FlatFileDatabase::anon_from_ref_id(it == anon_slot.end()
						  ? NOTHING : it->second);
    }

    auto it = anon_by_number.find(id);

    if (it == anon_by_number.end())
	return FlatFileDatabase::anon_from_ref_id(NOTHING);

    Var r;

    r.type = TYPE_ANON;
    r.v.anon = static_cast<AnonObject *>(it->second);
    return var_ref(r);
}

Var
PagedDatabase::read_anonymous(DbReader& reader)
{
    if (!store_io)
	return FlatFileDatabase::read_anonymous(reader);
    return anon_from_ref_id(reader.read_num());
}

void
PagedDatabase::write_anonymous(DbWriter& writer, Var v)
{
    if (!store_io)
	FlatFileDatabase::write_anonymous(writer, v);
    else
	writer.write_num(anon_ref_id(v));
}

void
PagedDatabase::free_anonymous_object(AnonObject *obj)
{
    auto it = anon_numbers.find(obj);

    if (it != anon_numbers.end()) {
	if (tracking && !anon_retired.count(obj))
	    deleted_rows.insert(-it->second);
	anon_by_number.erase(it->second);
	anon_numbers.erase(it);
    }
    anon_retired.erase(obj);
    dirty.erase(obj);
    forget_in_flight(obj);
    if (anon_queued.erase(obj)) {
	for (size_t i = 0; i < anon_queue.size(); i++)
	    if (anon_queue[i] == obj)
		anon_queue[i] = nullptr;
    }
    FlatFileDatabase::free_anonymous_object(obj);
}


/*********** Pinning, lazy loading & eviction ***********/

void
PagedDatabase::collect_anons(Var v, std::vector<Var>& out, bool *unstorable)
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
	    struct ctx { PagedDatabase *db; std::vector<Var> *out; bool *bad; }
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
PagedDatabase::release_pins(Object *o)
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

void
PagedDatabase::load_values(Object *o, bool skip_large)
{
    static bool failing = false;
    bool was_io = store_io;
    bool ok;

    store_io = true;
    ok = store->fault_propvals(*this, o, rowid_of(o), skip_large);
    store_io = was_io;

    o->unloaded = false;
    o->unloaded_values = 0;
    if (!ok) {
	o->nval = 0;
	o->propval = 0;
	if (!failing) {
	    failing = true;
	    panic("DB: Cannot load the property values of an object");
	}
	return;
    }
    for (unsigned i = 0; i < o->nval; i++)
	if (o->propval[i].var.type == TYPE_UNLOADED)
	    o->unloaded_values++;

    release_pins(o);
    charge_values(o);
    cache_loads++;
}

void
PagedDatabase::fault_slots(Object *o)
{
    load_values(o, true);
}

void
PagedDatabase::fault_propvals(Object *o)
{
    if (o->unloaded)
	load_values(o, false);
    else
	for (unsigned i = 0; i < o->nval && o->unloaded_values; i++)
	    if (o->propval[i].var.type == TYPE_UNLOADED)
		fault_value(o, i);
}

void
PagedDatabase::fault_value(Object *o, int slot)
{
    static bool failing = false;
    int64_t rowid = rowid_of(o);
    Pval *p = &o->propval[slot];
    bool was_io = store_io;
    Var v;

    v.type = TYPE_NONE;
    store_io = true;
    bool ok = store->fault_single_value(*this, o, rowid, slot, &v);
    store_io = was_io;

    o->unloaded_values--;
    if (!ok || v.type == TYPE_NONE) {
	p->var = clear;
	if (!failing) {
	    failing = true;
	    panic("DB: Cannot load a property value of an object");
	}
	return;
    }

    size_t n = value_bytes(v) - sizeof(Var);

    p->var = v;
    p->cache |= PV_LARGE | PV_REFERENCED | PV_EXTERNAL;
    o->has_large = true;
    o->value_bytes += n;
    cache_bytes += n;
    cache_loads++;
}

void
PagedDatabase::charge_values(Object *o)
{
    size_t n = 0;

    if (o->id == NOTHING)
	return;
    o->has_large = false;
    if (!o->unloaded) {
	/* Match object_bytes(): Pval already includes sizeof(Var) which
	 * value_bytes() also counts.
	 */
	n = o->nval * (sizeof(Pval) - sizeof(Var));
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
PagedDatabase::charge_programs(Object *o)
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
PagedDatabase::charge_everything(void)
{
    for (int i = 0; i < num_objects; i++)
	if (objects[i]) {
	    charge_values(objects[i]);
	    charge_programs(objects[i]);
	}
}

bool
PagedDatabase::unload_propvals(Object *o)
{
    std::vector<Var> pins;
    bool unstorable = false;

    if (o->unloaded || o->id == NOTHING)
	return false;

    for (unsigned i = 0; i < o->nval; i++)
	if (o->propval[i].var.is_collection())
	    collect_anons(o->propval[i].var, pins, &unstorable);
    if (unstorable) {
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

bool
PagedDatabase::evict_value(Object *o, unsigned slot)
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

void
PagedDatabase::evict_large(Object *o, bool all)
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

bool
PagedDatabase::evictable(Object *o)
{
    return o->id > NOTHING && !dirty.count(o)
	   && !(in_flight && in_flight->work_parts.count(o));
}

void
PagedDatabase::evict_object(Object *o)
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

void
PagedDatabase::evict(void)
{
    bool over = cache_limit && cache_bytes > cache_limit;
    bool idle = cache_seconds
		&& time(0) - last_idle_sweep >= (time_t) idle_interval;

    if (!tracking || !store || !store->is_reader_open()
	|| (evict_mode == EVICT_BUDGET && !over && !idle))
	return;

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

void
PagedDatabase::evict_idle(void)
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
		    p->cache = (p->cache & PV_EXTERNAL) | PV_LARGE;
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

bool
PagedDatabase::load_program(Object *o, int index, int64_t rowid)
{
    Program *program = nullptr;

    if (!store->load_verb_program(*this, o, rowid, index, &program) || !program)
	return false;

    o->verbdefs[index].program = program;
    if (o->id > NOTHING) {
	size_t n = program_bytes(program);

	o->program_bytes += n;
	cache_bytes += n;
	cache_loads++;
    }
    return true;
}

void
PagedDatabase::fault_program(Object *o, int index)
{
    load_program(o, index, rowid_of(o));
}

std::string
PagedDatabase::stored_source(Object *o, int index, bool *written)
{
    std::string source;

    *written = false;
    store->read_verb_source(rowid_of(o), index, &source, written);
    return source;
}


/*********** External interface ***********/

const char *
PagedDatabase::usage_string(void)
{
    return "input-db-file output-db-file";
}

int
PagedDatabase::set_dump_format(const char *format)
{
    if (!strcmp(format, "sqlite") || !strcmp(format, "mdbx")) {
	output_format = format;
	flat_mode = false;
	return 1;
    }
    if (!FlatFileDatabase::set_dump_format(format))
	return 0;
    flat_mode = true;
    return 1;
}

int
PagedDatabase::initialize(int *pargc, char ***pargv)
{
    if (*pargc < 2)
	return 0;

    input_format = detect_db_format((*pargv)[0]);
    if (input_format == "flatfile") {
	if (!FlatFileDatabase::initialize(pargc, pargv))
	    return 0;
    } else {
	input_db_name = strdup((*pargv)[0]);
	dump_db_name = strdup((*pargv)[1]);
	*pargc -= 2;
	*pargv += 2;

	bool in_place = !flat_mode && input_format == output_format
			&& same_file(input_db_name, dump_db_name);
	int amode = in_place ? (R_OK | W_OK) : R_OK;
	if (access(input_db_name, amode) != 0) {
	    fprintf(stderr, "Cannot open input database file: %s\n",
		    input_db_name);
	    return 0;
	}
    }
    db_path = dump_db_name;

    if (const char *interval = getenv_db("MOO_DB_COMMIT_INTERVAL",
					 "MOO_SQLITE_COMMIT_INTERVAL")) {
	commit_interval = atof(interval);
	if (commit_interval < 0)
	    commit_interval = 0;
    }
    if (const char *cache = getenv_db("MOO_DB_CACHE_MB",
				      "MOO_SQLITE_CACHE_MB")) {
	if (atoi(cache) > 0)
	    default_cache_mb = atoi(cache);
    }
    if (const char *idle = getenv_db("MOO_DB_CACHE_SECONDS",
				     "MOO_SQLITE_CACHE_SECONDS")) {
	if (atoi(idle) > 0)
	    default_cache_seconds = atoi(idle);
    }
    if (const char *large = getenv_db("MOO_DB_LARGE_VALUE",
				      "MOO_SQLITE_LARGE_VALUE")) {
	if (atol(large) >= 0) {
	    large_value = atol(large);
	    large_value_overridden = true;
	}
    }
    if (const char *evict = getenv_db("MOO_DB_EVICT", "MOO_SQLITE_EVICT")) {
	if (!strcmp(evict, "all"))
	    evict_mode = EVICT_ALL;
	else if (!strncmp(evict, "random", 6)) {
	    evict_mode = EVICT_RANDOM;
	    if (evict[6] == ':')
		evict_random = (unsigned) atol(evict + 7);
	}
    }
    if (const char *audit = getenv_db("MOO_DB_AUDIT", "MOO_SQLITE_AUDIT"))
	audit_mode = !strcmp(audit, "final") ? AUDIT_FINAL : AUDIT_EVERY;

    if (const char *comp = getenv("MOO_MDBX_COMPRESS")) {
	if (*comp)
	    default_compress = atoi(comp) != 0 ? 1 : 0;
    }

    struct stat st;
    if (!flat_mode && stat(db_path, &st) == 0 && !S_ISREG(st.st_mode)) {
	fprintf(stderr, "The %s database must be a regular file: %s\n",
		output_format.c_str(), db_path);
	return 0;
    }

    return 1;
}

int
PagedDatabase::load(void)
{
    bool rebuild = true;

    if (!flat_mode) {
	store.reset(create_db_store(output_format.c_str()));
	if (!store) {
	    errlog("DB_LOAD: This server was built without the %s backend.\n",
		   output_format.c_str());
	    return 0;
	}
	if (!large_value_overridden)
	    large_value = store->default_large_value();
	if (store->supports_compression()) {
	    desired_compress = default_compress >= 0
			       ? (default_compress != 0)
			       : store->default_compression();
	    store->set_compression_pref(desired_compress);
	}
    }

    if (input_format == "flatfile") {
	if (!FlatFileDatabase::load())
	    return 0;
    } else if (flat_mode || input_format != output_format) {
	/* Cross-format load: read the whole input database read-only via its
	 * own store, then rebuild into output_format (or stay in flat_mode).
	 */
	std::unique_ptr<DbStore> in_store(create_db_store(input_format.c_str()));
	std::string err;
	bool old_format = false;

	if (!in_store) {
	    errlog("DB_LOAD: Cannot read %s database (backend not built).\n",
		   input_format.c_str());
	    return 0;
	}
	str_intern_open(0);
	oklog("LOADING: %s\n", input_db_name);
	oklog("LOADING: (%s format)\n", in_store->log_tag());
	bool ok = in_store->open_reader(input_db_name, false, true, err);
	if (!ok)
	    errlog("%s: %s\n", in_store->log_tag(), err.c_str());
	ok = ok && in_store->check_schema(&old_format);
	lazy = false;
	ok = ok && in_store->load_db(*this, false);
	str_intern_close();
	in_store->close_reader();
	if (!ok) {
	    errlog("DB_LOAD: Cannot load database!\n");
	    return 0;
	}
	oklog("LOADING: %s done, will dump new database on %s\n",
	      input_db_name, dump_db_name);
    } else {
	/* Same format for input and output. */
	bool in_place = same_file(input_db_name, dump_db_name);
	std::string copy = std::string(dump_db_name) + ".#new#";
	std::string err;
	bool copied = false, old_format = false;
	bool ok;

	str_intern_open(0);
	oklog("LOADING: %s\n", input_db_name);
	oklog("LOADING: (%s format)\n", store->log_tag());
	ok = store->open_reader(input_db_name, false, !in_place, err);
	if (!ok)
	    errlog("%s: %s\n", store->log_tag(), err.c_str());
	ok = ok && store->check_schema(&old_format);
	lazy = !old_format;
	rebuild = !lazy;
	if (ok && lazy && !in_place) {
	    store->close_reader();
	    copied = true;
	    ok = store->copy_db(input_db_name, copy)
		 && store->open_reader(copy.c_str(), false, false, err);
	    if (!ok && !err.empty())
		errlog("%s: %s\n", store->log_tag(), err.c_str());
	}
	if (ok && lazy)
	    ok = store->upgrade_db_version();
	ok = ok && store->load_db(*this, lazy);
	str_intern_close();
	if (!lazy || copied)
	    store->close_reader();
	if (ok && copied) {
	    for (const char *const *s = store->sidecar_suffixes(); *s; s++)
		remove((std::string(db_path) + *s).c_str());
	    if (rename(copy.c_str(), db_path) != 0) {
		log_perror("Renaming new database");
		ok = false;
	    }
	    for (const char *const *s = store->sidecar_suffixes(); *s; s++)
		remove((copy + *s).c_str());
	}
	if (!ok) {
	    if (copied)
		store->remove_files(copy);
	    errlog("DB_LOAD: Cannot load database!\n");
	    return 0;
	}
	oklog("LOADING: %s done, will dump new database on %s\n",
	      input_db_name, dump_db_name);
    }

    if (flat_mode)
	return 1;
    if (rebuild && !create_new_db())
	return 0;

    std::string err;
    if (!store->is_reader_open()
	&& !store->open_reader(db_path, false, false, err)) {
	errlog("%s: %s\n", store->log_tag(), err.c_str());
	return 0;
    }
    if (store->supports_compression()) {
	bool stored = desired_compress;
	if (store->read_stored_compression(&stored)) {
	    compress_initialized = true;
	    if (stored != desired_compress)
		recompress_pending = true;
	} else {
	    compress_initialized = true;
	}
    }
    if (!start_writer())
	return 0;

    oklog("%s: committing changes to %s every %g s%s\n",
	  store->log_tag(), db_path, commit_interval,
	  audit_mode == AUDIT_EVERY ? " (auditing every commit)"
	  : audit_mode == AUDIT_FINAL ? " (auditing at shutdown)" : "");
    tracking = true;
    last_commit = now_seconds();
    return 1;
}

bool
PagedDatabase::checkpoints_async(void)
{
    return flat_mode ? FlatFileDatabase::checkpoints_async() : true;
}

int
PagedDatabase::flush(enum db_flush_type type)
{
    if (flat_mode)
	return FlatFileDatabase::flush(type);

    switch (type) {
    case FLUSH_IF_FULL:
    case FLUSH_ONE_SECOND:
	if (store)
	    store->end_read_tick();
	if (DbBatch *done = reap(false))
	    finish_batch(done);
	if (!in_flight
	    && (checkpoint_wanted || recompress_pending
		|| now_seconds() - last_commit >= commit_interval))
	    commit("COMMIT", false, false);
	evict();
	return 1;
    case FLUSH_ALL_NOW:
	if (store)
	    store->end_read_tick();
	commit("CHECKPOINTING", false, true);
	return 1;
    case FLUSH_PANIC:
	/* Ensure flat-file panic dump uses FlatFile dump IDs even if panic
	 * occurred while store_io was active.
	 */
	store_io = false;
	return dump_database(DUMP_PANIC);
    }

    return 0;
}

void
PagedDatabase::set_cache_limit(int megabytes, int idle_seconds)
{
    if (flat_mode || !store)
	return;
    const char *tag = store->log_tag();

    if (megabytes < 0)
	megabytes = default_cache_mb;
    if (idle_seconds < 0)
	idle_seconds = default_cache_seconds;
    if (megabytes && idle_seconds && !warned_both)
	oklog("%s: both a memory limit and an idle time are set; "
	      "using the memory limit\n", tag);
    warned_both = megabytes && idle_seconds;
    if (megabytes)
	idle_seconds = 0;
    if (idle_seconds != cache_seconds) {
	cache_seconds = idle_seconds;
	if (idle_seconds) {
	    idle_interval = idle_seconds / 8 > 0 ? idle_seconds / 8 : 1;
	    idle_sweeps = (idle_seconds + idle_interval - 1) / idle_interval;
	    if (idle_sweeps > PV_IDLE_MAX)
		idle_sweeps = PV_IDLE_MAX;
	    last_idle_sweep = time(0);
	    charge_everything();
	    oklog("%s: unloading property values and verb programs "
		  "not used for %d seconds\n", tag, idle_seconds);
	}
    }

    size_t limit = (size_t) megabytes * 1024 * 1024;

    if (limit == cache_limit)
	return;
    if (limit && !cache_limit)
	charge_everything();
    cache_limit = limit;
    if (limit)
	oklog("%s: keeping at most %d MB of property values and verb "
	      "programs loaded (%lu MB now)\n", tag, megabytes,
	      (unsigned long) (cache_bytes >> 20));
    else if (!cache_seconds)
	oklog("%s: no limit on loaded property values and verb programs\n",
	      tag);
}

void
PagedDatabase::set_compression(int enabled)
{
    if (flat_mode || !store || !store->supports_compression())
	return;

    bool want;
    if (enabled >= 0)
	want = enabled != 0;
    else if (default_compress >= 0)
	want = default_compress != 0;
    else
	want = store->default_compression();

    store->set_compression_pref(want);
    if (!compress_initialized) {
	desired_compress = want;
	compress_initialized = true;
	return;
    }

    bool stored = desired_compress;
    bool have_stored = store->read_stored_compression(&stored);

    if (want != desired_compress || (have_stored && stored != want)) {
	desired_compress = want;
	recompress_pending = true;
	oklog("%s: large-value LZ4 compression %s (converting stored values "
	      "in background)\n", store->log_tag(), want ? "enabled" : "disabled");
    }
}

bool
PagedDatabase::is_own_file(const char *path)
{
    if (FlatFileDatabase::is_own_file(path))
	return true;
    /* Also check backend-specific sidecar files (e.g. "-lck" for MDBX). */
    if (!store)
	return false;

    struct stat sa, sb;
    for (const char *name : { input_db_name, dump_db_name }) {
	if (!name)
	    continue;
	for (const char *const *suf = store->sidecar_suffixes(); *suf; suf++) {
	    std::string side = std::string(name) + *suf;
	    if (stat(path, &sa) == 0 && stat(side.c_str(), &sb) == 0
		&& sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino)
		return true;
	    if (!strcmp(path, side.c_str()))
		return true;
	}
    }
    return false;
}

int32
PagedDatabase::disk_size(void)
{
    if (flat_mode || !store)
	return FlatFileDatabase::disk_size();
    return store->disk_size(db_path);
}

void
PagedDatabase::shutdown(void)
{
    if (flat_mode) {
	FlatFileDatabase::shutdown();
	return;
    }

    const char *tag = store->log_tag();

    oklog("DUMPING on %s ...\n", db_path);
    if (store)
	store->end_read_tick();
    if (commit("DUMPING", true, false) && !in_flight)
	oklog("DUMPING on %s finished\n", db_path);
    stop_writer();
    if (audit_mode == AUDIT_FINAL && !audit()) {
	errlog("%s: AUDIT FAILED at shutdown\n", tag);
	audit_failed = true;
    }
    if (audit_mode != AUDIT_NONE)
	oklog("%s: audit %s\n", tag, audit_failed ? "FAILED" : "passed");
    if (cache_loads || cache_evictions)
	oklog("%s: %lu loads from and %lu evictions to the database\n",
	      tag, cache_loads, cache_evictions);
    tracking = false;
    store->close_reader();

    free(input_db_name);
    free(dump_db_name);
    input_db_name = dump_db_name = nullptr;
    db_path = nullptr;
}
