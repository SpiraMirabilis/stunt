/*****************************************************************************
 * The SQLite database backend: building and committing batches, the writer
 * thread, anonymous objects and the external interface.  See sqlite_db.h.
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
#include "server.h"
#include "sqlite_db.h"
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

SqliteDatabase::~SqliteDatabase()
{
    if (writer.joinable())
	stop_writer();
}


/*********** Change tracking ***********/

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
    release_pins(o);
    cache_bytes -= o->value_bytes + o->program_bytes;
    o->value_bytes = o->program_bytes = 0;
    if (!tracking)
	return;

    sqlite3_int64 rowid = rowid_of(o);

    if (o->id > NOTHING || rowid != 0)
	deleted_rows.insert(rowid);
    dirty.erase(o);
    forget_in_flight(o);
}

void
SqliteDatabase::note_all_changed(void)
{
    if (tracking)
	everything_changed = true;
}

/* Object O is going away: drop it from the bookkeeping of the batch in
 * flight, so that a failed batch doesn't bring it back.  (The writer never
 * looks at the bookkeeping, and the batch's rows don't point at O.)
 */
void
SqliteDatabase::forget_in_flight(Object *o)
{
    Batch *b = in_flight;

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


/*********** Building batches (main thread) ***********/

/* Numbers the anonymous objects V refers to (see anon_ref_id(), which
 * queues new ones for writing) and records the numbers for the writer.
 */
void
SqliteDatabase::number_anons(Batch& b, Var v)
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
	    std::pair<SqliteDatabase *, Batch *> d(this, &b);

	    mapforeach(v, [](Var key, Var value, void *data, int) -> int {
		    auto *d = (std::pair<SqliteDatabase *, Batch *> *) data;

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

/* Returns a reference to V for batch B, with an iterator replaced by its
 * current value (as the text format stores it).
 */
Var
SqliteDatabase::snapshot_value(Batch& b, Var v)
{
    if (v.type == TYPE_ITER) {
	var_pair pair;

	v = iterget(v, &pair) ? pair.a : clear;
    }
    if (v.is_collection())
	number_anons(b, v);
    return var_ref(v);
}

/* Adds the given parts of object O, stored as ROWID, to batch B: all of
 * them for CH_ALL; otherwise also the single property values SLOTS and
 * verbs VERBS (either may be null).
 */
void
SqliteDatabase::snapshot_object(Batch& b, Object *o, sqlite3_int64 rowid,
				unsigned parts, const std::set<int> *slots,
				const std::set<int> *verbs)
{
    bool all = (parts & CH_ALL) == CH_ALL;

    if (!b.full) {
	unsigned del = all ? CH_ALL : (parts & (CH_VERBS | CH_PROPDEFS
						 | CH_PROPVALS));
	if (del)
	    b.deletes.push_back(Batch::Delete{rowid, del});
    }

    if (parts & CH_OBJECT) {
	Batch::ObjRow r;

	r.id = rowid;
	r.name = str_ref(o->name);
	r.flags = o->flags;
	r.owner = o->owner;
	r.location = o->location.v.obj;
	r.contents = var_ref(o->contents);
	r.parents = var_ref(o->parents);
	r.children = var_ref(o->children);
	b.objs.push_back(r);
    }

    auto add_verb = [&](int i) {
	Verbdef *v = &o->verbdefs[i];
	unsigned short perms = (unsigned short) v->perms;
	Batch::VerbRow r;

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
	if (r.has_code)
	    r.code = verb_source(o, i, &r.written);
	b.verbs.push_back(std::move(r));
    };
    if (parts & CH_VERBS) {
	for (int i = 0; i < o->nverbdefs; i++)
	    add_verb(i);
    } else if (verbs)
	for (int i : *verbs)
	    if (i < o->nverbdefs)
		add_verb(i);

    if (parts & CH_PROPDEFS)
	for (int i = 0; i < o->propdefs.cur_length; i++)
	    b.propdefs.push_back(Batch::PropdefRow{rowid, i,
						   str_ref(o->propdefs.l[i].name)});

    if ((parts & CH_PROPVALS) || (slots && !slots->empty())) {
	std::vector<std::pair<Object *, int> > layout;

	if (parts & CH_PROPVALS)
	    need_propvals(o);
	else
	    need_slots(o);
	priv_property_layout(o, layout);
	if (layout.size() != o->nval) {
	    errlog("SQLITE: Object %lld has %u property values but %u "
		   "property slots; not writing them\n", (long long) rowid,
		   o->nval, (unsigned) layout.size());
	    return;
	}
	auto add_propval = [&](unsigned i) {
	    Object *definer = layout[i].first;
	    Pval *p = &o->propval[i];
	    Batch::PropvalRow r;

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

std::string
SqliteDatabase::meta_fingerprint(void)
{
    return std::to_string(last_used_objid()) + " "
	   + std::to_string(next_anon) + " " + json_encode_value(all_users_list);
}

/* Takes a snapshot of the recorded changes (or, if FULL, of everything)
 * as a new batch, moving the changes into the batch's bookkeeping.
 * Returns null if there is nothing to write.  With AUDIT, builds a full
 * batch for comparison without touching any bookkeeping.
 */
Batch *
SqliteDatabase::build_batch(bool full, bool audit)
{
    double t0 = now_seconds();
    Batch *b = new Batch;

    b->full = full;
    sqlite_io = true;
    full_pass = full;
    audit_pass = audit;
    anon_queue.clear();
    anon_queued.clear();

    /* The runtime state comes first: it may refer to anonymous objects
     * for the first time, which then have to be written too.
     */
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
		/* An audit leaves what is loaded as it was. */
		if (audit && unloaded && evictable(objects[oid]))
		    unload_propvals(objects[oid]);
	    }
    } else {
	/* Anonymous objects that have become invalid (by being recycled,
	 * or by changes to their ancestors) are no longer stored.  They keep
	 * their numbers (see anon_ref_id()), and a reference to a number
	 * without a row loads as an invalid object.
	 */
	for (auto& a : anon_numbers)
	    if (!anon_retired.count(a.first) && !anon_still_valid(a.first))
		b->gone.push_back(a.first);

	/* Changing an object's propdefs (renaming one, in particular)
	 * changes the keys of its descendants' property values.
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
		if (a.first != o && anon_still_valid(a.first)
		    && object_isa(anon, obj))
		    dirty[a.first].parts |= CH_PROPVALS;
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

	for (sqlite3_int64 rowid : b->deleted)
	    b->deletes.push_back(Batch::Delete{rowid, CH_ALL});

	for (auto& w : work) {
	    Object *o = w.first;
	    Dirty& d = w.second;
	    sqlite3_int64 rowid = rowid_of(o);

	    if (o->id == NOTHING
		&& (rowid == 0 || anon_retired.count(o) || !anon_still_valid(o)))
		continue;	/* an anonymous object not (yet, or no longer)
				 * stored */
	    snapshot_object(*b, o, rowid, d.parts, &d.slots, &d.verbs);
	    b->work_parts[o] = d.parts;
	    b->work_slots[o] = std::move(d.slots);
	    b->work_verbs[o] = std::move(d.verbs);
	}
    }

    /* Anonymous objects referred to for the first time (or, in a full
     * batch, at all); snapshotting them may queue more.
     */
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

    b->meta_fp = meta_fingerprint();
    if (full || b->meta_fp != last_meta) {
	b->write_meta = true;
	b->meta_int = {
	    {"schema_version", schema_version},
	    {"db_version", current_db_version},
	    {"last_used_objid", last_used_objid()},
	    {"next_anon", next_anon},
	};
	b->meta_text = {
	    {"codec", codec_name},
	    {"users", json_encode_value(all_users_list)},
	};
    }

    sqlite_io = full_pass = audit_pass = false;

    b->nchanged = b->work_parts.size() + b->deleted.size();
    b->snapshot_seconds = now_seconds() - t0;

    if (!full && b->deletes.empty() && b->objs.empty() && b->verbs.empty()
	&& b->propdefs.empty() && b->propvals.empty() && !b->write_runtime
	&& !b->write_meta && b->gone.empty()) {
	release_batch(b);
	return nullptr;
    }
    return b;
}

void
SqliteDatabase::release_batch(Batch *b)
{
    for (auto& r : b->objs) {
	free_str(r.name);
	free_var(r.contents);
	free_var(r.parents);
	free_var(r.children);
    }
    for (auto& r : b->verbs)
	free_str(r.names);
    for (auto& r : b->propdefs)
	free_str(r.name);
    for (auto& r : b->propvals) {
	free_str(r.name);
	free_var(r.value);
    }
    delete b;
}

/* Applies the outcome of batch B, which has been run, to the bookkeeping,
 * logs it and releases it.  Returns whether it succeeded.
 */
bool
SqliteDatabase::finish_batch(Batch *b)
{
    bool ok = b->ok;

    if (ok) {
	/* What changed may have changed in size. */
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
	/* Keep everything for the next attempt.  Objects numbered in this
	 * batch keep their numbers, but still have to be written.
	 */
	errlog("SQLITE: %s on %s failed (%s); will retry\n", b->reason,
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
	last_meta.clear();
    }

    if (b->write_seconds >= 0.25 || b->snapshot_seconds >= 0.05
	|| b->bytes >= 4 * 1024 * 1024 || audit_mode == AUDIT_EVERY)
	oklog("SQLITE: %s: %s%u changed objects, %lu bytes; snapshot %.3f s, "
	      "write %.3f s (%.3f s encoding lists and maps); %lu loads, "
	      "%lu evictions\n",
	      b->reason, b->full ? "all objects, " : "", (unsigned) b->nchanged,
	      (unsigned long) b->bytes, b->snapshot_seconds, b->write_seconds,
	      b->encode_seconds, cache_loads, cache_evictions);

    if (b->checkpoint)
	server_checkpoint_finished(ok);

    release_batch(b);
    return ok;
}


/*********** The writer thread ***********/

void
SqliteDatabase::writer_main(void)
{
    std::unique_lock<std::mutex> lk(mu);

    for (;;) {
	cv.wait(lk, [this] { return pending != nullptr || stopping; });
	if (pending) {
	    Batch *b = pending;

	    pending = nullptr;
	    lk.unlock();
	    run_batch(wconn, *b);
	    lk.lock();
	    completed = b;
	    cv.notify_all();
	} else
	    break;
    }
}

bool
SqliteDatabase::start_writer(void)
{
    if (!wconn.open(db_path, false)) {
	errlog("SQLITE: %s\n", wconn.error.c_str());
	return false;
    }

    /* The writer must not receive the server's signals; it inherits the
     * signal mask in effect when it is created.
     */
    sigset_t all, old;
    sigfillset(&all);
    pthread_sigmask(SIG_SETMASK, &all, &old);
    writer = std::thread(&SqliteDatabase::writer_main, this);
    pthread_sigmask(SIG_SETMASK, &old, nullptr);
    return true;
}

void
SqliteDatabase::stop_writer(void)
{
    {
	std::lock_guard<std::mutex> lk(mu);
	stopping = true;
    }
    cv.notify_all();
    writer.join();
    wconn.close();
}

void
SqliteDatabase::submit(Batch *b)
{
    {
	std::lock_guard<std::mutex> lk(mu);
	pending = b;
    }
    in_flight = b;
    cv.notify_all();
}

/* Returns the batch in flight if it has completed (waiting for it, if
 * WAIT), or null.
 */
Batch *
SqliteDatabase::reap(bool wait)
{
    if (!in_flight)
	return nullptr;

    std::unique_lock<std::mutex> lk(mu);
    if (wait)
	cv.wait(lk, [this] { return completed != nullptr; });
    Batch *b = completed;
    if (b) {
	completed = nullptr;
	in_flight = nullptr;
    }
    return b;
}

/* Runs batch B on connection C on this thread, and finishes it. */
bool
SqliteDatabase::run_sync(Batch *b, SqlConn& c)
{
    run_batch(c, *b);
    return finish_batch(b);
}

/* Starts committing the recorded changes, as REASON, unless a batch is in
 * flight already.  With WAIT, first waits for any batch in flight, and
 * then for the new one.  With CHECKPOINT, the commit (perhaps the next
 * one) is reported to the server as a checkpoint when it completes.
 * Returns false if a batch that was waited for failed.
 */
bool
SqliteDatabase::commit(const char *reason, bool wait, bool checkpoint)
{
    bool ok = true;

    if (Batch *done = reap(wait))
	ok = finish_batch(done);
    if (checkpoint)
	checkpoint_wanted = true;
    if (in_flight)
	return ok;		/* the next flush() will try again */

    Batch *b = build_batch(everything_changed, false);

    last_commit = now_seconds();
    if (!b) {
	if (!checkpoint_wanted)
	    return ok;
	b = new Batch;		/* just checkpoint the WAL */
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
	    errlog("SQLITE: AUDIT FAILED after %s\n", reason);
	    audit_failed = true;
	}
    }

    return ok;
}

/* Checks that the database matches a full rewrite of the in-memory
 * database, written to a scratch in-memory database.  Rows of anonymous
 * objects that are no longer referenced may remain in the live database
 * (until the objects are freed), so only those are allowed to differ.
 * There must be no batch in flight.
 */
bool
SqliteDatabase::audit(void)
{
    SqlConn mem;
    bool ok;

    if (!mem.open(":memory:", true) || !create_schema(mem)) {
	errlog("SQLITE: AUDIT: cannot create a scratch database: %s\n",
	       mem.error.c_str());
	return false;
    }

    Batch *b = build_batch(true, true);
    ok = run_batch(mem, *b);
    if (!ok)
	errlog("SQLITE: AUDIT: writing the scratch database: %s\n",
	       b->error.c_str());
    release_batch(b);

    if (ok) {
	std::string attach = std::string("ATTACH DATABASE '") + db_path
			     + "' AS live";
	ok = mem.exec(attach.c_str());
	if (!ok)
	    errlog("SQLITE: AUDIT: %s\n", mem.error.c_str());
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

	if (sqlite3_prepare_v2(mem.h, checks[i], -1, &st, nullptr) != SQLITE_OK) {
	    errlog("SQLITE: AUDIT: %s\n", sqlite3_errmsg(mem.h));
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

    return ok && !audit_failed;
}


/*********** Creating the database ***********/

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
    SqlConn c;

    oklog("CONVERTING on %s ...\n", db_path);
    remove_db_files(tmp);
    bool ok = c.open(tmp.c_str(), true) && create_schema(c);
    if (ok) {
	Batch *b = build_batch(true, false);

	b->reason = "CONVERTING";
	ok = run_sync(b, c);
    } else
	errlog("SQLITE: %s\n", c.error.c_str());
    c.close();
    if (!ok) {
	remove_db_files(tmp);
	return false;
    }

    remove((std::string(db_path) + "-wal").c_str());
    remove((std::string(db_path) + "-shm").c_str());
    if (rename(tmp.c_str(), db_path) != 0) {
	log_perror("Renaming new SQLite database");
	return false;
    }
    oklog("CONVERTING on %s finished (%d objects)\n", db_path,
	  last_used_objid() + 1);
    has_written_col = -1;	/* the new database has the column */
    return true;
}

/* Copies the SQLite database FROM to the new file TO. */
bool
SqliteDatabase::copy_db(const char *from, const std::string& to)
{
    SqlConn c;
    std::string sql = "VACUUM INTO '";

    for (char ch : to) {
	sql += ch;
	if (ch == '\'')
	    sql += ch;
    }
    sql += "'";

    remove_db_files(to);
    if (!c.open(from, false) || !c.exec(sql.c_str())) {
	errlog("SQLITE: Copying %s: %s\n", from, c.error.c_str());
	c.close();
	remove_db_files(to);
	return false;
    }
    return true;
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
    auto it = anon_numbers.find(o);
    sqlite3_int64 n;

    /* Once an object has a number, references to it keep it even after
     * it becomes invalid (and its row is deleted), so that stored values
     * never have to be rewritten.
     */
    if (it != anon_numbers.end()) {
	n = it->second;
	if (!full_pass || anon_retired.count(o) || !anon_still_valid(o))
	    return (Objid) n;	/* already stored, or never again */
    } else {
	if (!anon_still_valid(o))
	    return NOTHING;
	if (audit_pass) {
	    errlog("SQLITE: AUDIT: a stored value refers to an anonymous "
		   "object that was never stored\n");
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
SqliteDatabase::anon_from_ref_id(Objid id)
{
    if (!sqlite_io)
	return FlatFileDatabase::anon_from_ref_id(id);
    if (id == NOTHING)
	return FlatFileDatabase::anon_from_ref_id(NOTHING);

    if (loading) {
	auto it = anon_slot.find(id);

	/* No row means it was invalid when last written. */
	return FlatFileDatabase::anon_from_ref_id(it == anon_slot.end()
						  ? NOTHING : it->second);
    }

    /* Values loaded later refer to objects that their object's pins have
     * kept alive, or to ones that were gone when the database was loaded.
     */
    auto it = anon_by_number.find(id);

    if (it == anon_by_number.end())
	return FlatFileDatabase::anon_from_ref_id(NOTHING);

    Var r;

    r.type = TYPE_ANON;
    r.v.anon = static_cast<AnonObject *>(it->second);
    return var_ref(r);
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
	input_db_name = strdup((*pargv)[0]);
	dump_db_name = strdup((*pargv)[1]);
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
    const char *cache = getenv("MOO_SQLITE_CACHE_MB");
    if (cache && atoi(cache) > 0)
	default_cache_mb = atoi(cache);
    const char *idle = getenv("MOO_SQLITE_CACHE_SECONDS");
    if (idle && atoi(idle) > 0)
	default_cache_seconds = atoi(idle);
    const char *large = getenv("MOO_SQLITE_LARGE_VALUE");
    if (large && atol(large) >= 0)
	large_value = atol(large);
    const char *evict = getenv("MOO_SQLITE_EVICT");
    if (evict && !strcmp(evict, "all"))
	evict_mode = EVICT_ALL;
    else if (evict && !strncmp(evict, "random", 6)) {
	evict_mode = EVICT_RANDOM;
	if (evict[6] == ':')
	    evict_random = (unsigned) atol(evict + 7);
    }
    const char *audit = getenv("MOO_SQLITE_AUDIT");
    if (audit)
	audit_mode = !strcmp(audit, "final") ? AUDIT_FINAL : AUDIT_EVERY;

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
    bool rebuild = true;	/* write a new database from memory */

    if (!input_is_sqlite) {
	if (!FlatFileDatabase::load())
	    return 0;
    } else {
	bool in_place = !flat_mode && same_file(input_db_name, dump_db_name);
	std::string copy = std::string(dump_db_name) + ".#new#";
	bool copied = false, old_format = false;
	bool ok;

	str_intern_open(0);
	oklog("LOADING: %s\n", input_db_name);
	oklog("LOADING: (SQLite format)\n");
	ok = conn.open(input_db_name, false);
	if (!ok)
	    errlog("SQLITE: %s\n", conn.error.c_str());
	ok = ok && check_schema(&old_format);
	lazy = !flat_mode && !old_format;
	rebuild = !lazy;
	if (ok && lazy && !in_place) {
	    /* Work on a copy, which becomes the output file once it has
	     * been loaded.
	     */
	    conn.close();
	    copied = true;
	    ok = copy_db(input_db_name, copy) && conn.open(copy.c_str(), false);
	    if (!ok && !conn.error.empty())
		errlog("SQLITE: %s\n", conn.error.c_str());
	}
	/* (An old format is rewritten whole, and for text or JSONL
	 * output the input is only read.) */
	if (ok && lazy)
	    ok = upgrade_db_version();
	ok = ok && load_db();
	str_intern_close();
	if (!lazy || copied)
	    conn.close();
	if (ok && copied) {
	    remove((std::string(db_path) + "-wal").c_str());
	    remove((std::string(db_path) + "-shm").c_str());
	    if (rename(copy.c_str(), db_path) != 0) {
		log_perror("Renaming new SQLite database");
		ok = false;
	    }
	}
	if (!ok) {
	    if (copied)
		remove_db_files(copy);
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
    if (!conn.is_open() && !conn.open(db_path, false)) {
	errlog("SQLITE: %s\n", conn.error.c_str());
	return 0;
    }
    if (!start_writer())
	return 0;

    oklog("SQLITE: committing changes to %s every %g s%s\n", db_path,
	  commit_interval,
	  audit_mode == AUDIT_EVERY ? " (auditing every commit)"
	  : audit_mode == AUDIT_FINAL ? " (auditing at shutdown)" : "");
    tracking = true;
    last_commit = now_seconds();
    return 1;
}

bool
SqliteDatabase::checkpoints_async(void)
{
    return flat_mode ? FlatFileDatabase::checkpoints_async() : true;
}

int
SqliteDatabase::flush(enum db_flush_type type)
{
    if (flat_mode)
	return FlatFileDatabase::flush(type);

    switch (type) {
    case FLUSH_IF_FULL:
    case FLUSH_ONE_SECOND:
	if (Batch *done = reap(false))
	    finish_batch(done);
	if (!in_flight
	    && (checkpoint_wanted
		|| now_seconds() - last_commit >= commit_interval))
	    commit("COMMIT", false, false);
	evict();
	return 1;
    case FLUSH_ALL_NOW:
	/* Completion is reported through server_checkpoint_finished(). */
	commit("CHECKPOINTING", false, true);
	return 1;
    case FLUSH_PANIC:
	/* Don't put possibly inconsistent state into the database;
	 * write a text dump next to it instead.  A batch in flight
	 * simply never commits.
	 */
	return dump_database(DUMP_PANIC);
    }

    return 0;
}

void
SqliteDatabase::set_cache_limit(int megabytes, int idle_seconds)
{
    if (flat_mode)
	return;
    if (megabytes < 0)
	megabytes = default_cache_mb;
    if (idle_seconds < 0)
	idle_seconds = default_cache_seconds;
    /* It is one or the other. */
    if (megabytes && idle_seconds && !warned_both)
	oklog("SQLITE: both a memory limit and an idle time are set; "
	      "using the memory limit\n");
    warned_both = megabytes && idle_seconds;
    if (megabytes)
	idle_seconds = 0;
    if (idle_seconds != cache_seconds) {
	cache_seconds = idle_seconds;
	if (idle_seconds) {
	    /* Look about eight times per idle time. */
	    idle_interval = idle_seconds / 8 > 0 ? idle_seconds / 8 : 1;
	    idle_sweeps = (idle_seconds + idle_interval - 1) / idle_interval;
	    if (idle_sweeps > PV_IDLE_MAX)
		idle_sweeps = PV_IDLE_MAX;
	    last_idle_sweep = time(0);
	    charge_everything();	/* marks the large values */
	    oklog("SQLITE: unloading property values and verb programs "
		  "not used for %d seconds\n", idle_seconds);
	}
    }

    size_t limit = (size_t) megabytes * 1024 * 1024;

    if (limit == cache_limit)
	return;
    if (limit && !cache_limit)
	charge_everything();	/* changes weren't followed without one */
    cache_limit = limit;
    if (limit)
	oklog("SQLITE: keeping at most %d MB of property values and verb "
	      "programs loaded (%lu MB now)\n", megabytes,
	      (unsigned long) (cache_bytes >> 20));
    else if (!cache_seconds)
	oklog("SQLITE: no limit on loaded property values and verb programs\n");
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
    if (commit("DUMPING", true, false) && !in_flight)
	oklog("DUMPING on %s finished\n", db_path);
    stop_writer();
    if (audit_mode == AUDIT_FINAL && !audit()) {
	errlog("SQLITE: AUDIT FAILED at shutdown\n");
	audit_failed = true;
    }
    if (audit_mode != AUDIT_NONE)
	oklog("SQLITE: audit %s\n", audit_failed ? "FAILED" : "passed");
    if (cache_loads || cache_evictions)
	oklog("SQLITE: %lu loads from and %lu evictions to the database\n",
	      cache_loads, cache_evictions);
    tracking = false;
    conn.close();

    free(input_db_name);
    free(dump_db_name);
    input_db_name = dump_db_name = nullptr;
    db_path = nullptr;
}
