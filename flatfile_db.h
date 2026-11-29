/******************************************************************************
  Copyright (c) 1995, 1996 Xerox Corporation.  All rights reserved.
  Portions of this code were written by Stephen White, aka ghond.
  Use and copying of this software and preparation of derivative works based
  upon this software are permitted.  Any distribution of this software or
  derivative works must comply with all applicable United States export
  control laws.  This software is made available AS IS, and Xerox Corporation
  makes no warranty about the software, its performance or its conformity to
  any specification.  Any person obtaining a copy of this software is requested
  to send their name and post office or electronic mail address to:
    Pavel Curtis
    Xerox PARC
    3333 Coyote Hill Rd.
    Palo Alto, CA 94304
    Pavel@Xerox.Com
 *****************************************************************************/

/*****************************************************************************
 * The flat-file database backend.
 *
 * The whole object graph lives in memory.  It is loaded from a textual DB
 * file at start-up and written back out (by a forked child, for
 * checkpoints) as a complete textual dump.
 *
 * This header is private to the flatfile_db_*.cc files.
 *****************************************************************************/

#ifndef FlatFileDatabase_h
#define FlatFileDatabase_h 1

#include <string>
#include <utility>
#include <vector>

#include "my-stdio.h"

#include "config.h"
#include "database.h"
#include "program.h"
#include "structures.h"

typedef struct Verbdef Verbdef;

struct Verbdef {
    Str name;
    Program *program;		/* null if the verb has no program; may be
				 * FlatFileDatabase::unloaded_program */
    Objid owner;
    short perms;		/* flags | dobj << DOBJSHIFT | iobj << IOBJSHIFT */
    short prep;
};

#define DOBJSHIFT  4
#define IOBJSHIFT  6
#define OBJMASK    0x3
#define PERMMASK   0xF

typedef struct Proplist Proplist;
typedef struct Propdef Propdef;

struct Propdef {
    Str name;
    int hash;
};

struct Proplist {
    int max_length;
    int cur_length;
    Propdef *l;
};

typedef struct Pval {
    Var var;
    Objid owner;
    short perms;
    unsigned char cache;	/* PV_*, for the backend */
} Pval;

enum {
    PV_LARGE = 1,		/* a value that is unloaded on its own */
    PV_REFERENCED = 2,		/* read since the backend last looked */
    PV_EXTERNAL = 4,		/* stored out-of-line in `largevals' */
    PV_IDLE_1 = 8,		/* the bits from here up count how often the */
    PV_IDLE_MAX = 31		/* backend has looked since then, to this */
};

/* In a property value slot: the value is not in memory; see need_value(). */
#define TYPE_UNLOADED ((var_type) 0x40)

typedef struct Object {
    Objid id;

    Objid owner;

    Str name;
    int flags; /* see database.h for `flags' values */

    Var location;
    Var contents;
    Var parents;
    Var children;

    Pval *propval;
    unsigned int nval;
    bool unloaded;		/* the property values are not in memory
				 * (and `nval' is 0); see need_propvals() */
    bool referenced;		/* used since the backend last looked */
    bool has_large;		/* some loaded value may be PV_LARGE */
    unsigned char idle;		/* how often the backend has looked since
				 * the object was last used */
    unsigned int unloaded_values;
				/* slots of type TYPE_UNLOADED */
    size_t value_bytes;		/* what the backend reckons the loaded */
    size_t program_bytes;	/* values and programs take */

    Verbdef *verbdefs;		/* array of `nverbdefs' verbs, in order */
    int nverbdefs;
    Proplist propdefs;

    /* The nonce marks changes to the propval layout caused by changes
     * to parentage, property addition/deletion, etc.  Every value is
     * globally unique.
     */
    unsigned int nonce;
} Object;

/* Anonymous objects are ordinary Objects whose `id' is NOTHING except
 * while a dump is being written or read.  The derived type exists only so
 * that the rest of the server can hold an opaque pointer (see
 * structures.h); it adds no members, so the two are freely convertible
 * within this backend.
 */
struct AnonObject : public Object {
};
static_assert(sizeof(AnonObject) == sizeof(Object),
	      "AnonObject must not add members to Object");

/*
 * `parents' can be #-1 (NOTHING), a valid object number, or a list of
 * valid object numbers.  `location' can be #-1 or a valid object
 * number.  `children' and `contents' must be a list of valid object
 * numbers.
 */

/* Format version 4 objects, used only while loading old databases. */
typedef struct Object4 {
    Objid id;
    Objid owner;
    Objid location;
    Objid contents;
    Objid next;
    Objid parent;
    Objid child;
    Objid sibling;
    Str name;
    int flags;
    Verbdef *verbdefs;
    int nverbdefs;
    Proplist propdefs;
    Pval *propval;
} Object4;

struct JNode;			/* see json_lines.h */
class JsonWriter;

class FlatFileDatabase : public Database
{
public:
    FlatFileDatabase() {}
    virtual ~FlatFileDatabase() {}

    const char *usage_string(void) override;
    int initialize(int *pargc, char ***pargv) override;
    int load(void) override;
    int flush(enum db_flush_type type) override;
#ifdef UNFORKED_CHECKPOINTS
    bool checkpoints_async(void) override { return false; }
#else
    bool checkpoints_async(void) override { return true; }
#endif
    int32 disk_size(void) override;
    bool is_own_file(const char *path) override;
    void shutdown(void) override;
    int valid(Objid oid) override;
    int is_valid(Var obj) override;
    Objid create_object(void) override;
    Objid last_used_objid(void) override;
    void reset_last_used_objid(void) override;
    void set_last_used_objid(Objid oid) override;
    void destroy_object(Objid oid) override;
    void destroy_anonymous_object(AnonObject *obj) override;
    void free_anonymous_object(AnonObject *obj) override;
    AnonObject *make_anonymous(Objid oid, Objid last) override;
    Objid renumber_object(Objid old) override;
    int object_bytes(Var obj) override;
    Objid object_owner2(Var obj) override;
    Var object_parents2(Var obj) override;
    Var object_children2(Var obj) override;
    Objid object_owner(Objid oid) override;
    void set_object_owner(Objid oid, Objid owner) override;
    Str object_name(Objid oid) override;
    void set_object_name(Objid oid, Str name) override;
    Var object_parents(Objid oid) override;
    Var object_children(Objid oid) override;
    int change_parents(Var obj, Var new_parents, Var anon_kids) override;
    Objid object_location(Objid oid) override;
    Var object_contents(Objid oid) override;
    void change_location(Objid oid, Objid new_location) override;
    int object_has_flag2(Var obj, db_object_flag f) override;
    void set_object_flag2(Var obj, db_object_flag f) override;
    void clear_object_flag2(Var obj, db_object_flag f) override;
    int object_has_flag(Objid oid, db_object_flag f) override;
    void set_object_flag(Objid oid, db_object_flag f) override;
    void clear_object_flag(Objid oid, db_object_flag f) override;
    int object_allows(Var obj, Objid progr, db_object_flag f) override;
    int is_wizard(Objid oid) override;
    int is_programmer(Objid oid) override;
    int is_user(Objid oid) override;
    Var all_users(void) override;
    int object_isa(Var object, Var parent) override;
    int add_propdef(Var obj, Str pname, Var value, Objid owner, unsigned flags) override;
    int rename_propdef(Var obj, StrView old, Str _new) override;
    int delete_propdef(Var obj, StrView pname) override;
    Var all_propdef_names(Var obj) override;
    void for_each_propval(Var obj, const std::function<void(Var)>& f) override;
    std::optional<PropRef> find_property(Var obj, StrView name, Var *value) override;
    Var property_value(const PropRef& h) override;
    void set_property_value(const PropRef& h, Var value) override;
    Objid property_owner(const PropRef& h) override;
    void set_property_owner(const PropRef& h, Objid oid) override;
    unsigned property_flags(const PropRef& h) override;
    void set_property_flags(const PropRef& h, unsigned flags) override;
    int property_allows(const PropRef& h, Objid progr, db_prop_flag flag) override;
    int is_property_defined_on(const PropRef& h, Var obj) override;
    int add_verb(Var obj, Str vnames, Objid owner, unsigned flags, db_arg_spec dobj, db_prep_spec prep, db_arg_spec iobj) override;
    Var all_verb_names(Var obj) override;
    int set_dump_format(const char *format) override;
    std::optional<VerbRef> find_command_verb(Objid oid, StrView verb, db_arg_spec dobj, unsigned prep, db_arg_spec iobj) override;
    std::optional<VerbRef> find_callable_verb(Var recv, StrView verb) override;
    std::optional<VerbRef> find_defined_verb(Var obj, StrView vname, int allow_numbers) override;
    std::optional<VerbRef> find_indexed_verb(Var obj, unsigned index) override;
    Str verb_names(const VerbRef& vr) override;
    void set_verb_names(const VerbRef& vr, Str names) override;
    Objid verb_owner(const VerbRef& vr) override;
    void set_verb_owner(const VerbRef& vr, Objid owner) override;
    unsigned verb_flags(const VerbRef& vr) override;
    void set_verb_flags(const VerbRef& vr, unsigned flags) override;
    Program *verb_program(const VerbRef& vr) override;
    void set_verb_program(const VerbRef& vr, Program * program) override;
    void verb_arg_specs(const VerbRef& vr, db_arg_spec * dobj, db_prep_spec * prep, db_arg_spec * iobj) override;
    void set_verb_arg_specs(const VerbRef& vr, db_arg_spec dobj, db_prep_spec prep, db_arg_spec iobj) override;
    int verb_allows(const VerbRef& vr, Objid progr, db_verb_flag flag) override;
    void delete_verb(const VerbRef& vr) override;

    Var read_anonymous(DbReader& reader) override;
    void write_anonymous(DbWriter& writer, Var v) override;
    Var verb_cache_stats(void) override;
    void log_cache_stats(void) override;
    Var ancestors(Var, bool) override;
    Var descendants(Var, bool) override;
    Var all_locations(Var, bool) override;
    Var all_contents(Var, bool) override;

    /* Everything below is shared with subclasses that persist the same
     * in-memory object graph differently (see sqlite_db.h).
     */
protected:
    /* Change notification.  The flat file writes everything at once and
     * ignores these; an incremental backend uses them to find out what to
     * write.  They are called after the change has been made (except
     * note_destroyed(), which is called while the object is still
     * intact), for permanent and anonymous objects alike.
     */
    enum {
	CH_OBJECT   = 01,	/* name, owner, flags, location, contents,
				 * parents or children */
	CH_PROPDEFS = 02,	/* the propdefs defined on the object */
	CH_PROPVALS = 04,	/* the layout (or all) of the property values */
	CH_VERBS    = 010,	/* the set or order of the verbs */
	CH_ALL      = 017
    };
    virtual void note_changed(Object *o, unsigned parts) {}
    virtual void note_changed_slot(Object *o, int slot) {}
				/* one property value (value, owner or perms) */
    virtual void note_changed_verb(Object *o, int index) {}
				/* one verb (names, owner, flags, arg specs
				 * or program) */
    virtual void note_destroyed(Object *o) {}
    virtual void note_all_changed(void) {}
				/* e.g. after renumbering an object */

    /* Lazy loading.  A backend that keeps the object graph on disk may
     * leave a verb's program unloaded, marking it with `unloaded_program',
     * until it is needed.  Everything that uses a program goes through
     * need_program(), and everything that only writes it out through
     * verb_source(), which doesn't have to compile it.  The flat file
     * loads everything, so these are never called on it.
     *
     * Likewise an object's property values may be left unloaded
     * (`Object::unloaded'); everything that uses `propval' or `nval' first
     * calls need_propvals().  Everything else about an object, including
     * its propdefs, is always in memory.  The stored values are found by
     * definer and name, so whatever changes the property layout of an
     * object, the name of one of its properties or the number of one of
     * its ancestors must load its values first: see need_subtree() and
     * need_everything().
     *
     * Finally a single large value of a loaded object may be left
     * unloaded: its slot then holds a value of type TYPE_UNLOADED, while
     * its owner and permissions are there.  need_propvals() loads those
     * too.  Those who use single values call need_slots() instead and
     * then need_value() for each value they look at.
     */
    virtual void fault_propvals(Object *o) {}
				/* Loads all property values of O, some of
				 * which are unloaded. */
    virtual void fault_slots(Object *o) {}
				/* Loads the property values of O, which are
				 * unloaded, except perhaps large ones. */
    virtual void fault_value(Object *o, int slot) {}
				/* Loads that value, which is unloaded. */
    static bool values_loaded(const Object *o) {
	return !o->unloaded && !o->unloaded_values;
    }
    void need_propvals(Object *o) {
	o->referenced = true;
	if (!values_loaded(o))
	    fault_propvals(o);
    }
    void need_slots(Object *o) {
	o->referenced = true;
	if (o->unloaded)
	    fault_slots(o);
    }
    void need_value(Object *o, int slot) {
	Pval *p = &o->propval[slot];

	p->cache |= PV_REFERENCED;
	if (p->var.type == TYPE_UNLOADED)
	    fault_value(o, slot);
    }
    virtual void unfault_propvals(Object *o) {}
				/* Unloads the values of O again if possible,
				 * for those who load everything in turn. */
    void need_subtree(Var obj);	/* OBJ and its descendants */
    void need_everything(void);

    static Program *const unloaded_program;
    virtual void fault_program(Object *o, int index) {}
				/* Loads the program of verb INDEX of O, which
				 * is unloaded. */
    virtual std::string stored_source(Object *o, int index, bool *written)
	{ *written = false; return std::string(); }
				/* The code of that verb, as stored: the text
				 * it was written as (*WRITTEN true), or the
				 * listing made from its program. */
    Program *need_program(Object *o, int index) {
	o->referenced = true;
	if (o->verbdefs[index].program == unloaded_program)
	    fault_program(o, index);
	return o->verbdefs[index].program;
    }
    void need_all_programs(Object *o) {
	for (int i = 0; i < o->nverbdefs; i++)
	    need_program(o, i);
    }
    std::string verb_source(Object *o, int index, bool *written) {
	Program *p = o->verbdefs[index].program;
	if (p == unloaded_program)
	    return stored_source(o, index, written);
	*written = p->has_source;
	if (p->has_source)
	    return std::string(p->source.data(), p->source.bytes());
	return program_source(p);
    }
				/* The code of a verb in the form in which it
				 * is stored, without compiling it. */
    static void priv_free_program(Verbdef *v) {
	if (v->program && v->program != unloaded_program)
	    free_program(v->program);
	v->program = 0;
    }

    /* How anonymous objects are referred to in JSON-encoded values. */
    virtual Objid anon_ref_id(Var v) { return priv_anon_dump_id(v); }
    virtual Var anon_from_ref_id(Objid id)
	{ return priv_anon_from_dump_id(id); }

private:
    FlatFileDatabase(const FlatFileDatabase&);
    FlatFileDatabase& operator=(const FlatFileDatabase&);

protected:

    /* A verb cache entry.  The cache is flushed whenever anything
     * changes that could affect lookup, so raw pointers are safe here.
     */
    struct vc_entry {
	unsigned int hash;
	Object *object;		/* first parent with verbs */
	Str verbname;
	Object *definer;	/* null and */
	int index;		/* -1 for a negative entry */
	vc_entry *next;
    };

    struct verbdef_definer_data {
	Object *o;
	int index;		/* -1 if not found */
    };

public:
    /* A property value read from the SQLite backend, waiting for the
     * whole hierarchy to be loaded so its slot can be computed.
     */
    struct PendingPropval {
	Object *object;
	Objid definer;
	std::string name;
	Var value;
	int owner;
	int perms;
    };

protected:

    enum Dump_Reason {
	DUMP_SHUTDOWN, DUMP_CHECKPOINT, DUMP_PANIC
    };

    /* objects (flatfile_db_objects.cc) */
    Object *priv_find_object(Objid oid);
    Var object_var(Object *o);
    Objid priv_anon_dump_id(Var v);
    Var priv_anon_from_dump_id(Objid oid);
    void extend(unsigned int new_objects);
    void ensure_new_object(void);
    void priv_assign_nonce(Object *o);
    void priv_after_load(void);
    Object *priv_new_object(void);
    Object *priv_new_anonymous_object(void);
    void priv_new_recycled_object(void);
    void priv_init_object(Object *o);
    int parents_ok(Object *o);
    int anon_valid(Object *o);
    Objid priv_object_owner(Object *o);
    void priv_set_object_owner(Object *o, Objid owner);
    Str priv_object_name(Object *o);
    void priv_set_object_name(Object *o, Str name);
    Var priv_object_parents(Object *o);
    Var priv_object_children(Object *o);
    int check_for_duplicates(Var list);
    int check_children_of_object(Var obj, Var anon_kids);
    Var priv_object_location(Object *o);
    Var priv_object_contents(Object *o);
    int priv_object_has_flag(Object *o, db_object_flag f);
    void priv_set_object_flag(Object *o, db_object_flag f);
    void priv_clear_object_flag(Object *o, db_object_flag f);
    void priv_set_all_users(Var v);
    int db1_count_ancestors(Object *o);
    void db2_add_ancestors(Object *o, Var *plist, int *px);
    int db1_count_descendants(Object *o);
    void db2_add_descendants(Object *o, Var *plist, int *px);
    int db1_count_all_locations(Object *o);
    void db2_add_all_locations(Object *o, Var *plist, int *px);
    int db1_count_all_contents(Object *o);
    void db2_add_all_contents(Object *o, Var *plist, int *px);
    Object *priv_dereference(Var v) {
	return (TYPE_OBJ == v.type) ? priv_find_object(v.v.obj) : v.v.anon;
    }
    static AnonObject *as_anon(Object *o) { return static_cast<AnonObject *>(o); }

    /* properties (flatfile_db_properties.cc) */
    Propdef priv_new_propdef(Str name);
    int properties_offset(Var target, Var _this);
    int property_defined_at(StrView pname, int phash, Object *o);
    int property_defined_at_or_below(StrView pname, int phash, Object *o);
    void insert_prop2(Var obj, int pos, Pval pval);
    void insert_prop(Objid oid, int pos, Pval pval);
    void insert_prop_recursively(Objid root, int prop_pos, Pval pv);
    void remove_prop2(Var obj, int pos);
    void remove_prop(Objid oid, int pos);
    void remove_prop_recursively(Objid root, int prop_pos);
    void get_bi_value(Object *o, enum bi_prop built_in, Var * value);
    Pval *pval_of(const PropRef& r, const char *who);
    int priv_check_properties_for_chparent(Var obj, Var parents, Var anon_kids);
    void priv_fix_properties_after_chparent(Var obj, Var old_ancestors, Var new_ancestors, Var anon_kids);

    /* verbs and verb cache (flatfile_db_verbs.cc) */
    int find_verbdef_by_name(Object * o, StrView vname, int check_x_bit);
    VerbRef make_verb_ref(Object *o, int index);
    Verbdef *verbdef_of(const VerbRef& r, const char *who);
    void panic_verb_ref(const char *who);
    void priv_free_verbdefs(Object *o);
    void priv_affected_callable_verb_lookup(void);
    void make_vc_table(int size);
    verbdef_definer_data find_callable_verbdef(Object *start, StrView verb);

    /* loading and dumping (flatfile_db_dump.cc) */
    void dbv4_ensure_new_object(void);
    Object4 *dbv4_new_object(void);
    void dbv4_new_recycled_object(void);
    Object4 *dbv4_find_object(Objid oid);
    int dbv4_valid(Objid oid);
    Objid dbv4_last_used_objid(void);
    int dbv4_count_properties(Objid oid);
    void read_verbdef(DbReader& r, Verbdef * v);
    void write_verbdef(DbWriter& w, Verbdef * v);
    Propdef read_propdef(DbReader& r);
    void write_propdef(DbWriter& w, Propdef * p);
    void read_propval(DbReader& r, Pval * p);
    void write_propval(DbWriter& w, Pval * p);
    int v4_read_object(DbReader& r);
    int ng_read_object(DbReader& r, int anonymous);
    void ng_write_object(DbWriter& w, Objid oid);
    int v4_validate_hierarchies(void);
    int ng_validate_hierarchies(void);
    int v4_upgrade_objects(void);
    int read_db_file(DbReader& r);
    int write_db_file(DbWriter& w, const char *reason);
    int dump_database(Dump_Reason reason);

    /* The object table.  Anonymous objects occupy slots past
     * `num_objects' while a dump is being written or read.
     */
    Object **objects = nullptr;
    int num_objects = 0;
    int max_objects = 0;

    /* Source of globally unique nonces; see Object::nonce. */
    unsigned int nonce = 0;

    Var all_users_list;

    /* Used in graph traversals. */
    unsigned char *bit_array = nullptr;
    size_t array_size = 0;

    /* Callable verb cache.  It must be flushed (by calling
     * priv_affected_callable_verb_lookup()) whenever anything is
     * modified that could influence callable verb lookup.
     */
    vc_entry **vc_table = nullptr;
    int vc_size = 0;
    int verb_generation = 0;
    int verbcache_hit = 0;
    int verbcache_neg_hit = 0;
    int verbcache_miss = 0;

    /* The moo-jsonl dump format (flatfile_db_jsonl.cc). */
    class JsonlOut;		/* a dump being written */
    class JsonlIn;		/* a dump being read */
    int write_jsonl_file(FILE *f, const char *reason);
    int read_jsonl_file(void);	/* reads `input_db_name' */

    /* The JSON encoding of values that the SQLite backend stores
     * (flatfile_db_json.cc). */
    void priv_property_layout(Object *o,
			      std::vector<std::pair<Object *, int> >& out);
    void json_gen_value(JsonWriter& g, Var v);
    Var json_value(const JNode& n);
    bool json_place_propvals(Object *o, std::vector<PendingPropval>& pending,
			     size_t begin, size_t end);

    /* Helpers shared with other backends (flatfile_db_json.cc). */
    std::string json_encode_value(Var v);
public:
    typedef std::function<Objid(Var)> AnonResolver;
    static std::string json_encode_value(Var v, const AnonResolver& anon);
				/* Thread-safe; see gen_value(). */
protected:
    bool json_decode_value(const std::string& text, Var *out);
				/* Returns false (after logging) if TEXT is
				 * not a valid encoded value. */
    static std::string program_source(Program *program);
				/* The (decompiled) source, one line per
				 * `\n'-terminated line. */
    Program *program_from_source(const std::string& source, bool written,
				 Objid oid, int index);
				/* Null (after logging) if unparsable; OID and
				 * INDEX are only used in messages. */
    static std::string capture_runtime_text(
	const std::function<void(DbWriter&)>& write);
    static int replay_runtime_text(
	const std::function<int(DbReader&)>& read, const std::string& text);
    static bool accept_stored_db_version(long long v);
    bool dump_json = false;	/* write moo-jsonl instead of the text format */

    /* DB files. */
    char *input_db_name = nullptr;
    char *dump_db_name = nullptr;
    FILE *input_db = nullptr;
    int dump_generation = 0;

    /* Format version 4 load state. */
    Object4 **v4_objects = nullptr;
    int v4_num_objects = 0;
    int v4_max_objects = 0;
};

#endif				/* !FlatFileDatabase_h */
