/******************************************************************************
  Copyright (c) 1992, 1995, 1996 Xerox Corporation.  All rights reserved.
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

#ifndef Database_h
#define Database_h 1

#include <stdbool.h>

#include <functional>
#include <optional>

#include "config.h"
#include "preps.h"
#include "program.h"
#include "structures.h"

class DbReader;
class DbWriter;

static inline bool
is_list_of_objs(Var v)
{
    int i;

    if (TYPE_LIST != v.type)
	return false;

    for (i = 1; i <= v.v.list[0].v.num; i++)
	if (TYPE_OBJ != v.v.list[i].type)
	    return false;

    return true;
}

static inline bool
is_obj_or_list_of_objs(Var v)
{
    return v.is_obj() || is_list_of_objs(v);
}

enum db_flush_type {
    FLUSH_IF_FULL,		/* Do output only if there's `too much' changed
				 * data in memory now. */
    FLUSH_ONE_SECOND,		/* Do output for up to about one second. */
    FLUSH_ALL_NOW,		/* Do all pending output, forking the server
				 * if necessary. */
    FLUSH_PANIC			/* Do all pending output; the server is going
				 * down in emergency mode. */
};



typedef enum {
    /* Permanent flags */
    FLAG_USER,
    FLAG_PROGRAMMER,
    FLAG_WIZARD,
    FLAG_OBSOLETE_1,
    FLAG_READ,
    FLAG_WRITE,
    FLAG_OBSOLETE_2,
    FLAG_FERTILE,
    FLAG_ANONYMOUS,
    FLAG_INVALID,	/* `FLAG_INVALID' indicates the anonymous
			 * object is invalid due to parent/ancestor
			 * changes, recycling, etc.  The object may
			 * still be maintaining storage.
			 */
    FLAG_RECYCLED	/* `FLAG_RECYCLED' indicates the anonymous
			 * object has been recycled (the `recycle'
			 * verb has been called on the object, if
			 * defined) and the object is scheduled
			 * to have its internal storage freed.
			 */
    /* NOTE: New permanent flags must always be added here, rather
     *	     than replacing one of the obsolete ones, since old
     *	     databases might have old objects around that still have
     *	     that flag set.
     */
} db_object_flag;



/**** properties *****/

typedef enum {
    PF_READ = 01,
    PF_WRITE = 02,
    PF_CHOWN = 04
} db_prop_flag;

#define BUILTIN_PROPERTIES(DEFINE)		\
    DEFINE(NAME,name)				\
    DEFINE(OWNER,owner)				\
    DEFINE(PROGRAMMER,programmer)		\
    DEFINE(WIZARD,wizard)			\
    DEFINE(R,r)					\
    DEFINE(W,w)					\
    DEFINE(F,f)					\
    DEFINE(A,a)					\
    DEFINE(LOCATION,location)			\
    DEFINE(CONTENTS,contents)

enum bi_prop {
    BP_NONE = 0
#define _BP_DO(P,p) , BP_##P
    BUILTIN_PROPERTIES(_BP_DO)
#undef _BP_DO
};

/* A reference to a property, as found by Database::find_property().
 *
 * References are plain values and hold no pointers into the database or
 * reference counts.  They are volatile: a reference is only guaranteed to
 * remain usable until the next call that modifies the database (other than
 * through the property accessors that take a `PropRef').
 */
struct PropRef {
    enum bi_prop built_in;	/* BP_NONE unless a built-in property */
    Var target;			/* the object the property was looked up on
				 * (not reference-counted) */
    Var definer;		/* the object defining the property, or
				 * #-1 for built-in properties (not
				 * reference-counted) */
    int slot;			/* backend-specific position of the value;
				 * -1 for built-in properties */
};



typedef enum {
    VF_READ = 01,
    VF_WRITE = 02,
    VF_EXEC = 04,
    VF_DEBUG = 010
} db_verb_flag;

typedef enum {
    ASPEC_NONE, ASPEC_ANY, ASPEC_THIS
} db_arg_spec;

/* A reference to a verb, as found by one of the Database::find_*_verb()
 * methods.  Like PropRef, a VerbRef holds no pointers or reference counts
 * and is only guaranteed to remain usable until the next call that
 * modifies the database (other than through the verb accessors).
 */
struct VerbRef {
    Var definer;		/* the object on which the verb is defined
				 * (not reference-counted) */
    int index;			/* zero-based position of the verb among
				 * DEFINER's verbs */
};


/* Persistent state owned by other server modules, which a backend saves and
 * restores along with the objects: values pending finalization, the queue
 * of forked/suspended/interrupted tasks, and the list of connections that
 * were active with listeners.  The server supplies these functions (see
 * server.cc) before calling Database::load(); a backend calls them when
 * loading and dumping and need not know what they contain.  Each `read'
 * function returns true on success.
 */
struct RuntimeState {
    std::function<void(DbWriter&)> write_pending_finalization;
    std::function<int(DbReader&)> read_pending_finalization;
    std::function<void(DbWriter&)> write_task_queue;
    std::function<int(DbReader&)> read_task_queue;
    std::function<void(DbWriter&)> write_connections;
    std::function<int(DbReader&)> read_connections;
};

/*****************************************************************************
 * The Database interface.
 *
 * All access to persistent MOO objects goes through the single global
 * instance `db'.  Concrete backends (see flatfile_db.h) implement this
 * interface; the server never depends on how objects are stored.
 *
 * Ownership convention: every method that returns a string, Var or Program
 * returns a NEW reference, which the caller must eventually free
 * (free_str(), free_var(), free_program()).  Methods that store a string,
 * Var or Program take ownership of the reference passed to them.  The one
 * exception is for_each_propval(), which passes borrowed values to its
 * callback.  This lets a backend hand out data it does not keep in memory.
 *****************************************************************************/

class Database
{
public:
    virtual ~Database() {}

    /**** file system ****/
    virtual const char *usage_string(void) = 0;
				/* Returns a string describing the database
				 * command-line arguments.
				 */

    virtual int initialize(int *pargc, char ***pargv) = 0;
				/* (*pargc) and (*pargv) refer to the database
				 * command-line arguments and perhaps others.
				 * Returns true (and sets (*pargc) and (*pargv)
				 * to refer to any extra arguments) if the
				 * database args were valid.
				 */

    virtual int load(void) = 0;
				/* Does any necessary long-running preparations
				 * of the database, such as loading significant
				 * amounts of data into memory, returning true
				 * iff this operation is successful.
				 */

    virtual int flush(enum db_flush_type) = 0;
				/* Flush some amount of the changed portion of
				 * the database to disk, as indicated by the
				 * argument.  Returns true on success.
				 */

    virtual bool checkpoints_async(void) { return false; }
				/* True iff flush(FLUSH_ALL_NOW) only starts a
				 * checkpoint (in a forked child or another
				 * thread), whose outcome is reported later
				 * through server_checkpoint_finished() or
				 * the child's exit status.  Otherwise the
				 * checkpoint is complete when flush()
				 * returns.
				 */

    virtual int32 disk_size(void) = 0;
				/* Return the total size, in bytes, of the most
				 * recent full representation of the database
				 * as one or more disk files.  Returns -1 if,
				 * for some reason, no such on-disk
				 * representation is currently available.
				 */

    virtual void shutdown(void) = 0;
				/* Shut down the database module, flushing all
				 * pending database changes to disk and only
				 * returning after this is done.
				 */

    /**** objects ****/
    virtual int valid(Objid) = 0;

    virtual int is_valid(Var) = 0;

    virtual Objid create_object(void) = 0;
				/* Creates a new object with parent & location
				 * == #-1.  Returns new object's id number.
				 */

    virtual Objid last_used_objid(void) = 0;

    virtual void reset_last_used_objid(void) = 0;

    virtual void set_last_used_objid(Objid) = 0;
				/* The former returns the highest object number
				 * ever returned by create_object().  The
				 * second resets that high-water mark to the
				 * highest object number referring to a
				 * currently-valid object.  The third sets that
				 * high-water mark to the specified object
				 * number, or to the highest object number
				 * referring to a currently-valid object.
				 */

    virtual void destroy_object(Objid) = 0;
				/* Destroys object, freeing all associated
				 * storage.  The object must not have parents,
				 * children or contents, and the location
				 * must == #-1.
				 */

    virtual void destroy_anonymous_object(AnonObject *) = 0;
				/* Destroys the object's contents (name,
				 * verbs, properties, ...) and marks it
				 * invalid.  The AnonObject itself stays
				 * allocated until free_anonymous_object() is
				 * called.
				 */

    virtual void free_anonymous_object(AnonObject *) = 0;
				/* Releases the storage of an anonymous object
				 * whose reference count has dropped to zero.
				 *
				 * NOTE: the server keeps an anonymous object's
				 * reference count and garbage-collector color
				 * in the header of its allocation, so a
				 * backend must allocate every AnonObject with
				 * mymalloc(..., M_ANON) and release it with
				 * myfree(..., M_ANON).
				 */

    virtual AnonObject *make_anonymous(Objid, Objid) = 0;
				/* Makes the specified object anonymous by
				 * removing it from the collection of numbered
				 * objects.  Resets the high-water mark to the
				 * last high-water mark.  Returns the new
				 * anonymous object.
				 */

    virtual Objid renumber_object(Objid) = 0;
				/* Renumbers object to have the lowest free
				 * object number.  Returns its new number.
				 */

    virtual int object_bytes(Var) = 0;
				/* Returns the number of bytes of memory
				 * currently required in order to represent the
				 * given object and all of its verbs and
				 * properties.
				 */

    virtual Var ancestors(Var, bool) = 0;
				/* Returns a list of the ancestors of the
				 * given object.  ancestors() does not/
				 * can not free the returned list.  The caller
				 * should therefore free it once it has finished
				 * operating on it.
				 */

    virtual Var descendants(Var, bool) = 0;
				/* Returns a list of the descendants of the
				 * given object.  descendants() does not/
				 * can not free the returned list.  The caller
				 * should therefore free it once it has finished
				 * operating on it.
				 */

    virtual Var all_locations(Var, bool) = 0;
				/* Returns a list of all objects that
				 * contain the given object.
				 * all_locations() does not/can not free the
				 * returned list.  The caller should therefore
				 * free it once it has finished operating on it.
				 */

    virtual Var all_contents(Var, bool) = 0;
				/* Returns a list of all objects that are
				 * contained by the given object.
				 * all_contents() does not/can not free the
				 * returned list.  The caller should therefore
				 * free it once it has finished operating on it.
				 */

    /**** object attributes ****/
    virtual Objid object_owner2(Var) = 0;

    virtual Var object_parents2(Var) = 0;

    virtual Var object_children2(Var) = 0;
				/* Like object_parents()/object_children()
				 * (below), but for permanent or anonymous
				 * objects.
				 */

    virtual Objid object_owner(Objid) = 0;

    virtual void set_object_owner(Objid oid, Objid owner) = 0;

    virtual Str object_name(Objid) = 0;
				/* Returns a new reference to the name. */

    virtual void set_object_name(Objid oid, Str name) = 0;
				/* Takes ownership of NAME. */

    virtual Var object_parents(Objid) = 0;

    virtual Var object_children(Objid) = 0;
				/* Returns a new reference to the parents
				 * (#-1, an object or a list of objects) or
				 * children (a list) of the given object.
				 */

    virtual int change_parents(Var obj, Var parents, Var anon_kids) = 0;
				/* change_parents() returns true (and
				 * actually changes the parent of OBJ) iff
				 * neither OBJ nor any of its descendents
				 * defines any properties with the same names
				 * as properties defined on PARENTS or any of
				 * its ancestors.
				 */

    virtual Objid object_location(Objid) = 0;

    virtual Var object_contents(Objid) = 0;
				/* Returns a new reference to the list of
				 * objects whose location is the given object.
				 */

    virtual void change_location(Objid oid, Objid location) = 0;

    virtual int object_has_flag2(Var, db_object_flag) = 0;

    virtual void set_object_flag2(Var, db_object_flag) = 0;

    virtual void clear_object_flag2(Var, db_object_flag) = 0;

    virtual int object_has_flag(Objid, db_object_flag) = 0;

    virtual void set_object_flag(Objid, db_object_flag) = 0;

    virtual void clear_object_flag(Objid, db_object_flag) = 0;

    virtual int object_allows(Var obj, Objid progr,
    			    db_object_flag flag) = 0;
				/* Returns true iff either OBJ has FLAG or
				 * PROGR either is a wizard or owns OBJ; that
				 * is, iff PROGR's authority is sufficient to
				 * be allowed to do the indicated operation on
				 * OBJ.
				 */

    virtual int is_wizard(Objid oid) = 0;

    virtual int is_programmer(Objid oid) = 0;

    virtual int is_user(Objid oid) = 0;

    virtual Var all_users(void) = 0;
				/* Returns a new reference to the list of all
				 * objects with the FLAG_USER flag.
				 */

    virtual int object_isa(Var, Var) = 0;

    virtual int add_propdef(Var obj, Str pname,
    			  Var value, Objid owner,
    			  unsigned flags) = 0;
				/* Returns true (and actually adds the property
				 * to OBJ) iff (1) no property named PNAME
				 * already exists on OBJ or one of its
				 * ancestors or descendants, and (2) PNAME does
				 * not name any built-in property.  Takes
				 * ownership of VALUE.
				 * FLAGS should be the result of ORing together
				 * zero or more elements of `db_prop_flag'.
				 */

    virtual int rename_propdef(Var obj, StrView old,
    			     Str _new) = 0;
				/* Returns true (and actually renames the
				 * propdef on OBJ) iff (1) a propdef with the
				 * name OLD existed on OBJ, (2) no property
				 * named NEW already exists on OBJ or one of
				 * its ancestors or descendants, and (3) NEW
				 * does not name any built-in property.  If
				 * condition (1) holds and OLD == NEW, then
				 * this is a no-op that returns true.
				 */

    virtual int delete_propdef(Var, StrView ) = 0;
				/* Returns true iff a propdef with the given
				 * name existed on the object (i.e., was there
				 * to be deleted).
				 */

    virtual Var all_propdef_names(Var) = 0;
				/* Returns a new list of the names of the
				 * properties defined directly on the given
				 * object, in definition order.
				 */

    virtual void for_each_propval(Var,
				  const std::function<void(Var)>&) = 0;
				/* Calls the function once for each property
				 * value stored on the given object, including
				 * values of inherited properties and `clear'
				 * values, but not built-in properties.  The
				 * values are borrowed: the
				 * function must var_ref() any it keeps, and
				 * must not modify the database.  Used by the
				 * garbage collector.
				 */

    virtual std::optional<PropRef> find_property(Var obj, StrView name,
						 Var * value) = 0;
				/* Returns a reference to the named property of
				 * the given object.  If `value' is non-null,
				 * then the value of the named property (after
				 * skipping over any `clear' slots up the
				 * ancestor list) will be stored through it as
				 * a new reference, which the caller must free.
				 * Nothing is stored if there is no such
				 * property.  The result is empty iff there
				 * is no such property on the object.  The
				 * `built_in' field in the result is not
				 * BP_NONE iff the named property is one built
				 * into all objects, in which case it specifies
				 * which such property it is.
				 */

    virtual Var property_value(const PropRef&) = 0;

    virtual void set_property_value(const PropRef&, Var) = 0;
				/* property_value() returns a new reference;
				 * set_property_value() takes ownership of the
				 * value.  The server will panic if
				 * `set_property_value()' is called with an
				 * illegal value for a built-in property.
				 */

    virtual Objid property_owner(const PropRef&) = 0;

    virtual void set_property_owner(const PropRef&, Objid) = 0;
				/* These functions may not be called for
				 * built-in properties.
				 */

    virtual unsigned property_flags(const PropRef&) = 0;

    virtual void set_property_flags(const PropRef&, unsigned) = 0;
				/* The property flags are the result of ORing
				 * together zero or more elements of
				 * `db_prop_flag', defined above.  These
				 * functions may not be called for built-in
				 * properties.
				 */

    virtual int property_allows(const PropRef&, Objid,
    			      db_prop_flag) = 0;
				/* Returns true iff either the property has the
				 * flag or the object either is a wizard or
				 * owns the property; that is, iff the object's
				 * authority is sufficient to be allowed to do
				 * the indicated operation on the property.
				 * This function may not be called for built-in
				 * properties.
				 */

    virtual int is_property_defined_on(const PropRef&, Var) = 0;
				/* Returns true iff the property is defined on
				 * the specified object.  The object value must
				 * be either an object number or an anonymous
				 * object.
				 */


    /**** verbs ****/
    virtual int  add_verb(Var obj, Str vnames,
    			Objid owner, unsigned flags,
    			db_arg_spec dobj, db_prep_spec prep,
    			db_arg_spec iobj) = 0;
				/* This function does not change the reference
				 * count of the NAMES string it accepts.  Thus,
				 * the caller should str_ref() it if it is to
				 * be persistent.
				 */

    virtual Var all_verb_names(Var) = 0;
				/* Returns a new list of the names strings of
				 * the verbs defined directly on the given
				 * object, in definition order.
				 */

    virtual std::optional<VerbRef> find_command_verb(Objid oid,
						      StrView verb,
						      db_arg_spec dobj,
						      unsigned prep,
						      db_arg_spec iobj) = 0;
				/* Returns a reference to the first matching
				 * verb found defined on OID or one of its
				 * ancestors.  A matching verb has a name
				 * matching VERB, a dobj spec equal either to
				 * ASPEC_ANY or DOBJ, a prep spec equal either
				 * to PREP_ANY or PREP, and an iobj spec equal
				 * either to ASPEC_ANY or IOBJ.  The result is
				 * empty iff there is no such verb.
				 */

    virtual std::optional<VerbRef> find_callable_verb(Var recv,
						       StrView verb) = 0;
				/* Returns a reference to the first verb found
				 * defined on OID or one of its ancestors with
				 * a name matching VERB (and, for now, the
				 * VF_EXEC flag set).  The result is empty iff
				 * there is no such verb.
				 */

    virtual std::optional<VerbRef> find_defined_verb(Var obj,
						      StrView verb,
						      int allow_numbers) = 0;
				/* Returns a reference to the first verb found
				 * defined on OBJ with a name matching VERB
				 * (or, if ALLOW_NUMBERS is true and VERB has
				 * the form of a decimal natural number, the
				 * zero-based VERB'th verb defined on OBJ,
				 * whichever comes first).  The result is
				 * empty iff there is no such verb.
				 */

    virtual std::optional<VerbRef> find_indexed_verb(Var obj,
						      unsigned index) = 0;
				/* Returns a reference to the 1-based INDEX'th
				 * verb defined on OBJ.  The result is empty
				 * iff there is no such verb.
				 */


    virtual Str verb_names(const VerbRef&) = 0;

    virtual void set_verb_names(const VerbRef&, Str) = 0;
				/* verb_names() returns a new reference;
				 * set_verb_names() takes ownership of the
				 * string.
				 */

    virtual Objid verb_owner(const VerbRef&) = 0;

    virtual void set_verb_owner(const VerbRef&, Objid) = 0;

    virtual unsigned verb_flags(const VerbRef&) = 0;

    virtual void set_verb_flags(const VerbRef&, unsigned) = 0;

    virtual Program *verb_program(const VerbRef&) = 0;

    virtual void set_verb_program(const VerbRef&, Program *) = 0;
				/* verb_program() returns a new reference (to
				 * an empty program if the verb has none);
				 * set_verb_program() takes ownership of the
				 * program.
				 */

    virtual void verb_arg_specs(const VerbRef& h,
    			      db_arg_spec * dobj,
    			      db_prep_spec * prep,
    			      db_arg_spec * iobj) = 0;

    virtual void set_verb_arg_specs(const VerbRef& h,
    				  db_arg_spec dobj,
    				  db_prep_spec prep,
    				  db_arg_spec iobj) = 0;

    virtual int verb_allows(const VerbRef&, Objid, db_verb_flag) = 0;
				/* Returns true iff either the verb has the
				 * flag or the object either is a wizard or
				 * owns the verb; that is, iff the object's
				 * authority is sufficient to be allowed to do
				 * the indicated operation on the verb.
				 */

    virtual void delete_verb(const VerbRef&) = 0;
				/* Deletes the given verb entirely.  This
				 * reference (and any other reference to a verb
				 * on the same object) may not be used again
				 * after this call returns.
				 */

    /**** serialization of anonymous objects ****/

    virtual Var read_anonymous(DbReader&) = 0;
    virtual void write_anonymous(DbWriter&, Var) = 0;
				/* Called by DbReader / DbWriter when a value
				 * of type TYPE_ANON is read or written.
				 */

    /**** statistics ****/

    virtual Var verb_cache_stats(void);
    virtual void log_cache_stats(void) {}
				/* Backends without a verb cache may leave
				 * these as no-ops.
				 */

    /**** dump format ****/

    virtual int set_dump_format(const char *format) { return 0; }
				/* Selects the format in which the database is
				 * written (e.g. "text" or "jsonl").  Returns
				 * false if the backend does not support it.
				 * Backends without a dump file may ignore this.
				 */

    virtual bool is_own_file(const char *path) { return false; }
				/* True if PATH (which need not exist) is one
				 * of the files this database reads or writes,
				 * under whatever name.  Nothing else in the
				 * server may open or remove such a file.
				 */

    /**** memory ****/

    virtual void set_cache_limit(int megabytes, int idle_seconds) {}
				/* A negative value means "not given". */
				/* For a backend that can unload parts of the
				 * database that are safely on disk: how much
				 * of that it should keep in memory (0 for
				 * everything, negative for the backend's
				 * default).  Called whenever the server
				 * options are loaded, with the value of
				 * $server_options.db_cache_mb (falling back
				 * to sqlite_cache_mb).
				 */

    virtual void set_compression(int enabled) {}
				/* For a backend that supports optional value
				 * compression (e.g. libmdbx + LZ4): 0 to
				 * disable, >0 to enable, negative for the
				 * backend's default.  Called whenever the
				 * server options are loaded, with the value
				 * of $server_options.db_compress.
				 */

    /**** runtime state ****/

    void set_runtime_state(const RuntimeState& state) { runtime = state; }
				/* Must be called before load(). */

protected:
    RuntimeState runtime;
};

extern Database *db;
				/* The database in use by this server. */

extern Database *create_database(const char *backend);
				/* Returns a new, uninitialized database of the
				 * named BACKEND, or null if there is no such
				 * backend.
				 */

extern const char *detect_db_format(const char *input_db);
				/* Inspects INPUT_DB's header and returns
				 * "sqlite", "mdbx", or "flatfile".
				 */

extern const char *select_backend(const char *input_db,
				  const char *dump_format);
				/* Returns the name of the backend that should
				 * load INPUT_DB (which may be null) and write
				 * it in DUMP_FORMAT (null for the default).
				 */

#endif				/* !Database_h */
