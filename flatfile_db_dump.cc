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
 * Routines for initializing, loading, dumping, and shutting down the database
 *****************************************************************************/

#include <unordered_set>
#include <limits.h>
#include <string>

#include "my-stat.h"
#include "my-unistd.h"
#include "my-stdio.h"
#include "my-stdlib.h"

#include "collection.h"
#include "config.h"
#include "dbio.h"
#include "flatfile_db.h"
#include "list.h"
#include "log.h"
#include "options.h"
#include "server.h"
#include "storage.h"
#include "streams.h"
#include "str_intern.h"
#include "timers.h"
#include "utils.h"
#include "version.h"

static const char *header_format_string
  = "** LambdaMOO Database, Format Version %u **\n";



/*********** Format version 4 support ***********/



void
FlatFileDatabase::dbv4_ensure_new_object(void)
{
    if (v4_max_objects == 0) {
	v4_max_objects = 100;
	v4_objects = (Object4 **)mymalloc(v4_max_objects * sizeof(Object4 *), M_OBJECT_TABLE);
    }
    if (v4_num_objects >= v4_max_objects) {
	int i;
	Object4 **_new;

	_new = (Object4 **)mymalloc(v4_max_objects * 2 * sizeof(Object4 *), M_OBJECT_TABLE);
	for (i = 0; i < v4_max_objects; i++)
	    _new[i] = v4_objects[i];
	myfree(v4_objects, M_OBJECT_TABLE);
	v4_objects = _new;
	v4_max_objects *= 2;
    }
}

Object4 *
FlatFileDatabase::dbv4_new_object(void)
{
    Object4 *o;

    dbv4_ensure_new_object();
    o = v4_objects[v4_num_objects] = (Object4 *)mymalloc(sizeof(Object4), M_OBJECT);
    o->id = v4_num_objects;
    v4_num_objects++;

    return o;
}

void
FlatFileDatabase::dbv4_new_recycled_object(void)
{
    dbv4_ensure_new_object();
    v4_objects[v4_num_objects++] = 0;
}

Object4 *
FlatFileDatabase::dbv4_find_object(Objid oid)
{
    if (oid < 0 || oid >= v4_num_objects)
	return 0;
    else
	return v4_objects[oid];
}

int
FlatFileDatabase::dbv4_valid(Objid oid)
{
    return dbv4_find_object(oid) != 0;
}

Objid
FlatFileDatabase::dbv4_last_used_objid(void)
{
    return v4_num_objects - 1;
}

int
FlatFileDatabase::dbv4_count_properties(Objid oid)
{
    Object4 *o;
    int nprops = 0;

    for (o = dbv4_find_object(oid); o; o = dbv4_find_object(o->parent))
	nprops += o->propdefs.cur_length;

    return nprops;
}

/*
 * The following functions work with both the version 4 database and
 * the latest database version.  If that changes they will need to be
 * replaced.
 *
 * priv_new_propdef
 * verb_definer
 * verb_names
 * set_verb_program
 * priv_set_all_users
 * all_users
 * dbio_failed
 * DbReader / DbWriter
 */

/*********** Verb and property I/O ***********/

void
FlatFileDatabase::read_verbdef(DbReader& r, Verbdef * v)
{
    v->name = r.read_string_intern();
    v->owner = r.read_objid();
    v->perms = r.read_num();
    v->prep = r.read_num();
    v->program = 0;
}

void
FlatFileDatabase::write_verbdef(DbWriter& w, Verbdef * v)
{
    w.write_string(v->name);
    w.write_objid(v->owner);
    w.write_num(v->perms);
    w.write_num(v->prep);
}

Propdef
FlatFileDatabase::read_propdef(DbReader& r)
{
    Str name = r.read_string_intern();
    return priv_new_propdef(name);
}

void
FlatFileDatabase::write_propdef(DbWriter& w, Propdef * p)
{
    w.write_string(p->name);
}

void
FlatFileDatabase::read_propval(DbReader& r, Pval * p)
{
    p->var = r.read_var();
    p->owner = r.read_objid();
    p->perms = r.read_num();
    p->cache = 0;
}

void
FlatFileDatabase::write_propval(DbWriter& w, Pval * p)
{
    w.write_var(p->var);
    w.write_objid(p->owner);
    w.write_num(p->perms);
}


/*********** Object I/O ***********/

int
FlatFileDatabase::v4_read_object(DbReader& r)
{
    Objid oid;
    Object4 *o;
    char s[20];
    int i;
    int nprops;

    if (r.scanf("#%d", &oid) != 1 || oid != dbv4_last_used_objid() + 1)
	return 0;
    r.read_line(s, sizeof(s));

    if (strcmp(s, " recycled\n") == 0) {
	dbv4_new_recycled_object();
	return 1;
    } else if (strcmp(s, "\n") != 0)
	return 0;

    o = dbv4_new_object();
    o->name = r.read_string_intern();
    (void) r.read_string();	/* discard old handles string */
    o->flags = r.read_num();

    o->owner = r.read_objid();

    o->location = r.read_objid();
    o->contents = r.read_objid();
    o->next = r.read_objid();

    o->parent = r.read_objid();
    o->child = r.read_objid();
    o->sibling = r.read_objid();

    o->nverbdefs = r.read_num();
    o->verbdefs = 0;
    if (o->nverbdefs > 0) {
	o->verbdefs = (Verbdef *)mymalloc(o->nverbdefs * sizeof(Verbdef), M_VERBDEF);
	for (i = 0; i < o->nverbdefs; i++)
	    read_verbdef(r, &o->verbdefs[i]);
    }

    o->propdefs.cur_length = 0;
    o->propdefs.max_length = 0;
    o->propdefs.l = 0;
    if ((i = r.read_num()) != 0) {
	o->propdefs.l = (Propdef *)mymalloc(i * sizeof(Propdef), M_PROPDEF);
	o->propdefs.cur_length = i;
	o->propdefs.max_length = i;
	for (i = 0; i < o->propdefs.cur_length; i++) {
	    o->propdefs.l[i] = read_propdef(r);
#define CHECK_PROP_NAME(PROPERTY, property) str_caseeq(o->propdefs.l[i].name, #property) ||
	    if (BUILTIN_PROPERTIES(CHECK_PROP_NAME) 0)
		oklog("DB_WARNING: Property #%d.%s has a reserved name\n", o->id, o->propdefs.l[i].name.c_trunc());
#undef CHECK_PROP
	}
    }

    nprops = r.read_num();
    if (nprops)
	o->propval = (Pval *)mymalloc(nprops * sizeof(Pval), M_PVAL);
    else
	o->propval = 0;

    for (i = 0; i < nprops; i++) {
	read_propval(r, o->propval + i);
    }

    return 1;
}

int
FlatFileDatabase::ng_read_object(DbReader& r, int anonymous)
{
    Objid oid;
    Object *o;
    char s[20];
    int i;
    int nprops;

    if (r.scanf("#%d", &oid) != 1)
	return 0;
    r.read_line(s, sizeof(s));

    if (strcmp(s, " recycled\n") == 0) {
	priv_new_recycled_object();
	return 1;
    } else if (strcmp(s, "\n") != 0)
	return 0;

    /* At the point at which we're reading anonymous v4_objects, we know
     * we've already created all of the anonymous objects (they were
     * created from references in tasks, other objects or the list
     * of values pending finalization).
     */
    if (anonymous) {
	o = priv_find_object(oid);
    }
    else {
	o = priv_new_object();
	priv_assign_nonce(o);
    }

    o->name = r.read_string_intern();
    o->flags = r.read_num();

    o->owner = r.read_objid();

    o->location = r.read_var();
    o->contents = r.read_var();

    o->parents = r.read_var();
    o->children = r.read_var();

    o->nverbdefs = r.read_num();
    o->verbdefs = 0;
    if (o->nverbdefs > 0) {
	o->verbdefs = (Verbdef *)mymalloc(o->nverbdefs * sizeof(Verbdef), M_VERBDEF);
	for (i = 0; i < o->nverbdefs; i++)
	    read_verbdef(r, &o->verbdefs[i]);
    }

    o->propdefs.cur_length = 0;
    o->propdefs.max_length = 0;
    o->propdefs.l = 0;
    if ((i = r.read_num()) != 0) {
	o->propdefs.l = (Propdef *)mymalloc(i * sizeof(Propdef), M_PROPDEF);
	o->propdefs.cur_length = i;
	o->propdefs.max_length = i;
	for (i = 0; i < o->propdefs.cur_length; i++) {
	    o->propdefs.l[i] = read_propdef(r);
#define CHECK_PROP_NAME(PROPERTY, property) str_caseeq(o->propdefs.l[i].name, #property) ||
	    if (BUILTIN_PROPERTIES(CHECK_PROP_NAME) 0)
		oklog("DB_WARNING: Property #%d.%s has a reserved name\n", o->id, o->propdefs.l[i].name.c_trunc());
#undef CHECK_PROP
	}
    }

    o->nval = nprops = r.read_num();
    if (nprops)
	o->propval = (Pval *)mymalloc(nprops * sizeof(Pval), M_PVAL);
    else
	o->propval = 0;

    for (i = 0; i < nprops; i++) {
	read_propval(r, o->propval + i);
    }

    return 1;
}

void
FlatFileDatabase::ng_write_object(DbWriter& w, Objid oid)
{
    Object *o;
    int i;
    int nprops;

    if (!valid(oid)) {
	w.printf("#%d recycled\n", oid);
	return;
    }
    o = priv_find_object(oid);

    w.printf("#%d\n", oid);
    w.write_string(o->name);
    w.write_num(o->flags);

    w.write_objid(o->owner);

    w.write_var(o->location);
    w.write_var(o->contents);

    w.write_var(o->parents);
    w.write_var(o->children);

    w.write_num(o->nverbdefs);
    for (i = 0; i < o->nverbdefs; i++)
	write_verbdef(w, &o->verbdefs[i]);

    w.write_num(o->propdefs.cur_length);
    for (i = 0; i < o->propdefs.cur_length; i++)
	write_propdef(w, &o->propdefs.l[i]);

    bool unloaded = !values_loaded(o);

    need_propvals(o);
    nprops = o->nval;
    w.write_num(nprops);
    for (i = 0; i < nprops; i++)
	write_propval(w, o->propval + i);
    if (unloaded)
	unfault_propvals(o);
}


/*********** File-level Input ***********/

int
FlatFileDatabase::v4_validate_hierarchies()
{
    Objid oid, log_oid;
    Objid size = dbv4_last_used_objid() + 1;
    int broken = 0;
    int fixed_nexts = 0;

    oklog("VALIDATING the object hierarchies ...\n");

#   define PROGRESS_INTERVAL 10000
#   define MAYBE_LOG_PROGRESS					\
    {								\
	if (oid == log_oid) {					\
	    log_oid += PROGRESS_INTERVAL;			\
	    oklog("VALIDATE: Done through #%d ...\n", oid);	\
	}							\
    }

    oklog("VALIDATE: Phase 1: Check for invalid objects ...\n");
    for (oid = 0, log_oid = PROGRESS_INTERVAL; oid < size; oid++) {
	Object4 *o = dbv4_find_object(oid);

	MAYBE_LOG_PROGRESS;
	if (o) {
	    if (o->location == NOTHING && o->next != NOTHING) {
		o->next = NOTHING;
		fixed_nexts++;
	    }
#	    define CHECK(field, name) 					\
	    {								\
	        if (o->field != NOTHING					\
		    && !dbv4_find_object(o->field)) {			\
		    errlog("VALIDATE: #%d.%s = #%d <invalid> ... fixed.\n", \
			   oid, name, o->field);			\
		    o->field = NOTHING;				  	\
		}							\
	    }

	    CHECK(parent, "parent");
	    CHECK(child, "child");
	    CHECK(sibling, "sibling");
	    CHECK(location, "location");
	    CHECK(contents, "contents");
	    CHECK(next, "next");

#	    undef CHECK
	}
    }

    if (fixed_nexts != 0)
	errlog("VALIDATE: Fixed %d should-be-null next pointer(s) ...\n",
	       fixed_nexts);

    oklog("VALIDATE: Phase 2: Check for cycles ...\n");
    for (oid = 0, log_oid = PROGRESS_INTERVAL; oid < size; oid++) {
	Object4 *o = dbv4_find_object(oid);

	MAYBE_LOG_PROGRESS;
	if (o) {
#	    define CHECK(start, field, name)				\
	    {								\
		Objid	oid2 = start;					\
		int	count = 0;					\
		for (; oid2 != NOTHING					\
		     ; oid2 = dbv4_find_object(oid2)->field) {		\
		    if (++count > size)	{				\
			errlog("VALIDATE: Cycle in `%s' chain of #%d\n",\
			       name, oid);				\
			broken = 1;					\
			break;						\
		    }							\
		}							\
	    }

	    CHECK(o->parent, parent, "parent");
	    CHECK(o->child, sibling, "child");
	    CHECK(o->location, location, "location");
	    CHECK(o->contents, next, "contents");

#	    undef CHECK
	}
    }

    if (broken)			/* Can't continue if cycles found */
	return 0;

    oklog("VALIDATE: Phase 3: Check for inconsistencies ...\n");
    for (oid = 0, log_oid = PROGRESS_INTERVAL; oid < size; oid++) {
	Object4 *o = dbv4_find_object(oid);

	MAYBE_LOG_PROGRESS;
	if (o) {
#	    define CHECK(up, up_name, down, down_name, across)		\
	    {								\
		Objid	up = o->up;					\
		Objid	oid2;						\
									\
		/* Is oid in its up's down list? */			\
		if (up != NOTHING) {					\
		    for (oid2 = dbv4_find_object(up)->down;		\
			 oid2 != NOTHING;				\
			 oid2 = dbv4_find_object(oid2)->across) {	\
			if (oid2 == oid) /* found it */			\
			    break;					\
		    }							\
		    if (oid2 == NOTHING) { /* didn't find it */		\
			errlog("VALIDATE: #%d not in %s (#%d)'s %s list.\n", \
			       oid, up_name, up, down_name);	        \
			broken = 1;					\
		    }							\
		}							\
	    }

	    CHECK(parent, "parent", child, "child", sibling);
	    CHECK(location, "location", contents, "contents", next);

#	    undef CHECK

#	    define CHECK(up, down, down_name, across)			\
	    {								\
		Objid	oid2;						\
									\
		for (oid2 = o->down;					\
		     oid2 != NOTHING;					\
		     oid2 = dbv4_find_object(oid2)->across) {		\
		    if (dbv4_find_object(oid2)->up != oid) {		\
			errlog(						\
			    "VALIDATE: #%d erroneously on #%d's %s list.\n", \
			    oid2, oid, down_name);			\
			broken = 1;					\
		    }							\
		}							\
	    }

	    CHECK(parent, child, "child", sibling);
	    CHECK(location, contents, "contents", next);

#	    undef CHECK
	}
    }

#   undef PROGRESS_INTERVAL
#   undef MAYBE_LOG_PROGRESS

    oklog("VALIDATING the object hierarchies ... finished.\n");
    return !broken;
}

int
FlatFileDatabase::ng_validate_hierarchies()
{
    Objid oid, log_oid;
    Objid size = last_used_objid() + 1;
    int i, c;
    int broken = 0;

    oklog("VALIDATING the object hierarchies ...\n");

#   define PROGRESS_INTERVAL 10000
#   define MAYBE_LOG_PROGRESS					\
    {								\
        if (oid == log_oid) {					\
	    log_oid += PROGRESS_INTERVAL;			\
	    oklog("VALIDATE: Done through #%d ...\n", oid);	\
	}							\
    }

    oklog("VALIDATE: Phase 1: Check for invalid objects ...\n");
    for (oid = 0, log_oid = PROGRESS_INTERVAL; oid < size; oid++) {
	Object *o = priv_find_object(oid);
	MAYBE_LOG_PROGRESS;
	if (o) {
	    if (!is_obj_or_list_of_objs(o->parents)) {
		errlog("VALIDATE: #%d.parents is not an object or list of objects.\n",
		       oid);
		broken = 1;
	    }
	    if (!is_list_of_objs(o->children)) {
		errlog("VALIDATE: #%d.children is not a list of objects.\n",
		       oid);
		broken = 1;
	    }
	    if (!o->location.is_obj()) {
		errlog("VALIDATE: #%d.location is not an object.\n",
		       oid);
		broken = 1;
	    }
	    if (!is_list_of_objs(o->contents)) {
		errlog("VALIDATE: #%d.contents is not a list of objects.\n",
		       oid);
		broken = 1;
	    }
#	    define CHECK(field, name)					\
	    {								\
		if (TYPE_LIST == o->field.type) {			\
		    Var tmp;						\
		    FOR_EACH(tmp, o->field, i, c) {			\
			if (tmp.v.obj != NOTHING			\
			    && !priv_find_object(tmp.v.obj)) {	\
			    errlog("VALIDATE: #%d.%s = #%d <invalid> ... removed.\n", \
			           oid, name, tmp.v.obj);			\
			    o->field = setremove(o->field, tmp);	\
			}						\
		    }							\
		}							\
		else {							\
		    if (o->field.v.obj != NOTHING			\
		        && !priv_find_object(o->field.v.obj)) {	\
			errlog("VALIDATE: #%d.%s = #%d <invalid> ... fixed.\n", \
			       oid, name, o->field.v.obj);		\
			o->field.v.obj = NOTHING;			\
		    }							\
		}							\
	    }

	    if (!broken) {
		CHECK(parents, "parent");
		CHECK(children, "child");
		CHECK(location, "location");
		CHECK(contents, "content");
	    }

#	    undef CHECK
	}
    }

    if (broken)		/* Can't continue if invalid objects found */
	return 0;

    oklog("VALIDATE: Phase 2: Check for cycles ...\n");
    for (oid = 0, log_oid = PROGRESS_INTERVAL; oid < size; oid++) {
	Object *o = priv_find_object(oid);
	MAYBE_LOG_PROGRESS;
	if (o) {
#           define CHECK(start, func, name)				\
	    {								\
		Var all = func(start, false);				\
		if (ismember(start, all, 1)) {				\
			errlog("VALIDATE: Cycle in %s chain of #%d.\n",	\
			       name, oid);				\
			broken = 1;					\
		}							\
		free_var(all);						\
	    }

	    CHECK(Var::new_obj(oid), ancestors, "parent");
	    CHECK(Var::new_obj(oid), all_locations, "location");

#	    undef CHECK
	}
    }

    if (broken)		/* Can't continue if cycles found */
	return 0;

    oklog("VALIDATE: Phase 3: Check for inconsistencies ...\n");

    /* Which objects are in which contents and children lists, so that
     * checking a member takes constant time however long the list.
     */
    std::unordered_set<uint64_t> in_contents, in_children;
    auto key = [](Objid holder, Objid member) {
	return ((uint64_t) (uint32_t) holder << 32) | (uint32_t) member;
    };
    for (oid = 0; oid < size; oid++) {
	Object *o = priv_find_object(oid);
	Var tmp;

	if (!o)
	    continue;
	FOR_EACH(tmp, o->contents, i, c)
	    in_contents.insert(key(oid, tmp.v.obj));
	FOR_EACH(tmp, o->children, i, c)
	    in_children.insert(key(oid, tmp.v.obj));
    }

    auto listed = [&](const std::unordered_set<uint64_t> *set, Objid holder,
		      Var list, Var obj) -> bool {
	return set ? set->count(key(holder, obj.v.obj)) > 0
		   : ismember(obj, list, 1) > 0;
    };

    for (oid = 0, log_oid = PROGRESS_INTERVAL; oid < size; oid++) {
	Object *o = priv_find_object(oid);
	MAYBE_LOG_PROGRESS;
	if (o) {
#	    define CHECK(up, up_name, down, down_name, down_set)	\
	    {								\
		Var tmp, t1, t2, obj;					\
		obj.type = TYPE_OBJ;					\
		obj.v.obj = oid;					\
		t1 = enlist_var(var_ref(o->up));			\
		FOR_EACH(tmp, t1, i, c) {				\
		    if (tmp.v.obj != NOTHING) {				\
			Object *otmp = priv_find_object(tmp.v.obj);	\
			t2 = enlist_var(var_ref(otmp->down));		\
			if (listed(down_set, otmp->id, t2, obj)) {	\
			    free_var(t2);				\
			    continue;					\
			}						\
			else {						\
			    errlog("VALIDATE: #%d not in it's %s's (#%d) %s.\n", \
			           oid, up_name, otmp->id, down_name); \
			    free_var(t2);				\
			    broken = 1;					\
			    break;					\
			}						\
		    }							\
		}							\
		free_var(t1);						\
	    }

	    CHECK(location, "location", contents, "contents", &in_contents);
	    CHECK(contents, "content", location, "location", nullptr);
	    CHECK(parents, "parent", children, "children", &in_children);
	    CHECK(children, "child", parents, "parents", nullptr);

#	    undef CHECK
	}
    }

#   undef PROGRESS_INTERVAL
#   undef MAYBE_LOG_PROGRESS

    oklog("VALIDATING the object hierarchies ... finished.\n");
    return !broken;
}

int
FlatFileDatabase::v4_upgrade_objects()
{
    Objid oid, log_oid;
    Objid size = dbv4_last_used_objid() + 1;

    oklog("UPGRADING objects to new structure ...\n");

#   define PROGRESS_INTERVAL 10000
#   define MAYBE_LOG_PROGRESS					\
    {								\
        if (oid == log_oid) {					\
	    log_oid += PROGRESS_INTERVAL;			\
	    oklog("UPGRADE: Done through #%d ...\n", oid);	\
	}							\
    }

    for (oid = 0, log_oid = PROGRESS_INTERVAL; oid < size; oid++) {
	Object4 *o = dbv4_find_object(oid);

	MAYBE_LOG_PROGRESS;
	if (o) {
	    Object *_new = priv_new_object();

	    priv_assign_nonce(_new);

	    _new->name = o->name;
	    _new->flags = o->flags;

	    _new->owner = o->owner;

	    Objid iter;

	    _new->parents = var_dup(Var::new_obj(o->parent));

	    _new->children = new_list(0);
	    for (iter = o->child; iter != NOTHING; iter = v4_objects[iter]->sibling)
		_new->children = listappend(_new->children, var_dup(Var::new_obj(iter)));

	    _new->location = var_dup(Var::new_obj(o->location));

	    _new->contents = new_list(0);
	    for (iter = o->contents; iter != NOTHING; iter = v4_objects[iter]->next)
		_new->contents = listappend(_new->contents, var_dup(Var::new_obj(iter)));

	    _new->propval = o->propval;
	    _new->nval = dbv4_count_properties(oid);

	    _new->verbdefs = o->verbdefs;
	    _new->nverbdefs = o->nverbdefs;
	    _new->propdefs = o->propdefs;
	}
	else {
	    priv_new_recycled_object();
	}
    }

#   undef PROGRESS_INTERVAL
#   undef MAYBE_LOG_PROGRESS

    for (oid = 0; oid < size; oid++) {
	if (v4_objects[oid]) {
	    myfree(v4_objects[oid], M_OBJECT);
	    v4_objects[oid] = 0;
	}
    }

    v4_num_objects = 0;
    v4_max_objects = 0;
    myfree(v4_objects, M_OBJECT_TABLE);

    oklog("UPGRADING objects to new structure ... finished.\n");
    return 1;
}

static const char *
fmt_verb_name(void *data)
{
    const VerbRef *h = (const VerbRef *)data;
    static Stream *s = 0;

    if (!s)
	s = new_stream(40);

    Str names = db->verb_names(*h);

    unparse_value(s, h->definer);
    stream_printf(s, ":%s", names.c_trunc());
    free_str(names);

    return reset_stream(s);
}

int
FlatFileDatabase::read_db_file(DbReader& r)
{
    Objid oid;
    int nobjs, nprogs, nusers;
    Var user_list;
    int i, vnum, dummy;
    std::optional<VerbRef> h;
    Program *program;

    unsigned version;

    if (r.scanf(header_format_string, &version) != 1)
	version = DBV_Prehistory;
    r.set_version((DB_Version) version);

    if (!check_db_version(r.version())) {
	errlog("READ_DB_FILE: Unknown DB version number: %d\n",
	       r.version());
	return 0;
    }

    /* I use a `dummy' variable here and elsewhere instead of the `*'
     * assignment-suppression syntax of `scanf' because it allows more
     * straightforward error checking; unfortunately, the standard
     * says that suppressed assignments are not counted in determining
     * the returned value of `scanf'...
     */
    if (DBV_Anon > r.version()) {
	if (r.scanf("%d\n%d\n%d\n%d\n",
		       &nobjs, &nprogs, &dummy, &nusers) != 4) {
	    errlog("READ_DB_FILE: Bad header\n");
	    return 0;
	}
    }
    else {
	if (r.scanf("%d\n", &nusers) != 1) {
	    errlog("READ_DB_FILE: Bad number of users\n");
	    return 0;
	}
    }

    user_list = new_list(nusers);
    for (i = 1; i <= nusers; i++) {
	user_list.v.list[i].type = TYPE_OBJ;
	user_list.v.list[i].v.obj = r.read_objid();
    }
    priv_set_all_users(user_list);

    if (DBV_Anon <= r.version()) {
	oklog("LOADING: Reading values pending finalization ...\n");
	if (!runtime.read_pending_finalization(r)) {
	    errlog("READ_DB_FILE: Can't read values pending finalization.\n");
	    return 0;
	}
    }

    if (DBV_Anon <= r.version()) {
	oklog("LOADING: Reading forked and suspended tasks ...\n");
	if (!runtime.read_task_queue(r)) {
	    errlog("READ_DB_FILE: Can't read task queue.\n");
	    return 0;
	}

	oklog("LOADING: Reading list of formerly active connections ...\n");
	if (!runtime.read_connections(r)) {
	    errlog("DB_READ: Can't read active connections.\n");
	    return 0;
	}
    }

    /* First, read the permanent objects.  Then, read successive
     * iterations of anonymous objects.
     */
    if (DBV_Anon <= r.version()) {
	if (r.scanf("%d\n", &nobjs) != 1) {
	    errlog("READ_DB_FILE: Bad object count\n");
	    return 0;
	}
    }

    oklog("LOADING: Reading %d objects ...\n", nobjs);
    for (i = 1; i <= nobjs; i++) {
	if (DBV_NextGen > r.version()) {
	    if (!v4_read_object(r)) {
		errlog("READ_DB_FILE: Bad object #%d.\n", i - 1);
		return 0;
	    }
	}
	else {
	    if (!ng_read_object(r, 0)) {
		errlog("READ_DB_FILE: Bad object #%d.\n", i - 1);
		return 0;
	    }
	}
	if (i % 10000 == 0 || i == nobjs)
	    oklog("LOADING: Done reading %d objects ...\n", i);
    }

    if (DBV_Anon <= r.version()) {
	while (1) {
	    if (r.scanf("%d\n", &nobjs) != 1) {
		errlog("READ_DB_FILE: Bad object count header\n");
		return 0;
	    }
	    if (!nobjs)
		break;
	    oklog("LOADING: Reading %d objects ...\n", nobjs);
	    for (i = 1; i <= nobjs; i++) {
		if (!ng_read_object(r, 1)) {
		    errlog("READ_DB_FILE: Bad object #%d.\n", i - 1);
		    return 0;
		}
		if (i % 10000 == 0 || i == nobjs)
		    oklog("LOADING: Done reading %d objects ...\n", i);
	    }
	}
    }

    if (DBV_NextGen > r.version()) {
	if (!v4_validate_hierarchies()) {
	    errlog("READ_DB_FILE: Errors in object hierarchies.\n");
	    return 0;
	}
    }
    else {
	if (!ng_validate_hierarchies()) {
	    errlog("READ_DB_FILE: Errors in object hierarchies.\n");
	    return 0;
	}
    }

    if (DBV_NextGen > r.version()) {
	if (!v4_upgrade_objects()) {
	    errlog("READ_DB_FILE: Errors upgrading objects.\n");
	    return 0;
	}
    }

    if (DBV_Anon <= r.version()) {
	if (r.scanf("%d\n", &nprogs) != 1) {
	    errlog("READ_DB_FILE: Bad verb count header\n");
	    return 0;
	}
    }

    oklog("LOADING: Reading %d MOO verb programs ...\n", nprogs);
    for (i = 1; i <= nprogs; i++) {
	if (r.scanf("#%d:%d\n", &oid, &vnum) != 2) {
	    errlog("READ_DB_FILE: Bad program header, i = %d.\n", i);
	    return 0;
	}
	if (!valid(oid)) {
	    errlog("READ_DB_FILE: Verb for non-existant object: #%d:%d.\n", oid, vnum);
	    return 0;
	}
	h = find_indexed_verb(Var::new_obj(oid), vnum + 1);	/* DB file is 0-based. */
	if (!h) {
	    errlog("READ_DB_FILE: Unknown verb index: #%d:%d.\n", oid, vnum);
	    return 0;
	}
	program = r.read_program(r.version(), fmt_verb_name, &*h);
	if (!program) {
	    errlog("READ_DB_FILE: Unparsable program #%d:%d.\n", oid, vnum);
	    return 0;
	}
	set_verb_program(*h, program);
	if (i % 5000 == 0 || i == nprogs)
	    oklog("LOADING: Done reading %d verb programs ...\n", i);
    }

    if (DBV_Anon > r.version()) {
	oklog("LOADING: Reading forked and suspended tasks ...\n");
	if (!runtime.read_task_queue(r)) {
	    errlog("READ_DB_FILE: Can't read task queue.\n");
	    return 0;
	}

	oklog("LOADING: Reading list of formerly active connections ...\n");
	if (!runtime.read_connections(r)) {
	    errlog("DB_READ: Can't read active connections.\n");
	    return 0;
	}
    }

    /* see flatfile_db_objects.cc */
    priv_after_load();

    return 1;
}


/*********** File-level Output ***********/

int
FlatFileDatabase::write_db_file(DbWriter& w, const char *reason)
{
    Objid oid;
    Objid last_oid = last_used_objid(), max_oid = -1;
    int nprogs = 0;
    Verbdef *v;
    Var user_list;
    int i;
    volatile int success = 1;

    /* The dump is written as DBV_Anon unless it turns out to hold
     * something only DBV_Unicode can express.  That is known only at the
     * end, so the header, whose length is the same for both, is written
     * again then.
     */
    int escapes_before = unparse_new_escapes;
    int colors_before = unparse_new_colors;

    try {
	w.printf(header_format_string, DBV_Anon);

	user_list = all_users_list;

	w.printf("%d\n", listlength(user_list));

	for (i = 1; i <= user_list.v.list[0].v.num; i++)
	    w.write_objid(user_list.v.list[i].v.obj);

	oklog("%s: Writing values pending finalization ...\n", reason);
	runtime.write_pending_finalization(w);

	oklog("%s: Writing forked and suspended tasks ...\n", reason);
	runtime.write_task_queue(w);

	oklog("%s: Writing list of formerly active connections ...\n", reason);
	runtime.write_connections(w);

	while (last_oid > max_oid) {
	    w.printf("%d\n", last_oid - max_oid);

	    oklog("%s: Writing %d objects ...\n", reason, last_oid - max_oid);
	    for (oid = max_oid + 1; oid <= last_oid; oid++) {
		ng_write_object(w, oid);
		if ((oid + 1) % 10000 == 0 || oid == last_oid)
		    oklog("%s: Done writing %d objects ...\n", reason, oid + 1);
	    }
	    max_oid = last_oid;
	    last_oid = last_used_objid();
	}

	w.printf("%d\n", 0);

	for (oid = 0; oid <= max_oid; oid++) {
	    if (valid(oid)) {
		Object *o = priv_find_object(oid);
		for (int vi = 0; vi < o->nverbdefs; vi++)
		    if (o->verbdefs[vi].program)
			nprogs++;
	    }
	}

	w.printf("%d\n", nprogs);

	oklog("%s: Writing %d MOO verb programs ...\n", reason, nprogs);
	for (i = 0, oid = 0; oid <= max_oid; oid++) {
	    if (valid(oid)) {
		Object *o = priv_find_object(oid);
		int vcount = 0;
		for (int vi = 0; vi < o->nverbdefs; vi++) {
		    v = &o->verbdefs[vi];
		    if (v->program) {
			w.printf("#%d:%d\n", oid, vcount);
			if (v->program == unloaded_program) {
			    /* Stored source is copied, not unparsed;
			     * look for the new escapes ourselves.  A
			     * backslash only occurs in string literals.
			     */
			    bool written;
			    std::string source = stored_source(o, vi,
							       &written);

			    if (written) {
				w.write_source(source.data(), source.size());
				if (++i % 5000 == 0 || i == nprogs)
				    oklog("%s: Done writing %d verb programs"
					  " ...\n", reason, i);
				continue;
			    }
			    bool in_string = false;

			    for (size_t k = 0; k + 1 < source.size(); k++)
				if (source[k] & 0x80)
				    w.set_needs_unicode();
				else if (source[k] == '\\') {
				    if (source[k + 1] != '"'
					&& source[k + 1] != '\\')
					w.set_needs_unicode();
				    k++;
				} else if (source[k] == '"')
				    in_string = !in_string;
				else if (!in_string && source[k] == '$'
					 && source[k + 1] == '#')
				    w.set_needs_source();	/* a colour */
			    w.printf("%s.\n", source.c_str());
			} else
			    w.write_program(v->program);
			if (++i % 5000 == 0 || i == nprogs)
			    oklog("%s: Done writing %d verb programs ...\n",
			          reason, i);
		    }
		    vcount++;
		}
	    }
	}

	bool needs_source = w.needs_source()
			    || unparse_new_colors != colors_before;

	if (needs_source || w.needs_unicode()
	    || unparse_new_escapes != escapes_before) {
	    if (fflush(w.file()) != 0 || fseek(w.file(), 0, SEEK_SET) != 0)
		throw dbio_failed();
	    w.printf(header_format_string,
		     needs_source ? DBV_Source : DBV_Unicode);
	    if (fflush(w.file()) != 0 || fseek(w.file(), 0, SEEK_END) != 0)
		throw dbio_failed();
	}
    }
    catch (dbio_failed& exception) {
	success = 0;
    }

    return success;
}

static const char *reason_names[] =
{"DUMPING", "CHECKPOINTING", "PANIC-DUMPING"};

int
FlatFileDatabase::dump_database(Dump_Reason reason)
{
    Stream *s = new_stream(100);
    char *temp_name;
    FILE *f;
    int success;

  retryDumping:

    stream_printf(s, "%s.#%d#", dump_db_name, dump_generation);
    remove(reset_stream(s));	/* Remove previous checkpoint */

    if (reason == DUMP_PANIC)
	stream_printf(s, "%s.PANIC", dump_db_name);
    else {
	dump_generation++;
	stream_printf(s, "%s.#%d#", dump_db_name, dump_generation);
    }
    temp_name = reset_stream(s);

    oklog("%s on %s ...\n", reason_names[reason], temp_name);

#ifdef UNFORKED_CHECKPOINTS
    reset_command_history();
#else
    if (reason == DUMP_CHECKPOINT) {
	switch (fork_server("checkpointer")) {
	case FORK_PARENT:
	    reset_command_history();
	    free_stream(s);
	    return 1;
	case FORK_ERROR:
	    free_stream(s);
	    return 0;
	case FORK_CHILD:
	    set_server_cmdline("(MOO checkpointer)");
	    break;
	}
    }
#endif

    success = 1;
    if ((f = fopen(temp_name, "w")) != 0) {
	int written;

	if (dump_json)
	    written = write_jsonl_file(f, reason_names[reason]);
	else {
	    DbWriter writer(f);
	    written = write_db_file(writer, reason_names[reason]);
	}
	if (!written) {
	    log_perror("Trying to dump database");
	    fclose(f);
	    remove(temp_name);
	    if (reason == DUMP_CHECKPOINT) {
		errlog("Abandoning checkpoint attempt ...\n");
		success = 0;
	    } else {
		int retry_interval = 60;

		errlog("Waiting %d seconds and retrying dump ...\n",
		       retry_interval);
		timer_sleep(retry_interval);
		goto retryDumping;
	    }
	} else {
	    fflush(f);
	    fsync(fileno(f));
	    fclose(f);
	    oklog("%s on %s finished\n", reason_names[reason], temp_name);
	    if (reason != DUMP_PANIC) {
		remove(dump_db_name);
		if (rename(temp_name, dump_db_name) != 0) {
		    log_perror("Renaming temporary dump file");
		    success = 0;
		}
	    }
	}
    } else {
	log_perror("Opening temporary dump file");
	success = 0;
    }

    free_stream(s);

#ifndef UNFORKED_CHECKPOINTS
    if (reason == DUMP_CHECKPOINT)
	/* We're a child, so we'd better go away. */
	exit(!success);
#endif

    return success;
}


/*********** External interface ***********/

const char *
FlatFileDatabase::usage_string(void)
{
    return "input-db-file output-db-file";
}


int
FlatFileDatabase::initialize(int *pargc, char ***pargv)
{
    FILE *f;

    if (*pargc < 2)
	return 0;

    input_db_name = strdup((*pargv)[0]);
    dump_db_name = strdup((*pargv)[1]);
    *pargc -= 2;
    *pargv += 2;

    if (!(f = fopen(input_db_name, "r"))) {
	fprintf(stderr, "Cannot open input database file: %s\n",
		input_db_name);
	return 0;
    }
    input_db = f;

    return 1;
}

int
FlatFileDatabase::load(void)
{
    str_intern_open(0);

    oklog("LOADING: %s\n", input_db_name);

    /* A moo-jsonl dump starts with `{', or with the gzip magic number if
     * it is compressed; the text format with `**'. */
    int c = fgetc(input_db);
    int loaded;

    if (c != EOF)
	ungetc(c, input_db);
    if (c == '{' || c == 0x1f) {
	oklog("LOADING: (moo-jsonl format)\n");
	loaded = read_jsonl_file();
    } else {
	DbReader reader(input_db);
	loaded = read_db_file(reader);
    }
    if (!loaded) {
	errlog("DB_LOAD: Cannot load database!\n");
	return 0;
    }
    oklog("LOADING: %s done, will dump new database on %s\n",
	  input_db_name, dump_db_name);

    str_intern_close();

    fclose(input_db);
    return 1;
}

int
FlatFileDatabase::set_dump_format(const char *format)
{
    if (!strcmp(format, "text"))
	dump_json = false;
    else if (!strcmp(format, "jsonl"))
	dump_json = true;
    else
	return 0;

    return 1;
}

int
FlatFileDatabase::flush(enum db_flush_type type)
{
    int success = 0;

    switch (type) {
    case FLUSH_IF_FULL:
    case FLUSH_ONE_SECOND:
	success = 1;
	break;

    case FLUSH_ALL_NOW:
	success = dump_database(DUMP_CHECKPOINT);
	break;

    case FLUSH_PANIC:
	success = dump_database(DUMP_PANIC);
	break;
    }

    return success;
}

int32
FlatFileDatabase::disk_size(void)
{
    struct stat st;

    if ((dump_generation == 0 || stat(dump_db_name, &st) < 0)
	&& stat(input_db_name, &st) < 0)
	return -1;
    else
	return st.st_size;
}

/* PATH with its directory resolved (symbolic links and all), so that
 * two names for one place compare equal even when the file itself does
 * not exist.  Empty if the directory does not exist.
 */
static std::string
canonical_path(const char *path)
{
    char buf[PATH_MAX];

    if (realpath(path, buf))
	return buf;

    std::string p = path;
    size_t slash = p.rfind('/');
    std::string dir = slash == std::string::npos ? "."
		      : slash == 0 ? "/" : p.substr(0, slash);
    std::string base = slash == std::string::npos ? p : p.substr(slash + 1);

    if (!realpath(dir.c_str(), buf))
	return "";

    std::string r = buf;

    if (r != "/")
	r += "/";
    return r + base;
}

static bool
same_existing_file(const char *a, const char *b)
{
    struct stat sa, sb;

    return stat(a, &sa) == 0 && stat(b, &sb) == 0
	   && sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino;
}

bool
FlatFileDatabase::is_own_file(const char *path)
{
    /* The files next to a database: SQLite's, the copy an SQLite
     * database is converted into, and the panic dump.  Checkpoints are
     * written to `<name>.#<n>#'.
     */
    static const char *const suffixes[] = {
	"", "-wal", "-shm", "-journal", "-lck", ".#new#", ".PANIC"
    };
    struct stat st;

    /* A symbolic link to nothing could become one of our files. */
    if (lstat(path, &st) == 0 && S_ISLNK(st.st_mode) && stat(path, &st) != 0)
	return true;

    std::string c = canonical_path(path);

    for (const char *name : { input_db_name, dump_db_name }) {
	if (!name)
	    continue;

	std::string n = canonical_path(name);

	for (const char *suffix : suffixes) {
	    if (same_existing_file(path,
				   (std::string(name) + suffix).c_str()))
		return true;
	    if (!n.empty() && c == n + suffix)
		return true;
	}

	std::string generation = n + ".#";

	if (!n.empty() && c.size() > generation.size()
	    && c.compare(0, generation.size(), generation) == 0
	    && c.back() == '#')
	    return true;
    }
    return false;
}

void
FlatFileDatabase::shutdown()
{
    dump_database(DUMP_SHUTDOWN);

    free(input_db_name);
    free(dump_db_name);
}
