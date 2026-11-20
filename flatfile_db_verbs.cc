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
 * Routines for manipulating verbs on DB objects
 *****************************************************************************/

#include <assert.h>
#include <ctype.h>

#include "my-stdlib.h"
#include "my-string.h"

#include "config.h"
#include "flatfile_db.h"
#include "list.h"
#include "log.h"
#include "parse_cmd.h"
#include "program.h"
#include "server.h"
#include "storage.h"
#include "utils.h"


/*********** Verbs ***********/

#define DOBJSHIFT  4
#define IOBJSHIFT  6
#define OBJMASK    0x3
#define PERMMASK   0xF

int
FlatFileDatabase::add_verb(Var obj, const char *vnames, Objid owner, unsigned flags,
	    db_arg_spec dobj, db_prep_spec prep, db_arg_spec iobj)
{
    Object *o = priv_dereference(obj);
    Verbdef *v, *newv;
    int count;

    priv_affected_callable_verb_lookup();

    newv = (Verbdef *)mymalloc(sizeof(Verbdef), M_VERBDEF);
    newv->name = vnames;
    newv->owner = owner;
    newv->perms = flags | (dobj << DOBJSHIFT) | (iobj << IOBJSHIFT);
    newv->prep = prep;
    newv->next = 0;
    newv->program = 0;
    if (o->verbdefs) {
	for (v = o->verbdefs, count = 2; v->next; v = v->next, ++count);
	v->next = newv;
    } else {
	o->verbdefs = newv;
	count = 1;
    }
    return count;
}

Verbdef *
FlatFileDatabase::find_verbdef_by_name(Object * o, const char *vname, int check_x_bit)
{
    Verbdef *v;

    for (v = o->verbdefs; v; v = v->next)
	if (verbcasecmp(v->name, vname)
	    && (!check_x_bit || (v->perms & VF_EXEC)))
	    break;

    return v;
}

int
FlatFileDatabase::count_verbs(Var obj)
{
    int count = 0;
    Object *o = priv_dereference(obj);
    Verbdef *v;

    for (v = o->verbdefs; v; v = v->next)
	count++;

    return count;
}

int
FlatFileDatabase::for_all_verbs(Var obj,
		 int (*func) (void *data, const char *vname),
		 void *data)
{
    Object *o = priv_dereference(obj);
    Verbdef *v;

    for (v = o->verbdefs; v; v = v->next)
	if ((*func) (data, v->name))
	    return 1;

    return 0;
}

/* A better plan may be to make `definer' a `Var', but this should
 * work.  See `verb_definer' for the consequence of this decision.
 */

void
FlatFileDatabase::delete_verb(db_verb_handle vh)
{
    handle *h = (handle *)vh.ptr;
    Object *o = h->definer;
    Verbdef *v = h->verbdef;
    Verbdef *vv;

    priv_affected_callable_verb_lookup();

    vv = o->verbdefs;
    if (vv == v)
	o->verbdefs = v->next;
    else {
	while (vv->next != v)
	    vv = vv->next;
	vv->next = v->next;
    }

    if (v->program)
	free_program(v->program);
    if (v->name)
	free_str(v->name);
    myfree(v, M_VERBDEF);
}

db_verb_handle
FlatFileDatabase::find_command_verb(Objid oid, const char *verb,
		     db_arg_spec dobj, unsigned prep, db_arg_spec iobj)
{
    Object *o;
    Verbdef *v;
    static handle h;
    db_verb_handle vh;

    Var ancestors;
    Var ancestor;
    int i, c;

    ancestors = this->ancestors(Var::new_obj(oid), true);

    FOR_EACH(ancestor, ancestors, i, c) {
	o = priv_find_object(ancestor.v.obj);
	for (v = o->verbdefs; v; v = v->next) {
	    db_arg_spec vdobj = (db_arg_spec)((v->perms >> DOBJSHIFT) & OBJMASK);
	    db_arg_spec viobj = (db_arg_spec)((v->perms >> IOBJSHIFT) & OBJMASK);

	    if (verbcasecmp(v->name, verb)
		&& (vdobj == ASPEC_ANY || vdobj == dobj)
		&& (v->prep == PREP_ANY || v->prep == prep)
		&& (viobj == ASPEC_ANY || viobj == iobj)) {
		h.definer = o;
		h.verbdef = v;
		vh.ptr = &h;

		free_var(ancestors);

		return vh;
	    }
	}
    }

    free_var(ancestors);

    vh.ptr = 0;

    return vh;
}


#define DEFAULT_VC_SIZE 7507

void
FlatFileDatabase::priv_affected_callable_verb_lookup(void)
{
    int i;
    vc_entry *vc, *vc_next;

    if (vc_table == NULL)
	return;

    verb_generation++;

    for (i = 0; i < vc_size; i++) {
	vc = vc_table[i];
	while (vc) {
	    vc_next = vc->next;
	    free_str(vc->verbname);
	    myfree(vc, M_VC_ENTRY);
	    vc = vc_next;
	}
	vc_table[i] = NULL;
    }
}

void
FlatFileDatabase::make_vc_table(int size)
{
    int i;

    vc_size = size;
    vc_table = (vc_entry **)mymalloc(size * sizeof(vc_entry *), M_VC_TABLE);
    for (i = 0; i < size; i++) {
	vc_table[i] = NULL;
    }
}

#define VC_CACHE_STATS_MAX 16

Var
FlatFileDatabase::verb_cache_stats(void)
{
    int i, depth, histogram[VC_CACHE_STATS_MAX + 1];
    vc_entry *vc;
    Var v, vv;

    for (i = 0; i < VC_CACHE_STATS_MAX + 1; i++) {
	histogram[i] = 0;
    }

    for (i = 0; i < vc_size; i++) {
	depth = 0;
	for (vc = vc_table[i]; vc; vc = vc->next)
	    depth++;
	if (depth > VC_CACHE_STATS_MAX)
	    depth = VC_CACHE_STATS_MAX;
	histogram[depth]++;
    }

    v = new_list(5);
    v.v.list[1].type = TYPE_INT;
    v.v.list[1].v.num = verbcache_hit;
    v.v.list[2].type = TYPE_INT;
    v.v.list[2].v.num = verbcache_neg_hit;
    v.v.list[3].type = TYPE_INT;
    v.v.list[3].v.num = verbcache_miss;
    v.v.list[4].type = TYPE_INT;
    v.v.list[4].v.num = verb_generation;
    vv = (v.v.list[5] = new_list(VC_CACHE_STATS_MAX + 1));
    for (i = 0; i < VC_CACHE_STATS_MAX + 1; i++) {
	vv.v.list[i + 1].type = TYPE_INT;
	vv.v.list[i + 1].v.num = histogram[i];
    }
    return v;
}

void
FlatFileDatabase::log_cache_stats(void)
{
    int i, depth, histogram[VC_CACHE_STATS_MAX + 1];
    vc_entry *vc;

    for (i = 0; i < VC_CACHE_STATS_MAX + 1; i++) {
	histogram[i] = 0;
    }

    for (i = 0; i < vc_size; i++) {
	depth = 0;
	for (vc = vc_table[i]; vc; vc = vc->next)
	    depth++;
	if (depth > VC_CACHE_STATS_MAX)
	    depth = VC_CACHE_STATS_MAX;
	histogram[depth]++;
    }

    oklog("Verb cache stat summary: %d hits, %d misses, %d generations\n",
	  verbcache_hit, verbcache_miss, verb_generation);
    oklog("Depth   Count\n");
    for (i = 0; i < VC_CACHE_STATS_MAX + 1; i++)
	oklog("%-5d   %-5d\n", i, histogram[i]);
    oklog("---\n");
}


/*
 * Used by `find_callable_verb' once a suitable starting point
 * is found.  The function iterates through all ancestors looking
 * for a matching verbdef.
 */
FlatFileDatabase::verbdef_definer_data
FlatFileDatabase::find_callable_verbdef(Object *start, const char *verb)
{
    Object *o = NULL;
    Verbdef *v = NULL;

    if ((v = find_verbdef_by_name(start, verb, 1)) != NULL) {
	struct verbdef_definer_data data;
	data.o = start;
	data.v = v;
	return data;
    }

    Var stack = enlist_var(var_ref(start->parents));

    while (listlength(stack) > 0) {
	Var top;

	POP_TOP(top, stack);

	o = priv_find_object(top.v.obj);
	free_var(top);

	if (!o) /* if it's invalid, AKA $nothing */
	    continue;

	if ((v = find_verbdef_by_name(o, verb, 1)) != NULL)
	    break;

	if (TYPE_OBJ == o->parents.type)
	    stack = listinsert(stack, var_ref(o->parents), 1);
	else
	    stack = listconcat(var_ref(o->parents), stack);
    }

    free_var(stack);

    struct verbdef_definer_data data;
    data.o = o;
    data.v = v;
    return data;
}

/* does NOT consume `recv' and `verb' */
db_verb_handle
FlatFileDatabase::find_callable_verb(Var recv, const char *verb)
{
    if (!recv.is_object())
	panic("DB_FIND_CALLABLE_VERB: Not an object!");

    Object *o;
    vc_entry *new_vc;
    db_verb_handle vh;

    /*
     * First, find the `first_parent_with_verbs'.  This is the first
     * ancestor of a parent that actually defines a verb.  If I define
     * verbs, then `first_parent_with_verbs' is me.  Otherwise,
     * iterate through each parent in turn, find the first ancestor
     * with verbs, and then try to find the verb starting at that
     * point.
     */
    Var stack = new_list(0);
    stack = listappend(stack, var_ref(recv));

    try_again:
    while (listlength(stack) > 0) {
	Var top;

	POP_TOP(top, stack);

	if (top.is_object() && is_valid(top)) {
	    o = priv_dereference(top);
	    if (o->verbdefs == NULL) {
		/* keep looking */
		stack = (TYPE_OBJ == o->parents.type)
		        ? listinsert(stack, var_ref(o->parents), 1)
		        : listconcat(var_ref(o->parents), stack);
		free_var(top);
		continue;
	    }
	}
	else {
	    /* just consume it */
	    free_var(top);
	    continue;
	}

	free_var(top);

	assert(o != NULL);

	unsigned long first_parent_with_verbs = (unsigned long)o;

	/* found something with verbdefs, now check the cache */
	unsigned int hash, bucket;
	vc_entry *vc;

	if (vc_table == NULL)
	    make_vc_table(DEFAULT_VC_SIZE);

	hash = str_hash(verb) ^ (~first_parent_with_verbs);	/* ewww, but who cares */
	bucket = hash % vc_size;

	for (vc = vc_table[bucket]; vc; vc = vc->next) {
	    if (hash == vc->hash
		&& o == vc->object && !mystrcasecmp(verb, vc->verbname)) {
		/* we haaave a winnaaah */
		if (vc->h.verbdef) {
		    verbcache_hit++;
		    vh.ptr = &vc->h;
		} else {
		    verbcache_neg_hit++;
		    vh.ptr = 0;
		}
		if (vh.ptr) {
		    free_var(stack);
		    return vh;
		}
		goto try_again;
	    }
	}

	/* a swing and a miss */
	verbcache_miss++;


	/*
	 * Add the entry to the verbcache whether we find it or not.  This
	 * means we do "negative caching", keeping track of failed lookups
	 * so that repeated failures hit the cache instead of going
	 * through a lookup.
	 */
	new_vc = (vc_entry *)mymalloc(sizeof(vc_entry), M_VC_ENTRY);

	new_vc->hash = hash;
	new_vc->object = o;
	new_vc->verbname = str_dup(verb);
	new_vc->h.verbdef = NULL;
	new_vc->next = vc_table[bucket];
	vc_table[bucket] = new_vc;

	struct verbdef_definer_data data = find_callable_verbdef(o, verb);
	if (data.o != NULL && data.v != NULL) {

	    free_var(stack);

	    new_vc->h.definer = data.o;
	    new_vc->h.verbdef = data.v;
	    vh.ptr = &new_vc->h;
	    return vh;
	}

    }

    free_var(stack);

    /*
     * note that the verbcache has cleared h.verbdef, so it defaults to a
     * "miss" cache if the for loop doesn't win
     */
    vh.ptr = 0;

    return vh;
}

db_verb_handle
FlatFileDatabase::find_defined_verb(Var obj, const char *vname, int allow_numbers)
{
    Object *o = priv_dereference(obj);
    Verbdef *v;
    char *p;
    int num, i;
    static handle h;
    db_verb_handle vh;

    if (!allow_numbers ||
	(num = strtol(vname, &p, 10),
	 (isspace(*vname) || *p != '\0')))
	num = -1;

    for (i = 0, v = o->verbdefs; v; v = v->next, i++)
	if (i == num || verbcasecmp(v->name, vname))
	    break;

    if (v) {
	h.definer = o;
	h.verbdef = v;
	vh.ptr = &h;

	return vh;
    }
    vh.ptr = 0;

    return vh;
}

db_verb_handle
FlatFileDatabase::find_indexed_verb(Var obj, unsigned index)
{
    Object *o = priv_dereference(obj);
    Verbdef *v;
    unsigned i;
    static handle h;
    db_verb_handle vh;

    for (v = o->verbdefs, i = 0; v; v = v->next)
	if (++i == index) {
	    h.definer = o;
	    h.verbdef = v;
	    vh.ptr = &h;

	    return vh;
	}
    vh.ptr = 0;

    return vh;
}

Var
FlatFileDatabase::verb_definer(db_verb_handle vh)
{
    Var r;
    handle *h = (handle *) vh.ptr;

    if (h && h->definer) {
	if (h->definer->id > NOTHING) {
	    r.type = TYPE_OBJ;
	    r.v.obj = h->definer->id;
	}
	else {
	    r.type = TYPE_ANON;
	    r.v.anon = h->definer;
	}
	return r;
    }

    panic("DB_VERB_DEFINER: Null handle!");
    return r;
}

const char *
FlatFileDatabase::verb_names(db_verb_handle vh)
{
    handle *h = (handle *) vh.ptr;

    if (h)
	return h->verbdef->name;

    panic("DB_VERB_NAMES: Null handle!");
    return 0;
}

void
FlatFileDatabase::set_verb_names(db_verb_handle vh, const char *names)
{
    handle *h = (handle *) vh.ptr;

    priv_affected_callable_verb_lookup();

    if (h) {
	if (h->verbdef->name)
	    free_str(h->verbdef->name);
	h->verbdef->name = names;
    } else
	panic("DB_SET_VERB_NAMES: Null handle!");
}

Objid
FlatFileDatabase::verb_owner(db_verb_handle vh)
{
    handle *h = (handle *) vh.ptr;

    if (h)
	return h->verbdef->owner;

    panic("DB_VERB_OWNER: Null handle!");
    return 0;
}

void
FlatFileDatabase::set_verb_owner(db_verb_handle vh, Objid owner)
{
    handle *h = (handle *) vh.ptr;

    if (h)
	h->verbdef->owner = owner;
    else
	panic("DB_SET_VERB_OWNER: Null handle!");
}

unsigned
FlatFileDatabase::verb_flags(db_verb_handle vh)
{
    handle *h = (handle *) vh.ptr;

    if (h)
	return h->verbdef->perms & PERMMASK;

    panic("DB_VERB_FLAGS: Null handle!");
    return 0;
}

void
FlatFileDatabase::set_verb_flags(db_verb_handle vh, unsigned flags)
{
    handle *h = (handle *) vh.ptr;

    priv_affected_callable_verb_lookup();

    if (h) {
	h->verbdef->perms &= ~PERMMASK;
	h->verbdef->perms |= flags;
    } else
	panic("DB_SET_VERB_FLAGS: Null handle!");
}

Program *
FlatFileDatabase::verb_program(db_verb_handle vh)
{
    handle *h = (handle *) vh.ptr;

    if (h) {
	Program *p = h->verbdef->program;

	return p ? p : null_program();
    }
    panic("DB_VERB_PROGRAM: Null handle!");
    return 0;
}

void
FlatFileDatabase::set_verb_program(db_verb_handle vh, Program * program)
{
    handle *h = (handle *) vh.ptr;

    if (h) {
	if (h->verbdef->program)
	    free_program(h->verbdef->program);
	h->verbdef->program = program;
    } else
	panic("DB_SET_VERB_PROGRAM: Null handle!");
}

void
FlatFileDatabase::verb_arg_specs(db_verb_handle vh,
	     db_arg_spec * dobj, db_prep_spec * prep, db_arg_spec * iobj)
{
    handle *h = (handle *) vh.ptr;

    if (h) {
	*dobj = (db_arg_spec)((h->verbdef->perms >> DOBJSHIFT) & OBJMASK);
	*prep = (db_prep_spec)h->verbdef->prep;
	*iobj = (db_arg_spec)((h->verbdef->perms >> IOBJSHIFT) & OBJMASK);
    } else
	panic("DB_VERB_ARG_SPECS: Null handle!");
}

void
FlatFileDatabase::set_verb_arg_specs(db_verb_handle vh,
		   db_arg_spec dobj, db_prep_spec prep, db_arg_spec iobj)
{
    handle *h = (handle *) vh.ptr;

    priv_affected_callable_verb_lookup();

    if (h) {
	h->verbdef->perms = ((h->verbdef->perms & PERMMASK)
			     | (dobj << DOBJSHIFT)
			     | (iobj << IOBJSHIFT));
	h->verbdef->prep = prep;
    } else
	panic("DB_SET_VERB_ARG_SPECS: Null handle!");
}

int
FlatFileDatabase::verb_allows(db_verb_handle h, Objid progr, db_verb_flag flag)
{
    return ((verb_flags(h) & flag)
	    || progr == verb_owner(h)
	    || is_wizard(progr));
}
