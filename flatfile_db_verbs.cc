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

#include <string>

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
#include "streams.h"
#include "utils.h"


/*********** Verbs ***********/


static char unloaded_program_marker;
Program *const FlatFileDatabase::unloaded_program =
    (Program *) &unloaded_program_marker;

/*********** Verb references ***********/

VerbRef
FlatFileDatabase::make_verb_ref(Object *o, int index)
{
    VerbRef r;

    r.definer = object_var(o);
    r.index = index;

    return r;
}

Verbdef *
FlatFileDatabase::verbdef_of(const VerbRef& r, const char *who)
{
    Object *o = priv_dereference(r.definer);

    if (!o || r.index < 0 || r.index >= o->nverbdefs)
	panic_verb_ref(who);

    return &o->verbdefs[r.index];
}

void
FlatFileDatabase::panic_verb_ref(const char *who)
{
    Stream *s = new_stream(100);

    stream_printf(s, "%s: Invalid verb reference!", who);
    panic(reset_stream(s));
}

void
FlatFileDatabase::priv_free_verbdefs(Object *o)
{
    int i;

    for (i = 0; i < o->nverbdefs; i++) {
	Verbdef *v = &o->verbdefs[i];

	priv_free_program(v);
	if (!v->name.is_null())
	    free_str(v->name);
    }
    if (o->verbdefs)
	myfree(o->verbdefs, M_VERBDEF);
    o->verbdefs = 0;
    o->nverbdefs = 0;
}


/*********** Verbs ***********/

int
FlatFileDatabase::add_verb(Var obj, Str vnames, Objid owner, unsigned flags,
	    db_arg_spec dobj, db_prep_spec prep, db_arg_spec iobj)
{
    Object *o = priv_dereference(obj);
    Verbdef *newdefs, *newv;

    priv_affected_callable_verb_lookup();

    newdefs = (Verbdef *)mymalloc((o->nverbdefs + 1) * sizeof(Verbdef), M_VERBDEF);
    if (o->nverbdefs > 0)
	memcpy(newdefs, o->verbdefs, o->nverbdefs * sizeof(Verbdef));
    if (o->verbdefs)
	myfree(o->verbdefs, M_VERBDEF);
    o->verbdefs = newdefs;

    newv = &o->verbdefs[o->nverbdefs++];
    newv->name = vnames;
    newv->owner = owner;
    newv->perms = flags | (dobj << DOBJSHIFT) | (iobj << IOBJSHIFT);
    newv->prep = prep;
    newv->program = 0;
    note_changed(o, CH_VERBS);

    return o->nverbdefs;
}

int
FlatFileDatabase::find_verbdef_by_name(Object * o, StrView vname, int check_x_bit)
{
    int i;

    for (i = 0; i < o->nverbdefs; i++) {
	Verbdef *v = &o->verbdefs[i];

	if (verbcasecmp(v->name, vname)
	    && (!check_x_bit || (v->perms & VF_EXEC)))
	    return i;
    }

    return -1;
}

Var
FlatFileDatabase::all_verb_names(Var obj)
{
    Object *o = priv_dereference(obj);
    Var r = new_list(o->nverbdefs);
    int i;

    for (i = 0; i < o->nverbdefs; i++) {
	r.v.list[i + 1].type = TYPE_STR;
	r.v.list[i + 1].v.str = str_ref(o->verbdefs[i].name);
    }

    return r;
}

void
FlatFileDatabase::delete_verb(const VerbRef& vr)
{
    Object *o = priv_dereference(vr.definer);
    Verbdef *v = verbdef_of(vr, "DB_DELETE_VERB");

    priv_affected_callable_verb_lookup();

    /* The verbs after this one change position, and an unloaded program
     * is found by its position.
     */
    need_all_programs(o);

    priv_free_program(v);
    if (!v->name.is_null())
	free_str(v->name);

    o->nverbdefs--;
    if (vr.index < o->nverbdefs)
	memmove(&o->verbdefs[vr.index], &o->verbdefs[vr.index + 1],
		(o->nverbdefs - vr.index) * sizeof(Verbdef));
    if (o->nverbdefs == 0) {
	myfree(o->verbdefs, M_VERBDEF);
	o->verbdefs = 0;
    }
    note_changed(o, CH_VERBS);
}

std::optional<VerbRef>
FlatFileDatabase::find_command_verb(Objid oid, StrView verb,
		     db_arg_spec dobj, unsigned prep, db_arg_spec iobj)
{
    Object *o;
    Var ancestors;
    Var ancestor;
    int i, c, vi;

    ancestors = this->ancestors(Var::new_obj(oid), true);

    FOR_EACH(ancestor, ancestors, i, c) {
	o = priv_find_object(ancestor.v.obj);
	for (vi = 0; vi < o->nverbdefs; vi++) {
	    Verbdef *v = &o->verbdefs[vi];
	    db_arg_spec vdobj = (db_arg_spec)((v->perms >> DOBJSHIFT) & OBJMASK);
	    db_arg_spec viobj = (db_arg_spec)((v->perms >> IOBJSHIFT) & OBJMASK);

	    if (verbcasecmp(v->name, verb)
		&& (vdobj == ASPEC_ANY || vdobj == dobj)
		&& (v->prep == PREP_ANY || v->prep == prep)
		&& (viobj == ASPEC_ANY || viobj == iobj)) {
		free_var(ancestors);
		return make_verb_ref(o, vi);
	    }
	}
    }

    free_var(ancestors);

    return std::nullopt;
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
 * for a matching verbdef.  On success, `data.o' is the definer and
 * `data.index' the verb's position; otherwise `data.index' is -1.
 */
FlatFileDatabase::verbdef_definer_data
FlatFileDatabase::find_callable_verbdef(Object *start, StrView verb)
{
    Object *o = NULL;
    int index;
    verbdef_definer_data data;

    if ((index = find_verbdef_by_name(start, verb, 1)) >= 0) {
	data.o = start;
	data.index = index;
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

	if ((index = find_verbdef_by_name(o, verb, 1)) >= 0)
	    break;

	if (TYPE_OBJ == o->parents.type)
	    stack = listinsert(stack, var_ref(o->parents), 1);
	else
	    stack = listconcat(var_ref(o->parents), stack);
    }

    free_var(stack);

    data.o = o;
    data.index = index;
    return data;
}

/* does NOT consume `recv' and `verb' */
std::optional<VerbRef>
FlatFileDatabase::find_callable_verb(Var recv, StrView verb)
{
    if (!recv.is_object())
	panic("DB_FIND_CALLABLE_VERB: Not an object!");

    Object *o;
    vc_entry *new_vc;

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
	    if (o->nverbdefs == 0) {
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
		&& o == vc->object && str_caseeq(verb, vc->verbname)) {
		/* we haaave a winnaaah */
		if (vc->index >= 0) {
		    verbcache_hit++;
		    free_var(stack);
		    return make_verb_ref(vc->definer, vc->index);
		}
		verbcache_neg_hit++;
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
	new_vc->verbname = str_new(verb);
	new_vc->definer = NULL;
	new_vc->index = -1;
	new_vc->next = vc_table[bucket];
	vc_table[bucket] = new_vc;

	verbdef_definer_data data = find_callable_verbdef(o, verb);
	if (data.o != NULL && data.index >= 0) {

	    free_var(stack);

	    new_vc->definer = data.o;
	    new_vc->index = data.index;
	    return make_verb_ref(data.o, data.index);
	}

    }

    free_var(stack);

    /*
     * note that the verbcache has set index to -1, so it defaults to a
     * "miss" cache if the for loop doesn't win
     */
    return std::nullopt;
}

std::optional<VerbRef>
FlatFileDatabase::find_defined_verb(Var obj, StrView vname, int allow_numbers)
{
    Object *o = priv_dereference(obj);
    char *p;
    int num, i;

    /* a verb may be named by its number, written with nothing else */
    std::string text(vname.p, vname.len);

    if (!allow_numbers || vname.has_nul() ||
	(num = strtol(text.c_str(), &p, 10),
	 (isspace((unsigned char) text[0]) || *p != '\0')))
	num = -1;

    for (i = 0; i < o->nverbdefs; i++)
	if (i == num || verbcasecmp(o->verbdefs[i].name, vname))
	    return make_verb_ref(o, i);

    return std::nullopt;
}

std::optional<VerbRef>
FlatFileDatabase::find_indexed_verb(Var obj, unsigned index)
{
    Object *o = priv_dereference(obj);

    if (index >= 1 && index <= (unsigned) o->nverbdefs)
	return make_verb_ref(o, index - 1);

    return std::nullopt;
}

Str
FlatFileDatabase::verb_names(const VerbRef& vr)
{
    return str_ref(verbdef_of(vr, "DB_VERB_NAMES")->name);
}

void
FlatFileDatabase::set_verb_names(const VerbRef& vr, Str names)
{
    Verbdef *v = verbdef_of(vr, "DB_SET_VERB_NAMES");

    priv_affected_callable_verb_lookup();

    if (!v->name.is_null())
	free_str(v->name);
    v->name = names;
    note_changed_verb(priv_dereference(vr.definer), vr.index);
}

Objid
FlatFileDatabase::verb_owner(const VerbRef& vr)
{
    return verbdef_of(vr, "DB_VERB_OWNER")->owner;
}

void
FlatFileDatabase::set_verb_owner(const VerbRef& vr, Objid owner)
{
    verbdef_of(vr, "DB_SET_VERB_OWNER")->owner = owner;
    note_changed_verb(priv_dereference(vr.definer), vr.index);
}

unsigned
FlatFileDatabase::verb_flags(const VerbRef& vr)
{
    return verbdef_of(vr, "DB_VERB_FLAGS")->perms & PERMMASK;
}

void
FlatFileDatabase::set_verb_flags(const VerbRef& vr, unsigned flags)
{
    Verbdef *v = verbdef_of(vr, "DB_SET_VERB_FLAGS");

    priv_affected_callable_verb_lookup();

    v->perms &= ~PERMMASK;
    v->perms |= flags;
    note_changed_verb(priv_dereference(vr.definer), vr.index);
}

Program *
FlatFileDatabase::verb_program(const VerbRef& vr)
{
    Object *o = priv_dereference(vr.definer);
    Program *p;

    verbdef_of(vr, "DB_VERB_PROGRAM");
    p = need_program(o, vr.index);
    if (p == unloaded_program)	/* it could not be loaded */
	return program_ref(unloadable_program());

    return program_ref(p ? p : null_program());
}

void
FlatFileDatabase::set_verb_program(const VerbRef& vr, Program * program)
{
    Verbdef *v = verbdef_of(vr, "DB_SET_VERB_PROGRAM");

    priv_free_program(v);
    v->program = program;
    note_changed_verb(priv_dereference(vr.definer), vr.index);
}

void
FlatFileDatabase::verb_arg_specs(const VerbRef& vr,
	     db_arg_spec * dobj, db_prep_spec * prep, db_arg_spec * iobj)
{
    Verbdef *v = verbdef_of(vr, "DB_VERB_ARG_SPECS");

    *dobj = (db_arg_spec)((v->perms >> DOBJSHIFT) & OBJMASK);
    *prep = (db_prep_spec)v->prep;
    *iobj = (db_arg_spec)((v->perms >> IOBJSHIFT) & OBJMASK);
}

void
FlatFileDatabase::set_verb_arg_specs(const VerbRef& vr,
		   db_arg_spec dobj, db_prep_spec prep, db_arg_spec iobj)
{
    Verbdef *v = verbdef_of(vr, "DB_SET_VERB_ARG_SPECS");

    priv_affected_callable_verb_lookup();

    v->perms = ((v->perms & PERMMASK)
		| (dobj << DOBJSHIFT)
		| (iobj << IOBJSHIFT));
    v->prep = prep;
    note_changed_verb(priv_dereference(vr.definer), vr.index);
}

int
FlatFileDatabase::verb_allows(const VerbRef& h, Objid progr, db_verb_flag flag)
{
    return ((verb_flags(h) & flag)
	    || progr == verb_owner(h)
	    || is_wizard(progr));
}
