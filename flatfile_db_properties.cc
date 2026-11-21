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
 * Routines for manipulating properties on DB objects
 *****************************************************************************/

#include <assert.h>

#include "collection.h"
#include "config.h"
#include "flatfile_db.h"
#include "list.h"
#include "server.h"
#include "storage.h"
#include "streams.h"
#include "utils.h"

Propdef
FlatFileDatabase::priv_new_propdef(Str name)
{
    Propdef newprop;

    newprop.name = str_ref(name);
    newprop.hash = str_hash(name.c_str());
    return newprop;
}

/*
 * Finds the offset of the properties defined on `target' in `this'.
 * Returns -1 if `target' is not an ancestor of `this'.
 */
int
FlatFileDatabase::properties_offset(Var target, Var _this)
{
    Var ancestor, ancestors;
    int i, c, offset = 0;
    Object *o;

    ancestors = this->ancestors(_this, true);

    FOR_EACH(ancestor, ancestors, i, c) {
	if (equality(target, ancestor, 0))
	    break;
	o = priv_dereference(ancestor);
	offset += o->propdefs.cur_length;
    }

    free_var(ancestors);

    return i <= c ? offset : -1;
}

/*
 * Returns true iff `o' defines a property named `pname'.
 */
int
FlatFileDatabase::property_defined_at(const char *pname, int phash, Object *o)
{
    Proplist *props = &(o->propdefs);
    int length = props->cur_length;
    int i;

    for (i = 0; i < length; i++)
	if (props->l[i].hash == phash
	    && !mystrcasecmp(props->l[i].name.c_str(), pname))
	    return 1;

    return 0;
}

/*
 * Return true iff some descendant of `o' defines a property named
 * `pname'.
 */
int
FlatFileDatabase::property_defined_at_or_below(const char *pname, int phash, Object *o)
{
    Proplist *props = &(o->propdefs);
    int length = props->cur_length;
    int i;

    for (i = 0; i < length; i++)
	if (props->l[i].hash == phash
	    && !mystrcasecmp(props->l[i].name.c_str(), pname))
	    return 1;

    Var children = o->children;
    for (i = 1; i <= children.v.list[0].v.num; i++) {
	Object *child = priv_dereference(children.v.list[i]);
	if (property_defined_at_or_below(pname, phash, child))
	    return 1;
    }

    return 0;
}

void
FlatFileDatabase::insert_prop2(Var obj, int pos, Pval pval)
{
    Object *o = priv_dereference(obj);
    Pval *new_propval;
    int i, nprops;

    need_propvals(o);
    nprops = ++o->nval;
    new_propval = (Pval *)mymalloc(nprops * sizeof(Pval), M_PVAL);

    priv_assign_nonce(o);

    for (i = 0; i < pos; i++)
	new_propval[i] = o->propval[i];

    new_propval[pos] = pval;
    new_propval[pos].var = var_ref(pval.var);
    if (new_propval[pos].perms & PF_CHOWN)
	new_propval[pos].owner = o->owner;

    for (i = pos + 1; i < nprops; i++)
	new_propval[i] = o->propval[i - 1];

    if (o->propval)
	myfree(o->propval, M_PVAL);
    o->propval = new_propval;
    note_changed(o, CH_PROPVALS);
}

void
FlatFileDatabase::insert_prop(Objid oid, int pos, Pval pval)
{
    insert_prop2(Var::new_obj(oid), pos, pval);
}

void
FlatFileDatabase::insert_prop_recursively(Objid root, int prop_pos, Pval pv)
{
    insert_prop(root, prop_pos, pv);

    pv.var.type = TYPE_CLEAR;	/* do after initial insert_prop so only
				   children will be TYPE_CLEAR */

    Var descendant, descendants = this->descendants(Var::new_obj(root), false);
    int i, c, offset = 0;
    int offsets[listlength(descendants)];

    FOR_EACH(descendant, descendants, i, c) {
	offset = properties_offset(Var::new_obj(root), descendant);
	offsets[i - 1] = offset;
    }

    FOR_EACH(descendant, descendants, i, c) {
	offset = offsets[i - 1];
	insert_prop(descendant.v.obj, offset + prop_pos, pv);
    }

    free_var(descendants);
}

int
FlatFileDatabase::add_propdef(Var obj, Str pname, Var value, Objid owner,
	       unsigned flags)
{
    Object *o;
    Pval pval;
    int i;

    o = priv_dereference(obj);

    if (find_property(obj, pname.c_str(), 0)
	|| property_defined_at_or_below(pname.c_str(), str_hash(pname.c_str()), o))
	return 0;

    need_subtree(obj);		/* their property layouts change */

    if (o->propdefs.cur_length == o->propdefs.max_length) {
	Propdef *old_props = o->propdefs.l;
	int new_size = (o->propdefs.max_length == 0
			? 8 : 2 * o->propdefs.max_length);

	o->propdefs.l = (Propdef *)mymalloc(new_size * sizeof(Propdef), M_PROPDEF);
	for (i = 0; i < o->propdefs.max_length; i++)
	    o->propdefs.l[i] = old_props[i];
	o->propdefs.max_length = new_size;

	if (old_props)
	    myfree(old_props, M_PROPDEF);
    }
    o->propdefs.l[o->propdefs.cur_length++] = priv_new_propdef(pname);
    note_changed(o, CH_PROPDEFS);

    pval.var = value;
    pval.owner = owner;
    pval.perms = flags;
    pval.cache = 0;

    /* anonymous objects can't have children */
    if (TYPE_OBJ == obj.type)
	insert_prop_recursively(obj.v.obj, o->propdefs.cur_length - 1, pval);
    else
	insert_prop2(obj, o->propdefs.cur_length - 1, pval);

    return 1;
}

int
FlatFileDatabase::rename_propdef(Var obj, const char *old, Str _new)
{
    Object *o = priv_dereference(obj);
    Proplist *props = &(o->propdefs);
    int hash = str_hash(old);
    int count = props->cur_length;
    int i;

    for (i = 0; i < count; i++) {
	Propdef p;

	p = props->l[i];
	if (p.hash == hash && !mystrcasecmp(p.name.c_str(), old)) {
	    if (mystrcasecmp(old, _new.c_str()) != 0) {	/* not changing just the case */
		if (find_property(obj, _new.c_str(), 0)
		    || property_defined_at_or_below(_new.c_str(), str_hash(_new.c_str()), o))
		    return 0;
	    }
	    need_subtree(obj);	/* stored values are found by name */
	    free_str(props->l[i].name);
	    props->l[i].name = str_ref(_new);
	    props->l[i].hash = str_hash(_new.c_str());
	    note_changed(o, CH_PROPDEFS);

	    return 1;
	}
    }

    return 0;
}

void
FlatFileDatabase::remove_prop2(Var obj, int pos)
{
    Object *o = priv_dereference(obj);
    Pval *new_propval;
    int i, nprops;

    need_propvals(o);
    nprops = --o->nval;

    priv_assign_nonce(o);

    free_var(o->propval[pos].var);	/* free deleted property */

    if (nprops) {
	new_propval = (Pval *)mymalloc(nprops * sizeof(Pval), M_PVAL);
	for (i = 0; i < pos; i++)
	    new_propval[i] = o->propval[i];
	for (i = pos; i < nprops; i++)
	    new_propval[i] = o->propval[i + 1];
    } else
	new_propval = 0;

    if (o->propval)
	myfree(o->propval, M_PVAL);
    o->propval = new_propval;
    note_changed(o, CH_PROPVALS);
}

void
FlatFileDatabase::remove_prop(Objid oid, int pos)
{
    remove_prop2(Var::new_obj(oid), pos);
}

void
FlatFileDatabase::remove_prop_recursively(Objid root, int prop_pos)
{
    remove_prop(root, prop_pos);

    Var descendant, descendants = this->descendants(Var::new_obj(root), false);
    int i, c, offset = 0;
    int offsets[listlength(descendants)];

    FOR_EACH(descendant, descendants, i, c) {
	offset = properties_offset(Var::new_obj(root), descendant);
	offsets[i - 1] = offset;
    }

    FOR_EACH(descendant, descendants, i, c) {
	offset = offsets[i - 1];
	remove_prop(descendant.v.obj, offset + prop_pos);
    }

    free_var(descendants);
}

int
FlatFileDatabase::delete_propdef(Var obj, const char *pname)
{
    Object *o = priv_dereference(obj);
    Proplist *props = &(o->propdefs);
    int hash = str_hash(pname);
    int count = props->cur_length;
    int max = props->max_length;
    int i, j;

    for (i = 0; i < count; i++) {
	Propdef p;

	p = props->l[i];
	if (p.hash == hash && !mystrcasecmp(p.name.c_str(), pname)) {
	    need_subtree(obj);	/* their property layouts change */

	    if (!p.name.is_null())
		free_str(p.name);

	    if (max > 8 && props->cur_length <= ((max * 3) / 8)) {
		int new_size = max / 2;
		Propdef *new_props;

		new_props = (Propdef *)mymalloc(new_size * sizeof(Propdef), M_PROPDEF);

		for (j = 0; j < i; j++)
		    new_props[j] = props->l[j];
		for (j = i + 1; j < count; j++)
		    new_props[j - 1] = props->l[j];

		myfree(props->l, M_PROPDEF);
		props->l = new_props;
		props->max_length = new_size;
	    } else
		for (j = i + 1; j < count; j++)
		    props->l[j - 1] = props->l[j];

	    props->cur_length--;
	    note_changed(o, CH_PROPDEFS);

	    /* anonymous objects can't have children */
	    if (TYPE_OBJ == obj.type)
		remove_prop_recursively(obj.v.obj, i);
	    else
              remove_prop2(obj, i);

	    return 1;
	}
    }

    return 0;
}

Var
FlatFileDatabase::all_propdef_names(Var obj)
{
    Object *o = priv_dereference(obj);
    int i, len = o->propdefs.cur_length;
    Var r = new_list(len);

    for (i = 0; i < len; i++) {
	r.v.list[i + 1].type = TYPE_STR;
	r.v.list[i + 1].v.str = str_ref(o->propdefs.l[i].name);
    }

    return r;
}

void
FlatFileDatabase::for_each_propval(Var obj, const std::function<void(Var)>& f)
{
    Object *o = priv_dereference(obj);
    unsigned int i;

    need_propvals(o);
    for (i = 0; i < o->nval; i++)
	f(o->propval[i].var);
}


void
FlatFileDatabase::get_bi_value(Object *o, enum bi_prop built_in, Var * value)
{
    switch (built_in) {
    case BP_NAME:
	value->type = TYPE_STR;
	value->v.str = str_ref(priv_object_name(o));
	break;
    case BP_OWNER:
	value->type = TYPE_OBJ;
	value->v.obj = priv_object_owner(o);
	break;
    case BP_PROGRAMMER:
	value->type = TYPE_INT;
	value->v.num = priv_object_has_flag(o, FLAG_PROGRAMMER);
	break;
    case BP_WIZARD:
	value->type = TYPE_INT;
	value->v.num = priv_object_has_flag(o, FLAG_WIZARD);
	break;
    case BP_R:
	value->type = TYPE_INT;
	value->v.num = priv_object_has_flag(o, FLAG_READ);
	break;
    case BP_W:
	value->type = TYPE_INT;
	value->v.num = priv_object_has_flag(o, FLAG_WRITE);
	break;
    case BP_F:
	value->type = TYPE_INT;
	value->v.num = priv_object_has_flag(o, FLAG_FERTILE);
	break;
    case BP_A:
	value->type = TYPE_INT;
	value->v.num = priv_object_has_flag(o, FLAG_ANONYMOUS);
	break;
    case BP_LOCATION:
	*value = var_ref(priv_object_location(o));
	break;
    case BP_CONTENTS:
	*value = var_ref(priv_object_contents(o));
	break;
    default:
	panic("Unknown built-in property in GET_BI_VALUE!");
    }
}

Pval *
FlatFileDatabase::pval_of(const PropRef& r, const char *who)
{
    Object *o = (r.built_in || r.slot < 0) ? 0 : priv_dereference(r.target);

    if (o)
	need_slots(o);
    if (!o || (unsigned) r.slot >= o->nval) {
	Stream *s = new_stream(100);

	stream_printf(s, "%s: Invalid property reference!", who);
	panic(reset_stream(s));
    }

    return o->propval + r.slot;
}

/* does NOT consume `obj' and `name' */
std::optional<PropRef>
FlatFileDatabase::find_property(Var obj, const char *name, Var *value)
{
    Object *o = priv_dereference(obj);
    int hash = str_hash(name);

    static struct {
	const char *name;
	enum bi_prop prop;
	int hash;
    } ptable[] = {
#define _ENTRY(P,p) { #p, BP_##P, 0 },
      BUILTIN_PROPERTIES(_ENTRY)
#undef _ENTRY
    };
    static int ptable_init = 0;
    PropRef h;
    Object *definer = 0;
    int i, n, slot = -1;

    if (!ptable_init) {
	for (i = 0; i < Arraysize(ptable); i++)
	    ptable[i].hash = str_hash(ptable[i].name);
	ptable_init = 1;
    }

    h.target = obj;
    h.definer = nothing;
    h.slot = -1;

    for (i = 0; i < Arraysize(ptable); i++) {
	if (ptable[i].hash == hash && !mystrcasecmp(name, ptable[i].name)) {
	    h.built_in = ptable[i].prop;
	    if (value)
		get_bi_value(o, h.built_in, value);
	    return h;
	}
    }

    h.built_in = BP_NONE;

    Var ancestor, ancestors = this->ancestors(obj, false);

    Proplist *props = &(o->propdefs);
    Propdef *defs = props->l;
    int length = props->cur_length;

    n = 0;

    for (i = 0; i < length; i++, n++) {
	if (defs[i].hash == hash && !mystrcasecmp(defs[i].name.c_str(), name)) {
		definer = o;
		slot = n;
		goto done;
	    }
	}

    Object *t;
    int ai, ac;

    FOR_EACH(ancestor, ancestors, ai, ac) {
	if (!is_valid(ancestor))
	    continue;

	t = priv_dereference(ancestor);

	props = &(t->propdefs);
	defs = props->l;
	length = props->cur_length;

	for (i = 0; i < length; i++, n++) {
	    if (defs[i].hash == hash && !mystrcasecmp(defs[i].name.c_str(), name)) {
		definer = t;
		slot = n;
		goto done;
	    }
	}
    }

 done:

    free_var(ancestors);

    if (!definer)
	return std::nullopt;

    h.definer = object_var(definer);
    h.slot = slot;

    if (value) {
	need_slots(o);
	Pval *prop = o->propval + slot;

	while (prop->var.type == TYPE_CLEAR) {
	    /* We take a few liberties at this point.  If a property
	     * value on an object is clear, then its `definer' must be
	     * a permanent (not an anonymous) object, because
	     * anonymous objects can't currently be parents of other
	     * objects.  Thus `new_obj()' below is okay.
	     */
	    if (TYPE_LIST == o->parents.type) {
		Var parent, parents = o->parents;
		int i2, c2, offset = 0;
		FOR_EACH(parent, parents, i2, c2)
		    if ((offset = properties_offset(Var::new_obj(definer->id), parent)) > -1)
			break;
		o = priv_find_object(parent.v.obj);
		need_slots(o);
		prop = o->propval + offset + i;
	    }
	    else if (TYPE_OBJ == o->parents.type && NOTHING != o->parents.v.obj) {
		int offset = properties_offset(Var::new_obj(definer->id), o->parents);
		o = priv_find_object(o->parents.v.obj);
		need_slots(o);
		prop = o->propval + offset + i;
	    }
	}
	need_value(o, prop - o->propval);
	*value = var_ref(prop->var);
    }

    return h;
}

int
FlatFileDatabase::is_property_defined_on(const PropRef& h, Var obj)
{
    return !h.built_in && priv_dereference(obj) == priv_dereference(h.definer);
}

Var
FlatFileDatabase::property_value(const PropRef& h)
{
    Var value;

    if (h.built_in)
	get_bi_value(priv_dereference(h.target), h.built_in, &value);
    else {
	Pval *prop = pval_of(h, "DB_PROPERTY_VALUE");

	need_value(priv_dereference(h.target), h.slot);
	value = var_ref(prop->var);
    }

    return value;
}

void
FlatFileDatabase::set_property_value(const PropRef& h, Var value)
{
    if (!h.built_in) {
	Pval *prop = pval_of(h, "DB_SET_PROPERTY_VALUE");
	Object *o = priv_dereference(h.target);

	if (prop->var.type == TYPE_UNLOADED)	/* no need to load it */
	    o->unloaded_values--;
	else
	    free_var(prop->var);
	prop->var = value;
	note_changed_slot(o, h.slot);
    } else {
	Object *o = priv_dereference(h.target);
	db_object_flag flag;

	switch (h.built_in) {
	case BP_NAME:
	    if (value.type != TYPE_STR)
		goto complain;
	    priv_set_object_name(o, value.v.str);
	    break;
	case BP_OWNER:
	    if (value.type != TYPE_OBJ)
		goto complain;
	    priv_set_object_owner(o, value.v.obj);
	    break;
	case BP_PROGRAMMER:
	    flag = FLAG_PROGRAMMER;
	    goto finish_flag;
	case BP_WIZARD:
	    flag = FLAG_WIZARD;
	    goto finish_flag;
	case BP_R:
	    flag = FLAG_READ;
	    goto finish_flag;
	case BP_W:
	    flag = FLAG_WRITE;
	    goto finish_flag;
	case BP_F:
	    flag = FLAG_FERTILE;
	    goto finish_flag;
	case BP_A:
	    flag = FLAG_ANONYMOUS;
	  finish_flag:
	    if (is_true(value))
		priv_set_object_flag(o, flag);
	    else
		priv_clear_object_flag(o, flag);
	    free_var(value);
	    break;
	case BP_LOCATION:
	case BP_CONTENTS:
	  complain:
	    panic("Inappropriate value in DB_SET_PROPERTY_VALUE!");
	    break;
	default:
	    panic("Unknown built-in property in DB_SET_PROPERTY_VALUE!");
	}
    }
}

Objid
FlatFileDatabase::property_owner(const PropRef& h)
{
    if (h.built_in) {
	panic("Built-in property in DB_PROPERTY_OWNER!");
	return NOTHING;
    } else {
	Pval *prop = pval_of(h, __func__);

	return prop->owner;
    }
}

void
FlatFileDatabase::set_property_owner(const PropRef& h, Objid oid)
{
    if (h.built_in)
	panic("Built-in property in DB_SET_PROPERTY_OWNER!");
    else {
	Pval *prop = pval_of(h, __func__);

	/* The value is written along with it. */
	need_value(priv_dereference(h.target), h.slot);
	prop->owner = oid;
	note_changed_slot(priv_dereference(h.target), h.slot);
    }
}

unsigned
FlatFileDatabase::property_flags(const PropRef& h)
{
    if (h.built_in) {
	panic("Built-in property in DB_PROPERTY_FLAGS!");
	return 0;
    } else {
	Pval *prop = pval_of(h, __func__);

	return prop->perms;
    }
}

void
FlatFileDatabase::set_property_flags(const PropRef& h, unsigned flags)
{
    if (h.built_in)
	panic("Built-in property in DB_SET_PROPERTY_FLAGS!");
    else {
	Pval *prop = pval_of(h, __func__);

	/* The value is written along with them. */
	need_value(priv_dereference(h.target), h.slot);
	prop->perms = flags;
	note_changed_slot(priv_dereference(h.target), h.slot);
    }
}

int
FlatFileDatabase::property_allows(const PropRef& h, Objid progr, db_prop_flag flag)
{
    return ((property_flags(h) & flag)
	    || progr == property_owner(h)
	    || is_wizard(progr));
}

/*
 * `parents' is the proposed set of new parents.  Ensure that object
 * `obj' or one of its descendants (or anonymous children) does not
 * define a property with the same name as one defined on `parents' or
 * any of their ancestors.  Ensure that none of the `parents' nor
 * their ancestors define a property with the same name.
 */
int
FlatFileDatabase::priv_check_properties_for_chparent(Var obj, Var parents, Var anon_kids)
{
    /* build a hypothetical list of ancestors from the supplied parents */
    /* `obj' must not be in any of `parents' ancestors */

    Var ancestors = new_list(0);
    Var stack = enlist_var(var_dup(parents));
    Var top;

    while (listlength(stack) > 0) {
	POP_TOP(top, stack);
	if (is_valid(top)) {
	    Var tmp = priv_dereference(top)->parents;
	    tmp = enlist_var(var_ref(tmp));
	    stack = listconcat(tmp, stack);
	    ancestors = setadd(ancestors, top);
	}
    }

    free_var(stack);

    int has_kids = (TYPE_LIST == anon_kids.type && listlength(anon_kids) > 0);
    Object *o2, *o3, *o = priv_dereference(obj);
    Proplist *props;
    Var ancestor;
    int i, c, x;
    int i2, c2;

    /* check props in descendants & anonymous children */

    FOR_EACH(ancestor, ancestors, i, c) {
	o2 = priv_dereference(ancestor);
	props = &o2->propdefs;

	for (x = 0; x < props->cur_length; x++) {
	    if (property_defined_at_or_below(props->l[x].name.c_str(),
					     props->l[x].hash,
					     o)) {
		free_var(ancestors);
		return 0;
	    }

	    if (has_kids) {
		FOR_EACH(obj, anon_kids, i2, c2) {
		    o3 = priv_dereference(obj);
		    if (property_defined_at(props->l[x].name.c_str(),
					    props->l[x].hash,
					    o3)) {
			free_var(ancestors);
			return 0;
		    }
		}
	    }
	}
    }

    /* check props in parents */

    FOR_EACH(ancestor, ancestors, i, c) {
	o2 = priv_dereference(ancestor);
	props = &o2->propdefs;

	FOR_EACH(obj, ancestors, i2, c2) {
	    if (equality(obj, ancestor, 0))
		continue;
	    o3 = priv_dereference(obj);
	    for (x = 0; x < props->cur_length; x++) {
		if (property_defined_at(props->l[x].name.c_str(),
					props->l[x].hash,
					o3)) {
		    free_var(ancestors);
		    return 0;
		}
	    }
	}
    }

    free_var(ancestors);
    return 1;
}

/*
 * Given lists of `old_ancestors' and `new_ancestors', fix the
 * properties of `obj' by 1) preserving properties whose definition is
 * present in both `old_ancestors' and `new_ancestors', 2) removing
 * all properties whose definition is not present in `new_ancestors',
 * and 3) adding new clear properties for properties whose definition
 * was added in `new_ancestors'.
 *
 * Consider the following graph.  The challenge is to figure out what
 * properties we must preserve when we chparent `a' to `c' (bypassing
 * `b' which is still a parent of `f').
 *
 *      x - m
 *     /     \
 *    z       a ----- b - c
 *     \     /       /
 *      y - n       /
 *           \     /
 *            e - f
 *
 * Ancestors Before
 *  m - a, b, c
 *  x - m, a, b, c
 *  n - a, b, c, e, f
 *  y - n, a, b, c, e, f
 *  z - x, m, a, b, c, y, n, e, f
 *
 * Ancestors After
 *  m - a, c
 *  x - m, a, c
 *  n - a, c, e, f, b
 *  y - n, a, c, e, f, b
 *  z - x, m, a, c, y, n, e, f, b
 *
 * Note that for `z', `b' is still an ancestor, however the path
 * changed from _through `x'_ to _through `y'_.  If `z' changed the
 * value of a property on `b', then that value should be preserved.
 * If the value of a property on `b' was clear, then access through
 * `x' will pick up the non-clear value from an ancestor based on the
 * new in inheritance path.  This applies to `y' and `n', as well.
 *
 * In short, in the case of `z', `y' and `n', the properties of `b'
 * should be preserved, even though `b' moved in the inheritance path.
 * The only thing that should change is the apparent value from clear
 * properties.
 *
 * Note!  Ownership of 'c' properties is a sticky issue -- however
 * ickyness exists in the single-inheritance implementation, too --
 * once ownership is established in a child via the `c' flag, it is
 * never revoked, even if the parent changes or the parent changes the
 * `c' flag!
 *
 * Implementation: for this object and all of its descendants,
 * calculate the set of old ancestors, the set of new ancestors, and
 * find their intersection.  The layout may change, but as we're
 * laying out the properties in memory, consult the intersection, and
 * preserve information about those properties.
 */
void
FlatFileDatabase::priv_fix_properties_after_chparent(Var obj, Var old_ancestors, Var new_ancestors, Var anon_kids)
{
    Object *o;
    Var ancestor;

    /*
     * Property values are laid corresponding to the order of
     * ancestors in the inheritance hierarchy.  The offsets arrays
     * hold the starting point of each sub-array.
     */
    int offset;
    int old_count, *old_offsets = (int *)mymalloc((listlength(old_ancestors) + 1) * sizeof(int), M_INT);
    int new_count, *new_offsets = (int *)mymalloc((listlength(new_ancestors) + 1) * sizeof(int), M_INT);
    int i1, c1;

    /* C arrays start at index 0, MOO arrays start at index 1 */

    offset = 0;
    FOR_EACH(ancestor, old_ancestors, i1, c1) {
	o = priv_dereference(ancestor);
	old_offsets[i1 - 1] = offset;
	offset += o->propdefs.cur_length;
    }
    old_count = old_offsets[i1 - 1] = offset;

    offset = 0;
    FOR_EACH(ancestor, new_ancestors, i1, c1) {
	o = priv_dereference(ancestor);
	new_offsets[i1 - 1] = offset;
	offset += o->propdefs.cur_length;
    }
    new_count = new_offsets[i1 - 1] = offset;

    /*
     * Iterate through the new ancestors.  Copy property values that
     * are in both the new ancestors and the old ancestors.
     * Otherwise, add new clear property values and delete any
     * remaining property values.
     */
    Object *me = priv_dereference(obj);
    Pval *new_propval = NULL;

    need_propvals(me);
    assert(old_count == me->nval);

    if (new_count != 0) {
	new_propval = (Pval *)mymalloc(new_count * sizeof(Pval), M_PVAL);
	int i2, c2, i3, c3;
	FOR_EACH(ancestor, new_ancestors, i2, c2) {
	    int n1 = new_offsets[i2 - 1];
	    int n2 = new_offsets[i2];
	    int l, x;
	    if ((l = ismember(ancestor, old_ancestors, 1)) > 0) {
		int o1 = old_offsets[l - 1];
		int o2 = old_offsets[l];
		for (x = o1; x < o2; x++, n1++) {
		    new_propval[n1].var = var_ref(me->propval[x].var);
		    new_propval[n1].owner = me->propval[x].owner;
		    new_propval[n1].perms = me->propval[x].perms;
		    new_propval[n1].cache = 0;
		}
	    }
	    else {
		Var parent, parents = enlist_var(var_ref(me->parents));
		FOR_EACH(parent, parents, i3, c3)
		    if (valid(parent.v.obj))
			if ((offset = properties_offset(ancestor, parent)) > -1)
			    break;
		free_var(parents);
		for (x = 0; n1 < n2; x++, n1++) {
		    need_propvals(priv_find_object(parent.v.obj));
		    Pval pv = priv_find_object(parent.v.obj)->propval[offset + x];
		    new_propval[n1].var = clear;
		    new_propval[n1].owner = pv.perms & PF_CHOWN ? me->owner : pv.owner;
		    new_propval[n1].perms = pv.perms;
		    new_propval[n1].cache = 0;
		}
	    }
	}
    }

    /*
     * Clean up.
     */
    int c;
    if (me->propval) {
	for (c = 0; c < old_count; c++)
	  free_var(me->propval[c].var);
	myfree(me->propval, M_PVAL);
    }
    me->propval = new_propval;
    me->nval = new_count;
    note_changed(me, CH_PROPVALS);

    priv_assign_nonce(me);

    myfree(old_offsets, M_INT);
    myfree(new_offsets, M_INT);

    /*
     * Recursively call priv_fix_properties_after_chparent for each
     * child.  For each child's parents assemble the old ancestors.
     * When we come to me (obj) as parent, use my old ancestors
     * instead of my new ancestors.
     */
    Var parent, child;
    int i4, c4, i5, c5, i6, c6;
    Var children;

    if (TYPE_LIST == anon_kids.type)
	children = listconcat(var_ref(me->children), var_ref(anon_kids));
    else
	children = var_ref(me->children);

    FOR_EACH(child, children, i4, c4) {
	Object *oc = priv_dereference(child);
	Var _new = new_list(1);
	Var old = new_list(1);
	_new.v.list[1] = var_ref(child);
	old.v.list[1] = var_ref(child);
	if (TYPE_LIST == oc->parents.type) {
	    FOR_EACH(parent, oc->parents, i5, c5) {
		Object *op = priv_find_object(parent.v.obj);
		if (op->id == obj.v.obj) {
		    Var tmp;
		    FOR_EACH(tmp, old_ancestors, i6, c6)
			old = setadd(old, var_ref(tmp));
		    FOR_EACH(tmp, new_ancestors, i6, c6)
			_new = setadd(_new, var_ref(tmp));
		}
		else {
		    Var tmp, all = this->ancestors(Var::new_obj(op->id), true);
		    FOR_EACH(tmp, all, i6, c6) {
			old = setadd(old, var_ref(tmp));
			_new = setadd(_new, var_ref(tmp));
		    }
		    free_var(all);
		}
	    }
	}
	else {
	    _new = listconcat(_new, var_ref(new_ancestors));
	    old = listconcat(old, var_ref(old_ancestors));
	}
	priv_fix_properties_after_chparent(child, old, _new, none);
	free_var(_new);
	free_var(old);
    }

    free_var(children);
}
