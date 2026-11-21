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
 * Routines for manipulating DB objects
 *****************************************************************************/

#include "my-string.h"

#include "config.h"
#include "dbio.h"
#include "flatfile_db.h"
#include "collection.h"
#include "list.h"
#include "program.h"
#include "server.h"
#include "storage.h"
#include "utils.h"
#include "xtrapbits.h"



/*********** Objects qua objects ***********/

Object *
FlatFileDatabase::priv_find_object(Objid oid)
{
    if (oid < 0 || oid >= max_objects)
	return 0;
    else
	return objects[oid];
}

/* Returns a non-reference-counted value denoting `o': an object number
 * for permanent objects, or an anonymous object value.
 */
Var
FlatFileDatabase::object_var(Object *o)
{
    Var r;

    if (o->id > NOTHING) {
	r.type = TYPE_OBJ;
	r.v.obj = o->id;
    } else {
	r.type = TYPE_ANON;
	r.v.anon = as_anon(o);
    }

    return r;
}

int
FlatFileDatabase::valid(Objid oid)
{
    return priv_find_object(oid) != 0;
}

Objid
FlatFileDatabase::last_used_objid(void)
{
    return num_objects - 1;
}

void
FlatFileDatabase::reset_last_used_objid(void)
{
    while (!objects[num_objects - 1])
	num_objects--;
}

void
FlatFileDatabase::set_last_used_objid(Objid oid)
{
    while (!objects[num_objects - 1] && num_objects > oid)
	num_objects--;
}

void
FlatFileDatabase::extend(unsigned int new_objects)
{
    int size;

    for (size = 128; size <= new_objects; size *= 2)
	;

    if (max_objects == 0) {
	objects = (Object **)mymalloc(size * sizeof(Object *), M_OBJECT_TABLE);
	memset(objects, 0, size * sizeof(Object *));
	max_objects = size;
    }
    if (size > max_objects) {
	Object **_new = (Object **)mymalloc(size * sizeof(Object *), M_OBJECT_TABLE);
	memcpy(_new, objects, max_objects * sizeof(Object *));
	memset(_new + max_objects, 0, (size - max_objects) * sizeof(Object *));
	myfree(objects, M_OBJECT_TABLE);
	objects = _new;
	max_objects = size;
    }

    for (size = 4096; size <= new_objects; size *= 2)
	;

    if (array_size == 0) {
	bit_array = (unsigned char *)mymalloc((size / 8) * sizeof(unsigned char), M_ARRAY);
	array_size = size;
    }
    if (size > array_size) {
	myfree(bit_array, M_ARRAY);
	bit_array = (unsigned char *)mymalloc((size / 8) * sizeof(unsigned char), M_ARRAY);
	array_size = size;
    }
}

void
FlatFileDatabase::ensure_new_object(void)
{
    extend(num_objects + 1);
}

void
FlatFileDatabase::priv_assign_nonce(Object *o)
{
    o->nonce = nonce++;
}

void
FlatFileDatabase::priv_after_load(void)
{
    int i;

    for (i = num_objects; i < max_objects; i++) {
	if (objects[i]) {
	    priv_assign_nonce(objects[i]);
	    objects[i] = NULL;
	}
    }
}

/* Both `priv_new_object()' and `priv_new_anonymous_object()'
 * allocate space for an `Object' and put the object into the array of
 * Objects.  The difference is the storage type used.  `M_ANON'
 * includes space for reference counts.
 */
Object *
FlatFileDatabase::priv_new_object(void)
{
    Object *o;

    ensure_new_object();
    o = objects[num_objects] = (Object *)mymalloc(sizeof(Object), M_OBJECT);
    o->id = num_objects;
    o->unloaded = o->referenced = o->has_large = false;
    o->unloaded_values = 0;
    o->idle = 0;
    o->value_bytes = o->program_bytes = 0;
    num_objects++;

    return o;
}

Object *
FlatFileDatabase::priv_new_anonymous_object(void)
{
    Object *o;

    ensure_new_object();
    o = objects[num_objects] = (AnonObject *)mymalloc(sizeof(AnonObject), M_ANON);
    o->id = NOTHING;
    o->unloaded = o->referenced = o->has_large = false;
    o->unloaded_values = 0;
    o->idle = 0;
    o->value_bytes = o->program_bytes = 0;
    num_objects++;

    return o;
}

void
FlatFileDatabase::need_subtree(Var obj)
{
    need_propvals(priv_dereference(obj));
    if (TYPE_OBJ == obj.type) {
	Var kid, kids = descendants(obj, false);
	int i, c;

	FOR_EACH(kid, kids, i, c)
	    need_propvals(priv_find_object(kid.v.obj));
	free_var(kids);
    }
}

void
FlatFileDatabase::need_everything(void)
{
    for (int i = 0; i < num_objects; i++)
	if (objects[i])
	    need_propvals(objects[i]);
}

void
FlatFileDatabase::priv_new_recycled_object(void)
{
    ensure_new_object();
    num_objects++;
}

void
FlatFileDatabase::priv_init_object(Object *o)
{
    o->name = str_dup("");
    o->flags = 0;

    o->parents = var_ref(nothing);
    o->children = new_list(0);

    o->location = var_ref(nothing);
    o->contents = new_list(0);

    o->propval = 0;
    o->nval = 0;

    o->propdefs.max_length = 0;
    o->propdefs.cur_length = 0;
    o->propdefs.l = 0;

    o->verbdefs = 0;
    o->nverbdefs = 0;
}

Objid
FlatFileDatabase::create_object(void)
{
    Object *o;

    o = priv_new_object();
    priv_init_object(o);
    note_changed(o, CH_ALL);

    return o->id;
}

void
FlatFileDatabase::destroy_object(Objid oid)
{
    Object *o = priv_find_object(oid);
    int i;

    priv_affected_callable_verb_lookup();

    if (!o)
	panic("DB_DESTROY_OBJECT: Invalid object!");

    if (o->location.v.obj != NOTHING ||
	o->contents.v.list[0].v.num != 0 ||
	(o->parents.type == TYPE_OBJ && o->parents.v.obj != NOTHING) ||
	(o->parents.type == TYPE_LIST && o->parents.v.list[0].v.num != 0) ||
	o->children.v.list[0].v.num != 0)
	panic("DB_DESTROY_OBJECT: Not a barren orphan!");

    note_destroyed(o);

    free_var(o->parents);
    free_var(o->children);

    free_var(o->location);
    free_var(o->contents);

    if (is_user(oid)) {
	Var t;

	t.type = TYPE_OBJ;
	t.v.obj = oid;
	all_users_list = setremove(all_users_list, t);
    }
    free_str(o->name);

    for (i = 0; i < o->propdefs.cur_length; i++) {
	/* As an orphan, the only properties on this object are the ones
	 * defined on it directly, so these two arrays must be the same length.
	 */
	free_str(o->propdefs.l[i].name);
	if (!o->unloaded)
	    free_var(o->propval[i].var);
    }
    if (o->propdefs.l)
	myfree(o->propdefs.l, M_PROPDEF);
    if (o->propval)
	myfree(o->propval, M_PVAL);
    o->nval = 0;

    priv_free_verbdefs(o);

    myfree(objects[oid], M_OBJECT);
    objects[oid] = 0;
}

Var
FlatFileDatabase::read_anonymous(DbReader& reader)
{
    return priv_anon_from_dump_id(reader.read_num());
}

/* Returns a new reference to the anonymous object with dump id OID,
 * creating a placeholder for it if this is the first reference seen while
 * loading.  NOTHING denotes an invalid (recycled) anonymous object.
 */
Var
FlatFileDatabase::priv_anon_from_dump_id(Objid oid)
{
    Var r;

    if (oid == NOTHING) {
	r.type = TYPE_ANON;
	r.v.anon = NULL;
    } else if (max_objects && (oid < max_objects && objects[oid])) {
	r.type = TYPE_ANON;
	r.v.anon = as_anon(objects[oid]);
	addref(r.v.anon);
    }
    else {
	/* Back up the permanent object count, temporarily store the
	 * database id of this anonymous object as the new count, and
	 * allocate a new object -- this will force the new anonymous
	 * object to be allocated at that position -- restore the
	 * count when finished.
	 */
	int sav_objects = num_objects;
	num_objects = oid;
	priv_new_anonymous_object();
	num_objects = sav_objects;
	r.type = TYPE_ANON;
	r.v.anon = as_anon(objects[oid]);
    }

    return r;
}

void
FlatFileDatabase::write_anonymous(DbWriter& writer, Var v)
{
    writer.write_num(priv_anon_dump_id(v));
}

/* Returns the dump id of anonymous object V, assigning the next free id
 * (and entering the object in the object table, so that the dump writes
 * it) the first time V is seen during a dump.  Ids are therefore assigned
 * in the order values are written.  Returns NOTHING for invalid objects.
 */
Objid
FlatFileDatabase::priv_anon_dump_id(Var v)
{
    Object *o = v.v.anon;

    if (!is_valid(v))
	return NOTHING;
    if (o->id == NOTHING) {
	ensure_new_object();
	objects[num_objects] = o;
	o->id = num_objects;
	num_objects++;
    }

    return o->id;
}

AnonObject *
FlatFileDatabase::make_anonymous(Objid oid, Objid last)
{
    Object *o = objects[oid];
    Var old_parents = o->parents;
    Var me = Var::new_obj(oid);

    Var parent;
    int i, c;

    need_all_programs(o);	/* it is about to be stored elsewhere */
    need_propvals(o);
    note_destroyed(o);

    /* remove me from my old parents' children */
    if (old_parents.type == TYPE_OBJ && old_parents.v.obj != NOTHING) {
	objects[old_parents.v.obj]->children = setremove(objects[old_parents.v.obj]->children, me);
	note_changed(objects[old_parents.v.obj], CH_OBJECT);
    } else if (old_parents.type == TYPE_LIST)
	FOR_EACH(parent, old_parents, i, c) {
	    objects[parent.v.obj]->children = setremove(objects[parent.v.obj]->children, me);
	    note_changed(objects[parent.v.obj], CH_OBJECT);
	}

    objects[oid] = 0;
    set_last_used_objid(last);

    o->id = NOTHING;

    free_var(o->children);
    free_var(o->location);
    free_var(o->contents);

    /* Last step, reallocate the memory and copy -- anonymous objects
     * require space for reference counting.
     */
    AnonObject *t = (AnonObject *)mymalloc(sizeof(AnonObject), M_ANON);
    memcpy((Object *)t, o, sizeof(Object));
    myfree(o, M_OBJECT);

    return t;
}

void
FlatFileDatabase::free_anonymous_object(AnonObject *obj)
{
    myfree(obj, M_ANON);
}

void
FlatFileDatabase::destroy_anonymous_object(AnonObject *obj)
{
    Object *o = obj;
    int i;

    note_destroyed(o);

    free_str(o->name);
    o->name = NULL;

    free_var(o->parents);

    for (i = 0; i < o->propdefs.cur_length; i++)
	free_str(o->propdefs.l[i].name);
    if (o->propdefs.l)
	myfree(o->propdefs.l, M_PROPDEF);
    for (i = 0; i < o->nval; i++)
	free_var(o->propval[i].var);
    if (o->propval)
	myfree(o->propval, M_PVAL);
    o->nval = 0;

    priv_free_verbdefs(o);

    priv_set_object_flag(o, FLAG_INVALID);

    /* Since this object could possibly be the root of a cycle, final
     * destruction is handled in the garbage collector if garbage
     * collection is enabled.
     */
    /*myfree(o, M_ANON);*/
}

int
FlatFileDatabase::parents_ok(Object *o)
{
    if (TYPE_LIST == o->parents.type) {
	Var parent;
	int i, c;
	FOR_EACH(parent, o->parents, i, c) {
	    Objid oid = parent.v.obj;
	    if (!valid(oid) || objects[oid]->nonce > o->nonce) {
		priv_set_object_flag(o, FLAG_INVALID);
		return 0;
	    }
	}
    }
    else {
	Objid oid = o->parents.v.obj;
	if (NOTHING != oid && (!valid(oid) || objects[oid]->nonce > o->nonce)) {
	    priv_set_object_flag(o, FLAG_INVALID);
	    return 0;
	}
    }

    return 1;
}

int
FlatFileDatabase::anon_valid(Object *o)
{
    return o
           && !priv_object_has_flag(o, FLAG_INVALID)
           && parents_ok(o);
}

int
FlatFileDatabase::is_valid(Var obj)
{
    return (TYPE_ANON == obj.type) ?
           anon_valid(obj.v.anon) :
           valid(obj.v.obj);
}

Objid
FlatFileDatabase::renumber_object(Objid old)
{
    Objid _new;
    Object *o;

    for (_new = 0; _new < old; _new++) {
	if (objects[_new] == NULL) {
	    /* Everything stored refers to the object by its old number,
	     * and the owners of all property values are fixed up below.
	     */
	    need_all_programs(objects[old]);
	    need_everything();

	    /* Change the identity of the object. */
	    o = objects[_new] = objects[old];
	    objects[old] = 0;
	    objects[_new]->id = _new;

	    /* Fix up the parents/children hierarchy and the
	     * location/contents hierarchy.
	     */
	    int i1, c1, i2, c2;
	    Var obj1, obj2;

#define	    FIX(up, down)							\
	    if (TYPE_LIST == o->up.type) {					\
		FOR_EACH(obj1, o->up, i1, c1) {					\
		    FOR_EACH(obj2, objects[obj1.v.obj]->down, i2, c2)		\
			if (obj2.v.obj == old)					\
			    break;						\
		    objects[obj1.v.obj]->down.v.list[i2].v.obj = _new;		\
		}								\
	    }									\
	    else if (TYPE_OBJ == o->up.type && NOTHING != o->up.v.obj) {	\
		FOR_EACH(obj1, objects[o->up.v.obj]->down, i2, c2)		\
		if (obj1.v.obj == old)						\
		    break;							\
		objects[o->up.v.obj]->down.v.list[i2].v.obj = _new;		\
	    }									\
	    FOR_EACH(obj1, o->down, i1, c1) {					\
		if (TYPE_LIST == objects[obj1.v.obj]->up.type) {		\
		    FOR_EACH(obj2, objects[obj1.v.obj]->up, i2, c2)		\
			if (obj2.v.obj == old)					\
			    break;						\
		    objects[obj1.v.obj]->up.v.list[i2].v.obj = _new;		\
		}								\
		else {								\
		    objects[obj1.v.obj]->up.v.obj = _new;			\
		}								\
	    }

	    FIX(parents, children);
	    FIX(location, contents);

#undef	    FIX

	    /* Fix up the list of users, if necessary */
	    if (is_user(_new)) {
		int i;

		for (i = 1; i <= all_users_list.v.list[0].v.num; i++)
		    if (all_users_list.v.list[i].v.obj == old) {
			all_users_list.v.list[i].v.obj = _new;
			break;
		    }
	    }
	    /* Fix the owners of verbs, properties and objects */
	    {
		Objid oid;

		for (oid = 0; oid < num_objects; oid++) {
		    Object *o = objects[oid];
		    Verbdef *v;
		    Pval *p;
		    int i, count;

		    if (!o)
			continue;

		    if (o->owner == _new)
			o->owner = NOTHING;
		    else if (o->owner == old)
			o->owner = _new;

		    for (int vi = 0; vi < o->nverbdefs; vi++) {
			v = &o->verbdefs[vi];
			if (v->owner == _new)
			    v->owner = NOTHING;
			else if (v->owner == old)
			    v->owner = _new;
		    }

		    p = o->propval;
		    count = o->nval;
		    for (i = 0; i < count; i++)
			if (p[i].owner == _new)
			    p[i].owner = NOTHING;
			else if (p[i].owner == old)
			    p[i].owner = _new;
		}
	    }

	    note_all_changed();

	    return _new;
	}
    }

    /* There are no recycled objects less than `old', so keep its number. */
    return old;
}

int
FlatFileDatabase::object_bytes(Var obj)
{
    Object *o = priv_dereference(obj);
    int i, len, count;
    Verbdef *v;

    count = sizeof(Object) + sizeof(Object *);
    count += memo_strlen(o->name) + 1;

    for (i = 0; i < o->nverbdefs; i++) {
	v = &o->verbdefs[i];
	count += sizeof(Verbdef);
	count += memo_strlen(v->name) + 1;
	if (need_program(o, i) && v->program != unloaded_program)
	    count += program_bytes(v->program);
    }

    count += sizeof(Propdef) * o->propdefs.cur_length;
    for (i = 0; i < o->propdefs.cur_length; i++)
	count += memo_strlen(o->propdefs.l[i].name) + 1;

    need_propvals(o);
    len = o->nval;
    count += (sizeof(Pval) - sizeof(Var)) * len;
    for (i = 0; i < len; i++)
	count += value_bytes(o->propval[i].var);

    return count;
}


/* Traverse the tree/graph twice.  First to count the maximal number
 * of members, and then to copy the members.  Use the bit array to
 * mark objects that have been copied, to prevent double copies.
 * Note: the final step forcibly sets the length of the list, which
 * may be less than the allocated length.  It's possible to calculate
 * the correct length, but that would require one more round of bit
 * array bookkeeping.
 */
/* The following implementations depend on the fact that an object
 * cannot appear in its own ancestors, descendants, location/contents
 * hierarchy.  It also depends on the fact that an anonymous object
 * cannot appear in any other object's hierarchies.  Consequently,
 * we don't set a bit for the root object (which may not have an id).
 */

#define ARRAY_SIZE_IN_BYTES (array_size / 8)
#define CLEAR_BIT_ARRAY() memset(bit_array, 0, ARRAY_SIZE_IN_BYTES)

#define DEFUNC(name, field)						\
									\
int									\
FlatFileDatabase::db1_count_##name(Object *o)						\
{									\
    int i, c, n = 0;							\
    Var tmp, field = enlist_var(var_ref(o->field));			\
    Object *o2;								\
    Objid oid;								\
									\
    FOR_EACH(tmp, field, i, c) {					\
	if (valid(oid = tmp.v.obj)) {					\
	    if (bit_is_false(bit_array, oid)) {				\
		bit_true(bit_array, oid);				\
		o2 = priv_find_object(oid);				\
		n += db1_count_##name(o2) + 1;				\
	    }								\
	}								\
    }									\
									\
    free_var(field);							\
									\
    return n;								\
}									\
									\
void									\
FlatFileDatabase::db2_add_##name(Object *o, Var *plist, int *px)				\
{									\
    int i, c;								\
    Var tmp, field = enlist_var(var_ref(o->field));			\
    Object *o2;								\
    Objid oid;								\
									\
    FOR_EACH(tmp, field, i, c) {					\
	if (valid(oid = tmp.v.obj)) {					\
	    if (bit_is_false(bit_array, oid)) {				\
		bit_true(bit_array, oid);				\
		++(*px);						\
		plist->v.list[*px].type = TYPE_OBJ;			\
		plist->v.list[*px].v.obj = oid;				\
		o2 = priv_find_object(oid);				\
		db2_add_##name(o2, plist, px);				\
	    }								\
	}								\
    }									\
									\
    free_var(field);							\
}									\
									\
Var									\
FlatFileDatabase::name(Var obj, bool full)						\
{									\
    Object *o;								\
    int n, i = 0;							\
    Var list;								\
									\
    o = priv_dereference(obj);					\
    if ((o->field.type == TYPE_OBJ && o->field.v.obj == NOTHING) ||	\
	(o->field.type == TYPE_LIST && listlength(o->field) == 0))	\
	return full ? enlist_var(var_ref(obj)) : new_list(0);		\
									\
    CLEAR_BIT_ARRAY();							\
									\
    n = db1_count_##name(o) + (full ? 1 : 0);				\
									\
    list = new_list(n);							\
									\
    if (full)								\
	list.v.list[++i] = var_ref(obj);				\
									\
    CLEAR_BIT_ARRAY();							\
									\
    db2_add_##name(o, &list, &i);					\
									\
    list.v.list[0].v.num = i; /* sketchy */				\
									\
    return list;							\
}

DEFUNC(ancestors, parents);
DEFUNC(descendants, children);

/* the following two could be replace by better/more specific implementations */
DEFUNC(all_locations, location);
DEFUNC(all_contents, contents);

#undef DEFUNC


/*********** Object attributes ***********/

Objid
FlatFileDatabase::object_owner2(Var obj)
{
    return (TYPE_ANON == obj.type) ?
           priv_object_owner(obj.v.anon) :
           object_owner(obj.v.obj);
}

Var
FlatFileDatabase::object_parents2(Var obj)
{
    return (TYPE_ANON == obj.type) ?
           var_ref(priv_object_parents(obj.v.anon)) :
           object_parents(obj.v.obj);
}

Var
FlatFileDatabase::object_children2(Var obj)
{
    return (TYPE_ANON == obj.type) ?
           var_ref(priv_object_children(obj.v.anon)) :
           object_children(obj.v.obj);
}

int
FlatFileDatabase::object_has_flag2(Var obj, db_object_flag f)
{
    return (TYPE_ANON == obj.type) ?
            priv_object_has_flag(obj.v.anon, f) :
            object_has_flag(obj.v.obj, f);
}

void
FlatFileDatabase::set_object_flag2(Var obj, db_object_flag f)
{
    (TYPE_ANON == obj.type) ?
      priv_set_object_flag(obj.v.anon, f) :
      set_object_flag(obj.v.obj, f);
}

void
FlatFileDatabase::clear_object_flag2(Var obj, db_object_flag f)
{
    (TYPE_ANON == obj.type) ?
      priv_clear_object_flag(obj.v.anon, f) :
      clear_object_flag(obj.v.obj, f);
}

Objid
FlatFileDatabase::priv_object_owner(Object *o)
{
    return o->owner;
}

void
FlatFileDatabase::priv_set_object_owner(Object *o, Objid owner)
{
    o->owner = owner;
    note_changed(o, CH_OBJECT);
}

Objid
FlatFileDatabase::object_owner(Objid oid)
{
    return priv_object_owner(objects[oid]);
}

void
FlatFileDatabase::set_object_owner(Objid oid, Objid owner)
{
    priv_set_object_owner(objects[oid], owner);
}

const char *
FlatFileDatabase::priv_object_name(Object *o)
{
    return o->name;
}

void
FlatFileDatabase::priv_set_object_name(Object *o, const char *name)
{
    if (o->name)
	free_str(o->name);
    o->name = name;
    note_changed(o, CH_OBJECT);
}

const char *
FlatFileDatabase::object_name(Objid oid)
{
    return str_ref(priv_object_name(objects[oid]));
}

void
FlatFileDatabase::set_object_name(Objid oid, const char *name)
{
    priv_set_object_name(objects[oid], name);
}

Var
FlatFileDatabase::priv_object_parents(Object *o)
{
    return o->parents;
}

Var
FlatFileDatabase::priv_object_children(Object *o)
{
    return o->children;
}

Var
FlatFileDatabase::object_parents(Objid oid)
{
    return var_ref(priv_object_parents(objects[oid]));
}

Var
FlatFileDatabase::object_children(Objid oid)
{
    return var_ref(priv_object_children(objects[oid]));
}

int
FlatFileDatabase::check_for_duplicates(Var list)
{
    int i, j, c;

    if (TYPE_LIST != list.type || (c = listlength(list)) < 1)
	return 1;

    for (i = 1; i <= c; i++)
	for (j = i + i; j <= c; j++)
	    if (equality(list.v.list[i], list.v.list[j], 1))
		return 0;

    return 1;
}

int
FlatFileDatabase::check_children_of_object(Var obj, Var anon_kids)
{
    Var kid;
    int i, c;

    if (TYPE_LIST != anon_kids.type || listlength(anon_kids) < 1)
	return 1;

    FOR_EACH (kid, anon_kids, i, c) {
	if (TYPE_ANON != kid.type)
	    return 0;
	Var parents = priv_object_parents(kid.v.anon);
	if ((TYPE_OBJ == parents.type && !equality(obj, parents, 0))
	    || (TYPE_LIST == parents.type && !ismember(obj, parents, 0)))
	    return 0;
    }

    return 1;
}

int
FlatFileDatabase::change_parents(Var obj, Var new_parents, Var anon_kids)
{
    if (!check_for_duplicates(new_parents))
	return 0;
    if (!check_for_duplicates(anon_kids))
	return 0;
    if (!check_children_of_object(obj, anon_kids))
	return 0;
    if (!priv_check_properties_for_chparent(obj, new_parents, anon_kids))
	return 0;

    Object *o = priv_dereference(obj);

    need_subtree(obj);		/* their property layouts change */

    if (o->nverbdefs == 0
        && listlength(o->children) == 0
        && (TYPE_LIST != anon_kids.type || listlength(anon_kids) == 0)) {
	/* Since this object has no children and no verbs, we know that it
	   can't have had any part in affecting verb lookup, since we use first
	   parent with verbs as a key in the verb lookup cache. */
	/* The "no kids" rule is necessary because potentially one of the
	   children could have verbs on it--and that child could have cache
	   entries for THIS object's parentage. */
	/* In any case, don't clear the cache. */
	;
    } else {
	priv_affected_callable_verb_lookup();
    }

    Var old_parents = o->parents;

    /* save this; we need it later */
    Var old_ancestors = this->ancestors(obj, true);

    /* only adjust the parent's children for permanent objects */
    if (TYPE_OBJ == obj.type) {
	Var parent;
	int i, c;

	/* remove me/obj from my old parents' children */
	if (old_parents.type == TYPE_OBJ && old_parents.v.obj != NOTHING) {
	    objects[old_parents.v.obj]->children = setremove(objects[old_parents.v.obj]->children, obj);
	    note_changed(objects[old_parents.v.obj], CH_OBJECT);
	} else if (old_parents.type == TYPE_LIST)
	    FOR_EACH(parent, old_parents, i, c) {
		objects[parent.v.obj]->children = setremove(objects[parent.v.obj]->children, obj);
		note_changed(objects[parent.v.obj], CH_OBJECT);
	    }

	/* add me/obj to my new parents' children */
	if (new_parents.type == TYPE_OBJ && new_parents.v.obj != NOTHING) {
	    objects[new_parents.v.obj]->children = setadd(objects[new_parents.v.obj]->children, obj);
	    note_changed(objects[new_parents.v.obj], CH_OBJECT);
	} else if (new_parents.type == TYPE_LIST)
	    FOR_EACH(parent, new_parents, i, c) {
		objects[parent.v.obj]->children = setadd(objects[parent.v.obj]->children, obj);
		note_changed(objects[parent.v.obj], CH_OBJECT);
	    }
    }

    free_var(o->parents);
    o->parents = var_dup(new_parents);
    note_changed(o, CH_OBJECT);

    /* Nothing between this point and the completion of
     * `priv_fix_properties_after_chparent' may call `anon_valid'
     * because `o' is currently invalid (the nonce is out of date and
     * the aforementioned call will fix that).
     */

    Var new_ancestors = this->ancestors(obj, true);

    priv_fix_properties_after_chparent(obj, old_ancestors, new_ancestors, anon_kids);

    free_var(old_ancestors);
    free_var(new_ancestors);

    return 1;
}

Var
FlatFileDatabase::priv_object_location(Object *o)
{
    return o->location;
}

Objid
FlatFileDatabase::object_location(Objid oid)
{
    return priv_object_location(objects[oid]).v.obj;
}

Var
FlatFileDatabase::priv_object_contents(Object *o)
{
    return o->contents;
}

Var
FlatFileDatabase::object_contents(Objid oid)
{
    return var_ref(priv_object_contents(objects[oid]));
}

void
FlatFileDatabase::change_location(Objid oid, Objid new_location)
{
    Var me = Var::new_obj(oid);

    Objid old_location = objects[oid]->location.v.obj;

    if (valid(old_location)) {
	objects[old_location]->contents = setremove(objects[old_location]->contents, var_dup(me));
	note_changed(objects[old_location], CH_OBJECT);
    }

    if (valid(new_location)) {
	objects[new_location]->contents = setadd(objects[new_location]->contents, me);
	note_changed(objects[new_location], CH_OBJECT);
    }

    free_var(objects[oid]->location);

    objects[oid]->location = Var::new_obj(new_location);
    note_changed(objects[oid], CH_OBJECT);
}

int
FlatFileDatabase::priv_object_has_flag(Object *o, db_object_flag f)
{
    return (o->flags & (1 << f)) != 0;
}

void
FlatFileDatabase::priv_set_object_flag(Object *o, db_object_flag f)
{
    o->flags |= (1 << f);
    note_changed(o, CH_OBJECT);
}

void
FlatFileDatabase::priv_clear_object_flag(Object *o, db_object_flag f)
{
    o->flags &= ~(1 << f);
    note_changed(o, CH_OBJECT);
}

int
FlatFileDatabase::object_has_flag(Objid oid, db_object_flag f)
{
    return priv_object_has_flag(objects[oid], f);
}

void
FlatFileDatabase::set_object_flag(Objid oid, db_object_flag f)
{
    priv_set_object_flag(objects[oid], f);

    if (f == FLAG_USER)
	all_users_list = setadd(all_users_list, Var::new_obj(oid));
}

void
FlatFileDatabase::clear_object_flag(Objid oid, db_object_flag f)
{
    priv_clear_object_flag(objects[oid], f);
    if (f == FLAG_USER)
	all_users_list = setremove(all_users_list, Var::new_obj(oid));
}

int
FlatFileDatabase::object_allows(Var obj, Objid progr, db_object_flag f)
{
    return (is_wizard(progr)
	    || progr == object_owner2(obj)
	    || object_has_flag2(obj, f));
}

int
FlatFileDatabase::is_wizard(Objid oid)
{
    return valid(oid) && object_has_flag(oid, FLAG_WIZARD);
}

int
FlatFileDatabase::is_programmer(Objid oid)
{
    return valid(oid) && object_has_flag(oid, FLAG_PROGRAMMER);
}

int
FlatFileDatabase::is_user(Objid oid)
{
    return valid(oid) && object_has_flag(oid, FLAG_USER);
}

Var
FlatFileDatabase::all_users(void)
{
    return var_ref(all_users_list);
}

void
FlatFileDatabase::priv_set_all_users(Var v)
{
    all_users_list = v;
}

int
FlatFileDatabase::object_isa(Var object, Var parent)
{
    if (equality(object, parent, 0))
	return 1;

    Object *o, *t;

    o = (TYPE_OBJ == object.type) ?
        priv_find_object(object.v.obj) :
        object.v.anon;

    Var ancestor, ancestors = enlist_var(var_ref(o->parents));

    while (listlength(ancestors) > 0) {
	POP_TOP(ancestor, ancestors);

	if (ancestor.v.obj == NOTHING)
	    continue;

	if (equality(ancestor, parent, 0)) {
	    free_var(ancestors);
	    return 1;
	}

	t = priv_find_object(ancestor.v.obj);

	ancestors = listconcat(ancestors, enlist_var(var_ref(t->parents)));
    }

    return 0;
}
