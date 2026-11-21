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

#include "my-stdlib.h"
#include "my-string.h"

#include "config.h"
#include "database.h"
#include "structures.h"
#include "list.h"
#include "match.h"
#include "parse_cmd.h"
#include "storage.h"
#include "unparse.h"
#include "utils.h"

/* Returns a new reference to OID's `aliases' list, or an empty list. */
static Var
aliases(Objid oid)
{
    Var value;

    if (!db->find_property(Var::new_obj(oid), "aliases", &value))
	return new_list(0);
    if (value.type != TYPE_LIST) {
	free_var(value);
	return new_list(0);
    }
    return value;
}

struct match_data {
    int lname;
    const char *name;
    Objid exact, partial;
};

static int
match_proc(struct match_data *d, Objid oid)
{
    Var names = aliases(oid);
    Str objname = db->object_name(oid);
    int i, result = 0;
    const char *name;

    for (i = 0; i <= names.v.list[0].v.num; i++) {
	if (i == 0)
	    name = objname.c_str();
	else if (names.v.list[i].type != TYPE_STR)
	    continue;
	else
	    name = names.v.list[i].v.str.c_str();

	if (!mystrncasecmp(name, d->name, d->lname)) {
	    if (name[d->lname] == '\0') {	/* exact match */
		if (d->exact == NOTHING || d->exact == oid)
		    d->exact = oid;
		else {
		    result = 1;
		    break;
		}
	    } else {		/* partial match */
		if (d->partial == FAILED_MATCH || d->partial == oid)
		    d->partial = oid;
		else
		    d->partial = AMBIGUOUS;
	    }
	}
    }

    free_str(objname);
    free_var(names);

    return result;
}

static Objid
match_contents(Objid player, const char *name)
{
    Objid loc;
    int step;
    Objid oid;
    struct match_data d;

    d.lname = strlen(name);
    d.name = name;
    d.exact = NOTHING;
    d.partial = FAILED_MATCH;

    if (!db->valid(player))
	return FAILED_MATCH;
    loc = db->object_location(player);

    for (oid = player, step = 0; step < 2; oid = loc, step++) {
	if (!db->valid(oid))
	    continue;
	Var contents = db->object_contents(oid);
	Var item;
	int i, c, ambiguous = 0;

	FOR_EACH(item, contents, i, c)
	    if (match_proc(&d, item.v.obj)) {
		/* We only abort the enumeration for exact ambiguous matches... */
		ambiguous = 1;
		break;
	    }
	free_var(contents);
	if (ambiguous)
	    return AMBIGUOUS;
    }

    if (d.exact != NOTHING)
	return d.exact;
    else
	return d.partial;
}

Objid
match_object(Objid player, const char *name)
{
    if (name[0] == '\0')
	return NOTHING;
    if (name[0] == '#') {
	char *p;
	Objid r = strtol(name + 1, &p, 10);

	if (*p != '\0' || !db->valid(r))
	    return FAILED_MATCH;
	return r;
    }
    if (!db->valid(player))
	return FAILED_MATCH;
    if (!mystrcasecmp(name, "me"))
	return player;
    if (!mystrcasecmp(name, "here"))
	return db->object_location(player);
    return match_contents(player, name);
}
