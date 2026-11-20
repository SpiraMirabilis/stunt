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

#include "config.h"
#include "database.h"
#include "quota.h"
#include "structures.h"
#include "utils.h"

static const char *quota_name = "ownership_quota";

int
decr_quota(Objid player)
{
    std::optional<PropRef> h;
    Var v;

    if (!db->valid(player))
	return 1;

    h = db->find_property(Var::new_obj(player), quota_name, &v);
    if (!h.has_value())
	return 1;

    if (v.type != TYPE_INT) {
	free_var(v);
	return 1;
    }

    if (v.v.num <= 0)
	return 0;

    v.v.num--;
    db->set_property_value(*h, v);
    return 1;
}

void
incr_quota(Objid player)
{
    std::optional<PropRef> h;
    Var v;

    if (!db->valid(player))
	return;

    h = db->find_property(Var::new_obj(player), quota_name, &v);
    if (!h.has_value())
	return;

    if (v.type != TYPE_INT) {
	free_var(v);
	return;
    }

    v.v.num++;
    db->set_property_value(*h, v);
}
