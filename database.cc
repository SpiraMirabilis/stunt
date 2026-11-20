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
 * The global database instance and the backend factory.
 *****************************************************************************/

#include "my-stdio.h"
#include "my-string.h"

#include "database.h"
#include "flatfile_db.h"
#include "list.h"
#include "sqlite_db.h"

Database *db = nullptr;

Database *
create_database(const char *backend)
{
    if (!strcmp(backend, "flatfile"))
	return new FlatFileDatabase();
    if (!strcmp(backend, "sqlite"))
	return new SqliteDatabase();

    return nullptr;
}

const char *
select_backend(const char *input_db, const char *dump_format)
{
    static const char magic[16] = "SQLite format 3";	/* NUL-terminated */
    char header[sizeof(magic)];
    FILE *f;
    bool is_sqlite = false;

    if (dump_format && !strcmp(dump_format, "sqlite"))
	return "sqlite";

    if (input_db && (f = fopen(input_db, "rb"))) {
	is_sqlite = (fread(header, 1, sizeof(header), f) == sizeof(header)
		     && !memcmp(header, magic, sizeof(magic)));
	fclose(f);
    }

    return is_sqlite ? "sqlite" : "flatfile";
}

Var
Database::verb_cache_stats(void)
{
    return new_list(0);
}
