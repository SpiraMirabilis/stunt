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
 * The global database instance, format detection, and the backend factory.
 *****************************************************************************/

#include <stdint.h>

#include "my-stdio.h"
#include "my-string.h"

#include "database.h"
#include "db_store.h"
#include "flatfile_db.h"
#include "list.h"
#include "mdbx_store.h"
#include "paged_db.h"
#include "sqlite_store.h"

Database *db = nullptr;

DbStore *
create_db_store(const char *format)
{
    if (!format)
	return nullptr;
    if (!strcmp(format, "sqlite"))
	return new SqliteStore();
#ifdef ENABLE_MDBX
    if (!strcmp(format, "mdbx"))
	return new MdbxStore();
#endif
    return nullptr;
}

Database *
create_database(const char *backend)
{
    if (!strcmp(backend, "flatfile"))
	return new FlatFileDatabase();
    if (!strcmp(backend, "sqlite"))
	return new PagedDatabase("sqlite");
#ifdef ENABLE_MDBX
    if (!strcmp(backend, "mdbx"))
	return new PagedDatabase("mdbx");
#endif
    return nullptr;
}

const char *
detect_db_format(const char *input_db)
{
    static const char sqlite_magic[16] = "SQLite format 3";
    static constexpr uint64_t mdbx_magic = 0x59659DBDEF4C11ULL;
    unsigned char header[28];
    FILE *f;

    if (!input_db || !(f = fopen(input_db, "rb")))
	return "flatfile";

    size_t n = fread(header, 1, sizeof(header), f);
    fclose(f);

    if (n >= sizeof(sqlite_magic)
	&& !memcmp(header, sqlite_magic, sizeof(sqlite_magic)))
	return "sqlite";

    /* libmdbx page 0 is a P_META (0x08) page whose 20-byte header is followed
     * immediately by meta_t::magic_and_version (56-bit prime << 8 | version).
     */
    if (n >= 28) {
	uint16_t flags;
	uint64_t magic_ver;

	memcpy(&flags, header + 10, sizeof(flags));
	memcpy(&magic_ver, header + 20, sizeof(magic_ver));
	if (flags == 0x08 && (magic_ver >> 8) == mdbx_magic)
	    return "mdbx";
    }

    return "flatfile";
}

const char *
select_backend(const char *input_db, const char *dump_format)
{
    if (dump_format) {
	if (!strcmp(dump_format, "mdbx"))
	    return "mdbx";
	if (!strcmp(dump_format, "sqlite"))
	    return "sqlite";
    }

    const char *in_fmt = detect_db_format(input_db);

    if (!strcmp(in_fmt, "mdbx") || !strcmp(in_fmt, "sqlite"))
	return in_fmt;

    return "flatfile";
}

Var
Database::verb_cache_stats(void)
{
    return new_list(0);
}
