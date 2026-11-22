/******************************************************************************
 * SQLite client built-ins: MOO code opens, creates, queries and deletes
 * SQLite databases in the fileio directory.
 *
 * This is separate from the SQLite storage backend (sqlite_db*.cc), which
 * keeps the MOO database itself; nothing here may open that database.
 *
 *   sqlite_open(path [, mode])                     => handle
 *   sqlite_close(handle)
 *   sqlite_query(handle, sql [, params [, maps]])  => all rows
 *   sqlite_prepare(handle, sql [, params])         => cursor
 *   sqlite_next_row(cursor)                        => row, or 0 at the end
 *   sqlite_column_names(cursor)                    => list of strings
 *   sqlite_finalize(cursor)
 *   sqlite_status(handle)                          => map
 *   sqlite_handles()                               => list of handles
 *   sqlite_delete(path)
 *
 * All of them are for wizards only.  A query runs to its end before the
 * built-in returns: the server does nothing else in the meantime.
 *****************************************************************************/

#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <sqlite3.h>

#include <map>
#include <string>
#include <vector>

#include "my-stat.h"
#include "my-string.h"
#include "my-unistd.h"

#include "bf_register.h"
#include "database.h"
#include "execute.h"
#include "fileio.h"
#include "functions.h"
#include "list.h"
#include "log.h"
#include "map.h"
#include "numbers.h"
#include "server.h"
#include "sqlite_client.h"
#include "storage.h"
#include "structures.h"
#include "utf8.h"
#include "utils.h"

#define SQLITE_CLIENT_MAX_HANDLES	16
#define SQLITE_CLIENT_MAX_CURSORS	64
#define SQLITE_CLIENT_BUSY_MS		1000

struct Handle {
    sqlite3 *db;
    std::string name;		/* the path as MOO code gave it */
    std::string path;		/* the path in the file system */
    bool readonly;
};

struct Cursor {
    sqlite3_stmt *stmt;
    int handle;
};

/* The tables are allocated once and never destroyed: a flat-file
 * checkpoint runs in a forked child that ends with exit(), and a
 * destructor closing these connections there would release the locks of
 * the parent's.
 */
static std::map<int, Handle> *handles;
static std::map<int, Cursor> *cursors;
static int next_handle = 1;
static int next_cursor = 1;

static void
ensure_tables(void)
{
    if (!handles) {
	handles = new std::map<int, Handle>;
	cursors = new std::map<int, Cursor>;
    }
}

static Handle *
find_handle(Var v)
{
    ensure_tables();
    auto it = handles->find(v.v.num);

    return it == handles->end() ? nullptr : &it->second;
}

static Cursor *
find_cursor(Var v)
{
    ensure_tables();
    auto it = cursors->find(v.v.num);

    return it == cursors->end() ? nullptr : &it->second;
}

static void
drop_cursor(int id)
{
    auto it = cursors->find(id);

    if (it != cursors->end()) {
	sqlite3_finalize(it->second.stmt);
	cursors->erase(it);
    }
}

static void
close_handle(int id)
{
    auto it = handles->find(id);

    if (it == handles->end())
	return;
    for (auto c = cursors->begin(); c != cursors->end();) {
	if (c->second.handle == id) {
	    sqlite3_finalize(c->second.stmt);
	    c = cursors->erase(c);
	} else
	    ++c;
    }
    sqlite3_close(it->second.db);
    handles->erase(it);
}

void
sqlite_client_shutdown(void)
{
    if (!handles)
	return;
    while (!handles->empty())
	close_handle(handles->begin()->first);
}

/**** errors ****/

static package
space_pack(void)
{
    if (server_flag_option_cached(SVO_MAX_CONCAT_CATCHABLE))
	return make_error_pack(E_QUOTA);
    else
	return make_abort_pack(ABORT_SECONDS);
}

static package
raise_text(enum error e, const char *msg, const char *value)
{
    return make_raise_pack(e, msg, str_dup_to_var(value));
}

/* The error of the last call on `db': E_INVARG, SQLite's message, and
 * the value {code, message}.  A query that was interrupted because the
 * task ran out of time ends the task instead.
 */
static package
raise_sql(sqlite3 *db)
{
    int code = sqlite3_extended_errcode(db);
    const char *msg = sqlite3_errmsg(db);
    Var value;

    if ((code & 0xff) == SQLITE_INTERRUPT && task_timed_out)
	return make_abort_pack(ABORT_SECONDS);

    value = new_list(2);
    value.v.list[1].type = TYPE_INT;
    value.v.list[1].v.num = code;
    value.v.list[2] = str_dup_to_var(msg);
    return make_raise_pack(E_INVARG, msg, value);
}

/**** paths ****/

/* The file-system path for a MOO path, or an empty string if the MOO
 * path is not acceptable.  (`file_resolve_path()' returns a static
 * buffer.)
 */
static std::string
resolve(Str s)
{
    const char *real;

    if (!str_c_text(s) || s.bytes() == 0)
	return "";
    real = file_resolve_path(s.data());
    return real ? real : "";
}

static bool
same_file(const char *a, const char *b)
{
    struct stat sa, sb;

    return stat(a, &sa) == 0 && stat(b, &sb) == 0
	   && sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino;
}

/**** SQLite hooks ****/

/* ATTACH would let SQL reach any file the server can, and so would
 * VACUUM INTO, which attaches its output file.  A plain VACUUM attaches
 * a nameless temporary database, which is harmless.
 */
static int
authorizer(void *, int action, const char *arg1, const char *,
	   const char *, const char *)
{
    if (action == SQLITE_ATTACH)
	return arg1 && arg1[0] == '\0' ? SQLITE_OK : SQLITE_DENY;
    if (action == SQLITE_DETACH)
	return SQLITE_DENY;
    return SQLITE_OK;
}

/* Called now and then while a statement runs: a non-zero result
 * interrupts it.
 */
static int
progress(void *)
{
    return task_timed_out;
}

/**** values ****/

/* Bind `v' to parameter `i' of `stmt'.  Returns E_NONE, E_TYPE for a
 * value SQLite has no type for, or E_INVARG if SQLite refused.
 */
static enum error
bind_value(sqlite3_stmt *stmt, int i, Var v)
{
    int rc;

    switch (v.type) {
    case TYPE_INT:
	rc = sqlite3_bind_int64(stmt, i, v.v.num);
	break;
    case TYPE_OBJ:
	rc = sqlite3_bind_int64(stmt, i, v.v.obj);
	break;
    case TYPE_FLOAT:
	rc = sqlite3_bind_double(stmt, i, *v.v.fnum);
	break;
    case TYPE_STR:
	rc = sqlite3_bind_text64(stmt, i, v.v.str.data(), v.v.str.bytes(),
				 SQLITE_TRANSIENT, SQLITE_UTF8);
	break;
    case TYPE_BYTES:
	if (v.v.str.bytes() == 0)
	    rc = sqlite3_bind_zeroblob(stmt, i, 0);
	else
	    rc = sqlite3_bind_blob64(stmt, i, v.v.str.data(),
				     v.v.str.bytes(), SQLITE_TRANSIENT);
	break;
    case TYPE_ERR:
	if (v.v.err != E_NONE)
	    return E_TYPE;
	rc = sqlite3_bind_null(stmt, i);
	break;
    default:
	return E_TYPE;
    }
    return rc == SQLITE_OK ? E_NONE : E_INVARG;
}

struct BindState {
    sqlite3_stmt *stmt;
    std::vector<bool> bound;
    enum error err;
    const char *msg;
};

static int
bind_named(Var key, Var value, void *data, int first)
{
    BindState *b = (BindState *) data;
    int i = 0;

    if (key.type != TYPE_STR || !str_c_text(key.v.str)) {
	b->err = E_INVARG;
	b->msg = "Parameter names must be strings";
	return 1;
    }
    const char *name = key.v.str.data();

    if (name[0] == ':' || name[0] == '@' || name[0] == '$')
	i = sqlite3_bind_parameter_index(b->stmt, name);
    else {
	static const char prefixes[] = ":@$";

	for (int p = 0; !i && prefixes[p]; p++) {
	    std::string full = std::string(1, prefixes[p]) + name;

	    i = sqlite3_bind_parameter_index(b->stmt, full.c_str());
	}
    }
    if (!i) {
	b->err = E_INVARG;
	b->msg = "No such parameter";
	return 1;
    }
    b->err = bind_value(b->stmt, i, value);
    if (b->err != E_NONE) {
	b->msg = b->err == E_TYPE ? "Unsupported parameter type"
				  : "Parameter could not be bound";
	return 1;
    }
    b->bound[i] = true;
    return 0;
}

/* Bind the parameters, a list (by position) or a map (by name).  Every
 * parameter of the statement must be given.  Returns E_NONE or the
 * error, with its message in `*msg'.
 */
static enum error
bind_params(sqlite3_stmt *stmt, Var params, const char **msg)
{
    int want = sqlite3_bind_parameter_count(stmt);

    if (params.type == TYPE_LIST) {
	int n = params.v.list[0].v.num;

	if (n != want) {
	    *msg = "Wrong number of parameters";
	    return E_INVARG;
	}
	for (int i = 1; i <= n; i++) {
	    enum error e = bind_value(stmt, i, params.v.list[i]);

	    if (e != E_NONE) {
		*msg = e == E_TYPE ? "Unsupported parameter type"
				   : "Parameter could not be bound";
		return e;
	    }
	}
	return E_NONE;
    } else if (params.type == TYPE_MAP) {
	BindState b;

	b.stmt = stmt;
	b.bound.assign(want + 1, false);
	b.err = E_NONE;
	b.msg = "";
	mapforeach(params, bind_named, &b);
	if (b.err != E_NONE) {
	    *msg = b.msg;
	    return b.err;
	}
	for (int i = 1; i <= want; i++)
	    if (!b.bound[i]) {
		*msg = "Wrong number of parameters";
		return E_INVARG;
	    }
	return E_NONE;
    }
    *msg = "Parameters must be a list or a map";
    return E_TYPE;
}

/* The value of column `i' of the current row.  False if it is larger
 * than a MOO string may be.
 */
static bool
column_value(sqlite3_stmt *stmt, int i, Var *out)
{
    switch (sqlite3_column_type(stmt, i)) {
    case SQLITE_INTEGER:
	{
	    sqlite3_int64 n = sqlite3_column_int64(stmt, i);

	    if (n >= INT32_MIN && n <= INT32_MAX) {
		out->type = TYPE_INT;
		out->v.num = (int32) n;
	    } else
		*out = new_float((double) n);
	    return true;
	}
    case SQLITE_FLOAT:
	*out = new_float(sqlite3_column_double(stmt, i));
	return true;
    case SQLITE_TEXT:
	{
	    const char *p = (const char *) sqlite3_column_text(stmt, i);
	    int len = sqlite3_column_bytes(stmt, i);
	    int chars;

	    if (len > server_int_option_cached(SVO_MAX_STRING_CONCAT))
		return false;
	    if (utf8_validate(p, len, &chars)) {
		char *buf = str_alloc(len);

		if (len)
		    memcpy(buf, p, len);
		out->type = TYPE_STR;
		out->v.str = str_seal_valid(buf, chars);
	    } else
		*out = bytes_new(p, len);
	    return true;
	}
    case SQLITE_BLOB:
	{
	    const char *p = (const char *) sqlite3_column_blob(stmt, i);
	    int len = sqlite3_column_bytes(stmt, i);

	    if (len > server_int_option_cached(SVO_MAX_STRING_CONCAT))
		return false;
	    *out = bytes_new(p, len);
	    return true;
	}
    default:			/* SQLITE_NULL */
	out->type = TYPE_ERR;
	out->v.err = E_NONE;
	return true;
    }
}

static Var
column_name(sqlite3_stmt *stmt, int i)
{
    const char *name = sqlite3_column_name(stmt, i);

    return str_dup_to_var(name ? name : "");
}

/* The current row, as a list or as a map from column name to value.
 * False if a value is too large; nothing is returned then.
 */
static bool
row_value(sqlite3_stmt *stmt, bool as_map, Var *out)
{
    int n = sqlite3_column_count(stmt);
    Var row = as_map ? new_map() : new_list(n);

    /* The elements of a new list are not initialized, and the list is
     * freed half filled if a value is too large.
     */
    if (!as_map)
	for (int i = 1; i <= n; i++)
	    row.v.list[i] = zero;
    for (int i = 0; i < n; i++) {
	Var v;

	if (!column_value(stmt, i, &v)) {
	    free_var(row);
	    return false;
	}
	if (as_map)
	    row = mapinsert(row, column_name(stmt, i), v);
	else
	    row.v.list[i + 1] = v;
    }
    *out = row;
    return true;
}

/* Prepare the single statement in `sql' and bind `params' (if given).
 * On failure returns null with the error to raise in `*err'.
 */
static sqlite3_stmt *
prepare(Handle *h, Str sql, bool have_params, Var params, package *err)
{
    sqlite3_stmt *stmt = nullptr;
    const char *tail = nullptr;
    const char *msg = "";
    enum error e;

    if (!str_c_text(sql)) {
	*err = raise_text(E_INVARG, "SQL text contains a NUL", "");
	return nullptr;
    }
    if (sqlite3_prepare_v2(h->db, sql.data(), sql.bytes(), &stmt, &tail)
	!= SQLITE_OK) {
	*err = raise_sql(h->db);
	return nullptr;
    }
    if (!stmt) {
	*err = raise_text(E_INVARG, "No SQL statement", "");
	return nullptr;
    }
    for (; tail && *tail; tail++)
	if (*tail != ' ' && *tail != '\t' && *tail != '\n' && *tail != '\r'
	    && *tail != ';') {
	    sqlite3_finalize(stmt);
	    *err = raise_text(E_INVARG, "Only one SQL statement per call",
			      tail);
	    return nullptr;
	}
    if (have_params)
	e = bind_params(stmt, params, &msg);
    else if (sqlite3_bind_parameter_count(stmt) != 0) {
	e = E_INVARG;
	msg = "Wrong number of parameters";
    } else
	e = E_NONE;
    if (e != E_NONE) {
	sqlite3_finalize(stmt);
	*err = make_raise_pack(e, msg, zero);
	return nullptr;
    }
    return stmt;
}

/**** built-in functions ****/

static package
bf_sqlite_open(Var arglist, Byte next, void *vdata, Objid progr)
{
    /* (path [, mode]) */
    int nargs = arglist.v.list[0].v.num;
    Str name = arglist.v.list[1].v.str;
    int flags = SQLITE_OPEN_READWRITE;
    package r;

    ensure_tables();
    if (!db->is_wizard(progr)) {
	free_var(arglist);
	return make_error_pack(E_PERM);
    }
    if (nargs >= 2) {
	Str mode = arglist.v.list[2].v.str;

	if (str_caseeq(mode, "rw"))
	    flags = SQLITE_OPEN_READWRITE;
	else if (str_caseeq(mode, "rwc"))
	    flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE;
	else if (str_caseeq(mode, "ro"))
	    flags = SQLITE_OPEN_READONLY;
	else {
	    r = make_raise_pack(E_INVARG, "Invalid mode",
				var_ref(arglist.v.list[2]));
	    free_var(arglist);
	    return r;
	}
    }

    std::string path = resolve(name);

    if (path.empty())
	r = make_raise_pack(E_INVARG, "Invalid pathname",
			    var_ref(arglist.v.list[1]));
    else if (db->is_own_file(path.c_str()))
	r = make_raise_pack(E_PERM, "That is the server's own database",
			    var_ref(arglist.v.list[1]));
    else if ((int) handles->size() >= SQLITE_CLIENT_MAX_HANDLES)
	r = make_raise_pack(E_QUOTA, "Too many SQLite databases open", zero);
    else {
	Handle h;

	h.db = nullptr;
	h.name = std::string(name.data(), name.bytes());
	h.path = path;
	h.readonly = flags == SQLITE_OPEN_READONLY;
	if (sqlite3_open_v2(path.c_str(), &h.db, flags, nullptr) != SQLITE_OK
	    /* The file is only read on first use: do that now, so that
	     * something that is not a database fails here.
	     */
	    || sqlite3_exec(h.db, "PRAGMA schema_version", nullptr, nullptr,
			    nullptr) != SQLITE_OK) {
	    r = file_make_error(h.name.c_str(),
				h.db ? sqlite3_errmsg(h.db)
				     : "Out of memory");
	    sqlite3_close(h.db);
	} else {
	    int id = next_handle++;

	    sqlite3_extended_result_codes(h.db, 1);
	    sqlite3_busy_timeout(h.db, SQLITE_CLIENT_BUSY_MS);
	    sqlite3_set_authorizer(h.db, authorizer, nullptr);
	    sqlite3_progress_handler(h.db, 1000, progress, nullptr);
	    (*handles)[id] = h;
	    r = make_var_pack(Var::new_int(id));
	}
    }
    free_var(arglist);
    return r;
}

static package
bf_sqlite_close(Var arglist, Byte next, void *vdata, Objid progr)
{
    /* (handle) */
    package r;

    if (!db->is_wizard(progr))
	r = make_error_pack(E_PERM);
    else if (!find_handle(arglist.v.list[1]))
	r = make_error_pack(E_INVARG);
    else {
	close_handle(arglist.v.list[1].v.num);
	r = no_var_pack();
    }
    free_var(arglist);
    return r;
}

static package
bf_sqlite_query(Var arglist, Byte next, void *vdata, Objid progr)
{
    /* (handle, sql [, params [, as_maps]]) */
    int nargs = arglist.v.list[0].v.num;
    bool as_maps = nargs >= 4 && is_true(arglist.v.list[4]);
    Handle *h;
    sqlite3_stmt *stmt;
    package r;

    if (!db->is_wizard(progr)) {
	free_var(arglist);
	return make_error_pack(E_PERM);
    }
    if (!(h = find_handle(arglist.v.list[1]))) {
	free_var(arglist);
	return make_error_pack(E_INVARG);
    }
    stmt = prepare(h, arglist.v.list[2].v.str, nargs >= 3,
		   nargs >= 3 ? arglist.v.list[3] : zero, &r);
    if (!stmt) {
	free_var(arglist);
	return r;
    }

    std::vector<Var> rows;
    int limit = server_int_option_cached(SVO_MAX_LIST_VALUE_BYTES);
    long total = sizeof(Var);
    bool too_big = false;
    int rc;

    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
	Var row;

	if (!row_value(stmt, as_maps, &row)) {
	    too_big = true;
	    break;
	}
	rows.push_back(row);
	total += value_bytes(row);
	if (total > limit) {
	    too_big = true;
	    break;
	}
    }
    if (too_big)
	r = space_pack();
    else if (rc != SQLITE_DONE)
	r = raise_sql(h->db);
    else {
	Var result = new_list(rows.size());

	for (size_t i = 0; i < rows.size(); i++)
	    result.v.list[i + 1] = rows[i];
	rows.clear();
	r = make_var_pack(result);
    }
    for (Var& row : rows)
	free_var(row);
    sqlite3_finalize(stmt);
    free_var(arglist);
    return r;
}

static package
bf_sqlite_prepare(Var arglist, Byte next, void *vdata, Objid progr)
{
    /* (handle, sql [, params]) */
    int nargs = arglist.v.list[0].v.num;
    Handle *h;
    package r;

    if (!db->is_wizard(progr))
	r = make_error_pack(E_PERM);
    else if (!(h = find_handle(arglist.v.list[1])))
	r = make_error_pack(E_INVARG);
    else if ((int) cursors->size() >= SQLITE_CLIENT_MAX_CURSORS)
	r = make_raise_pack(E_QUOTA, "Too many SQLite cursors open", zero);
    else {
	sqlite3_stmt *stmt = prepare(h, arglist.v.list[2].v.str, nargs >= 3,
				     nargs >= 3 ? arglist.v.list[3] : zero,
				     &r);

	if (stmt) {
	    int id = next_cursor++;
	    Cursor c;

	    c.stmt = stmt;
	    c.handle = arglist.v.list[1].v.num;
	    (*cursors)[id] = c;
	    r = make_var_pack(Var::new_int(id));
	}
    }
    free_var(arglist);
    return r;
}

static package
bf_sqlite_next_row(Var arglist, Byte next, void *vdata, Objid progr)
{
    /* (cursor) */
    Cursor *c;
    package r;

    if (!db->is_wizard(progr))
	r = make_error_pack(E_PERM);
    else if (!(c = find_cursor(arglist.v.list[1])))
	r = make_error_pack(E_INVARG);
    else {
	int id = arglist.v.list[1].v.num;
	int rc = sqlite3_step(c->stmt);
	Var row;

	if (rc == SQLITE_ROW) {
	    if (!row_value(c->stmt, false, &row))
		r = space_pack();
	    else if (value_bytes(row)
		     > server_int_option_cached(SVO_MAX_LIST_VALUE_BYTES)) {
		free_var(row);
		r = space_pack();
	    } else
		r = make_var_pack(row);
	} else {
	    /* The end, or an error: either way the cursor is finished. */
	    if (rc == SQLITE_DONE)
		r = make_var_pack(zero);
	    else
		r = raise_sql(sqlite3_db_handle(c->stmt));
	    drop_cursor(id);
	}
    }
    free_var(arglist);
    return r;
}

static package
bf_sqlite_column_names(Var arglist, Byte next, void *vdata, Objid progr)
{
    /* (cursor) */
    Cursor *c;
    package r;

    if (!db->is_wizard(progr))
	r = make_error_pack(E_PERM);
    else if (!(c = find_cursor(arglist.v.list[1])))
	r = make_error_pack(E_INVARG);
    else {
	int n = sqlite3_column_count(c->stmt);
	Var names = new_list(n);

	for (int i = 0; i < n; i++)
	    names.v.list[i + 1] = column_name(c->stmt, i);
	r = make_var_pack(names);
    }
    free_var(arglist);
    return r;
}

static package
bf_sqlite_finalize(Var arglist, Byte next, void *vdata, Objid progr)
{
    /* (cursor) */
    package r;

    if (!db->is_wizard(progr))
	r = make_error_pack(E_PERM);
    else if (!find_cursor(arglist.v.list[1]))
	r = make_error_pack(E_INVARG);
    else {
	drop_cursor(arglist.v.list[1].v.num);
	r = no_var_pack();
    }
    free_var(arglist);
    return r;
}

static Var
int_or_float(sqlite3_int64 n)
{
    if (n >= INT32_MIN && n <= INT32_MAX)
	return Var::new_int((int32) n);
    return new_float((double) n);
}

static package
bf_sqlite_status(Var arglist, Byte next, void *vdata, Objid progr)
{
    /* (handle) */
    Handle *h;
    package r;

    if (!db->is_wizard(progr))
	r = make_error_pack(E_PERM);
    else if (!(h = find_handle(arglist.v.list[1])))
	r = make_error_pack(E_INVARG);
    else {
	int id = arglist.v.list[1].v.num;
	int open_cursors = 0;
	Var m = new_map();
	Var name;

	for (auto& c : *cursors)
	    if (c.second.handle == id)
		open_cursors++;
	name.type = TYPE_STR;
	name.v.str = str_new(h->name.data(), h->name.size());
	m = mapinsert(m, str_dup_to_var("path"), name);
	m = mapinsert(m, str_dup_to_var("mode"),
		      str_dup_to_var(h->readonly ? "ro" : "rw"));
	m = mapinsert(m, str_dup_to_var("changes"),
		      Var::new_int(sqlite3_changes(h->db)));
	m = mapinsert(m, str_dup_to_var("total_changes"),
		      Var::new_int(sqlite3_total_changes(h->db)));
	m = mapinsert(m, str_dup_to_var("last_insert_rowid"),
		      int_or_float(sqlite3_last_insert_rowid(h->db)));
	m = mapinsert(m, str_dup_to_var("cursors"),
		      Var::new_int(open_cursors));
	r = make_var_pack(m);
    }
    free_var(arglist);
    return r;
}

static package
bf_sqlite_handles(Var arglist, Byte next, void *vdata, Objid progr)
{
    free_var(arglist);
    if (!db->is_wizard(progr))
	return make_error_pack(E_PERM);
    ensure_tables();

    Var list = new_list(handles->size());
    int i = 1;

    for (auto& h : *handles)
	list.v.list[i++] = Var::new_int(h.first);
    return make_var_pack(list);
}

static package
bf_sqlite_delete(Var arglist, Byte next, void *vdata, Objid progr)
{
    /* (path) */
    Str name = arglist.v.list[1].v.str;
    package r;

    ensure_tables();
    if (!db->is_wizard(progr)) {
	free_var(arglist);
	return make_error_pack(E_PERM);
    }

    std::string path = resolve(name);
    struct stat st;
    bool is_open = false;

    for (auto& h : *handles)
	if (!path.empty() && same_file(h.second.path.c_str(), path.c_str()))
	    is_open = true;

    if (path.empty())
	r = make_raise_pack(E_INVARG, "Invalid pathname",
			    var_ref(arglist.v.list[1]));
    else if (db->is_own_file(path.c_str()))
	r = make_raise_pack(E_PERM, "That is the server's own database",
			    var_ref(arglist.v.list[1]));
    else if (is_open)
	r = make_raise_pack(E_INVARG, "That database is open",
			    var_ref(arglist.v.list[1]));
    else if (stat(path.c_str(), &st) != 0)
	r = file_raise_errno(str_c_text(name));
    else if (!S_ISREG(st.st_mode))
	r = make_raise_pack(E_INVARG, "Not a file",
			    var_ref(arglist.v.list[1]));
    else if (remove(path.c_str()) != 0)
	r = file_raise_errno(str_c_text(name));
    else {
	static const char *const suffixes[] = { "-wal", "-shm", "-journal" };

	for (const char *suffix : suffixes) {
	    std::string side = path + suffix;

	    if (!db->is_own_file(side.c_str()))
		remove(side.c_str());
	}
	r = no_var_pack();
    }
    free_var(arglist);
    return r;
}

void
register_sqlite_client(void)
{
    register_function("sqlite_open", 1, 2, bf_sqlite_open,
		      TYPE_STR, TYPE_STR);
    register_function("sqlite_close", 1, 1, bf_sqlite_close, TYPE_INT);
    register_function("sqlite_query", 2, 4, bf_sqlite_query,
		      TYPE_INT, TYPE_STR, TYPE_ANY, TYPE_ANY);
    register_function("sqlite_prepare", 2, 3, bf_sqlite_prepare,
		      TYPE_INT, TYPE_STR, TYPE_ANY);
    register_function("sqlite_next_row", 1, 1, bf_sqlite_next_row, TYPE_INT);
    register_function("sqlite_column_names", 1, 1, bf_sqlite_column_names,
		      TYPE_INT);
    register_function("sqlite_finalize", 1, 1, bf_sqlite_finalize, TYPE_INT);
    register_function("sqlite_status", 1, 1, bf_sqlite_status, TYPE_INT);
    register_function("sqlite_handles", 0, 0, bf_sqlite_handles);
    register_function("sqlite_delete", 1, 1, bf_sqlite_delete, TYPE_STR);
}
