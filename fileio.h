/*
 * fileio.h
 *
 */

#ifndef EXT_FILE_IO_H

#define EXT_FILE_IO_H 1

#include "functions.h"

/* For other built-ins that work on files in the fileio directory. */

/* The path in the file system for a MOO pathname, or null if the
 * pathname is not allowed.  The result is in a static buffer.
 */
extern const char *file_resolve_path(const char *pathname);

/* Raise E_FILE with the message `msg' and the value `errtype'. */
extern package file_make_error(const char *errtype, const char *msg);

/* Raise E_FILE for the current `errno', with the value `value_str'. */
extern package file_raise_errno(const char *value_str);

#endif
