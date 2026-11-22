/* The colour type: a value of type TYPE_COLOR is one of the sixteen
 * colours a terminal has a name for (the system colours), or a colour
 * given by its red, green and blue parts.
 */

#ifndef Color_h
#define Color_h 1

#include "config.h"
#include "storage.h"
#include "streams.h"
#include "structures.h"

/* The value (`Var.v.color'): a system colour is COLOR_SYSTEM plus its
 * number, 0 to 15; any other is 0xRRGGBB.
 */
#define COLOR_SYSTEM	0x1000000u

static inline bool
color_is_valid(uint32_t c)
{
    return c <= 0xFFFFFF || (c >= COLOR_SYSTEM && c <= COLOR_SYSTEM + 15);
}

/* The colour named by TEXT, LEN bytes: the name of a system colour
 * (`yellow', `bright_yellow'; case does not matter) or six hexadecimal
 * digits.  False if it is neither.
 */
extern bool color_parse(const char *text, int len, uint32_t *color);

/* Appends what color_parse() reads: the name, or the digits. */
extern void color_add_name(Stream *s, uint32_t color);

/* Appends the literal, `$#' and the name or digits. */
extern void color_add_literal(Stream *s, uint32_t color);

/* Appends the terminal's code that selects the colour, for the text
 * (BACKGROUND false) or behind it.  DEPTH is 0 for a terminal that
 * shows any colour, or 256 or 16 for one with only that many: the code
 * is then for the nearest colour it has.  System colours are the same
 * at every depth.
 */
extern void color_add_code(Stream *s, uint32_t color, bool background,
			   int depth);

/* Is NAME one of the verbs every colour has (`code', `fg', `bg')? */
extern bool color_has_verb(Str name);

/* Calls that verb on COLOR with the list ARGS, which is not consumed.
 * Returns E_NONE with the value in *RESULT, or the error.
 */
extern enum error color_call_verb(uint32_t color, Str name, Var args,
				  Var *result);

#endif
