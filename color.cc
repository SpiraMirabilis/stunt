/******************************************************************************
 * The colour type.  See color.h for the value, and README.color.
 *****************************************************************************/

#include <stdio.h>

#include "my-string.h"

#include "bf_register.h"
#include "color.h"
#include "functions.h"
#include "list.h"
#include "server.h"
#include "storage.h"
#include "streams.h"
#include "structures.h"
#include "utils.h"

static const char *const system_names[16] = {
    "black", "red", "green", "yellow", "blue", "magenta", "cyan", "white",
    "bright_black", "bright_red", "bright_green", "bright_yellow",
    "bright_blue", "bright_magenta", "bright_cyan", "bright_white"
};

/* What the system colours usually look like (xterm's defaults); only
 * used to find the system colour nearest to another colour.
 */
static const unsigned char system_rgb[16][3] = {
    {0, 0, 0}, {205, 0, 0}, {0, 205, 0}, {205, 205, 0},
    {0, 0, 238}, {205, 0, 205}, {0, 205, 205}, {229, 229, 229},
    {127, 127, 127}, {255, 0, 0}, {0, 255, 0}, {255, 255, 0},
    {92, 92, 255}, {255, 0, 255}, {0, 255, 255}, {255, 255, 255}
};

/* The levels of each part in the 6x6x6 cube of the 256-colour palette
 * (colours 16 to 231); colours 232 to 255 are greys, 8, 18, ... 238.
 */
static const int cube_level[6] = { 0, 95, 135, 175, 215, 255 };

static int
hex_value(int c)
{
    return c >= '0' && c <= '9' ? c - '0'
	 : c >= 'a' && c <= 'f' ? c - 'a' + 10
	 : c >= 'A' && c <= 'F' ? c - 'A' + 10
	 : -1;
}

bool
color_parse(const char *text, int len, uint32_t *color)
{
    for (int i = 0; i < 16; i++)
	if ((int) strlen(system_names[i]) == len
	    && strncasecmp(system_names[i], text, len) == 0) {
	    *color = COLOR_SYSTEM + i;
	    return true;
	}
    if (len != 6)
	return false;

    uint32_t c = 0;

    for (int i = 0; i < 6; i++) {
	int h = hex_value((unsigned char) text[i]);

	if (h < 0)
	    return false;
	c = c * 16 + h;
    }
    *color = c;
    return true;
}

void
color_add_name(Stream *s, uint32_t color)
{
    if (color >= COLOR_SYSTEM)
	stream_add_string(s, system_names[(color - COLOR_SYSTEM) & 15]);
    else {
	char digits[8];

	snprintf(digits, sizeof(digits), "%06X", (unsigned) color);
	stream_add_string(s, digits);
    }
}

void
color_add_literal(Stream *s, uint32_t color)
{
    stream_add_string(s, "$#");
    color_add_name(s, color);
}

/* How far apart two colours look: the parts weigh as they do in the
 * brightness of a colour.
 */
static long
distance(int r1, int g1, int b1, int r2, int g2, int b2)
{
    long dr = r1 - r2, dg = g1 - g2, db = b1 - b2;

    return 299 * dr * dr + 587 * dg * dg + 114 * db * db;
}

/* The colour of the 256-colour palette, from 16 up, nearest to R, G, B. */
static int
nearest_256(int r, int g, int b)
{
    int best = 16;
    long best_d = -1;

    for (int i = 16; i < 256; i++) {
	int pr, pg, pb;

	if (i < 232) {
	    int n = i - 16;

	    pr = cube_level[n / 36];
	    pg = cube_level[n / 6 % 6];
	    pb = cube_level[n % 6];
	} else
	    pr = pg = pb = 8 + 10 * (i - 232);

	long d = distance(r, g, b, pr, pg, pb);

	if (best_d < 0 || d < best_d) {
	    best = i;
	    best_d = d;
	}
    }
    return best;
}

static int
nearest_system(int r, int g, int b)
{
    int best = 0;
    long best_d = -1;

    for (int i = 0; i < 16; i++) {
	long d = distance(r, g, b, system_rgb[i][0], system_rgb[i][1],
			  system_rgb[i][2]);

	if (best_d < 0 || d < best_d) {
	    best = i;
	    best_d = d;
	}
    }
    return best;
}

static void
add_system_code(Stream *s, int n, bool background)
{
    /* 30-37 and 90-97 for the text, 40-47 and 100-107 behind it */
    stream_printf(s, "\033[%dm",
		  (n < 8 ? 30 + n : 90 + n - 8) + (background ? 10 : 0));
}

void
color_add_code(Stream *s, uint32_t color, bool background, int depth)
{
    if (color >= COLOR_SYSTEM) {
	add_system_code(s, (color - COLOR_SYSTEM) & 15, background);
	return;
    }

    int r = (color >> 16) & 0xFF, g = (color >> 8) & 0xFF, b = color & 0xFF;

    if (depth == 16)
	add_system_code(s, nearest_system(r, g, b), background);
    else if (depth == 256)
	stream_printf(s, "\033[%d;5;%dm", background ? 48 : 38,
		      nearest_256(r, g, b));
    else
	stream_printf(s, "\033[%d;2;%d;%d;%dm", background ? 48 : 38,
		      r, g, b);
}

bool
color_has_verb(Str name)
{
    return str_caseeq(name, "code") || str_caseeq(name, "fg")
	|| str_caseeq(name, "bg");
}

/* The depth argument: nothing or 0 (or 24) for every colour, or 256 or
 * 16.  False for anything else.
 */
static bool
depth_arg(Var v, int *depth)
{
    if (v.type != TYPE_INT)
	return false;
    if (v.v.num == 0 || v.v.num == 24)
	*depth = 0;
    else if (v.v.num == 256 || v.v.num == 16)
	*depth = v.v.num;
    else
	return false;
    return true;
}

enum error
color_call_verb(uint32_t color, Str name, Var args, Var *result)
{
    static Stream *s = 0;
    int nargs = args.v.list[0].v.num;
    int depth = 0;

    if (!s)
	s = new_stream(64);

    if (str_caseeq(name, "code")) {
	/* :code([depth]) */
	if (nargs > 1)
	    return E_ARGS;
	if (nargs == 1) {
	    if (args.v.list[1].type != TYPE_INT)
		return E_TYPE;
	    if (!depth_arg(args.v.list[1], &depth))
		return E_INVARG;
	}
	color_add_code(s, color, false, depth);
    } else {
	/* :fg(text [, reset [, depth]]) and :bg(...): the text in the
	 * colour, and then the terminal's own colour again unless RESET
	 * is false.
	 */
	bool background = str_caseeq(name, "bg");
	bool reset = true;

	if (nargs < 1 || nargs > 3)
	    return E_ARGS;
	if (args.v.list[1].type != TYPE_STR)
	    return E_TYPE;
	if (nargs >= 2)
	    reset = is_true(args.v.list[2]);
	if (nargs >= 3) {
	    if (args.v.list[3].type != TYPE_INT)
		return E_TYPE;
	    if (!depth_arg(args.v.list[3], &depth))
		return E_INVARG;
	}
	if (args.v.list[1].v.str.bytes() + 32
	    > server_int_option_cached(SVO_MAX_STRING_CONCAT))
	    return E_QUOTA;
	color_add_code(s, color, background, depth);
	stream_add_str(s, args.v.list[1].v.str);
	if (reset)
	    stream_add_string(s, background ? "\033[49m" : "\033[39m");
    }
    result->type = TYPE_STR;
    result->v.str = str_from_stream(s);
    return E_NONE;
}

/**** built in functions ****/

static bool
part(Var v, int *n)
{
    if (v.type != TYPE_INT || v.v.num < 0 || v.v.num > 255)
	return false;
    *n = v.v.num;
    return true;
}

static package
bf_color(Var arglist, Byte next, void *vdata, Objid progr)
{
    /* (name-or-digits) or (palette-number) or (red, green, blue) */
    int nargs = arglist.v.list[0].v.num;
    Var r;
    bool ok = false;
    enum error e = E_INVARG;

    r.type = TYPE_COLOR;
    r.v.color = 0;
    if (nargs == 1 && arglist.v.list[1].type == TYPE_COLOR) {
	r.v.color = arglist.v.list[1].v.color;
	ok = true;
    } else if (nargs == 1 && arglist.v.list[1].type == TYPE_STR) {
	const char *p = arglist.v.list[1].v.str.data();
	int len = arglist.v.list[1].v.str.bytes();

	/* as it is written in code, or as it is on the web */
	if (len >= 2 && p[0] == '$' && p[1] == '#') {
	    p += 2;
	    len -= 2;
	} else if (len >= 1 && p[0] == '#') {
	    p++;
	    len--;
	}
	ok = color_parse(p, len, &r.v.color);
    } else if (nargs == 1 && arglist.v.list[1].type == TYPE_INT) {
	/* a colour of the 256-colour palette */
	int n = arglist.v.list[1].v.num;

	if (n >= 0 && n < 16) {
	    r.v.color = COLOR_SYSTEM + n;
	    ok = true;
	} else if (n >= 16 && n < 232) {
	    n -= 16;
	    r.v.color = (cube_level[n / 36] << 16)
		| (cube_level[n / 6 % 6] << 8) | cube_level[n % 6];
	    ok = true;
	} else if (n >= 232 && n < 256) {
	    int grey = 8 + 10 * (n - 232);

	    r.v.color = (grey << 16) | (grey << 8) | grey;
	    ok = true;
	}
    } else if (nargs == 3) {
	int red, green, blue;

	if (arglist.v.list[1].type != TYPE_INT
	    || arglist.v.list[2].type != TYPE_INT
	    || arglist.v.list[3].type != TYPE_INT)
	    e = E_TYPE;
	else if (part(arglist.v.list[1], &red)
		 && part(arglist.v.list[2], &green)
		 && part(arglist.v.list[3], &blue)) {
	    r.v.color = (red << 16) | (green << 8) | blue;
	    ok = true;
	}
    } else if (nargs == 1)
	e = E_TYPE;
    else
	e = E_ARGS;

    free_var(arglist);
    return ok ? make_var_pack(r) : make_error_pack(e);
}

void
register_color(void)
{
    register_function("color", 1, 3, bf_color, TYPE_ANY, TYPE_ANY, TYPE_ANY);
}
