/******************************************************************************
  Copyright 2010 Todd Sundsted. All rights reserved.

  Redistribution and use in source and binary forms, with or without
  modification, are permitted provided that the following conditions are met:

   1. Redistributions of source code must retain the above copyright notice,
      this list of conditions and the following disclaimer.

   2. Redistributions in binary form must reproduce the above copyright notice,
      this list of conditions and the following disclaimer in the documentation
      and/or other materials provided with the distribution.

  THIS SOFTWARE IS PROVIDED BY TODD SUNDSTED ``AS IS'' AND ANY EXPRESS OR
  IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
  MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO
  EVENT SHALL TODD SUNDSTED OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT,
  INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
  LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA,
  OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
  LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
  NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE,
  EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

  The views and conclusions contained in the software and documentation are
  those of the authors and should not be interpreted as representing official
  policies, either expressed or implied, of Todd Sundsted.
 *****************************************************************************/

#include <string>

#include <stdio.h>

#include "my-string.h"
#include "my-stdlib.h"

#include "color.h"
#include "dbio.h"
#include "functions.h"
#include "json.h"
#include "list.h"
#include "map.h"
#include "numbers.h"
#include "server.h"
#include "storage.h"
#include "streams.h"
#include "unparse.h"
#include "utils.h"

/*
  Handle many modes of mapping between JSON and internal MOO types.

  JSON defines types that MOO (currently) does not support, such as
  boolean true and false, and null.  MOO uses types that JSON does not
  support, such as object references and errors.

  Mode 0 -- Common Subset

  In Mode 0, only the common subset of types (strings and numbers) are
  translated with fidelity between MOO types and JSON types.  All
  other types are treated as alternative representations of the string
  type.  Furthermore, all MOO types used as keys (_both_ strings and
  numbers) are treated as strings.  Neither MOO lists nor maps may be
  used as keys in this mode.

  Mode 0 is useful for data transfer with non-MOO applications.

  Mode 1 -- Embedded Types

  In Mode 1, MOO types are encoded as strings, suffixed with type
  information.  Strings and numbers, which are valid JSON types, carry
  implicit type information, if type information is not specified.
  The boolean values and null are still interpreted as short-hand for
  explicit string notation.  Neither MOO lists nor maps may be used as
  keys in this mode.

  Mode 1 is useful for serializing/deserializing MOO types.
 */


void json_push(struct stack_item **top, Var v)
{
    struct stack_item *item = (struct stack_item *)malloc(sizeof(struct stack_item));
    item->prev = *top;
    item->v = v;
    *top = item;
}

Var json_pop(struct stack_item **top)
{
    struct stack_item *item = *top;
    *top = item->prev;
    Var v = item->v;
    free(item);
    return v;
}


static const char *
value_to_literal(Var v)
{
    static Stream *s = NULL;
    if (!s)
	s = new_stream(100);
    unparse_value(s, v);
    return reset_stream(s);
}

/* If type information is present, extract it and return the type. */
static var_type
valid_type(const char **val, size_t *len)
{
    /* format: "...|<TYPE>"
       where <TYPE> is a MOO type string: "obj", "int", "float", "err",
       "str", "bytes" (the value in base64), "color" (its name or
       six hexadecimal digits) */
    if (*len > 5 && !strncmp(*val + *len - 6, "|bytes", 6)) {
	*len = *len - 6;
	return TYPE_BYTES;
    } else if (*len > 5 && !strncmp(*val + *len - 6, "|color", 6)) {
	*len = *len - 6;
	return TYPE_COLOR;
    } else if (*len > 3 && !strncmp(*val + *len - 4, "|obj", 4)) {
	*len = *len - 4;
	return TYPE_OBJ;
    } else if (*len > 3 && !strncmp(*val + *len - 4, "|int", 4)) {
	*len = *len - 4;
	return TYPE_INT;
    } else if (*len > 5 && !strncmp(*val + *len - 6, "|float", 6)) {
	*len = *len - 6;
	return TYPE_FLOAT;
    } else if (*len > 3 && !strncmp(*val + *len - 4, "|err", 4)) {
	*len = *len - 4;
	return TYPE_ERR;
    } else if (*len > 3 && !strncmp(*val + *len - 4, "|str", 4)) {
	*len = *len - 4;
	return TYPE_STR;
    } else
	return TYPE_NONE;
}

/* Append type information. */
static const char *
append_type(const char *str, var_type type)
{
    static Stream *stream = NULL;
    if (NULL == stream)
	stream = new_stream(20);
    stream_add_string(stream, str);
    switch (type) {
    case TYPE_OBJ:
	stream_add_string(stream, "|obj");
	break;
    case TYPE_INT:
	stream_add_string(stream, "|int");
	break;
    case TYPE_FLOAT:
	stream_add_string(stream, "|float");
	break;
    case TYPE_ERR:
	stream_add_string(stream, "|err");
	break;
    case TYPE_STR:
	stream_add_string(stream, "|str");
	break;
    case TYPE_BYTES:
	stream_add_string(stream, "|bytes");
	break;
    case TYPE_COLOR:
	stream_add_string(stream, "|color");
	break;
    default:
	panic("Unsupported type in append_type()");
    }
    return reset_stream(stream);
}

int
json_handle_null(void *ctx)
{
    struct parse_context *pctx = (struct parse_context *)ctx;
    Var v;
    v.type = TYPE_STR;
    v.v.str = str_dup("null");
    PUSH(pctx->top, v);
    return 1;
}

int
json_handle_boolean(void *ctx, int boolean)
{
    struct parse_context *pctx = (struct parse_context *)ctx;
    Var v;
    v.type = TYPE_STR;
    v.v.str = str_dup(boolean ? "true" : "false");
    PUSH(pctx->top, v);
    return 1;
}

int
json_handle_integer(void *ctx, long integerVal)
{
    struct parse_context *pctx = (struct parse_context *)ctx;
    Var v;
    /* MOO integers are 32 bits; like upstream, fall back to a float */
    if (integerVal >= MININT && integerVal <= MAXINT)
	v = Var::new_int((int)integerVal);
    else
	v = new_float((double)integerVal);
    PUSH(pctx->top, v);
    return 1;
}

int
json_handle_float(void *ctx, double doubleVal)
{
    struct parse_context *pctx = (struct parse_context *)ctx;
    Var v;
    v = new_float(doubleVal);
    PUSH(pctx->top, v);
    return 1;
}

int
json_handle_string(void *ctx, const unsigned char *stringVal, unsigned int stringLen)
{
    struct parse_context *pctx = (struct parse_context *)ctx;
    var_type type;
    Var v;

    const char *val = (const char *)stringVal;
    size_t len = (size_t)stringLen;

    if (MODE_EMBEDDED_TYPES == pctx->mode
	&& TYPE_NONE != (type = valid_type(&val, &len))) {
	switch (type) {
	case TYPE_OBJ:
	    {
		char *p;
		if (*val == '#')
		    val++;
		v.type = TYPE_OBJ;
		v.v.num = strtol(val, &p, 10);
		break;
	    }
	case TYPE_INT:
	    {
		char *p;
		v = Var::new_int(strtol(val, &p, 10));
		break;
	    }
	case TYPE_FLOAT:
	    {
		char *p;
		v = new_float(strtod(val, &p));
		break;
	    }
	case TYPE_ERR:
	    {
		char temp[len + 1];
		strncpy(temp, val, len);
		temp[len] = '\0';
		v.type = TYPE_ERR;
		int err = parse_error(temp);
		v.v.err = err > -1 ? (error)err : E_NONE;
		break;
	    }
	case TYPE_STR:
	    {
		v.type = TYPE_STR;
		v.v.str = str_new(val, len);
		break;
	    }
	case TYPE_COLOR:
	    {
		uint32_t c;

		if (color_parse(val, len, &c)) {
		    v.type = TYPE_COLOR;
		    v.v.color = c;
		} else {
		    /* not a colour: it is just a string that ends so */
		    v.type = TYPE_STR;
		    v.v.str = str_new((const char *) stringVal, stringLen);
		}
		break;
	    }
	case TYPE_BYTES:
	    {
		std::string raw;

		if (b64_decode(std::string(val, len), raw))
		    v = bytes_new(raw.data(), raw.size());
		else {
		    /* not base64: it is just a string that ends so */
		    v.type = TYPE_STR;
		    v.v.str = str_new((const char *) stringVal, stringLen);
		}
		break;
	    }
	default:
	    panic("Unsupported type in json_handle_string()");
	}
    } else {
	v.type = TYPE_STR;
	v.v.str = str_new(val, len);
    }

    PUSH(pctx->top, v);
    return 1;
}

int
json_handle_start_map(void *ctx)
{
    struct parse_context *pctx = (struct parse_context *)ctx;
    Var k, v;
    k.type = (var_type)MAP_SENTINEL;
    PUSH(pctx->top, k);
    v.type = (var_type)MAP_SENTINEL;
    PUSH(pctx->top, v);
    return 1;
}

int
json_handle_end_map(void *ctx)
{
    struct parse_context *pctx = (struct parse_context *)ctx;
    Var map = new_map();
    Var k, v;
    for (v = POP(pctx->top), k = POP(pctx->top);
	 (int)v.type > MAP_SENTINEL && (int)k.type > MAP_SENTINEL;
	 v = POP(pctx->top), k = POP(pctx->top)) {
	map = mapinsert(map, k, v);
    }
    PUSH(pctx->top, map);
    return 1;
}

int
json_handle_start_array(void *ctx)
{
    struct parse_context *pctx = (struct parse_context *)ctx;
    Var v;
    v.type = (var_type)ARRAY_SENTINEL;
    PUSH(pctx->top, v);
    return 1;
}

int
json_handle_end_array(void *ctx)
{
    struct parse_context *pctx = (struct parse_context *)ctx;
    Var list = new_list(0);
    Var v;
    for (v = POP(pctx->top); (int)v.type > ARRAY_SENTINEL;
	 v = POP(pctx->top)) {
	list = listinsert(list, v, 1);
    }
    PUSH(pctx->top, list);
    return 1;
}

/* A bytes value is a string of base64: with its type in the mode that
 * keeps types, so that parse_json() gives the bytes back, and bare in
 * the other, where like an object number it is only a string.
 */
static yajl_gen_status
generate_bytes(yajl_gen g, Var v, struct generate_context *gctx)
{
    std::string b64 = b64_encode((const unsigned char *) v.v.str.data(),
				 v.v.str.bytes());

    if (MODE_EMBEDDED_TYPES == gctx->mode)
	b64 += "|bytes";
    return yajl_gen_string(g, (const unsigned char *) b64.data(), b64.size());
}

/* A colour is a string, its name or its digits: marked in the mode that
 * keeps types, like a bytes value.
 */
static yajl_gen_status
generate_color(yajl_gen g, Var v, struct generate_context *gctx)
{
    static Stream *s = NULL;

    if (!s)
	s = new_stream(16);
    color_add_name(s, v.v.color);
    if (MODE_EMBEDDED_TYPES == gctx->mode)
	stream_add_string(s, "|color");

    size_t len = stream_length(s);

    return yajl_gen_string(g, (const unsigned char *) reset_stream(s), len);
}

static yajl_gen_status
generate_key(yajl_gen g, Var v, void *ctx)
{
    struct generate_context *gctx = (struct generate_context *)ctx;

    switch (v.type) {
    case TYPE_OBJ:
    case TYPE_INT:
    case TYPE_FLOAT:
    case TYPE_ERR:
	{
	    const char *tmp = value_to_literal(v);
	    if (MODE_EMBEDDED_TYPES == gctx->mode)
		tmp = append_type(tmp, v.type);
	    return yajl_gen_string(g, (const unsigned char *)tmp, strlen(tmp));
	}
    case TYPE_STR:
	{
	    const char *tmp = v.v.str.data();
	    size_t len = v.v.str.bytes();
	    size_t full = len;
	    if (MODE_EMBEDDED_TYPES == gctx->mode)
		if (TYPE_NONE != valid_type(&tmp, &len)) {
		    /* looks like a typed value: mark it as a string */
		    tmp = append_type(tmp, v.type);
		    full = strlen(tmp);
		}
	    return yajl_gen_string(g, (const unsigned char *)tmp, full);
	}
    case TYPE_BYTES:
	return generate_bytes(g, v, gctx);
    case TYPE_COLOR:
	return generate_color(g, v, gctx);
    default:
	/* a key of a type that JSON has nothing for */
	break;
    }

    return yajl_gen_keys_must_be_strings;
}

static yajl_gen_status
generate(yajl_gen g, Var v, void *ctx);

struct do_closure {
    yajl_gen g;
    struct generate_context *gctx;
    yajl_gen_status status;
};

static int
do_map(Var key, Var value, void *data, int first)
{
    struct do_closure *dmc = (struct do_closure *)data;

    dmc->status = generate_key(dmc->g, key, dmc->gctx);
    if (yajl_gen_status_ok != dmc->status)
	return 1;
    dmc->status = generate(dmc->g, value, dmc->gctx);
    if (yajl_gen_status_ok != dmc->status)
	return 1;

    return 0;
}

static int
do_list(Var value, void *data, int first)
{
    struct do_closure *dmc = (struct do_closure *)data;

    dmc->status = generate(dmc->g, value, dmc->gctx);
    if (yajl_gen_status_ok != dmc->status)
	return 1;

    return 0;
}

static yajl_gen_status
generate(yajl_gen g, Var v, void *ctx)
{
    struct generate_context *gctx = (struct generate_context *)ctx;

    switch (v.type) {
    case TYPE_INT:
	return yajl_gen_integer(g, v.v.num);
    case TYPE_FLOAT:
	return yajl_gen_double(g, *v.v.fnum);
    case TYPE_OBJ:
    case TYPE_ERR:
	{
	    const char *tmp = value_to_literal(v);
	    if (MODE_EMBEDDED_TYPES == gctx->mode)
		tmp = append_type(tmp, v.type);
	    return yajl_gen_string(g, (const unsigned char *)tmp, strlen(tmp));
	}
    case TYPE_STR:
	{
	    const char *tmp = v.v.str.data();
	    size_t len = v.v.str.bytes();
	    size_t full = len;
	    if (MODE_EMBEDDED_TYPES == gctx->mode)
		if (TYPE_NONE != valid_type(&tmp, &len)) {
		    /* looks like a typed value: mark it as a string */
		    tmp = append_type(tmp, v.type);
		    full = strlen(tmp);
		}
	    return yajl_gen_string(g, (const unsigned char *)tmp, full);
	}
    case TYPE_MAP:
	{
	    struct do_closure dmc;
	    dmc.g = g;
	    dmc.gctx = gctx;
	    dmc.status = yajl_gen_status_ok;
	    yajl_gen_map_open(g);
	    if (mapforeach(v, do_map, &dmc))
		return dmc.status;
	    yajl_gen_map_close(g);
	    return yajl_gen_status_ok;
	}
    case TYPE_LIST:
	{
	    struct do_closure dmc;
	    dmc.g = g;
	    dmc.gctx = gctx;
	    dmc.status = yajl_gen_status_ok;
	    yajl_gen_array_open(g);
	    if (listforeach(v, do_list, &dmc))
		return dmc.status;
	    yajl_gen_array_close(g);
	    return yajl_gen_status_ok;
	}
    case TYPE_BYTES:
	return generate_bytes(g, v, gctx);
    case TYPE_COLOR:
	return generate_color(g, v, gctx);
    default:
	/* a value of a type that JSON has nothing for */
	break;
    }

    return (yajl_gen_status)-1;
}


/**** built in functions ****/

static package
bf_parse_json(Var arglist, Byte next, void *vdata, Objid progr)
{
    yajl_handle hand;
    yajl_parser_config cfg = { 1, 1 };
    yajl_status stat;

    struct parse_context pctx;
    pctx.top = &pctx.stack;
    pctx.stack.v.type = TYPE_INT;
    pctx.stack.v.v.num = 0;
    pctx.mode = MODE_COMMON_SUBSET;

    const char *str = arglist.v.list[1].v.str.data();
    size_t len = arglist.v.list[1].v.str.bytes();

    package pack;

    int done = 0;

    if (1 < arglist.v.list[0].v.num) {
	if (str_caseeq(arglist.v.list[2].v.str, "common-subset")) {
	    pctx.mode = MODE_COMMON_SUBSET;
	} else if (str_caseeq(arglist.v.list[2].v.str, "embedded-types")) {
	    pctx.mode = MODE_EMBEDDED_TYPES;
	} else {
	    free_var(arglist);
	    return make_error_pack(E_INVARG);
	}
    }

    hand = yajl_alloc(&callbacks, &cfg, NULL, (void *)&pctx);

    while (!done) {
	if (len == 0)
	    done = 1;

	if (done)
	    stat = yajl_parse_complete(hand);
	else
	    stat = yajl_parse(hand, (const unsigned char *)str, len);

	len = 0;

	if (done) {
	    if (stat != yajl_status_ok) {
		/* clean up the stack */
		while (pctx.top != &pctx.stack) {
		    Var v = POP(pctx.top);
		    free_var(v);
		}
		pack = make_error_pack(E_INVARG);
	    } else {
		Var v = POP(pctx.top);
		pack = make_var_pack(v);
	    }
	}
    }

    yajl_free(hand);

    free_var(arglist);
    return pack;
}

static package
bf_generate_json(Var arglist, Byte next, void *vdata, Objid progr)
{
    yajl_gen g;
    yajl_gen_config cfg = { 0, "" };

    struct generate_context gctx;
    gctx.mode = MODE_COMMON_SUBSET;

    const char *buf;
    unsigned int len;

    Var json;

    package pack;

    if (1 < arglist.v.list[0].v.num) {
	if (str_caseeq(arglist.v.list[2].v.str, "common-subset")) {
	    gctx.mode = MODE_COMMON_SUBSET;
	} else if (str_caseeq(arglist.v.list[2].v.str, "embedded-types")) {
	    gctx.mode = MODE_EMBEDDED_TYPES;
	} else {
	    free_var(arglist);
	    return make_error_pack(E_INVARG);
	}
    }

    g = yajl_gen_alloc(&cfg, NULL);

    if (yajl_gen_status_ok == generate(g, arglist.v.list[1], &gctx)) {
	yajl_gen_get_buf(g, (const unsigned char **)&buf, &len);

	json.type = TYPE_STR;
	json.v.str = str_dup(buf);

	pack = make_var_pack(json);
    } else {
	pack = make_error_pack(E_INVARG);
    }

    yajl_gen_clear(g);
    yajl_gen_free(g);

    free_var(arglist);
    return pack;
}

void
register_yajl(void)
{
    register_function("parse_json", 1, 2, bf_parse_json, TYPE_STR, TYPE_STR);
    register_function("generate_json", 1, 2, bf_generate_json, TYPE_ANY, TYPE_STR);
}

