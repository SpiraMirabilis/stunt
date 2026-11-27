/*****************************************************************************
 * Fast zero-copy binary value codec (`bin-2`), compiled Program bytecode
 * codec, and optional LZ4 framing helpers.  See bin_codec.h.
 *****************************************************************************/

#include <limits.h>
#include <string.h>

#include "bin_codec.h"
#include "list.h"
#include "map.h"
#include "numbers.h"
#include "storage.h"
#include "str_intern.h"
#include "utils.h"
#include "version.h"

#ifdef ENABLE_LZ4
#include <lz4.h>
#endif

enum : uint8_t {
    TAG_CLEAR     = 0x00,
    TAG_NONE      = 0x01,
    TAG_INT_BASE  = 0x02,	/* 0x02..0x3F => inline int 0..61 */
    TAG_INT_MAX   = 0x3F,
    TAG_INT8      = 0x40,
    TAG_INT16     = 0x41,
    TAG_INT32     = 0x42,
    TAG_OBJ8      = 0x43,
    TAG_OBJ16     = 0x44,
    TAG_OBJ32     = 0x45,
    TAG_ERR       = 0x46,
    TAG_COLOR     = 0x47,
    TAG_FLOAT     = 0x48,
    TAG_ANON      = 0x49,
    TAG_STR_ASCII = 0x4A,
    TAG_STR_UTF8  = 0x4B,
    TAG_BYTES     = 0x4C,
    TAG_LIST      = 0x4D,
    TAG_MAP       = 0x4E,
    TAG_CATCH     = 0x4F,
    TAG_FINALLY   = 0x50,
    /* 0x51 is BIN_TAG_EXTERNAL in bin_codec.h */
};

static constexpr int32_t INLINE_INT_MAX = (int32_t) (TAG_INT_MAX - TAG_INT_BASE);

static Str
make_str_unchecked(const char *data, uint32_t blen, uint32_t clen, bool intern)
{
    if (blen == 0)
	return str_new("", 0);
    if (intern)
	return str_intern(StrView(data, (int) blen));
    char *buf = str_alloc((int) blen);
    memcpy(buf, data, blen);
    return str_seal_valid(buf, (int) clen);
}

bool
BinReader::str_raw(Str *out, bool intern)
{
    uint8_t utf8_flag;
    uint32_t blen, clen;

    if (!u8(&utf8_flag) || !len(&blen))
	return false;
    if (utf8_flag) {
	if (!len(&clen) || clen > blen)
	    return false;
    } else
	clen = blen;
    if (remaining() < blen || blen > (uint32_t) INT32_MAX)
	return false;
    *out = make_str_unchecked((const char *) p, blen, clen, intern);
    p += blen;
    return true;
}


/*********** Value codec (`bin-2`) ***********/

struct bin2_map_ctx {
    BinWriter *w;
    const BinAnonResolver *anon;
    std::vector<int64_t> *anon_ids;
};

void
bin2_encode_var(BinWriter& w, Var v, const BinAnonResolver& anon,
		std::vector<int64_t> *anon_ids)
{
    switch ((int) v.type) {
    case TYPE_CLEAR:
	w.u8(TAG_CLEAR);
	break;
    case TYPE_NONE:
	w.u8(TAG_NONE);
	break;
    case TYPE_INT:
	{
	    int32_t n = v.v.num;
	    if (n >= 0 && n <= INLINE_INT_MAX)
		w.u8((uint8_t) (TAG_INT_BASE + n));
	    else if (n >= INT8_MIN && n <= INT8_MAX) {
		w.u8(TAG_INT8);
		w.u8((uint8_t) (int8_t) n);
	    } else if (n >= INT16_MIN && n <= INT16_MAX) {
		w.u8(TAG_INT16);
		w.u16((uint16_t) (int16_t) n);
	    } else {
		w.u8(TAG_INT32);
		w.i32(n);
	    }
	}
	break;
    case TYPE_OBJ:
	{
	    int32_t o = v.v.obj;
	    if (o >= INT8_MIN && o <= INT8_MAX) {
		w.u8(TAG_OBJ8);
		w.u8((uint8_t) (int8_t) o);
	    } else if (o >= INT16_MIN && o <= INT16_MAX) {
		w.u8(TAG_OBJ16);
		w.u16((uint16_t) (int16_t) o);
	    } else {
		w.u8(TAG_OBJ32);
		w.i32(o);
	    }
	}
	break;
    case TYPE_ERR:
	w.u8(TAG_ERR);
	w.u8((uint8_t) v.v.err);
	break;
    case TYPE_COLOR:
	w.u8(TAG_COLOR);
	w.u32(v.v.color);
	break;
    case TYPE_FLOAT:
	w.u8(TAG_FLOAT);
	w.f64(*v.v.fnum);
	break;
    case TYPE_CATCH:
	w.u8(TAG_CATCH);
	w.i32(v.v.num);
	break;
    case TYPE_FINALLY:
	w.u8(TAG_FINALLY);
	w.i32(v.v.num);
	break;
    case TYPE_STR:
	{
	    uint32_t blen = (uint32_t) v.v.str.bytes();
	    uint32_t clen = (uint32_t) v.v.str.chars();
	    if (blen == clen) {
		w.u8(TAG_STR_ASCII);
		w.len(blen);
	    } else {
		w.u8(TAG_STR_UTF8);
		w.len(blen);
		w.len(clen);
	    }
	    w.bytes(v.v.str.data(), blen);
	}
	break;
    case TYPE_BYTES:
	{
	    uint32_t blen = (uint32_t) v.v.str.bytes();
	    w.u8(TAG_BYTES);
	    w.len(blen);
	    w.bytes(v.v.str.data(), blen);
	}
	break;
    case TYPE_ANON:
	{
	    int64_t id = anon ? anon(v) : (int64_t) NOTHING;
	    w.u8(TAG_ANON);
	    w.i64(id);
	    if (anon_ids && id != NOTHING)
		anon_ids->push_back(id);
	}
	break;
    case TYPE_LIST:
	{
	    int count = v.v.list[0].v.num;
	    w.u8(TAG_LIST);
	    w.len((uint32_t) count);
	    for (int i = 1; i <= count; i++)
		bin2_encode_var(w, v.v.list[i], anon, anon_ids);
	}
	break;
    case TYPE_MAP:
	{
	    bin2_map_ctx ctx = { &w, &anon, anon_ids };
	    w.u8(TAG_MAP);
	    w.len((uint32_t) maplength(v));
	    mapforeach(v, [](Var key, Var value, void *data, int) -> int {
		    auto *c = (bin2_map_ctx *) data;
		    bin2_encode_var(*c->w, key, *c->anon, c->anon_ids);
		    bin2_encode_var(*c->w, value, *c->anon, c->anon_ids);
		    return 0;
		}, &ctx);
	}
	break;
    default:
	w.u8(TAG_CLEAR);
	break;
    }
}

bool
bin2_decode_var(BinReader& r, const BinAnonLoader& load_anon,
		Var *out, int depth)
{
    if (depth > 1000)
	return false;

    uint8_t tag;
    if (!r.u8(&tag))
	return false;

    Var v;
    if (tag >= TAG_INT_BASE && tag <= TAG_INT_MAX) {
	v.type = TYPE_INT;
	v.v.num = (int32) (tag - TAG_INT_BASE);
	*out = v;
	return true;
    }

    switch (tag) {
    case TAG_CLEAR:
	v.type = TYPE_CLEAR;
	break;
    case TAG_NONE:
	v.type = TYPE_NONE;
	break;
    case TAG_INT8:
	{
	    uint8_t u;
	    if (!r.u8(&u))
		return false;
	    v.type = TYPE_INT;
	    v.v.num = (int8_t) u;
	}
	break;
    case TAG_INT16:
	{
	    uint16_t u;
	    if (!r.u16(&u))
		return false;
	    v.type = TYPE_INT;
	    v.v.num = (int16_t) u;
	}
	break;
    case TAG_INT32:
	{
	    int32_t n;
	    if (!r.i32(&n))
		return false;
	    v.type = TYPE_INT;
	    v.v.num = n;
	}
	break;
    case TAG_OBJ8:
	{
	    uint8_t u;
	    if (!r.u8(&u))
		return false;
	    v.type = TYPE_OBJ;
	    v.v.obj = (int8_t) u;
	}
	break;
    case TAG_OBJ16:
	{
	    uint16_t u;
	    if (!r.u16(&u))
		return false;
	    v.type = TYPE_OBJ;
	    v.v.obj = (int16_t) u;
	}
	break;
    case TAG_OBJ32:
	{
	    int32_t n;
	    if (!r.i32(&n))
		return false;
	    v.type = TYPE_OBJ;
	    v.v.obj = n;
	}
	break;
    case TAG_ERR:
	{
	    uint8_t u;
	    if (!r.u8(&u))
		return false;
	    v.type = TYPE_ERR;
	    v.v.err = (enum error) u;
	}
	break;
    case TAG_COLOR:
	{
	    uint32_t c;
	    if (!r.u32(&c))
		return false;
	    v.type = TYPE_COLOR;
	    v.v.color = c;
	}
	break;
    case TAG_FLOAT:
	{
	    double d;
	    if (!r.f64(&d))
		return false;
	    v = new_float(d);
	}
	break;
    case TAG_CATCH:
    case TAG_FINALLY:
	{
	    int32_t n;
	    if (!r.i32(&n))
		return false;
	    v.type = (tag == TAG_CATCH) ? TYPE_CATCH : TYPE_FINALLY;
	    v.v.num = n;
	}
	break;
    case TAG_STR_ASCII:
	{
	    uint32_t blen;
	    if (!r.len(&blen) || r.remaining() < blen || blen > (uint32_t) INT32_MAX)
		return false;
	    const char *ptr = (const char *) r.cur();
	    r.skip(blen);
	    v.type = TYPE_STR;
	    v.v.str = make_str_unchecked(ptr, blen, blen, false);
	}
	break;
    case TAG_STR_UTF8:
	{
	    uint32_t blen, clen;
	    if (!r.len(&blen) || !r.len(&clen) || clen > blen
		|| r.remaining() < blen || blen > (uint32_t) INT32_MAX)
		return false;
	    const char *ptr = (const char *) r.cur();
	    r.skip(blen);
	    v.type = TYPE_STR;
	    v.v.str = make_str_unchecked(ptr, blen, clen, false);
	}
	break;
    case TAG_BYTES:
	{
	    uint32_t blen;
	    if (!r.len(&blen) || r.remaining() < blen || blen > (uint32_t) INT32_MAX)
		return false;
	    const char *ptr = (const char *) r.cur();
	    r.skip(blen);
	    v = bytes_new(ptr, (int) blen);
	}
	break;
    case TAG_ANON:
	{
	    int64_t id;
	    if (!r.i64(&id))
		return false;
	    if (!load_anon)
		return false;
	    v = load_anon(id);
	}
	break;
    case TAG_LIST:
	{
	    uint32_t count;
	    if (!r.len(&count) || count > r.remaining() || count > (uint32_t) INT32_MAX)
		return false;
	    v = new_list((int) count);
	    for (uint32_t i = 1; i <= count; i++) {
		if (!bin2_decode_var(r, load_anon, &v.v.list[i], depth + 1)) {
		    for (uint32_t k = i; k <= count; k++)
			v.v.list[k] = Var::new_int(0);
		    free_var(v);
		    return false;
		}
	    }
	}
	break;
    case TAG_MAP:
	{
	    uint32_t count;
	    if (!r.len(&count) || count > r.remaining() / 2)
		return false;
	    if (count == 0) {
		v = new_map();
		break;
	    }
	    std::vector<Var> keys(count), vals(count);
	    for (uint32_t i = 0; i < count; i++) {
		if (!bin2_decode_var(r, load_anon, &keys[i], depth + 1)) {
		    for (uint32_t k = 0; k < i; k++) {
			free_var(keys[k]);
			free_var(vals[k]);
		    }
		    return false;
		}
		if (keys[i].type == TYPE_NONE || keys[i].type == TYPE_CLEAR
		    || keys[i].is_collection()
		    || !bin2_decode_var(r, load_anon, &vals[i], depth + 1)) {
		    free_var(keys[i]);
		    for (uint32_t k = 0; k < i; k++) {
			free_var(keys[k]);
			free_var(vals[k]);
		    }
		    return false;
		}
	    }
	    v = map_from_sorted(keys.data(), vals.data(), count);
	}
	break;
    default:
	return false;
    }

    *out = v;
    return true;
}


/*********** Compiled Program bytecode codec ***********/

static void
encode_bytecodes(BinWriter& w, const Bytecodes& bc)
{
    w.u8(bc.numbytes_label);
    w.u8(bc.numbytes_literal);
    w.u8(bc.numbytes_fork);
    w.u8(bc.numbytes_var_name);
    w.u8(bc.numbytes_stack);
    w.len(bc.size);
    w.len(bc.max_stack);
    w.bytes(bc.vector, bc.size);
}

static bool
decode_bytecodes(BinReader& r, Bytecodes *bc)
{
    uint32_t sz, max_stack;

    if (!r.u8(&bc->numbytes_label)
	|| !r.u8(&bc->numbytes_literal)
	|| !r.u8(&bc->numbytes_fork)
	|| !r.u8(&bc->numbytes_var_name)
	|| !r.u8(&bc->numbytes_stack)
	|| !r.len(&sz)
	|| !r.len(&max_stack)
	|| r.remaining() < sz)
	return false;
    bc->size = sz;
    bc->max_stack = max_stack;
    bc->vector = (Byte *) mymalloc(sz, M_BYTECODES);
    if (sz)
	memcpy(bc->vector, r.cur(), sz);
    r.skip(sz);
    return true;
}

void
bin2_encode_program(BinWriter& w, const Program *p)
{
    BinAnonResolver no_anon = [](Var) -> int64_t { return NOTHING; };

    w.u16(BIN_BYTECODE_VERSION);
    w.u16((uint16_t) p->version);
    w.len(p->first_lineno);

    encode_bytecodes(w, p->main_vector);

    w.len(p->fork_vectors_size);
    for (unsigned i = 0; i < p->fork_vectors_size; i++)
	encode_bytecodes(w, p->fork_vectors[i]);

    w.len(p->num_literals);
    for (unsigned i = 0; i < p->num_literals; i++)
	bin2_encode_var(w, p->literals[i], no_anon);

    w.len(p->num_var_names);
    for (unsigned i = 0; i < p->num_var_names; i++)
	w.str_raw(p->var_names[i]);

    unsigned nlines = p->line_map ? p->num_lines : 0;
    w.len(nlines);
    for (unsigned i = 0; i < nlines; i++)
	w.u32((uint32_t) p->line_map[i]);
}

bool
bin2_decode_program(BinReader& r, const char *source_data, size_t source_len,
		    bool written, Program **out)
{
    uint16_t bc_ver, db_ver;
    uint32_t first_lineno, nforks, nlits, nvars, nlines;

    if (!r.u16(&bc_ver) || bc_ver != BIN_BYTECODE_VERSION
	|| !r.u16(&db_ver) || !check_db_version((DB_Version) db_ver)
	|| !r.len(&first_lineno))
	return false;

    Program *p = new_program();
    p->version = (DB_Version) db_ver;
    p->first_lineno = first_lineno;
    p->main_vector.vector = nullptr;
    p->main_vector.size = 0;
    p->fork_vectors_size = 0;
    p->fork_vectors = nullptr;
    p->num_literals = 0;
    p->literals = nullptr;
    p->num_var_names = 0;
    p->var_names = nullptr;

    auto cleanup = [&]() {
	for (unsigned i = 0; i < p->num_literals; i++)
	    free_var(p->literals[i]);
	if (p->literals)
	    myfree(p->literals, M_LIT_LIST);
	for (unsigned i = 0; i < p->fork_vectors_size; i++)
	    if (p->fork_vectors[i].vector)
		myfree(p->fork_vectors[i].vector, M_BYTECODES);
	if (p->fork_vectors)
	    myfree(p->fork_vectors, M_FORK_VECTORS);
	for (unsigned i = 0; i < p->num_var_names; i++)
	    free_str(p->var_names[i]);
	if (p->var_names)
	    myfree(p->var_names, M_NAMES);
	if (p->main_vector.vector)
	    myfree(p->main_vector.vector, M_BYTECODES);
	if (p->has_source)
	    free_str(p->source);
	if (p->line_map)
	    myfree(p->line_map, M_PROGRAM);
	myfree(p, M_PROGRAM);
    };

    if (!decode_bytecodes(r, &p->main_vector)) {
	cleanup();
	return false;
    }

    if (!r.len(&nforks) || nforks > r.remaining()) {
	cleanup();
	return false;
    }
    if (nforks) {
	p->fork_vectors = (Bytecodes *) mymalloc(nforks * sizeof(Bytecodes),
						 M_FORK_VECTORS);
	for (uint32_t i = 0; i < nforks; i++) {
	    p->fork_vectors[i].vector = nullptr;
	    if (!decode_bytecodes(r, &p->fork_vectors[i])) {
		p->fork_vectors_size = i + 1;
		cleanup();
		return false;
	    }
	    p->fork_vectors_size = i + 1;
	}
    }

    if (!r.len(&nlits) || nlits > r.remaining()) {
	cleanup();
	return false;
    }
    if (nlits) {
	p->literals = (Var *) mymalloc(nlits * sizeof(Var), M_LIT_LIST);
	for (uint32_t i = 0; i < nlits; i++) {
	    if (!bin2_decode_var(r, nullptr, &p->literals[i])) {
		p->num_literals = i;
		cleanup();
		return false;
	    }
	    p->num_literals = i + 1;
	}
    }

    if (!r.len(&nvars) || nvars > r.remaining()) {
	cleanup();
	return false;
    }
    p->var_names = (Str *) mymalloc(nvars * sizeof(Str), M_NAMES);
    for (uint32_t i = 0; i < nvars; i++) {
	if (!r.str_raw(&p->var_names[i], false)) {
	    p->num_var_names = i;
	    cleanup();
	    return false;
	}
	p->num_var_names = i + 1;
    }

    if (!r.len(&nlines) || r.remaining() < (size_t) nlines * 4) {
	cleanup();
	return false;
    }
    if (nlines) {
	p->line_map = (unsigned *) mymalloc(nlines * sizeof(unsigned), M_PROGRAM);
	p->num_lines = nlines;
	for (uint32_t i = 0; i < nlines; i++) {
	    uint32_t ln;
	    r.u32(&ln);
	    p->line_map[i] = ln;
	}
    }

    if (written && source_data) {
	p->has_source = true;
	p->source = str_new(source_data, (int) source_len);
    }

    *out = p;
    return true;
}


/*********** LZ4 framing ***********/

static constexpr size_t LZ4_MIN_SIZE = 4096;

void
lz4_wrap_payload(const uint8_t *raw, size_t raw_len,
		 std::vector<uint8_t>& out, bool compress_enabled)
{
#ifdef ENABLE_LZ4
    if (compress_enabled && raw_len >= LZ4_MIN_SIZE
	&& raw_len <= (size_t) LZ4_MAX_INPUT_SIZE) {
	int bound = LZ4_compressBound((int) raw_len);
	out.resize(5 + (size_t) bound);
	int clen = LZ4_compress_default((const char *) raw,
					(char *) (out.data() + 5),
					(int) raw_len, bound);
	/* Keep compressed only if it shrinks by at least 25%. */
	if (clen > 0 && (size_t) clen + 5 <= raw_len * 3 / 4) {
	    out[0] = 1;
	    uint32_t ulen = (uint32_t) raw_len;
	    memcpy(out.data() + 1, &ulen, 4);
	    out.resize(5 + (size_t) clen);
	    return;
	}
    }
#else
    (void) compress_enabled;
#endif
    out.resize(1 + raw_len);
    out[0] = 0;
    if (raw_len)
	memcpy(out.data() + 1, raw, raw_len);
}

bool
lz4_unwrap_payload(const uint8_t *data, size_t len,
		   std::vector<uint8_t>& scratch,
		   const uint8_t *&out_ptr, size_t& out_len)
{
    if (len < 1)
	return false;
    if (data[0] == 0) {
	out_ptr = data + 1;
	out_len = len - 1;
	return true;
    }
#ifdef ENABLE_LZ4
    if (data[0] == 1 && len >= 5) {
	uint32_t raw_len;
	memcpy(&raw_len, data + 1, 4);
	if (raw_len > (uint32_t) INT32_MAX)
	    return false;
	scratch.resize(raw_len);
	int got = LZ4_decompress_safe((const char *) (data + 5),
				      (char *) scratch.data(),
				      (int) (len - 5), (int) raw_len);
	if (got < 0 || (uint32_t) got != raw_len)
	    return false;
	out_ptr = scratch.data();
	out_len = raw_len;
	return true;
    }
#endif
    return false;
}
