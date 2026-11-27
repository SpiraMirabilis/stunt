/*****************************************************************************
 * Fast zero-copy binary value codec (`bin-2`), compiled Program bytecode
 * codec, and optional LZ4 framing helpers for disk-backed database stores.
 *****************************************************************************/

#ifndef BinCodec_h
#define BinCodec_h 1

#include <stddef.h>
#include <stdint.h>

#include <functional>
#include <string>
#include <vector>

#include "config.h"
#include "program.h"
#include "structures.h"

/* Version of the serialized Program bytecode format.  Bump whenever opcode
 * semantics or Program layout changes so cached bytecode transparently falls
 * back to compiling from stored source.
 */
constexpr uint16_t BIN_BYTECODE_VERSION = 1;

/* Wire tag used inside packed propvals streams to mark an external large
 * value stored in the `largevals` DBI (not a standalone Var tag).
 */
constexpr uint8_t BIN_TAG_EXTERNAL = 0x51;

/* Fast little-endian append writer over a reusable byte buffer. */
class BinWriter
{
public:
    explicit BinWriter(std::vector<uint8_t>& buf) : b(buf) {}

    void clear() { b.clear(); }
    const uint8_t *data() const { return b.data(); }
    size_t size() const { return b.size(); }

    void u8(uint8_t v) { b.push_back(v); }
    void u16(uint16_t v) {
	size_t off = b.size();
	b.resize(off + 2);
	b[off] = (uint8_t) (v & 0xFF);
	b[off + 1] = (uint8_t) (v >> 8);
    }
    void u32(uint32_t v) {
	size_t off = b.size();
	b.resize(off + 4);
	memcpy(b.data() + off, &v, 4);
    }
    void i32(int32_t v) {
	uint32_t u;
	memcpy(&u, &v, 4);
	u32(u);
    }
    void u64(uint64_t v) {
	size_t off = b.size();
	b.resize(off + 8);
	memcpy(b.data() + off, &v, 8);
    }
    void i64(int64_t v) {
	uint64_t u;
	memcpy(&u, &v, 8);
	u64(u);
    }
    void f64(double v) {
	uint64_t u;
	memcpy(&u, &v, 8);
	u64(u);
    }
    /* Compact length: 1 byte for < 254, 3 bytes for < 65536, 5 bytes else. */
    void len(uint32_t n) {
	if (n < 0xFE)
	    u8((uint8_t) n);
	else if (n <= 0xFFFF) {
	    u8(0xFE);
	    u16((uint16_t) n);
	} else {
	    u8(0xFF);
	    u32(n);
	}
    }
    void bytes(const void *p, size_t n) {
	if (!n)
	    return;
	size_t off = b.size();
	b.resize(off + n);
	memcpy(b.data() + off, p, n);
    }
    void str_raw(Str s) {
	uint32_t blen = (uint32_t) s.bytes();
	uint32_t clen = (uint32_t) s.chars();
	if (blen == clen) {
	    u8(0);
	    len(blen);
	} else {
	    u8(1);
	    len(blen);
	    len(clen);
	}
	bytes(s.data(), blen);
    }

private:
    std::vector<uint8_t>& b;
};

/* Zero-copy bounds-checked reader over a memory span (e.g. MDBX mmap). */
class BinReader
{
public:
    BinReader(const uint8_t *ptr, size_t n) : p(ptr), end(ptr + n) {}

    bool eof() const { return p >= end; }
    size_t remaining() const { return (size_t) (end - p); }
    const uint8_t *cur() const { return p; }

    bool u8(uint8_t *out) {
	if (p >= end)
	    return false;
	*out = *p++;
	return true;
    }
    bool u16(uint16_t *out) {
	if (end - p < 2)
	    return false;
	*out = (uint16_t) p[0] | ((uint16_t) p[1] << 8);
	p += 2;
	return true;
    }
    bool u32(uint32_t *out) {
	if (end - p < 4)
	    return false;
	memcpy(out, p, 4);
	p += 4;
	return true;
    }
    bool i32(int32_t *out) {
	uint32_t u;
	if (!u32(&u))
	    return false;
	memcpy(out, &u, 4);
	return true;
    }
    bool u64(uint64_t *out) {
	if (end - p < 8)
	    return false;
	memcpy(out, p, 8);
	p += 8;
	return true;
    }
    bool i64(int64_t *out) {
	uint64_t u;
	if (!u64(&u))
	    return false;
	memcpy(out, &u, 8);
	return true;
    }
    bool f64(double *out) {
	uint64_t u;
	if (!u64(&u))
	    return false;
	memcpy(out, &u, 8);
	return true;
    }
    bool len(uint32_t *out) {
	uint8_t b0;
	if (!u8(&b0))
	    return false;
	if (b0 < 0xFE) {
	    *out = b0;
	    return true;
	}
	if (b0 == 0xFE) {
	    uint16_t v;
	    if (!u16(&v))
		return false;
	    *out = v;
	    return true;
	}
	return u32(out);
    }
    bool skip(size_t n) {
	if (remaining() < n)
	    return false;
	p += n;
	return true;
    }
    bool str_raw(Str *out, bool intern = false);

private:
    const uint8_t *p;
    const uint8_t *end;
};

using BinAnonResolver = std::function<int64_t(Var)>;
using BinAnonLoader = std::function<Var(int64_t)>;

/* Encodes Var V in `bin-2` format into W.  Thread-safe: touches no refcounts
 * and allocates nothing through mymalloc().  If ANON_IDS is non-null, appends
 * every valid anonymous object number referenced inside V.
 */
void bin2_encode_var(BinWriter& w, Var v, const BinAnonResolver& anon,
		     std::vector<int64_t> *anon_ids = nullptr);

/* Decodes a `bin-2` value from R into *OUT (a new reference).  Main thread
 * only.  Returns false (with nothing leaked) if malformed.
 */
bool bin2_decode_var(BinReader& r, const BinAnonLoader& load_anon,
		     Var *out, int depth = 0);

/* Serializes immutable bytecode fields of Program P into W.  Thread-safe
 * (never touches cached_lineno* fields).
 */
void bin2_encode_program(BinWriter& w, const Program *p);

/* Deserializes Program bytecode from R into *OUT.  SOURCE (borrowed StrView)
 * is attached if WRITTEN is true.  Returns false if version mismatches or
 * data is malformed (caller should fall back to compiling from source).
 */
bool bin2_decode_program(BinReader& r, const char *source_data,
			 size_t source_len, bool written, Program **out);

/* LZ4 framing for `largevals` payloads:
 *   byte 0 == 0x00: uncompressed raw payload immediately follows.
 *   byte 0 == 0x01: u32 raw_len + LZ4 block payload.
 */
void lz4_wrap_payload(const uint8_t *raw, size_t raw_len,
		      std::vector<uint8_t>& out, bool compress_enabled);

/* Unwraps a framed payload.  If uncompressed, sets OUT_PTR directly into
 * DATA with zero copy; if compressed, decompresses into SCRATCH.
 */
bool lz4_unwrap_payload(const uint8_t *data, size_t len,
			std::vector<uint8_t>& scratch,
			const uint8_t *&out_ptr, size_t& out_len);

#endif				/* !BinCodec_h */
