/* UTF-8 and Unicode helpers for MOO strings.
 *
 * A MOO string is valid UTF-8: a sequence of Unicode scalar values
 * (U+0000 to U+10FFFF without the surrogates), each in its shortest
 * encoding.  The functions that take "text" rely on that; the ones that
 * take "bytes" make no assumption.
 */

#ifndef UTF8_h
#define UTF8_h 1

#include <string>

/* Is the byte the first (or only) byte of a character? */
static inline bool
utf8_is_start(unsigned char c)
{
    return (c & 0xC0) != 0x80;
}

/* The number of bytes in the character that starts with byte `c'. */
static inline int
utf8_char_bytes(unsigned char c)
{
    return c < 0x80 ? 1 : c < 0xE0 ? 2 : c < 0xF0 ? 3 : 4;
}

/* The character at `p' in text; `*len' receives its length in bytes. */
static inline unsigned
utf8_decode(const char *p, int *len)
{
    const unsigned char *s = (const unsigned char *) p;

    if (s[0] < 0x80) {
	*len = 1;
	return s[0];
    } else if (s[0] < 0xE0) {
	*len = 2;
	return ((s[0] & 0x1F) << 6) | (s[1] & 0x3F);
    } else if (s[0] < 0xF0) {
	*len = 3;
	return ((s[0] & 0x0F) << 12) | ((s[1] & 0x3F) << 6) | (s[2] & 0x3F);
    } else {
	*len = 4;
	return ((s[0] & 0x07) << 18) | ((s[1] & 0x3F) << 12)
	     | ((s[2] & 0x3F) << 6) | (s[3] & 0x3F);
    }
}

/* Writes character `cp' at `out' (room for 4 bytes); returns its length. */
static inline int
utf8_encode(unsigned cp, char *out)
{
    if (cp < 0x80) {
	out[0] = cp;
	return 1;
    } else if (cp < 0x800) {
	out[0] = 0xC0 | (cp >> 6);
	out[1] = 0x80 | (cp & 0x3F);
	return 2;
    } else if (cp < 0x10000) {
	out[0] = 0xE0 | (cp >> 12);
	out[1] = 0x80 | ((cp >> 6) & 0x3F);
	out[2] = 0x80 | (cp & 0x3F);
	return 3;
    } else {
	out[0] = 0xF0 | (cp >> 18);
	out[1] = 0x80 | ((cp >> 12) & 0x3F);
	out[2] = 0x80 | ((cp >> 6) & 0x3F);
	out[3] = 0x80 | (cp & 0x3F);
	return 4;
    }
}

/* Can `cp' be a character of a string? */
static inline bool
utf8_is_scalar(unsigned cp)
{
    return cp <= 0x10FFFF && !(cp >= 0xD800 && cp <= 0xDFFF);
}

/* The number of leading bytes of `p' that are ASCII (below 0x80). */
extern int utf8_ascii_prefix(const char *p, int len);

/* Are these bytes valid UTF-8?  If so, `*chars' receives the number of
 * characters.
 */
extern bool utf8_validate(const char *p, int len, int *chars);

/* The number of characters in text. */
extern int utf8_count(const char *p, int len);

/* The byte offset of character number `n' (counting from 0) in text of
 * `len' bytes; `len' if there are only `n' characters.
 */
extern int utf8_offset(const char *p, int len, int n);

/* Bytes that are not valid UTF-8, read as Latin-1 (each byte is the
 * character with that code) and written as UTF-8.
 */
extern std::string utf8_from_latin1(const char *p, int len);

/* The case-folded form of a character: characters that differ only in
 * case fold to the same character.  This is Unicode's simple case
 * folding, so one character always folds to one character.
 */
/*
 * Text encodings of connections and files.  Strings inside the server
 * are always UTF-8; these convert at the edges.
 */
enum text_encoding { ENC_UTF8 = 0, ENC_LATIN1 = 1, ENC_ASCII = 2 };

/* -1 when the name is not known.  Case is ignored. */
extern int text_encoding_by_name(const char *name, int len);
extern const char *text_encoding_name(int enc);

/* Decoding state of an input that arrives a few bytes at a time. */
struct TextDecoder {
    unsigned char pend[4];
    int npend, need;
};

static inline void
text_decoder_reset(TextDecoder *d)
{
    d->npend = d->need = 0;
}

/*
 * Feed one input byte >= 0x80.  When the byte completes a character,
 * its UTF-8 form goes to `out' and the result is its length; otherwise
 * the result is 0.  Bytes that are not valid in the encoding and the
 * control characters U+0080 to U+009F are dropped.  The caller resets
 * the decoder when it sees a byte < 0x80.
 */
extern int text_decode_high_byte(int enc, TextDecoder *d, unsigned char c,
				 char out[4]);

/*
 * Convert UTF-8 text to the encoding.  A character the encoding lacks
 * becomes '?'.  Returns false, leaving `out' alone, when the text
 * needs no change.
 */
extern bool text_encode(int enc, const char *p, int len, std::string& out);

/*
 * Convert bytes in the encoding to UTF-8, a whole buffer at a time.
 * Invalid input is dropped; nothing else is filtered.
 */
extern std::string text_decode(int enc, const char *p, int len);

extern unsigned unicode_fold_slow(unsigned cp);
static inline unsigned
unicode_fold(unsigned cp)
{
    if (cp < 0x80)
	return (cp >= 'A' && cp <= 'Z') ? cp + ('a' - 'A') : cp;
    return unicode_fold_slow(cp);
}

/* Text with every character case-folded. */
extern std::string utf8_fold(const char *p, int len);

#endif
