/* UTF-8 and Unicode helpers for MOO strings.  See utf8.h. */

#include <stdint.h>
#include <string.h>

#include "utf8.h"
#include "unicode_fold.h"

int
utf8_ascii_prefix(const char *p, int len)
{
    int i = 0;

    /* eight bytes at a time while none has its high bit set */
    while (i + 8 <= len) {
	uint64_t w;

	memcpy(&w, p + i, 8);
	if (w & UINT64_C(0x8080808080808080))
	    break;
	i += 8;
    }
    while (i < len && !(p[i] & 0x80))
	i++;
    return i;
}

bool
utf8_validate(const char *p, int len, int *chars)
{
    const unsigned char *s = (const unsigned char *) p;
    int i = utf8_ascii_prefix(p, len);
    int n = i;

    while (i < len) {
	unsigned char c = s[i];

	if (c < 0x80) {
	    /* skip a run of ASCII quickly */
	    int run = utf8_ascii_prefix(p + i, len - i);

	    i += run;
	    n += run;
	    continue;
	}

	int need;
	unsigned cp, min;

	if (c >= 0xC2 && c <= 0xDF) {
	    need = 1;
	    cp = c & 0x1F;
	    min = 0x80;
	} else if (c >= 0xE0 && c <= 0xEF) {
	    need = 2;
	    cp = c & 0x0F;
	    min = 0x800;
	} else if (c >= 0xF0 && c <= 0xF4) {
	    need = 3;
	    cp = c & 0x07;
	    min = 0x10000;
	} else
	    return false;	/* a continuation byte, C0, C1 or above F4 */

	if (i + need >= len)
	    return false;	/* cut short */
	for (int k = 1; k <= need; k++) {
	    if ((s[i + k] & 0xC0) != 0x80)
		return false;
	    cp = (cp << 6) | (s[i + k] & 0x3F);
	}
	if (cp < min || !utf8_is_scalar(cp))
	    return false;	/* overlong, a surrogate or too large */
	i += need + 1;
	n++;
    }
    if (chars)
	*chars = n;
    return true;
}

int
utf8_count(const char *p, int len)
{
    int i = utf8_ascii_prefix(p, len);
    int n = i;

    for (; i < len; i++)
	n += utf8_is_start(p[i]);
    return n;
}

int
utf8_offset(const char *p, int len, int n)
{
    int i = utf8_ascii_prefix(p, len < n ? len : n);

    n -= i;
    while (n > 0 && i < len) {
	i += utf8_char_bytes(p[i]);
	n--;
    }
    return i < len ? i : len;
}

std::string
utf8_from_latin1(const char *p, int len)
{
    std::string out;

    out.reserve(len + len / 2);
    for (int i = 0; i < len; i++) {
	unsigned char c = p[i];

	if (c < 0x80)
	    out.push_back(c);
	else {
	    out.push_back(0xC0 | (c >> 6));
	    out.push_back(0x80 | (c & 0x3F));
	}
    }
    return out;
}

unsigned
unicode_fold_slow(unsigned cp)
{
    if (cp < UNICODE_FOLD_DIRECT)
	return unicode_fold_low[cp];

    int lo = 0;
    int hi = (int) (sizeof(unicode_fold_high) / sizeof(unicode_fold_high[0])) - 1;

    while (lo <= hi) {
	int mid = (lo + hi) / 2;

	if (unicode_fold_high[mid].from == cp)
	    return unicode_fold_high[mid].to;
	else if (unicode_fold_high[mid].from < cp)
	    lo = mid + 1;
	else
	    hi = mid - 1;
    }
    return cp;
}

std::string
utf8_fold(const char *p, int len)
{
    std::string out;
    int i = 0;

    out.reserve(len);
    while (i < len) {
	int n;
	unsigned cp = unicode_fold(utf8_decode(p + i, &n));
	char buf[4];

	out.append(buf, utf8_encode(cp, buf));
	i += n;
    }
    return out;
}

int
text_encoding_by_name(const char *name, int len)
{
    static const struct {
	const char *name;
	int enc;
    } names[] = {
	{"utf-8", ENC_UTF8}, {"utf8", ENC_UTF8},
	{"latin-1", ENC_LATIN1}, {"latin1", ENC_LATIN1},
	{"iso-8859-1", ENC_LATIN1},
	{"ascii", ENC_ASCII}, {"us-ascii", ENC_ASCII},
    };

    for (unsigned i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
	const char *n = names[i].name;
	int j = 0;

	while (j < len && n[j]
	       && (name[j] | (name[j] >= 'A' && name[j] <= 'Z' ? 0x20 : 0)) == n[j])
	    j++;
	if (j == len && !n[j])
	    return names[i].enc;
    }
    return -1;
}

const char *
text_encoding_name(int enc)
{
    return enc == ENC_LATIN1 ? "latin-1" : enc == ENC_ASCII ? "ascii" : "utf-8";
}

int
text_decode_high_byte(int enc, TextDecoder *d, unsigned char c, char out[4])
{
    if (enc == ENC_ASCII)
	return 0;
    if (enc == ENC_LATIN1)
	return c < 0xA0 ? 0 : utf8_encode(c, out);

    if (utf8_is_start(c)) {
	/* an unfinished character before this one is dropped */
	d->npend = 0;
	if (c < 0xC2 || c > 0xF4)
	    return 0;
	d->pend[d->npend++] = c;
	d->need = utf8_char_bytes(c);
	return 0;
    }
    if (d->npend == 0)
	return 0;		/* continuation byte with nothing to continue */
    d->pend[d->npend++] = c;
    if (d->npend < d->need)
	return 0;

    int n = d->npend, chars, len;

    d->npend = 0;
    if (!utf8_validate((const char *) d->pend, n, &chars))
	return 0;
    if (utf8_decode((const char *) d->pend, &len) < 0xA0)
	return 0;
    memcpy(out, d->pend, n);
    return n;
}

bool
text_encode(int enc, const char *p, int len, std::string& out)
{
    int i = utf8_ascii_prefix(p, len);

    if (enc == ENC_UTF8 || i == len)
	return false;

    const unsigned limit = enc == ENC_LATIN1 ? 0x100 : 0x80;

    out.assign(p, i);
    while (i < len) {
	int n;
	unsigned cp = utf8_decode(p + i, &n);

	out.push_back(cp < limit ? (char) cp : '?');
	i += n;
    }
    return true;
}

std::string
text_decode(int enc, const char *p, int len)
{
    std::string out;
    TextDecoder d;

    if (enc == ENC_LATIN1)
	return utf8_from_latin1(p, len);

    text_decoder_reset(&d);
    out.reserve(len);
    for (int i = 0; i < len; i++) {
	unsigned char c = p[i];

	if (c < 0x80) {
	    text_decoder_reset(&d);
	    out.push_back(c);
	} else if (enc == ENC_UTF8) {
	    /* unlike typed input, keep U+0080 to U+009F */
	    if (utf8_is_start(c)) {
		d.npend = 0;
		if (c >= 0xC2 && c <= 0xF4) {
		    d.pend[d.npend++] = c;
		    d.need = utf8_char_bytes(c);
		}
	    } else if (d.npend) {
		int chars;

		d.pend[d.npend++] = c;
		if (d.npend == d.need) {
		    if (utf8_validate((const char *) d.pend, d.npend, &chars))
			out.append((const char *) d.pend, d.npend);
		    d.npend = 0;
		}
	    }
	}
    }
    return out;
}
