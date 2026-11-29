/******************************************************************************
 * JSON lines: a writer and a parser for one line of standard JSON, shared
 * by the moo-jsonl dump format (flatfile_db_jsonl.cc) and the JSON
 * encoding of values that the SQLite backend stores (flatfile_db_json.cc).
 *****************************************************************************/

#ifndef JSON_LINES_H
#define JSON_LINES_H

#include <ctype.h>
#include <stdio.h>
#include <string.h>

#include <string>
#include <utility>
#include <vector>

/* A minimal JSON writer producing standard JSON.  (The vendored yajl is
 * modified for MOO's generate_json(): it translates `~XX' sequences into
 * JSON escapes and does not escape raw control characters, which would not
 * round-trip strings exactly.)  Inside an object, strings alternate
 * between keys and values, as with yajl's generator.
 */
class JsonWriter
{
public:
    void begin_object() { pre(); _out += '{'; _st.push_back(Frame(true)); }
    void end_object() { _st.pop_back(); _out += '}'; }
    void begin_array() { pre(); _out += '['; _st.push_back(Frame(false)); }
    void end_array() { _st.pop_back(); _out += ']'; }

    void integer(long n) {
	char buf[32];

	pre();
	snprintf(buf, sizeof(buf), "%ld", n);
	_out += buf;
    }
    void raw_number(const char *s) { pre(); _out += s; }
    void boolean(bool b) { pre(); _out += b ? "true" : "false"; }
    void null() { pre(); _out += "null"; }

    void string(const char *s, size_t len) {
	static const char hex[] = "0123456789abcdef";

	pre();
	_out += '"';
	for (size_t i = 0; i < len; i++) {
	    unsigned char c = s[i];

	    switch (c) {
	    case '"':  _out += "\\\""; break;
	    case '\\': _out += "\\\\"; break;
	    case '\n': _out += "\\n"; break;
	    case '\r': _out += "\\r"; break;
	    case '\t': _out += "\\t"; break;
	    case '\b': _out += "\\b"; break;
	    case '\f': _out += "\\f"; break;
	    default:
		if (c < 0x20) {
		    _out += "\\u00";
		    _out += hex[c >> 4];
		    _out += hex[c & 15];
		} else
		    _out += (char) c;
	    }
	}
	_out += '"';
    }

    const std::string& text() const { return _out; }

private:
    struct Frame {
	explicit Frame(bool o) : object(o), count(0) {}
	bool object;
	int count;
    };

    void pre() {
	if (_st.empty())
	    return;
	Frame& f = _st.back();
	if (f.object && f.count % 2 == 1)
	    _out += ':';
	else if (f.count > 0)
	    _out += ',';
	f.count++;
    }

    std::string _out;
    std::vector<Frame> _st;
};

/* A parsed JSON value.  Numbers keep their source text so that floats are
 * converted exactly as the text loader converts them.
 */
struct JNode {
    enum Kind { NUL, BOOL, NUM, STR, ARR, OBJ } kind = NUL;
    bool b = false;
    std::string text;		/* NUM: number text; STR: string bytes */
    std::vector<JNode> items;	/* ARR */
    std::vector<std::pair<std::string, JNode> > fields;	/* OBJ */

    const JNode *get(const char *key) const {
	for (size_t i = 0; i < fields.size(); i++)
	    if (fields[i].first == key)
		return &fields[i].second;
	return 0;
    }
};

/* Thrown for malformed input; the message describes the problem. */
class json_load_error
{
public:
    explicit json_load_error(const std::string& m) : message(m) {}
    std::string message;
};

/* A recursive-descent parser for one line of standard JSON.  String
 * escapes are decoded to UTF-8 (\uXXXX including surrogate pairs); other
 * bytes are taken as they are.  Numbers keep their source text.
 */
class JsonParser
{
public:
    JsonParser(const char *s, size_t len) : _p(s), _end(s + len) {}

    void parse(JNode& out) {
	value(out, 0);
	ws();
	if (_p != _end)
	    fail("trailing characters");
    }

private:
    const char *_p, *_end;

    void fail(const char *what) {
	throw json_load_error(std::string("invalid JSON: ") + what);
    }
    void ws() {
	while (_p < _end && (*_p == ' ' || *_p == '\t' || *_p == '\r' || *_p == '\n'))
	    _p++;
    }
    bool lit(const char *w) {
	size_t n = strlen(w);
	if ((size_t) (_end - _p) >= n && !memcmp(_p, w, n)) {
	    _p += n;
	    return true;
	}
	return false;
    }

    void value(JNode& out, int depth) {
	if (depth > 1000)
	    fail("nested too deeply");
	ws();
	if (_p >= _end)
	    fail("unexpected end of line");
	switch (*_p) {
	case '{':
	    out.kind = JNode::OBJ;
	    _p++;
	    ws();
	    if (_p < _end && *_p == '}') {
		_p++;
		return;
	    }
	    for (;;) {
		std::string key;
		ws();
		if (_p >= _end || *_p != '"')
		    fail("expected a key");
		string(key);
		ws();
		if (_p >= _end || *_p++ != ':')
		    fail("expected ':'");
		out.fields.push_back(std::make_pair(key, JNode()));
		value(out.fields.back().second, depth + 1);
		ws();
		if (_p < _end && *_p == ',') {
		    _p++;
		    continue;
		}
		if (_p < _end && *_p == '}') {
		    _p++;
		    return;
		}
		fail("expected ',' or '}'");
	    }
	case '[':
	    out.kind = JNode::ARR;
	    _p++;
	    ws();
	    if (_p < _end && *_p == ']') {
		_p++;
		return;
	    }
	    for (;;) {
		out.items.push_back(JNode());
		value(out.items.back(), depth + 1);
		ws();
		if (_p < _end && *_p == ',') {
		    _p++;
		    continue;
		}
		if (_p < _end && *_p == ']') {
		    _p++;
		    return;
		}
		fail("expected ',' or ']'");
	    }
	case '"':
	    out.kind = JNode::STR;
	    string(out.text);
	    return;
	case 't':
	    if (!lit("true"))
		fail("bad literal");
	    out.kind = JNode::BOOL;
	    out.b = true;
	    return;
	case 'f':
	    if (!lit("false"))
		fail("bad literal");
	    out.kind = JNode::BOOL;
	    out.b = false;
	    return;
	case 'n':
	    if (!lit("null"))
		fail("bad literal");
	    out.kind = JNode::NUL;
	    return;
	default:
	    number(out);
	}
    }

    void number(JNode& out) {
	const char *start = _p;

	if (_p < _end && *_p == '-')
	    _p++;
	if (_p >= _end || !isdigit((unsigned char) *_p))
	    fail("bad number");
	while (_p < _end && isdigit((unsigned char) *_p))
	    _p++;
	if (_p < _end && *_p == '.') {
	    _p++;
	    if (_p >= _end || !isdigit((unsigned char) *_p))
		fail("bad number");
	    while (_p < _end && isdigit((unsigned char) *_p))
		_p++;
	}
	if (_p < _end && (*_p == 'e' || *_p == 'E')) {
	    _p++;
	    if (_p < _end && (*_p == '+' || *_p == '-'))
		_p++;
	    if (_p >= _end || !isdigit((unsigned char) *_p))
		fail("bad number");
	    while (_p < _end && isdigit((unsigned char) *_p))
		_p++;
	}
	out.kind = JNode::NUM;
	out.text.assign(start, _p - start);
    }

    unsigned hex4() {
	unsigned v = 0;

	if (_end - _p < 4)
	    fail("bad \\u escape");
	for (int i = 0; i < 4; i++) {
	    char c = *_p++;
	    v <<= 4;
	    if (c >= '0' && c <= '9')
		v |= c - '0';
	    else if (c >= 'a' && c <= 'f')
		v |= c - 'a' + 10;
	    else if (c >= 'A' && c <= 'F')
		v |= c - 'A' + 10;
	    else
		fail("bad \\u escape");
	}
	return v;
    }

    static void put_utf8(std::string& out, unsigned long cp) {
	if (cp < 0x80)
	    out += (char) cp;
	else if (cp < 0x800) {
	    out += (char) (0xC0 | (cp >> 6));
	    out += (char) (0x80 | (cp & 0x3F));
	} else if (cp < 0x10000) {
	    out += (char) (0xE0 | (cp >> 12));
	    out += (char) (0x80 | ((cp >> 6) & 0x3F));
	    out += (char) (0x80 | (cp & 0x3F));
	} else {
	    out += (char) (0xF0 | (cp >> 18));
	    out += (char) (0x80 | ((cp >> 12) & 0x3F));
	    out += (char) (0x80 | ((cp >> 6) & 0x3F));
	    out += (char) (0x80 | (cp & 0x3F));
	}
    }

    void string(std::string& out) {
	_p++;			/* opening quote */
	out.clear();
	for (;;) {
	    if (_p >= _end)
		fail("unterminated string");
	    char c = *_p++;
	    if (c == '"')
		return;
	    if ((unsigned char) c < 0x20)
		fail("control character in string");
	    if (c != '\\') {
		out += c;
		continue;
	    }
	    if (_p >= _end)
		fail("unterminated string");
	    switch (*_p++) {
	    case '"':  out += '"'; break;
	    case '\\': out += '\\'; break;
	    case '/':  out += '/'; break;
	    case 'b':  out += '\b'; break;
	    case 'f':  out += '\f'; break;
	    case 'n':  out += '\n'; break;
	    case 'r':  out += '\r'; break;
	    case 't':  out += '\t'; break;
	    case 'u': {
		unsigned long cp = hex4();
		if (cp >= 0xD800 && cp <= 0xDBFF) {
		    if (!lit("\\u"))
			fail("unpaired surrogate");
		    unsigned long lo = hex4();
		    if (lo < 0xDC00 || lo > 0xDFFF)
			fail("unpaired surrogate");
		    cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
		} else if (cp >= 0xDC00 && cp <= 0xDFFF)
		    fail("unpaired surrogate");
		put_utf8(out, cp);
		break;
	    }
	    default:
		fail("bad escape");
	    }
	}
    }
};

#endif
