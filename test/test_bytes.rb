require 'test_helper'

# A bytes value is a sequence of bytes, 0 to 255 each: a separate type from
# strings, with the literal b"...".  The tests return numbers, strings or
# toliteral() of a value, so they do not depend on the test harness parsing
# bytes literals.

class TestBytes < Test::Unit::TestCase

  def test_that_bytes_is_a_type_of_its_own
    run_test_as('programmer') do
      assert_equal 13, _(%q|typeof(b"abc")|)
      assert_equal 13, _(%q|BYTES|)
      assert_equal 1, _(%q|typeof(b"") == BYTES|)
      assert_equal 0, _(%q|typeof("abc") == BYTES|)
      assert_equal 0, _(%q|b"abc" == "abc"|)
      assert_equal 0, _(%q|b"" == ""|)
    end
  end

  def test_that_literals_take_escapes
    run_test_as('programmer') do
      assert_equal [0, 255, 10, 13, 9, 27, 34, 92, 113], eval(%q|r = {}; for c in (b"\0\xff\n\r\t\e\"\\\\\q") r = {@r, c}; endfor return r;|)
      assert_equal 'b"abc"', _(%q|toliteral(b"abc")|)
      assert_equal 'b""', _(%q|toliteral(b"")|)
      assert_equal 'b"a\\x00\\xFF\\n\\r\\t\\x1B\\"\\\\~\\x7F\\x80"', _(%q|toliteral(b"a\0\xff\n\r\t\e\"\\\\~\x7f\x80")|)
    end
  end

  def test_that_a_literal_round_trips_through_eval
    run_test_as('programmer') do
      # every byte value, through toliteral() and back
      assert_equal 1, eval(%q|hex = "0123456789ABCDEF"; lit = "b\""; for i in [0..255] lit = lit + "\\\\x" + hex[i / 16 + 1] + hex[i % 16 + 1]; endfor lit = lit + "\""; x = eval("return " + lit + ";")[2]; if (length(x) != 256) return 0; endif for i in [0..255] if (x[i + 1] != i) return 0; endif endfor return eval("return " + toliteral(x) + ";") == {1, x};|)
    end
  end

  def test_that_bad_literals_are_syntax_errors
    run_test_as('programmer') do
      assert_equal 0, _(%q|eval("return b\"\\\\x4\";")[1]|)
      assert_equal 0, _(%q|eval("return b\"\\\\xZZ\";")[1]|)
      assert_equal 0, _(%q|eval("return b\"\\\\u{41}\";")[1]|)
      assert_equal 0, _(%q|eval("return b\"\u{e9}\";")[1]|)
      assert_equal 0, _(%q|eval("return b\"abc;")[1]|)
      assert_equal 1, _(%q|eval("return b\"\\\\x41\";")[1]|)
    end
  end

  def test_that_a_variable_named_b_still_works
    run_test_as('programmer') do
      assert_equal 3, eval(%q|b = 1; return b + 2;|)
      assert_equal 'xy', eval(%q|b = "x"; return b + "y";|)
      assert_equal 1, eval(%q|b = {"q"}; return b[1] == "q";|)
      assert_equal 5, eval(%q|bb = 5; return bb;|)
    end
  end

  def test_that_length_and_indexing_work_on_bytes
    run_test_as('programmer') do
      assert_equal 0, _(%q|length(b"")|)
      assert_equal 4, _(%q|length(b"a\x00\xff\xc3")|)
      assert_equal 2, _(%q|length(b"\xc3\xa9")|)
      assert_equal 97, _(%q|b"abc"[1]|)
      assert_equal 255, _(%q|b"a\xffc"[2]|)
      assert_equal 99, _(%q|b"abc"[$]|)
      assert_equal 97, _(%q|b"abc"[^]|)
      assert_equal E_RANGE, _(%q|b"abc"[0]|)
      assert_equal E_RANGE, _(%q|b"abc"[4]|)
      assert_equal E_RANGE, _(%q|b""[1]|)
      assert_equal E_TYPE, _(%q|b"abc"["a"]|)
    end
  end

  def test_that_ranges_work_on_bytes
    run_test_as('programmer') do
      assert_equal 'b"bc"', _(%q|toliteral(b"abcd"[2..3])|)
      assert_equal 'b"abcd"', _(%q|toliteral(b"abcd"[^..$])|)
      assert_equal 'b""', _(%q|toliteral(b"abcd"[3..2])|)
      assert_equal 'b"\\xFF"', _(%q|toliteral(b"a\xffc"[2..2])|)
      assert_equal 13, _(%q|typeof(b"abcd"[3..2])|)
      assert_equal E_RANGE, _(%q|b"abcd"[0..2]|)
      assert_equal E_RANGE, _(%q|b"abcd"[2..5]|)
      assert_equal E_TYPE, _(%q|b"abcd"["a".."b"]|)
    end
  end

  def test_that_index_assignment_works_on_bytes
    run_test_as('programmer') do
      assert_equal 'b"\\xFFbc"', eval(%q|x = b"abc"; x[1] = 255; return toliteral(x);|)
      assert_equal 'b"ab\\x00"', eval(%q|x = b"abc"; x[$] = 0; return toliteral(x);|)
      # the original is not changed
      assert_equal ['b"abc"', 'b"aXc"'], eval(%q|x = b"abc"; y = x; y[2] = 88; return {toliteral(x), toliteral(y)};|)
      assert_equal E_INVARG, eval(%q|x = b"abc"; x[1] = 256; return x;|)
      assert_equal E_INVARG, eval(%q|x = b"abc"; x[1] = -1; return x;|)
      assert_equal E_TYPE, eval(%q|x = b"abc"; x[1] = "a"; return x;|)
      assert_equal E_TYPE, eval(%q|x = b"abc"; x[1] = b"a"; return x;|)
      assert_equal E_RANGE, eval(%q|x = b"abc"; x[4] = 1; return x;|)
      assert_equal E_RANGE, eval(%q|x = b"abc"; x[0] = 1; return x;|)
      assert_equal E_TYPE, eval(%q|x = "abc"; x[1] = 97; return x;|)
      # inside a list and a map
      assert_equal '{b"a\\x00c"}', eval(%q|x = {b"abc"}; x[1][2] = 0; return toliteral(x);|)
      assert_equal '["k" -> b"\\x01bc"]', eval(%q|x = ["k" -> b"abc"]; x["k"][1] = 1; return toliteral(x);|)
    end
  end

  def test_that_range_assignment_works_on_bytes
    run_test_as('programmer') do
      assert_equal 'b"aZe"', eval(%q|x = b"abcde"; x[2..4] = b"Z"; return toliteral(x);|)
      assert_equal 'b"aXYZc"', eval(%q|x = b"abc"; x[2..2] = b"XYZ"; return toliteral(x);|)
      assert_equal 'b"ac"', eval(%q|x = b"abc"; x[2..2] = b""; return toliteral(x);|)
      assert_equal 'b"abcXY"', eval(%q|x = b"abc"; x[4..3] = b"XY"; return toliteral(x);|)
      assert_equal E_TYPE, eval(%q|x = b"abc"; x[1..2] = "ab"; return x;|)
      assert_equal E_TYPE, eval(%q|x = "abc"; x[1..2] = b"ab"; return x;|)
      assert_equal E_RANGE, eval(%q|x = b"abc"; x[5..6] = b"a"; return x;|)
    end
  end

  def test_that_concatenation_works_on_bytes
    run_test_as('programmer') do
      assert_equal 'b"ab\\x80\\xFF"', _(%q|toliteral(b"ab" + b"\x80\xff")|)
      assert_equal 'b"a"', _(%q|toliteral(b"" + b"a" + b"")|)
      assert_equal 13, _(%q|typeof(b"" + b"")|)
      # two halves of one UTF-8 character stay two bytes
      assert_equal 2, _(%q|length(b"\xc3" + b"\xa9")|)
      assert_equal E_TYPE, _(%q|b"a" + "a"|)
      assert_equal E_TYPE, _(%q|"a" + b"a"|)
      assert_equal E_TYPE, _(%q|b"a" + 1|)
    end
  end

  def test_that_comparison_is_exact
    run_test_as('programmer') do
      assert_equal 1, _(%q|b"abc" == b"abc"|)
      assert_equal 0, _(%q|b"abc" == b"ABC"|)
      assert_equal 0, _(%q|b"abc" == b"abcd"|)
      assert_equal 1, _(%q|b"a\0b" == b"a\0b"|)
      assert_equal 0, _(%q|b"a\0b" == b"a\0c"|)
      assert_equal 1, _(%q|equal(b"abc", b"abc")|)
      assert_equal 1, _(%q|b"abc" != b"abd"|)
      assert_equal 1, _(%q|b"a" < b"b"|)
      assert_equal 1, _(%q|b"B" < b"a"|)
      assert_equal 1, _(%q|b"a" < b"ab"|)
      assert_equal 1, _(%q|b"" < b"\0"|)
      # bytes compare as unsigned values
      assert_equal 1, _(%q|b"\x7f" < b"\x80"|)
      assert_equal 1, _(%q|b"\xff" > b"a"|)
      assert_equal 1, _(%q|b"a" <= b"a"|)
      assert_equal 1, _(%q|b"a" >= b"a"|)
      assert_equal E_TYPE, _(%q|b"a" < "b"|)
      assert_equal E_TYPE, _(%q|b"a" < 1|)
    end
  end

  def test_that_truth_and_membership_work_on_bytes
    run_test_as('programmer') do
      assert_equal 7, _(%q|b"" \|\| 7|)
      assert_equal 1, _(%q|b"\0" && 1|)
      assert_equal 2, _(%q|b"a" in {b"b", b"a", "a"}|)
      assert_equal 0, _(%q|b"A" in {b"b", b"a"}|)
      assert_equal 0, _(%q|b"a" in {"a"}|)
      assert_equal 3, _(%q|"a" in {b"b", b"a", "a"}|)
    end
  end

  def test_that_loops_run_over_the_bytes
    run_test_as('programmer') do
      assert_equal [0, 254, 97], eval(%q|r = {}; for c in (b"\x00\xfea") r = {@r, c}; endfor return r;|)
      assert_equal [], eval(%q|r = {}; for c in (b"") r = {@r, c}; endfor return r;|)
      assert_equal [[97, 1], [98, 2]], eval(%q|r = {}; for c, i in (b"ab") r = {@r, {c, i}}; endfor return r;|)
    end
  end

  def test_that_bytes_work_as_map_keys
    run_test_as('programmer') do
      assert_equal 2, _(%q|[b"k" -> 1, b"K" -> 2][b"K"]|)
      assert_equal 2, _(%q|length([b"k" -> 1, b"K" -> 2])|)
      assert_equal 2, _(%q|length([b"k" -> 1, "k" -> 2])|)
      assert_equal E_RANGE, _(%q|[b"k" -> 1]["k"]|)
      assert_equal '{b"a", b"z"}', _(%q|toliteral(mapkeys([b"z" -> 1, b"a" -> 2]))|)
    end
  end

  def test_that_general_built_ins_take_bytes
    run_test_as('programmer') do
      assert_equal '[bytes]1', _(%q|tostr(b"a", 1)|)
      assert_equal 3, _(%q|value_bytes(b"abc") - value_bytes(b"")|)
      assert_equal 1, _(%q|value_hash(b"abc") == value_hash(b"abc")|)
      assert_equal 0, _(%q|value_hash(b"abc") == value_hash("abc")|)
      assert_equal '{b"a", b"b"}', _(%q|toliteral(setadd({b"a"}, b"b"))|)
      assert_equal '{b"a"}', _(%q|toliteral(setadd({b"a"}, b"a"))|)
      assert_equal E_TYPE, _(%q|toint(b"12")|)
      assert_equal E_TYPE, _(%q|tofloat(b"12")|)
      assert_equal E_TYPE, _(%q|strsub(b"abc", "a", "b")|)
      assert_equal E_TYPE, _(%q|index(b"abc", "a")|)
      assert_equal E_TYPE, _(%q|length(1)|)
    end
  end

  def test_that_encode_gives_the_bytes_of_a_string
    run_test_as('programmer') do
      assert_equal 'b"abc"', _(%q|toliteral(encode("abc"))|)
      assert_equal 'b"h\\xC3\\xA9 \\xE2\\x82\\xAC \\xF0\\x9F\\x98\\x80"', _(%q|toliteral(encode("h\u{e9} \u{20ac} \u{1F600}"))|)
      assert_equal 'b"h\\xC3\\xA9"', _(%q|toliteral(encode("h\u{e9}", "utf-8"))|)
      assert_equal 'b"h\\xE9\\xFF"', _(%q|toliteral(encode("h\u{e9}\u{ff}", "latin-1"))|)
      assert_equal 'b"plain"', _(%q|toliteral(encode("plain", "ascii"))|)
      assert_equal 'b"a\\x00\\n"', _(%q|toliteral(encode("a\0\n"))|)
      assert_equal E_INVARG, _(%q|encode("h\u{20ac}", "latin-1")|)
      assert_equal E_INVARG, _(%q|encode("h\u{e9}", "ascii")|)
      assert_equal E_INVARG, _(%q|encode("abc", "utf-16")|)
      assert_equal E_TYPE, _(%q|encode(b"abc")|)
      assert_equal E_TYPE, _(%q|encode(1)|)
    end
  end

  def test_that_decode_gives_the_string_for_bytes
    run_test_as('programmer') do
      assert_equal 'abc', _(%q|decode(b"abc")|)
      assert_equal 1, _(%q|decode(b"h\xc3\xa9 \xe2\x82\xac \xf0\x9f\x98\x80") == "h\u{e9} \u{20ac} \u{1F600}"|)
      assert_equal 6, _(%q|length(decode(b"h\xc3\xa9 \xe2\x82\xac \xf0\x9f\x98\x80"))|)
      assert_equal 1, _(%q|decode(b"h\xe9\xff", "latin-1") == "h\u{e9}\u{ff}"|)
      assert_equal 1, _(%q|decode(b"\x80\x9f", "latin-1") == "\u{80}\u{9f}"|)
      assert_equal 'plain', _(%q|decode(b"plain", "ascii")|)
      assert_equal 1, _(%q|decode(b"a\0\n") == "a\0\n"|)
      assert_equal '', _(%q|decode(b"")|)
      assert_equal E_INVARG, _(%q|decode(b"h\xe9")|)
      assert_equal E_INVARG, _(%q|decode(b"\xc3")|)
      assert_equal E_INVARG, _(%q|decode(b"\xc0\x80")|)
      assert_equal E_INVARG, _(%q|decode(b"\xed\xa0\x80")|)
      assert_equal E_INVARG, _(%q|decode(b"\xf4\x90\x80\x80")|)
      assert_equal E_INVARG, _(%q|decode(b"h\xc3\xa9", "ascii")|)
      assert_equal E_INVARG, _(%q|decode(b"abc", "utf-16")|)
      assert_equal E_TYPE, _(%q|decode("abc")|)
    end
  end

  def test_that_encode_and_decode_are_inverses
    run_test_as('programmer') do
      assert_equal 1, eval(%q|for s in ({"", "abc", "h\u{e9}llo", "\u{20ac}\u{1F600}", "a\0b\nc", "\u{ff}\u{100}\u{10FFFF}"}) if (!equal(decode(encode(s)), s)) return 0; endif endfor return 1;|)
      assert_equal 1, eval(%q|x = b""; for i in [0..255] x = x + b"\x00"; x[$] = i; endfor return encode(decode(x, "latin-1"), "latin-1") == x && length(decode(x, "latin-1")) == 256;|)
    end
  end

  def test_that_binary_strings_convert_to_and_from_bytes
    run_test_as('programmer') do
      assert_equal 'b"a\\x00\\xFFz"', _(%q|toliteral(binary_to_bytes("a~00~ffz"))|)
      assert_equal 'b""', _(%q|toliteral(binary_to_bytes(""))|)
      assert_equal 'a~00~FF~7Ez', _(%q|bytes_to_binary(b"a\x00\xff~z")|)
      assert_equal '', _(%q|bytes_to_binary(b"")|)
      assert_equal 1, _(%q|binary_to_bytes(bytes_to_binary(b"\x00\x01~\xfe\xff ")) == b"\x00\x01~\xfe\xff "|)
      assert_equal E_INVARG, _(%q|binary_to_bytes("a~0")|)
      assert_equal E_INVARG, _(%q|binary_to_bytes("a~zz")|)
      assert_equal E_TYPE, _(%q|binary_to_bytes(b"a")|)
      assert_equal E_TYPE, _(%q|bytes_to_binary("a")|)
    end
  end

  def test_that_built_ins_for_binary_strings_take_bytes
    run_test_as('programmer') do
      assert_equal 'AAH/', _(%q|encode_base64(b"\x00\x01\xff")|)
      assert_equal 1, _(%q|encode_base64(b"\x00\x01\xff") == encode_base64("~00~01~FF")|)
      # "~" is one byte in bytes, and the start of an escape in a binary string
      assert_equal 1, _(%q|encode_base64(b"~41") == encode_base64("~7E41")|)
      assert_equal 1, _(%q|binary_hash(b"a\x00\xff") == binary_hash("a~00~FF")|)
      assert_equal 1, _(%q|binary_hash(b"abc", "md5") == string_hash("abc", "md5")|)
      assert_equal 1, _(%q|binary_hmac(b"a\x00", b"k\xff") == binary_hmac("a~00", "k~FF")|)
      assert_equal 1, _(%q|string_hmac("abc", b"k\xff") == string_hmac("abc", "k~FF")|)
      assert_equal 1, _(%q|value_hmac(1, b"k\xff") == value_hmac(1, "k~FF")|)
      assert_equal '~FFa~00', _(%q|encode_binary(b"\xff", "a", 0)|)
      # results stay binary strings
      assert_equal 2, _(%q|typeof(decode_base64("AAH/"))|)
      assert_equal E_TYPE, _(%q|encode_base64(1)|)
      assert_equal E_TYPE, _(%q|binary_hash({})|)
    end
  end

  def test_that_notify_sends_bytes_on_a_binary_connection_only
    run_test_as('programmer') do
      assert_equal E_INVARG, _(%q|notify(player, b"abc")|)
      @sock.write(%q|; set_connection_option(player, "binary", 1); notify(player, b"\xc3\xa9\xff\x00z\n"); set_connection_option(player, "binary", 0); return 0;| + "\n")
      acc = []
      state = :looking
      while (state != :done)
        line = @sock.gets.chomp.b
        state = :found and next if line == '-=!-^-!=-' and (state == :looking or state == :found)
        state = :done and next if line == '-=!-v-!=-' and state == :found
        acc << line and next if state == :found
      end
      assert_equal "\xC3\xA9\xFF\x00z".b, acc[0]
    end
  end

  def test_that_binary_files_take_bytes
    run_test_as('wizard') do
      assert_equal 'a~00~FFb', eval(%q|fh = file_open("test_bytes.tmp", "w-bn"); file_write(fh, b"a\x00\xffb"); file_close(fh); fh = file_open("test_bytes.tmp", "r-bn"); s = file_read(fh, 100); file_close(fh); return s;|)
      assert_equal E_INVARG, eval(%q|fh = file_open("test_bytes.tmp", "w-tn"); r = 0; try file_write(fh, b"abc"); except e (ANY) r = e[1]; endtry file_close(fh); return r;|)
      eval(%q|file_remove("test_bytes.tmp");|)
    end
  end

  def test_that_exec_takes_bytes_as_input
    run_test_as('wizard') do
      assert_equal 0, eval(%q|return exec({"true"}, b"x\x00\xff")[1];|)
      assert_equal 0, eval(%q|return exec({"true"}, b"")[1];|)
    end
  end

  def test_that_properties_keep_bytes
    run_test_as('wizard') do
      o = create(:nothing)
      add_property(o, 'p', 0, [player, ''])
      assert_equal 1, eval(%Q|#{o}.p = b"a\\x00\\xff"; return #{o}.p == b"a\\x00\\xff" && typeof(#{o}.p) == BYTES && length(#{o}.p) == 3;|)
      assert_equal 1, eval(%Q|#{o}.p = {b"x", [b"k" -> b""]}; return #{o}.p == {b"x", [b"k" -> b""]};|)
      # a property changed through an index
      assert_equal 'b"a\\x07c"', eval(%Q|#{o}.p = b"abc"; #{o}.p[2] = 7; return toliteral(#{o}.p);|)
    end
  end

  def test_that_verb_code_keeps_bytes_literals
    run_test_as('wizard') do
      o = create(:nothing)
      add_verb(o, [player, 'xd', 'v'], ['this', 'none', 'this'])
      assert_equal [], eval(%Q|return set_verb_code(#{o}, "v", {"return {length(b\\"a\\\\x00\\\\xff\\"), typeof(b\\"\\") == BYTES};"});|)
      assert_equal [3, 1], eval(%Q|return #{o}:v();|)
      assert_equal ['return {length(b"a\\x00\\xFF"), typeof(b"") == BYTES};'], eval(%Q|return decompiled_verb_code(#{o}, "v");|)
    end
  end

  # Code written before BYTES existed may have a variable of that name.
  # BYTES is a built-in variable like STR, so it can be assigned, and the
  # code keeps the spelling it uses.
  def test_that_a_variable_named_bytes_still_works
    run_test_as('wizard') do
      assert_equal [1, 2], eval(%q|bytes = {}; for n in [1..2] bytes = {@bytes, n}; endfor return bytes;|)
      assert_equal 3, eval(%q|{bytes, ?x = 1} = {3}; return bytes;|)
      assert_equal 2, eval(%q|for bytes in ({1, 2}) endfor return bytes;|)
      o = create(:nothing)
      add_verb(o, [player, 'xd', 'v'], ['this', 'none', 'this'])
      code = ['bytes = {};', 'bytes = {7, @bytes};', 'return bytes;']
      lines = code.map { |l| '"' + l + '"' }.join(', ')
      assert_equal [], eval("return set_verb_code(#{o}, \"v\", {#{lines}});")
      assert_equal [7], eval(%Q|return #{o}:v();|)
      assert_equal code, eval(%Q|return verb_code(#{o}, "v");|)
      # the spelling of the first use is the one kept
      assert_equal [], eval(%Q|return set_verb_code(#{o}, "v", {"Bytes = 1;", "return BYTES + bytes;"});|)
      assert_equal 2, eval(%Q|return #{o}:v();|)
      assert_equal ['Bytes = 1;', 'return Bytes + Bytes;'], eval(%Q|return decompiled_verb_code(#{o}, "v");|)
    end
  end

  # In JSON a bytes value is a string of base64.  The mode that keeps
  # types marks it, and parse_json() gives the bytes back.
  def test_that_bytes_are_base64_in_json
    run_test_as('programmer') do
      assert_equal '"YWJj"', _(%q|generate_json(b"abc")|)
      assert_equal '["YWJj",""]', _(%q|generate_json({b"abc", b""})|)
      assert_equal '"YWJj|bytes"', _(%q|generate_json(b"abc", "embedded-types")|)
      assert_equal '"AP8K|bytes"', _(%q|generate_json(b"\\x00\\xff\\n", "embedded-types")|)
      assert_equal '"|bytes"', _(%q|generate_json(b"", "embedded-types")|)
      assert_equal 'b"abc"', _(%q|toliteral(parse_json("\\"YWJj\|bytes\\"", "embedded-types"))|)
      assert_equal 'b""', _(%q|toliteral(parse_json("\\"\|bytes\\"", "embedded-types"))|)
      # without types it is a string, like an object number
      assert_equal '"YWJj|bytes"', _(%q|toliteral(parse_json("\\"YWJj\|bytes\\""))|)
      assert_equal '"YWJj"', _(%q|toliteral(parse_json(generate_json(b"abc")))|)
    end
  end

  def test_that_bytes_go_through_json_and_back
    run_test_as('programmer') do
      assert_equal 1, eval(%q|v = {b"", b"\x00\xff\n\"q", {b"a", "a", 1}, ["k" -> b"\xfe", b"key" -> {b"\x80"}]}; return parse_json(generate_json(v, "embedded-types"), "embedded-types") == v;|)
      assert_equal 1, eval(%q|x = b"\x00\xfe"; for i in [1..10] x = x + x; endfor return parse_json(generate_json(x, "embedded-types"), "embedded-types") == x;|)
      # as a map key
      assert_equal '{"YQ==|bytes":1}', eval(%q|return generate_json([b"a" -> 1], "embedded-types");|)
      assert_equal '{"YQ==":1}', eval(%q|return generate_json([b"a" -> 1]);|)
      assert_equal '[b"a" -> 1]', eval(%q|return toliteral(parse_json("{\"YQ==\|bytes\":1}", "embedded-types"));|)
    end
  end

  def test_that_a_string_that_looks_like_bytes_stays_a_string
    run_test_as('programmer') do
      assert_equal '"YWJj|bytes|str"', _(%q|generate_json("YWJj\|bytes", "embedded-types")|)
      assert_equal '"YWJj|bytes"', _(%q|toliteral(parse_json(generate_json("YWJj\|bytes", "embedded-types"), "embedded-types"))|)
      assert_equal '"YWJj|bytes"', _(%q|generate_json("YWJj\|bytes")|)
      # what is before the mark is not base64
      assert_equal '"not base64!|bytes"', _(%q|toliteral(parse_json("\\"not base64!\|bytes\\"", "embedded-types"))|)
    end
  end

  def test_that_size_limits_apply_to_bytes
    run_test_as('wizard') do
      evaluate('add_property($server_options, "max_concat_catchable", 1, {player, "r"})')
      evaluate('add_property($server_options, "max_string_concat", 1021, {player, "r"})')
      evaluate('load_server_options()')
      begin
        assert_equal E_QUOTA, eval(%q|x = b"0123456789"; for i in [1..10] x = x + x; endfor return length(x);|)
        assert_equal 640, eval(%q|x = b"0123456789"; for i in [1..6] x = x + x; endfor return length(x);|)
      ensure
        evaluate('delete_property($server_options, "max_string_concat")')
        evaluate('delete_property($server_options, "max_concat_catchable")')
        evaluate('load_server_options()')
      end
    end
  end

end
