require 'test_helper'

# Strings may hold any character, including NUL and newline, and string
# literals have escapes for the ones that cannot be typed.  The MOO code
# in these tests returns numbers or printable strings, so nothing here
# depends on how the test harness parses control characters.

class TestStringEscapes < Test::Unit::TestCase

  def test_that_escapes_produce_single_characters
    run_test_as('programmer') do
      assert_equal [1, 1, 1, 1, 1, 1, 1], _(%q|{length("\n"), length("\r"), length("\t"), length("\e"), length("\0"), length("\x41"), length("\u{41}")}|)
      assert_equal [10, 13, 9, 27, 0], _(%q|decode_binary(encode_binary("\n\r\t\e\0"), 1)|)
      assert_equal 'AAz', _(%q|"\x41\u{41}\u{7a}"|)
    end
  end

  def test_that_other_characters_after_a_backslash_stand_for_themselves
    run_test_as('programmer') do
      assert_equal 'q"\\', _(%q|"\q\"\\\\"|)
      assert_equal 3, _(%q|length("\q\"\\\\")|)
    end
  end

  def test_that_bad_escapes_are_syntax_errors
    run_test_as('programmer') do
      assert_equal 0, _(%q|eval("return \"\\\\x4\";")[1]|)
      assert_equal 0, _(%q|eval("return \"\\\\xZZ\";")[1]|)
      assert_equal 0, _(%q|eval("return \"\\\\u41\";")[1]|)
      assert_equal 0, _(%q|eval("return \"\\\\u{}\";")[1]|)
      assert_equal 0, _(%q|eval("return \"\\\\u{110000}\";")[1]|)
      assert_equal 0, _(%q|eval("return \"\\\\u{D800}\";")[1]|)
      assert_equal 1, _(%q|eval("return \"\\\\u{10FFFF}\";")[1]|)
    end
  end

  def test_that_toliteral_escapes_control_characters
    run_test_as('programmer') do
      assert_equal '"a\\nb"', _(%q|toliteral("a\nb")|)
      assert_equal '"a\\rb"', _(%q|toliteral("a\rb")|)
      assert_equal '"a\\0b"', _(%q|toliteral("a\0b")|)
      assert_equal '"a\\tb"', _(%q|toliteral("a\tb")|)
      assert_equal '"a\\eb"', _(%q|toliteral("a\eb")|)
      assert_equal '"a\\x01b\\x7F"', _(%q|toliteral("a\x01b\x7f")|)
      assert_equal '{"\\n", ["\\0" -> "\\e"]}', _(%q|toliteral({"\n", ["\0" -> "\e"]})|)
    end
  end

  def test_that_a_literal_round_trips_through_eval
    run_test_as('programmer') do
      assert_equal 1, _(%q|(s = "a\nb\rc\0d\te\ef\x01g\"h\\\\i") && eval("return " + toliteral(s) + ";") == {1, s}|)
    end
  end

  def test_that_every_ascii_character_round_trips_through_its_literal
    run_test_as('programmer') do
      # Build each one-character string from its \xHH escape, then check
      # that toliteral() gives a literal that evaluates to the same string.
      result = eval(%q|hex = "0123456789ABCDEF"; bad = {}; for i in [0..127] lit = "\"\\\\x" + hex[i / 16 + 1] + hex[i % 16 + 1] + "\""; s = eval("return " + lit + ";")[2]; if (length(s) != 1 \|\| !(eval("return " + toliteral(s) + ";") == {1, s})) bad = {@bad, i}; endif endfor return bad;|)
      assert_equal [], result
    end
  end

  def test_that_length_and_indexing_count_nul
    run_test_as('programmer') do
      assert_equal 3, _(%q|length("a\0b")|)
      assert_equal 'b', _(%q|"a\0b"[3]|)
      assert_equal 1, _(%q|"a\0b"[2] == "\0"|)
      assert_equal 'bc', _(%q|"a\0bc"[3..4]|)
      assert_equal 1, _(%q|"a\0bc"[2..3] == "\0b"|)
      assert_equal 'b', _(%q|"a\0b"[$]|)
      assert_equal 1, _(%q|"\0a"[^] == "\0"|)
    end
  end

  def test_that_index_and_range_assignment_work_with_nul
    run_test_as('programmer') do
      assert_equal 1, eval(%q|s = "abc"; s[2] = "\0"; return s == "a\0c" && length(s) == 3;|)
      assert_equal 1, eval(%q|s = "a\0c"; s[2] = "b"; return s == "abc";|)
      assert_equal 1, eval(%q|s = "a\0\0d"; s[2..3] = "xyz"; return s == "axyzd";|)
      assert_equal 1, eval(%q|s = "abcd"; s[2..3] = "\0"; return s == "a\0d" && length(s) == 3;|)
    end
  end

  def test_that_concatenation_keeps_everything_after_a_nul
    run_test_as('programmer') do
      assert_equal 5, _(%q|length("a\0" + "b\0c")|)
      assert_equal 1, _(%q|"a\0" + "b\0c" == "a\0b\0c"|)
      assert_equal 1, _(%q|tostr("a\0b", 1, "\0") == "a\0b1\0"|)
    end
  end

  def test_that_comparison_looks_past_a_nul
    run_test_as('programmer') do
      assert_equal 0, _(%q|"a\0b" == "a\0c"|)
      assert_equal 0, _(%q|"a\0b" == "a"|)
      assert_equal 1, _(%q|"a\0B" == "A\0b"|)
      assert_equal 0, _(%q|equal("a\0B", "A\0b")|)
      assert_equal 1, _(%q|"a\0b" < "a\0c"|)
      assert_equal 1, _(%q|"a" < "a\0"|)
      assert_equal 1, _(%q|strcmp("a\0b", "a\0a")|)
      assert_equal(-1, _(%q|strcmp("a", "a\0")|))
      assert_equal 0, _(%q|strcmp("a\0b", "a\0b")|)
      assert_equal 2, _(%q|"a\0c" in {"a\0b", "a\0c"}|)
    end
  end

  def test_that_map_keys_differing_after_a_nul_are_distinct
    run_test_as('programmer') do
      assert_equal 2, _(%q|length(["a\0b" -> 1, "a\0c" -> 2])|)
      assert_equal 2, _(%q|["a\0b" -> 1, "a\0c" -> 2]["a\0c"]|)
      assert_equal 1, _(%q|length(["a\0b" -> 1, "A\0B" -> 2])|)
    end
  end

  def test_that_searching_works_with_nul
    run_test_as('programmer') do
      assert_equal 3, _(%q|index("xx\0yy", "\0y")|)
      assert_equal 4, _(%q|index("x\0y\0z", "\0z")|)
      assert_equal 4, _(%q|rindex("x\0y\0z", "\0")|)
      assert_equal 0, _(%q|index("abc", "\0")|)
      assert_equal 'a--b--c', _(%q|strsub("a\0b\0c", "\0", "--")|)
      assert_equal 1, _(%q|strsub("a-b", "-", "\0") == "a\0b"|)
      assert_equal 1, _(%q|strtr("a\0b", "\0", "\n") == "a\nb"|)
      assert_equal 1, _(%q|strtr("abc", "b", "\0") == "a\0c"|)
      assert_equal 'ac', _(%q|strtr("a\0c", "\0", "")|)
    end
  end

  def test_that_match_and_substitute_work_with_nul
    run_test_as('programmer') do
      assert_equal [3, 5], _(%q|match("foo\0bar", "o%(.%)b")[1..2]|)
      assert_equal [4, 4], _(%q|match("foo\0bar", "o%(.%)b")[3][1]|)
      assert_equal 1, _(%q|substitute("<%1>", match("foo\0bar", "o%(.%)b")) == "<\0>"|)
      assert_equal [4, 5], _(%q|match("foo\0bar", "\0b")[1..2]|)
      assert_equal [5, 7], _(%q|match("foo\0bar", "bar$")[1..2]|)
      assert_equal 1, _(%q|substitute("a\0%0", match("xyz", "y")) == "a\0y"|)
    end
  end

  def test_that_hashes_cover_the_whole_string
    run_test_as('programmer') do
      assert_equal 0, _(%q|string_hash("a\0b") == string_hash("a")|)
      assert_equal 0, _(%q|string_hash("a\0b") == string_hash("a\0c")|)
      assert_equal 1, _(%q|string_hash("a\0b") == binary_hash("a~00b")|)
      assert_equal 0, _(%q|value_hash("a\0b") == value_hash("a")|)
      assert_equal 0, _(%q|string_hmac("a\0b", "key") == string_hmac("a", "key")|)
      assert_equal 2, _(%q|value_bytes("a\0b") - value_bytes("a")|)
    end
  end

  def test_that_binary_strings_convert_to_and_from_nul
    run_test_as('programmer') do
      assert_equal 'a~00~0A', _(%q|encode_binary("a\0\n")|)
      assert_equal 1, _(%q|decode_binary("a~00b", 1) == {97, 0, 98}|)
      assert_equal 1, _(%q|encode_base64(encode_binary("a\0b")) == encode_base64("a~00b")|)
    end
  end

  def test_that_properties_keep_strings_with_nul_and_newline
    run_test_as('wizard') do
      o = create(:nothing)
      add_property(o, 'p', 0, [player, ''])
      assert_equal 1, eval(%Q|#{o}.p = "a\\0b\\nc"; return #{o}.p == "a\\0b\\nc" && length(#{o}.p) == 5;|)
      assert_equal 1, eval(%Q|#{o}.name = "x\\0y"; return #{o}.name == "x\\0y" && length(#{o}.name) == 3;|)
    end
  end

  def test_that_property_and_verb_names_differing_after_a_nul_are_distinct
    run_test_as('wizard') do
      o = create(:nothing)
      assert_equal 1, eval(%Q|add_property(#{o}, "p\\0a", 1, {player, ""}); add_property(#{o}, "p\\0b", 2, {player, ""}); return #{o}.("p\\0a") == 1 && #{o}.("p\\0b") == 2 && length(properties(#{o})) == 2;|)
      assert_equal E_PROPNF, eval(%Q|return #{o}.("p");|)
      assert_equal 1, eval(%Q|add_verb(#{o}, {player, "xd", "v\\0a"}, {"this", "none", "this"}); set_verb_code(#{o}, "v\\0a", {"return 7;"}); return #{o}:("v\\0a")() == 7;|)
      assert_equal E_VERBNF, eval(%Q|return #{o}:("v")();|)
      assert_equal E_VERBNF, eval(%Q|return #{o}:("v\\0b")();|)
    end
  end

  def test_that_verb_code_keeps_string_literals_with_control_characters
    run_test_as('wizard') do
      o = create(:nothing)
      add_verb(o, [player, 'xd', 'v'], ['this', 'none', 'this'])
      assert_equal [], eval(%Q|return set_verb_code(#{o}, "v", {"return \\"a\\\\nb\\\\0c\\\\rd\\";"});|)
      assert_equal 1, eval(%Q|return #{o}:v() == "a\\nb\\0c\\rd";|)
      # the code comes back as one line, with the escapes
      assert_equal ['return "a\\nb\\0c\\rd";'], eval(%Q|return verb_code(#{o}, "v");|)
    end
  end

  def test_that_c_interfaces_refuse_text_with_nul
    run_test_as('wizard') do
      assert_equal E_INVARG, _(%q|crypt("a\0b", "ab")|)
      assert_equal E_INVARG, _(%q|force_input(player, "a\0b")|)
      assert_equal E_INVARG, _(%q|force_input(player, "a\nb")|)
      assert_equal E_INVARG, _(%q|set_connection_option(player, "binary\0x", 1)|)
      assert_equal E_INVARG, _(%q|connection_option(player, "binary\0x")|)
      assert_equal 0, _(%q|toint("12\0junk")|)
      assert_equal 12, _(%q|toint("12")|)
      assert_equal E_INVARG, _(%q|tofloat("1.5\0junk")|)
    end
  end

end
