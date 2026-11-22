require 'test_helper'

# Strings are Unicode text: length(), indexing and ranges count characters,
# and comparison ignores case by Unicode's simple case folding.  The tests
# write characters outside ASCII as \u{...} escapes and get numbers or
# ASCII back, so they do not depend on what the connection does with such
# characters.

class TestUnicode < Test::Unit::TestCase

  private

  # A MOO string literal for a Ruby string.
  def lit(s)
    '"' + s.each_char.map { |c|
      if c == '"' || c == '\\' then '\\' + c
      elsif c.ord >= 0x20 && c.ord < 0x7F then c
      else '\\u{%X}' % c.ord
      end
    }.join + '"'
  end

  # The character codes of the string that a MOO expression gives.
  def codes(expr)
    eval("s = #{expr}; r = {}; for c in (s) r = {@r, ord(c)}; endfor return r;")
  end

  public

  def test_that_length_counts_characters
    run_test_as('programmer') do
      assert_equal 1, _(%q|length("\u{e9}")|)
      assert_equal 1, _(%q|length("\u{20ac}")|)
      assert_equal 1, _(%q|length("\u{1F600}")|)
      assert_equal 8, _(%q|length("h\u{e9}llo \u{1F600}!")|)
      assert_equal 2, _(%q|length("e\u{301}")|)
      assert_equal 4, _(%q|value_bytes("\u{20ac}") - value_bytes("")|) + 1
    end
  end

  def test_that_a_hex_escape_is_a_character_code
    run_test_as('programmer') do
      assert_equal 1, _(%q|"\xe9" == "\u{e9}"|)
      assert_equal 1, _(%q|length("\xff")|)
      assert_equal 255, _(%q|ord("\xff")|)
      assert_equal 2, _(%q|length("\xc3\xa9")|)
    end
  end

  def test_that_indexing_gives_characters
    run_test_as('programmer') do
      assert_equal [0xE9], codes(%q|"h\u{e9}llo \u{1F600}!"[2]|)
      assert_equal [0x1F600], codes(%q|"h\u{e9}llo \u{1F600}!"[7]|)
      assert_equal [0x21], codes(%q|"h\u{e9}llo \u{1F600}!"[$]|)
      assert_equal [0x68], codes(%q|"h\u{e9}llo \u{1F600}!"[^]|)
      assert_equal E_RANGE, _(%q|"h\u{e9}"[3]|)
      assert_equal E_RANGE, _(%q|"h\u{e9}"[0]|)
    end
  end

  def test_that_ranges_give_characters
    run_test_as('programmer') do
      assert_equal [0xE9, 0x6C], codes(%q|"h\u{e9}llo \u{1F600}!"[2..3]|)
      assert_equal [0x1F600, 0x21], codes(%q|"h\u{e9}llo \u{1F600}!"[7..$]|)
      assert_equal [0x68, 0xE9], codes(%q|"h\u{e9}llo \u{1F600}!"[^..2]|)
      assert_equal [], codes(%q|"h\u{e9}llo"[3..2]|)
      assert_equal E_RANGE, _(%q|"h\u{e9}"[1..3]|)
      assert_equal 'llo', _(%q|"h\u{e9}llo"[3..5]|)
    end
  end

  def test_that_index_assignment_replaces_one_character
    run_test_as('programmer') do
      assert_equal 'hello', eval(%q|s = "h\u{e9}llo"; s[2] = "e"; return s;|)
      assert_equal [0x68, 0x1F600, 0x6C], eval(%q|s = "hel"; s[2] = "\u{1F600}"; r = {}; for c in (s) r = {@r, ord(c)}; endfor return r;|)
      assert_equal [0x1F600, 0xE9], eval(%q|s = "\u{20ac}\u{e9}"; s[1] = "\u{1F600}"; r = {}; for c in (s) r = {@r, ord(c)}; endfor return r;|)
      assert_equal E_INVARG, eval(%q|s = "h\u{e9}llo"; s[2] = "ee"; return s;|)
      assert_equal E_INVARG, eval(%q|s = "hello"; s[2] = "\u{e9}\u{e9}"; return s;|)
      assert_equal E_RANGE, eval(%q|s = "h\u{e9}"; s[3] = "x"; return s;|)
    end
  end

  def test_that_range_assignment_replaces_characters
    run_test_as('programmer') do
      assert_equal 'hEYlo', eval(%q|s = "h\u{e9}\u{e8}lo"; s[2..3] = "EY"; return s;|)
      assert_equal [0x68, 0x1F600, 0x6F], eval(%q|s = "h\u{e9}llo"; s[2..4] = "\u{1F600}"; r = {}; for c in (s) r = {@r, ord(c)}; endfor return r;|)
      assert_equal [0x61, 0xE9, 0xE9, 0x62], eval(%q|s = "ab"; s[2..1] = "\u{e9}\u{e9}"; r = {}; for c in (s) r = {@r, ord(c)}; endfor return r;|)
      assert_equal 5, eval(%q|s = "\u{e9}\u{e9}"; s[3..2] = "abc"; return length(s);|)
    end
  end

  def test_that_concatenation_adds_up_characters
    run_test_as('programmer') do
      assert_equal 4, _(%q|length("\u{e9}a" + "\u{1F600}b")|)
      assert_equal [0xE9, 0x61, 0x1F600, 0x62], codes(%q|"\u{e9}a" + "\u{1F600}b"|)
      assert_equal 3, _(%q|length(tostr("\u{e9}", 1, "\u{1F600}"))|)
    end
  end

  def test_that_a_loop_over_a_string_gives_characters
    run_test_as('programmer') do
      assert_equal [0x61, 0xE9, 0x20AC, 0x1F600], codes(%q|"a\u{e9}\u{20ac}\u{1F600}"|)
      assert_equal [1, 2, 3], eval(%q|r = {}; for c, i in ("\u{e9}\u{20ac}\u{1F600}") r = {@r, i}; endfor return r;|)
    end
  end

  def test_that_chr_and_ord_convert_between_codes_and_characters
    run_test_as('programmer') do
      assert_equal 'A', _(%q|chr(65)|)
      assert_equal 'abc', _(%q|chr(97, 98, 99)|)
      assert_equal 1, _(%q|chr(233, 128512) == "\u{e9}\u{1F600}"|)
      assert_equal 1, _(%q|length(chr(0))|)
      assert_equal 0, _(%q|ord(chr(0))|)
      assert_equal 27, _(%q|ord("\e")|)
      assert_equal 0x10FFFF, _(%q|ord(chr(1114111))|)
      assert_equal 233, _(%q|ord("\u{e9}xyz")|)
      assert_equal E_INVARG, _(%q|chr(-1)|)
      assert_equal E_INVARG, _(%q|chr(1114112)|)
      assert_equal E_INVARG, _(%q|chr(55296)|)
      assert_equal E_INVARG, _(%q|chr(57343)|)
      assert_equal E_TYPE, _(%q|chr("a")|)
      assert_equal E_TYPE, _(%q|chr(65, 1.0)|)
      assert_equal E_ARGS, _(%q|chr()|)
      assert_equal E_INVARG, _(%q|ord("")|)
      assert_equal E_TYPE, _(%q|ord(65)|)
    end
  end

  def test_that_comparison_ignores_case_outside_ascii
    run_test_as('programmer') do
      assert_equal 1, _(%q|"\u{c9}COLE" == "\u{e9}cole"|)
      assert_equal 1, _(%q|"\u{391}\u{392}" == "\u{3b1}\u{3b2}"|)
      assert_equal 1, _(%q|"\u{416}" == "\u{436}"|)
      assert_equal 0, _(%q|"\u{e9}" == "e"|)
      assert_equal 0, _(%q|"\u{e9}" == "\u{e8}"|)
      # one character folds to one character: no sharp s as "ss"
      assert_equal 0, _(%q|"\u{df}" == "ss"|)
      # a few characters outside ASCII fold to ASCII letters
      assert_equal 1, _(%q|"\u{212a}" == "k"|)
      assert_equal 1, _(%q|"\u{17f}" == "S"|)
      # no normalization: a letter and a combining accent stay two characters
      assert_equal 0, _(%q|"e\u{301}" == "\u{e9}"|)
    end
  end

  def test_that_equal_and_strcmp_are_exact
    run_test_as('programmer') do
      assert_equal 0, _(%q|equal("\u{c9}", "\u{e9}")|)
      assert_equal 1, _(%q|equal("\u{e9}", "\xe9")|)
      assert_equal(-1, _(%q|strcmp("\u{c9}", "\u{e9}")|))
      assert_equal 1, _(%q|strcmp("\u{e9}", "z")|)
      assert_equal(-1, _(%q|strcmp("\u{e9}", "\u{20ac}")|))
      assert_equal(-1, _(%q|strcmp("\u{20ac}", "\u{1F600}")|))
      assert_equal(-1, _(%q|strcmp("\u{ffff}", "\u{10000}")|))
      assert_equal 0, _(%q|strcmp("\u{1F600}", "\u{1F600}")|)
    end
  end

  def test_that_ordering_is_by_character_code_ignoring_case
    run_test_as('programmer') do
      assert_equal 1, _(%q|"z" < "\u{e9}"|)
      assert_equal 1, _(%q|"\u{e9}" < "\u{20ac}"|)
      assert_equal 1, _(%q|"\u{20ac}" < "\u{1F600}"|)
      assert_equal 0, _(%q|"\u{c9}" < "\u{e9}"|)
      assert_equal 0, _(%q|"\u{e9}" < "\u{c9}"|)
      assert_equal 1, _(%q|"\u{c9}a" < "\u{e9}b"|)
      assert_equal 1, _(%q|"\u{e9}" < "\u{e9}a"|)
    end
  end

  def test_that_membership_and_map_keys_ignore_case
    run_test_as('programmer') do
      assert_equal 2, _(%q|"\u{c9}" in {"e", "\u{e9}"}|)
      assert_equal 1, _(%q|length(["\u{c9}" -> 1, "\u{e9}" -> 2])|)
      assert_equal 2, _(%q|["\u{c9}" -> 1, "\u{e9}" -> 2]["\u{c9}"]|)
      assert_equal 7, _(%q|["\u{1F600}" -> 7]["\u{1F600}"]|)
      assert_equal E_RANGE, _(%q|["\u{e9}" -> 7]["e"]|)
      # keys sort by character code: ASCII first
      assert_equal 1, _(%q|mapkeys(["\u{e9}" -> 1, "z" -> 2, "\u{1F600}" -> 3, "a" -> 4]) == {"a", "z", "\u{e9}", "\u{1F600}"}|)
    end
  end

  def test_that_property_names_ignore_case
    run_test_as('wizard') do
      o = create(:nothing)
      assert_equal 5, eval(%Q|add_property(#{o}, "caf\\u{e9}", 5, {player, ""}); return #{o}.("CAF\\u{c9}");|)
      assert_equal E_INVARG, eval(%Q|add_property(#{o}, "Caf\\u{c9}", 6, {player, ""});|)
      assert_equal E_PROPNF, eval(%Q|return #{o}.("cafe");|)
      assert_equal 1, eval(%Q|return property_info(#{o}, "CAF\\u{c9}")[1] == player;|)
      assert_equal 9, eval(%Q|#{o}.("CAF\\u{c9}") = 9; return #{o}.("caf\\u{e9}");|)
      assert_equal 1, eval(%Q|return properties(#{o}) == {"caf\\u{e9}"} && equal(properties(#{o})[1], "caf\\u{e9}");|)
      assert_equal 0, eval(%Q|delete_property(#{o}, "CAF\\u{c9}"); return length(properties(#{o}));|)
    end
  end

  def test_that_verb_names_ignore_case
    run_test_as('wizard') do
      o = create(:nothing)
      assert_equal 7, eval(%Q|add_verb(#{o}, {player, "xd", "\\u{e9}t\\u{e9}"}, {"this", "none", "this"}); set_verb_code(#{o}, "\\u{c9}T\\u{c9}", {"return 7;"}); return #{o}:("\\u{c9}t\\u{c9}")();|)
      assert_equal E_VERBNF, eval(%Q|return #{o}:("ete")();|)
      # a star in a verb name works after characters outside ASCII
      assert_equal [8, 8, 8], eval(%Q|add_verb(#{o}, {player, "xd", "\\u{e9}t*ude"}, {"this", "none", "this"}); set_verb_code(#{o}, 2, {"return 8;"}); return {#{o}:("\\u{c9}T")(), #{o}:("\\u{e9}tu")(), #{o}:("\\u{e9}tude")()};|)
      assert_equal E_VERBNF, eval(%Q|return #{o}:("\\u{e9}tudes")();|)
      assert_equal 1, eval(%Q|return respond_to(#{o}, "\\u{c9}T\\u{c9}") != 0;|)
    end
  end

  def test_that_verb_code_keeps_characters_outside_ascii
    run_test_as('wizard') do
      o = create(:nothing)
      add_verb(o, [player, 'xd', 'v'], ['this', 'none', 'this'])
      assert_equal [], eval(%Q|return set_verb_code(#{o}, "v", {"return \\"\\\\u{e9}\\\\u{1F600}\\";"});|)
      assert_equal [0xE9, 0x1F600], eval(%Q|s = #{o}:v(); r = {}; for c in (s) r = {@r, ord(c)}; endfor return r;|)
      # the code comes back with the characters themselves, not escapes
      assert_equal 1, eval(%Q|return decompiled_verb_code(#{o}, "v") == {"return \\"\\u{e9}\\u{1F600}\\";"};|)
      assert_equal [], eval(%Q|return set_verb_code(#{o}, "v", verb_code(#{o}, "v"));|)
      assert_equal 2, eval(%Q|return length(#{o}:v());|)
    end
  end

  def test_that_toliteral_round_trips
    run_test_as('programmer') do
      assert_equal 1, _(%q|toliteral("\u{e9}") == "\"\u{e9}\""|)
      assert_equal 3, _(%q|length(toliteral("\u{1F600}"))|)
      assert_equal 1, _(%q|(s = "a\u{e9}\u{20ac}\u{1F600}\"\\\\") && eval("return " + toliteral(s) + ";") == {1, s}|)
      assert_equal 1, _(%q|eval("return " + toliteral({"\u{e9}", ["\u{1F600}" -> 1]}) + ";")[2] == {"\u{e9}", ["\u{1F600}" -> 1]}|)
    end
  end

  def test_that_index_and_rindex_count_characters
    run_test_as('programmer') do
      assert_equal 3, _(%q|index("\u{e9}\u{e9}x\u{e9}", "x")|)
      assert_equal 2, _(%q|index("a\u{1F600}b\u{1F600}", "\u{1F600}")|)
      assert_equal 4, _(%q|rindex("a\u{1F600}b\u{1F600}", "\u{1F600}")|)
      assert_equal 3, _(%q|index("a\u{1F600}b\u{1F600}c", "b\u{1F600}")|)
      assert_equal 0, _(%q|index("\u{e9}", "e")|)
      assert_equal 0, _(%q|index("\u{20ac}", "\u{ac}")|)
      # case
      assert_equal 2, _(%q|index("a\u{c9}", "\u{e9}")|)
      assert_equal 0, _(%q|index("a\u{c9}", "\u{e9}", 1)|)
      assert_equal 3, _(%q|rindex("\u{e9}a\u{c9}", "\u{e9}")|)
      assert_equal 1, _(%q|rindex("\u{e9}a\u{c9}", "\u{e9}", 1)|)
      assert_equal 2, _(%q|index("x\u{212a}", "k")|)
      # offsets count characters too
      assert_equal 2, _(%q|index("\u{e9}a\u{e9}a", "a", 0, 2)|)
      assert_equal 1, _(%q|index("\u{e9}a\u{e9}a", "\u{e9}", 0, 2)|)
      assert_equal 0, _(%q|index("\u{e9}a\u{e9}a", "a", 0, 4)|)
      assert_equal 0, _(%q|index("\u{e9}a\u{e9}a", "a", 0, 9)|)
      assert_equal 2, _(%q|rindex("\u{e9}a\u{e9}a", "a", 0, -1)|)
      assert_equal 1, _(%q|rindex("\u{e9}a\u{e9}a", "\u{e9}", 0, -2)|)
      assert_equal 0, _(%q|rindex("\u{e9}a\u{e9}a", "\u{e9}", 0, -9)|)
      assert_equal 1, _(%q|index("\u{e9}", "")|)
      assert_equal 2, _(%q|rindex("\u{e9}", "")|)
    end
  end

  def test_that_strsub_replaces_whole_characters
    run_test_as('programmer') do
      assert_equal 'xaxb', _(%q|strsub("\u{e9}a\u{c9}b", "\u{e9}", "x")|)
      assert_equal 1, _(%q|strsub("\u{e9}a\u{c9}b", "\u{e9}", "x", 1) == "xa\u{c9}b"|)
      assert_equal 1, _(%q|strsub("aXa", "x", "\u{1F600}") == "a\u{1F600}a"|)
      assert_equal 1, _(%q|strsub("\u{20ac}", "\u{ac}", "x") == "\u{20ac}"|)
      assert_equal 'k-k', _(%q|strsub("\u{212a}-k", "K", "k")|)
      assert_equal 3, _(%q|length(strsub("\u{1F600}\u{1F600}\u{1F600}", "\u{1F600}\u{1F600}", "ab"))|)
    end
  end

  def test_that_strtr_translates_characters
    run_test_as('programmer') do
      assert_equal 'eaeb', _(%q|strtr("\u{e9}a\u{c9}b", "\u{e9}", "e")|)
      assert_equal 1, _(%q|strtr("\u{e9}a\u{c9}b", "\u{e9}", "e", 1) == "ea\u{c9}b"|)
      assert_equal 1, _(%q|strtr("abc", "ac", "\u{e9}\u{1F600}") == "\u{e9}b\u{1F600}"|)
      assert_equal 'b', _(%q|strtr("\u{e9}b\u{1F600}", "\u{e9}\u{1F600}", "")|)
      assert_equal 1, _(%q|strtr("\u{3b1}\u{3b2}", "\u{3b1}\u{3b2}", "\u{3b2}\u{3b1}") == "\u{3b2}\u{3b1}"|)
      assert_equal 2, _(%q|length(strtr("\u{1F600}x", "x", "\u{20ac}"))|)
      # ASCII letters keep the behaviour they always had
      assert_equal 'abXd', _(%q|strtr("abAd", "A", "X", 1)|)
      assert_equal 'xbXd', _(%q|strtr("abAd", "A", "X")|)
    end
  end

  def test_that_match_counts_characters
    run_test_as('programmer') do
      assert_equal [3, 5], _(%q|match("h\u{e9}llo w\u{1F600}rld", "l+o")[1..2]|)
      assert_equal [7, 9], _(%q|match("h\u{e9}llo w\u{1F600}rld", "w%(.%)r")[1..2]|)
      assert_equal [8, 8], _(%q|match("h\u{e9}llo w\u{1F600}rld", "w%(.%)r")[3][1]|)
      assert_equal [0, -1], _(%q|match("h\u{e9}llo w\u{1F600}rld", "w%(.%)r")[3][2]|)
      assert_equal [5, 5], _(%q|rmatch("\u{e9}a\u{e9}b\u{e9}", "\u{e9}")[1..2]|)
      assert_equal [5, 5], _(%q|rmatch("\u{e9}a\u{e9}b\u{e9}", ".")[1..2]|)
      assert_equal [1, 0], _(%q|match("\u{1F600}", "")[1..2]|)
      assert_equal [2, 1], _(%q|rmatch("\u{1F600}", "")[1..2]|)
      assert_equal [], _(%q|match("\u{20ac}", "\u{ac}")|)
    end
  end

  def test_that_a_dot_matches_one_whole_character
    run_test_as('programmer') do
      assert_equal [1, 3], _(%q|match("a\u{1F600}b", "a.b")[1..2]|)
      assert_equal [], _(%q|match("a\u{1F600}b", "a..b")|)
      assert_equal [], _(%q|match("a\u{e9}b", "a..b")|)
      assert_equal [1, 4], _(%q|match("a\u{e9}\u{20ac}b", "a..b")[1..2]|)
      assert_equal [1, 3], _(%q|match("\u{e9}\u{20ac}\u{1F600}", ".*")[1..2]|)
      assert_equal [1, 3], _(%q|match("a\u{e9}b", "a.?.?b")[1..2]|)
    end
  end

  def test_that_repetition_applies_to_a_whole_character
    run_test_as('programmer') do
      assert_equal [3, 6], _(%q|match("xx\u{e9}\u{e9}\u{e9}y", "\u{e9}*y")[1..2]|)
      assert_equal [3, 5], _(%q|match("xx\u{e9}\u{e9}\u{e9}y", "\u{e9}+")[1..2]|)
      assert_equal [1, 2], _(%q|match("\u{e9}\u{e8}", "\u{e9}?\u{e8}")[1..2]|)
      assert_equal [1, 1], _(%q|match("\u{e8}", "\u{e9}?\u{e8}")[1..2]|)
      assert_equal [1, 3], _(%q|match("\u{1F600}\u{1F600}\u{1F600}", "\u{1F600}+")[1..2]|)
      # two characters that share their first byte
      assert_equal [1, 3], _(%q|match("\u{e9}\u{e9}\u{e8}", "\u{e9}*\u{e8}")[1..2]|)
    end
  end

  def test_that_sets_hold_characters
    run_test_as('programmer') do
      assert_equal [3, 5], _(%q|match("ab\u{3b1}\u{3b2}\u{3b3}cd", "[\u{3b1}-\u{3c9}]+")[1..2]|)
      assert_equal [6, 7], _(%q|match("ab\u{3b1}\u{3b2}\u{3b3}cd", "[^\u{3b1}-\u{3c9}]+$")[1..2]|)
      assert_equal [2, 2], _(%q|match("h\u{e9}llo", "[^a-z ]+")[1..2]|)
      assert_equal [2, 3], _(%q|match("a\u{e9}\u{1F600}b", "[^ab]+")[1..2]|)
      assert_equal [1, 4], _(%q|match("a\u{e9}-\u{1F600}b", "[a\u{e9}\u{1F600}-]+")[1..2]|)
      assert_equal [2, 2], _(%q|match("a]\u{e9}", "[]\u{e8}]")[1..2]|)
      assert_equal [1, 3], _(%q|match("abc", "[a\u{e9}]%([b\u{e9}]%)*c")[1..2]|)
      assert_equal [], _(%q|match("\u{20ac}", "[\u{ac}]")|)
      assert_equal [], _(%q|match("\u{e8}", "[\u{e9}\u{ea}]")|)
    end
  end

  def test_that_match_ignores_case_outside_ascii
    run_test_as('programmer') do
      assert_equal [3, 5], _(%q|match("xx\u{c9}\u{e9}\u{c9}y", "\u{e9}+")[1..2]|)
      assert_equal [4, 4], _(%q|match("xx\u{c9}\u{e9}\u{c9}y", "\u{e9}+", 1)[1..2]|)
      assert_equal [3, 4], _(%q|match("AB\u{391}\u{392}cd", "[\u{3b1}-\u{3c9}]+")[1..2]|)
      assert_equal [], _(%q|match("AB\u{391}\u{392}cd", "[\u{3b1}-\u{3c9}]+", 1)|)
      assert_equal [1, 2], _(%q|match("\u{212a}m", "km")[1..2]|)
      assert_equal [1, 2], _(%q|match("\u{c9}X", "\u{e9}x")[1..2]|)
      # the subject comes back as it was given
      assert_equal 1, _(%q|equal(match("\u{c9}X", "\u{e9}x")[4], "\u{c9}X")|)
      # %w and %W are not changed by ignoring case
      assert_equal [2, 2], _(%q|match("\u{e9} \u{e9}", "%W")[1..2]|)
    end
  end

  def test_that_characters_outside_ascii_are_word_characters
    run_test_as('programmer') do
      assert_equal [1, 4], _(%q|match("caf\u{e9} au lait", "%<%w+%>")[1..2]|)
      assert_equal [6, 7], _(%q|match("\u{e9}t\u{e9}, \u{e0}b", "%<\u{e0}%w*")[1..2]|)
      assert_equal [1, 3], _(%q|match("\u{e9}t\u{e9}", "%w+")[1..2]|)
    end
  end

  def test_that_substitute_copies_characters
    run_test_as('programmer') do
      assert_equal 1, _(%q|substitute("<%1\|%0>", match("h\u{e9}llo w\u{1F600}rld", "w%(.%)r")) == "<\u{1F600}\|w\u{1F600}r>"|)
      assert_equal 1, _(%q|substitute("\u{e9}%1\u{e9}", match("a\u{20ac}b", "a%(.%)b")) == "\u{e9}\u{20ac}\u{e9}"|)
      assert_equal 1, _(%q|substitute("%0", {2, 3, {{0, -1}, {0, -1}, {0, -1}, {0, -1}, {0, -1}, {0, -1}, {0, -1}, {0, -1}, {0, -1}}, "a\u{e9}\u{20ac}b"}) == "\u{e9}\u{20ac}"|)
      assert_equal E_INVARG, _(%q|substitute("%0", {2, 5, {{0, -1}, {0, -1}, {0, -1}, {0, -1}, {0, -1}, {0, -1}, {0, -1}, {0, -1}, {0, -1}}, "a\u{e9}\u{20ac}b"})|)
    end
  end

  def test_that_binary_strings_hold_the_utf8_bytes
    run_test_as('programmer') do
      assert_equal '~C3~A9', _(%q|encode_binary("\u{e9}")|)
      assert_equal 'a~F0~9F~98~80', _(%q|encode_binary("a\u{1F600}")|)
      assert_equal [195, 169], _(%q|decode_binary("~C3~A9", 1)|)
      assert_equal 1, _(%q|string_hash("\u{e9}") == binary_hash("~C3~A9")|)
      assert_equal 1, _(%q|encode_base64(encode_binary("\u{20ac}")) == "4oKs"|)
    end
  end

  def test_that_strings_keep_their_characters_in_properties
    run_test_as('wizard') do
      o = create(:nothing)
      add_property(o, 'p', 0, [player, ''])
      assert_equal [0xE9, 0x20AC, 0x1F600], eval(%Q|#{o}.p = "\\u{e9}\\u{20ac}\\u{1F600}"; s = #{o}.p; r = {}; for c in (s) r = {@r, ord(c)}; endfor return r;|)
      assert_equal 3, eval(%Q|#{o}.name = "\\u{e9}\\u{20ac}\\u{1F600}"; return length(#{o}.name);|)
    end
  end

  # Random strings over a small alphabet of one- to four-byte characters,
  # with every operation checked against Ruby's own.  The alphabet has no
  # character whose full case folding differs from its simple one, so
  # Ruby's folding gives what the server must give.
  def test_that_string_operations_agree_with_ruby_on_random_strings
    alphabet = "abcXYZ \u00e9\u00c9\u00e8\u03b1\u0391\u03c9\u0436\u0416\u20ac\u6f22\u{1F600}\u{1F601}".chars
    letters = alphabet - [' ']
    random = Random.new(20261121)
    pick = lambda { |from, min, max| (1..random.rand(min..max)).map { from[random.rand(from.length)] }.join }
    fold = lambda { |x| x.downcase(:fold) }
    run_test_as('programmer') do
      250.times do
        s = pick.call(alphabet, 0, 12)
        t = pick.call(alphabet, 1, 3)
        # make matches likely
        t = s[random.rand(s.length), random.rand(1..2)] if s.length > 0 && random.rand(3) == 0
        from = letters.shuffle(random: random)[0, 4].join
        to = pick.call(letters, 0, 4)
        set = letters.shuffle(random: random)[0, 3].join
        i = s.length > 0 ? random.rand(1..s.length) : 1
        j = s.length > 0 ? random.rand(i..s.length) : 0

        table = {}
        from.chars.each_with_index { |c, k| table[c] = to[k] }
        m = s.match(Regexp.new("[#{set}]+"))
        mi = fold.call(s).match(Regexp.new("[#{fold.call(set)}]+"))
        r = s.rindex(Regexp.new("[#{set}]"))
        expected = [
          s.length,
          s.codepoints,
          (s.index(t) || -1) + 1,
          (s.rindex(t) || -1) + 1,
          (fold.call(s).index(fold.call(t)) || -1) + 1,
          (fold.call(s).rindex(fold.call(t)) || -1) + 1,
          s <=> t,
          fold.call(s) == fold.call(t) ? 1 : 0,
          (fold.call(s) <=> fold.call(t)) < 0 ? 1 : 0,
          s.gsub(t) { '<>' }.codepoints,
          fold.call(s).gsub(fold.call(t)) { '<>' }.length,
          s.length > 0 ? [s[i - 1].ord] : [],
          s[i - 1..j - 1].to_s.codepoints,
          s.chars.map { |c| table.key?(c) ? table[c] : c }.join.codepoints,
          m ? [m.begin(0) + 1, m.end(0)] : [],
          mi ? [mi.begin(0) + 1, mi.end(0)] : [],
          r ? r + 1 : 0,
          (s + t).length,
        ]
        code = "s = #{lit(s)}; t = #{lit(t)}; " +
          'cp = {}; for c in (s) cp = {@cp, ord(c)}; endfor ' +
          'sub = {}; for c in (strsub(s, t, "<>", 1)) sub = {@sub, ord(c)}; endfor ' +
          "one = {}; for c in (s ? s[#{i}] | \"\") one = {@one, ord(c)}; endfor " +
          "range = {}; for c in (s[#{i}..#{j}]) range = {@range, ord(c)}; endfor " +
          "tr = {}; for c in (strtr(s, #{lit(from)}, #{lit(to)}, 1)) tr = {@tr, ord(c)}; endfor " +
          "m = match(s, #{lit('[' + set + ']+')}, 1); mi = match(s, #{lit('[' + set + ']+')}); " +
          "r = rmatch(s, #{lit('[' + set + ']')}, 1); " +
          'return {length(s), cp, index(s, t, 1), rindex(s, t, 1), index(s, t), rindex(s, t), ' +
          'strcmp(s, t), s == t, s < t, sub, length(strsub(s, t, "<>")), one, range, tr, ' +
          'm ? m[1..2] | {}, mi ? mi[1..2] | {}, r ? r[1] | 0, length(s + t)};'
        assert_equal expected, eval(code), "s = #{s.inspect}, t = #{t.inspect}, from = #{from.inspect}, to = #{to.inspect}, set = #{set.inspect}, i = #{i}, j = #{j}"
      end
    end
  end

end
