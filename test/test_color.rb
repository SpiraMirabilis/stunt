require 'test_helper'

# The colour type: literals $#RRGGBB and $#name, the verbs :code(), :fg()
# and :bg() that every colour has, and color().
#
# Values come back as toliteral() strings, so that the test library does
# not have to read the new literal.  ESC is written \e by toliteral().

class TestColor < Test::Unit::TestCase

  def lit(expr)
    eval("return toliteral(#{expr});")
  end

  def test_that_a_colour_has_its_own_type
    run_test_as('programmer') do
      assert_equal 14, eval('return typeof($#FFFF00);')
      assert_equal 14, eval('return typeof($#yellow);')
      assert_equal 14, eval('return COLOR;')
      assert_equal 1, eval('return typeof($#yellow) == COLOR;')
    end
  end

  def test_that_literals_are_read_and_written
    run_test_as('programmer') do
      assert_equal '$#FFFF00', lit('$#FFFF00')
      assert_equal '$#00FF7F', lit('$#00ff7f')
      assert_equal '$#000000', lit('$#000000')
      assert_equal '$#yellow', lit('$#yellow')
      assert_equal '$#bright_blue', lit('$#Bright_Blue')
      assert_equal '{$#black, $#red, $#green, $#yellow, $#blue, $#magenta, $#cyan, $#white}',
                   lit('{$#black, $#red, $#green, $#yellow, $#blue, $#magenta, $#cyan, $#white}')
      assert_equal '{$#bright_black, $#bright_red, $#bright_green, $#bright_yellow, $#bright_blue, $#bright_magenta, $#bright_cyan, $#bright_white}',
                   lit('{$#bright_black, $#bright_red, $#bright_green, $#bright_yellow, $#bright_blue, $#bright_magenta, $#bright_cyan, $#bright_white}')
      # what toliteral() writes is read back
      assert_equal 1, eval('c = {$#123456, $#bright_cyan}; return eval("return " + toliteral(c) + ";") == {1, c};')
    end
  end

  def test_that_bad_literals_are_syntax_errors
    run_test_as('programmer') do
      ['$#', '$#FFF', '$#FFFFFFF', '$#GGGGGG', '$#orange', '$#bright', '$# FFFF00', '$ #FFFF00', '$#-1', '$#12345 6'].each do |bad|
        r = eval(%Q|return eval("return #{bad};");|)
        assert_equal 0, r[0], bad
      end
      assert_equal [0, ['Line 1:  Malformed color']], eval(%q|return eval("return $#orange;");|)
    end
  end

  def test_that_the_other_meanings_of_dollar_are_unchanged
    run_test_as('wizard') do
      assert_equal 3, eval('return {1, 2, 3}[$];')
      assert_equal [2, 3], eval('return {1, 2, 3}[2..$];')
      assert_equal 1, eval('return $nothing == #-1;')
      assert_equal 1, eval('return #0.("nothing") == $nothing;')
      # the last element may be a colour, and so may an index of a map
      assert_equal '$#red', lit('{1, $#red}[$]')
      assert_equal 5, eval('return [$#red -> 5][$#red];')
      # a percent sign is still the remainder
      assert_equal 2, eval('i = 18; return i%16;')
    end
  end

  def test_that_system_colours_and_other_colours_are_distinct
    run_test_as('programmer') do
      assert_equal 1, eval('return $#red == $#red;')
      assert_equal 1, eval('return $#red == $#RED;')
      assert_equal 0, eval('return $#red == $#FF0000;')
      assert_equal 0, eval('return $#red == $#bright_red;')
      assert_equal 1, eval('return $#FF0000 == $#ff0000;')
      assert_equal 1, eval('return $#red != $#blue;')
      assert_equal 0, eval('return $#red == 1;')
      assert_equal 0, eval('return $#red == "red";')
      assert_equal 2, eval('return $#red in {1, $#red, $#blue};')
      assert_equal 0, eval('return $#FF0000 in {1, $#red, $#blue};')
    end
  end

  def test_that_colours_have_no_order_and_no_arithmetic
    run_test_as('programmer') do
      assert_equal E_TYPE, eval('return $#red < $#blue;')
      assert_equal E_TYPE, eval('return $#red >= $#red;')
      assert_equal E_TYPE, eval('return $#red + 1;')
      assert_equal E_TYPE, eval('return $#red + $#red;')
      assert_equal E_TYPE, eval('return $#red + "x";')
      assert_equal E_TYPE, eval('return -$#red;')
      assert_equal E_TYPE, eval('return $#red[1];')
      assert_equal E_TYPE, eval('return length($#red);')
      assert_equal E_TYPE, eval('return toint($#red);')
      assert_equal E_TYPE, eval('return tofloat($#red);')
      assert_equal E_TYPE, eval('for x in ($#red) endfor');
      assert_equal E_TYPE, eval('return $#red.name;')
    end
  end

  def test_that_a_colour_is_false
    run_test_as('programmer') do
      assert_equal 0, eval('return $#red ? 1 | 0;')
      assert_equal 0, eval('return $#FFFFFF ? 1 | 0;')
      assert_equal 1, eval('return !$#000000;')
    end
  end

  def test_that_colours_are_map_keys
    run_test_as('programmer') do
      assert_equal '[$#000000 -> 3, $#0000FF -> 2, $#red -> 1]', lit('[$#red -> 1, $#0000FF -> 2, $#000000 -> 3]')
      assert_equal 2, eval('m = [$#red -> 1, $#FF0000 -> 2]; return m[$#FF0000];')
      assert_equal E_RANGE, eval('m = [$#red -> 1]; return m[$#blue];')
      assert_equal 1, eval('m = [$#red -> 1]; return [$#red -> 1] == m;')
    end
  end

  def test_that_tostr_gives_the_terminal_code
    run_test_as('programmer') do
      assert_equal '"\e[33m"', lit('tostr($#yellow)')
      assert_equal '"\e[93m"', lit('tostr($#bright_yellow)')
      assert_equal '"\e[38;2;255;255;0m"', lit('tostr($#FFFF00)')
      assert_equal '"a\e[31mb"', lit('tostr("a", $#red, "b")')
      assert_equal '"\e[31mb"', lit('"" + tostr($#red) + "b"')
      assert_equal 1, eval('return tostr($#123456) == $#123456:code();')
      assert_equal 5, eval('return length(tostr($#red));')
    end
  end

  def test_that_code_gives_the_code_for_a_depth
    run_test_as('programmer') do
      # system colours are the same everywhere
      (0..7).each do |n|
        name = %w[black red green yellow blue magenta cyan white][n]
        assert_equal %Q|{"\\e[#{30 + n}m", "\\e[#{90 + n}m"}|, lit("{$##{name}:code(), $#bright_#{name}:code()}")
        assert_equal %Q|{"\\e[#{30 + n}m", "\\e[#{30 + n}m"}|, lit("{$##{name}:code(256), $##{name}:code(16)}")
      end
      assert_equal '"\e[38;2;16;32;48m"', lit('$#102030:code()')
      assert_equal '"\e[38;2;16;32;48m"', lit('$#102030:code(0)')
      assert_equal '"\e[38;2;16;32;48m"', lit('$#102030:code(24)')
      # the nearest colour of the 256-colour palette: the cube ...
      assert_equal '"\e[38;5;196m"', lit('$#FF0000:code(256)')
      assert_equal '"\e[38;5;226m"', lit('$#FFFF00:code(256)')
      assert_equal '"\e[38;5;16m"', lit('$#000000:code(256)')
      assert_equal '"\e[38;5;231m"', lit('$#FFFFFF:code(256)')
      assert_equal '"\e[38;5;67m"', lit('$#5F87AF:code(256)')
      assert_equal '"\e[38;5;67m"', lit('$#5E88AE:code(256)')
      # ... and the greys
      assert_equal '"\e[38;5;244m"', lit('$#808080:code(256)')
      assert_equal '"\e[38;5;232m"', lit('$#080808:code(256)')
      # the nearest system colour
      assert_equal '"\e[91m"', lit('$#FF0000:code(16)')
      assert_equal '"\e[30m"', lit('$#000000:code(16)')
      assert_equal '"\e[97m"', lit('$#FFFFFF:code(16)')
      assert_equal '"\e[34m"', lit('$#0000EE:code(16)')
      assert_equal '"\e[90m"', lit('$#808080:code(16)')
    end
  end

  def test_that_fg_and_bg_wrap_text
    run_test_as('programmer') do
      assert_equal '"\e[31mhot\e[39m"', lit('$#red:fg("hot")')
      assert_equal '"\e[41mhot\e[49m"', lit('$#red:bg("hot")')
      assert_equal '"\e[101mhot\e[49m"', lit('$#bright_red:bg("hot")')
      assert_equal '"\e[38;2;1;2;3mx\e[39m"', lit('$#010203:fg("x")')
      assert_equal '"\e[48;2;1;2;3mx\e[49m"', lit('$#010203:bg("x")')
      # without the reset
      assert_equal '"\e[31mhot"', lit('$#red:fg("hot", 0)')
      assert_equal '"\e[41mhot"', lit('$#red:bg("hot", 0)')
      assert_equal '"\e[31mhot\e[39m"', lit('$#red:fg("hot", 1)')
      # for a depth
      assert_equal '"\e[38;5;196mx\e[39m"', lit('$#FF0000:fg("x", 1, 256)')
      assert_equal '"\e[48;5;196mx"', lit('$#FF0000:bg("x", 0, 256)')
      assert_equal '"\e[101mx\e[49m"', lit('$#FF0000:bg("x", 1, 16)')
      assert_equal '"\e[31m\e[39m"', lit('$#red:fg("")')
      # both at once
      assert_equal '"\e[44m\e[33mx\e[39m\e[49m"', lit('$#blue:bg($#yellow:fg("x"))')
      # any text
      assert_equal 1, eval('s = "h" + chr(233) + chr(0); r = $#red:fg(s); return r == tostr($#red) + s + chr(27) + "[39m" && length(r) == 13;')
      # the names in any case
      assert_equal '"\e[31m"', lit('$#red:CODE()')
      assert_equal '"\e[31mx\e[39m"', lit('$#red:Fg("x")')
    end
  end

  def test_that_the_verbs_check_their_arguments
    run_test_as('programmer') do
      assert_equal E_ARGS, eval('return $#red:code(1, 2);')
      assert_equal E_TYPE, eval('return $#red:code("256");')
      assert_equal E_INVARG, eval('return $#red:code(8);')
      assert_equal E_INVARG, eval('return $#red:code(-1);')
      assert_equal E_ARGS, eval('return $#red:fg();')
      assert_equal E_ARGS, eval('return $#red:fg("a", 1, 256, 4);')
      assert_equal E_TYPE, eval('return $#red:fg(1);')
      assert_equal E_TYPE, eval('return $#red:bg($#red);')
      assert_equal E_TYPE, eval('return $#red:fg("a", 1, "256");')
      assert_equal E_INVARG, eval('return $#red:bg("a", 1, 7);')
    end
  end

  def test_that_other_verbs_go_to_the_prototype
    run_test_as('wizard') do
      # without $color_proto there is nothing to call
      assert_equal E_TYPE, eval('return $#red:nope();')
      assert_equal E_TYPE, eval('return $#red:name();')
      o = create(:nothing)
      add_verb(o, [player, 'xd', 'name'], ['this', 'none', 'this'])
      add_verb(o, [player, 'xd', 'code'], ['this', 'none', 'this'])
      eval(%Q|set_verb_code(#{o}, "name", {"return toliteral(this);"}); set_verb_code(#{o}, "code", {"return \\"never\\";"}); add_property(#0, "color_proto", #{o}, {player, "r"});|)
      begin
        assert_equal '$#red', eval('return $#red:name();')
        assert_equal '$#ABCDEF', eval('c = $#ABCDEF; return c:name();')
        assert_equal E_VERBNF, eval('return $#red:nope();')
        # the verbs every colour has are not looked up
        assert_equal '"\e[31m"', lit('$#red:code()')
      ensure
        eval('delete_property(#0, "color_proto");')
      end
    end
  end

  def test_that_color_makes_colours
    run_test_as('programmer') do
      assert_equal '$#yellow', lit('color("yellow")')
      assert_equal '$#bright_yellow', lit('color("BRIGHT_YELLOW")')
      assert_equal '$#FF8800', lit('color("ff8800")')
      assert_equal '$#FF8800', lit('color("#FF8800")')
      assert_equal '$#FF8800', lit('color("$#FF8800")')
      assert_equal '$#bright_red', lit('color("$#bright_red")')
      assert_equal '$#010203', lit('color(1, 2, 3)')
      assert_equal '$#FFFFFF', lit('color(255, 255, 255)')
      assert_equal '$#red', lit('color($#red)')
      # the 256-colour palette: system colours, the cube, the greys
      assert_equal '{$#black, $#white, $#bright_black, $#bright_white}', lit('{color(0), color(7), color(8), color(15)}')
      assert_equal '{$#000000, $#FF0000, $#5F87AF, $#FFFFFF}', lit('{color(16), color(196), color(67), color(231)}')
      assert_equal '{$#080808, $#808080, $#EEEEEE}', lit('{color(232), color(244), color(255)}')
      # every palette colour is its own nearest
      assert_equal 1, eval('for n in [16..255] if ($ansi(n) != n) return n; endif endfor return 1;'.sub('$ansi(n)', 'toint(strsub(strsub(color(n):code(256), chr(27) + "[38;5;", ""), "m", ""))'))
    end
  end

  def test_that_color_refuses_other_things
    run_test_as('programmer') do
      assert_equal E_INVARG, eval('return color("orange");')
      assert_equal E_INVARG, eval('return color("");')
      assert_equal E_INVARG, eval('return color("FFF");')
      assert_equal E_INVARG, eval('return color("##FFFFFF");')
      assert_equal E_INVARG, eval('return color(256);')
      assert_equal E_INVARG, eval('return color(-1);')
      assert_equal E_INVARG, eval('return color(256, 0, 0);')
      assert_equal E_INVARG, eval('return color(0, 0, -1);')
      assert_equal E_TYPE, eval('return color(1.0);')
      assert_equal E_TYPE, eval('return color({1, 2, 3});')
      assert_equal E_TYPE, eval('return color(1, 2, "3");')
      assert_equal E_ARGS, eval('return color(1, 2);')
      assert_equal E_ARGS, eval('return color();')
    end
  end

  def test_that_properties_keep_colours
    run_test_as('programmer') do
      o = create(:nothing)
      eval(%Q|add_property(#{o}, "tint", {$#red, $#123456, [$#blue -> "b"]}, {player, "rc"});|)
      assert_equal '{$#red, $#123456, [$#blue -> "b"]}', lit("#{o}.tint")
      eval(%Q|#{o}.tint = $#bright_white;|)
      assert_equal '$#bright_white', lit("#{o}.tint")
    end
  end

  def test_that_verb_code_keeps_colour_literals
    run_test_as('programmer') do
      o = create(:nothing)
      add_verb(o, [player, 'xd', 'v'], ['this', 'none', 'this'])
      assert_equal [], eval(%Q|return set_verb_code(#{o}, "v", {"return {$#abcdef, $#Cyan, typeof($#cyan) == COLOR};"});|)
      assert_equal '{$#ABCDEF, $#cyan, 1}', lit("#{o}:v()")
      assert_equal ['return {$#abcdef, $#Cyan, typeof($#cyan) == COLOR};'], eval(%Q|return verb_code(#{o}, "v");|)
      assert_equal ['return {$#ABCDEF, $#cyan, typeof($#cyan) == COLOR};'], eval(%Q|return decompiled_verb_code(#{o}, "v");|)
      assert_equal [], eval(%Q|return set_verb_code(#{o}, "v", decompiled_verb_code(#{o}, "v"));|)
      assert_equal '{$#ABCDEF, $#cyan, 1}', lit("#{o}:v()")
    end
  end

  # Code written before COLOR existed may have a variable of that name.
  # COLOR is a built-in variable like STR, so it can be assigned, and the
  # code keeps the spelling it uses.
  def test_that_a_variable_named_color_still_works
    run_test_as('programmer') do
      assert_equal [1, 2], eval('color = {}; for n in [1..2] color = {@color, n}; endfor return color;')
      assert_equal 3, eval('{color, ?x = 1} = {3}; return color;')
      assert_equal 2, eval('for color in ({1, 2}) endfor return color;')
      o = create(:nothing)
      add_verb(o, [player, 'xd', 'v'], ['this', 'none', 'this'])
      code = ['color = {};', 'color = {7, @color};', 'return color;']
      lines = code.map { |l| '"' + l + '"' }.join(', ')
      assert_equal [], eval("return set_verb_code(#{o}, \"v\", {#{lines}});")
      assert_equal [7], eval(%Q|return #{o}:v();|)
      assert_equal code, eval(%Q|return decompiled_verb_code(#{o}, "v");|)
      # the spelling of the first use is the one kept
      assert_equal [], eval(%Q|return set_verb_code(#{o}, "v", {"Color = 1;", "return COLOR + color;"});|)
      assert_equal 2, eval(%Q|return #{o}:v();|)
      assert_equal ['Color = 1;', 'return Color + Color;'], eval(%Q|return decompiled_verb_code(#{o}, "v");|)
      # a variable named bytes and one named color in the same code
      assert_equal 3, eval('bytes = 1; color = 2; return bytes + color;')
    end
  end

  def test_that_colours_go_through_json_and_back
    run_test_as('programmer') do
      assert_equal '"yellow"', eval('return generate_json($#yellow);')
      assert_equal '"FFFF00"', eval('return generate_json($#FFFF00);')
      assert_equal '"yellow|color"', eval('return generate_json($#yellow, "embedded-types");')
      assert_equal '"FFFF00|color"', eval('return generate_json($#FFFF00, "embedded-types");')
      assert_equal '$#yellow', lit('parse_json("\"yellow|color\"", "embedded-types")')
      assert_equal '$#00FF7F', lit('parse_json("\"00ff7f|color\"", "embedded-types")')
      assert_equal '"yellow|color"', lit('parse_json("\"yellow|color\"")')
      assert_equal 1, eval('v = {$#red, $#123456, {$#bright_blue, "red", 1}, ["k" -> $#cyan, $#white -> {$#black}]}; return parse_json(generate_json(v, "embedded-types"), "embedded-types") == v;')
      # as a map key
      assert_equal '{"red|color":1}', eval('return generate_json([$#red -> 1], "embedded-types");')
      assert_equal '{"red":1}', eval('return generate_json([$#red -> 1]);')
      # a string that looks like one stays a string
      assert_equal '"yellow|color|str"', eval('return generate_json("yellow|color", "embedded-types");')
      assert_equal '"yellow|color"', lit('parse_json(generate_json("yellow|color", "embedded-types"), "embedded-types")')
      assert_equal '"orange|color"', lit('parse_json("\"orange|color\"", "embedded-types")')
    end
  end

  def test_that_colours_go_through_other_builtins
    run_test_as('wizard') do
      assert_equal 1, eval('return value_bytes($#red) > 0;')
      assert_equal 1, eval('return value_hash($#red) != value_hash($#FF0000);')
      assert_equal '{$#red}', lit('setadd({$#red}, $#red)')
      assert_equal '{$#blue}', lit('setremove({$#red, $#blue}, $#red)')
      assert_equal '{$#red, 1}', lit('listappend({$#red}, 1)')
      assert_equal 1, eval('return equal($#red, $#red);')
    end
  end

end
