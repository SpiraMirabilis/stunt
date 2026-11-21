require 'test_helper'

class TestJson < Test::Unit::TestCase

  def test_that_generating_json_works_for_simple_values_in_default_mode
    run_test_as('wizard') do
      assert_equal '1', generate_json(1)
      assert_equal '1.1', generate_json(1.1)
      assert_equal '"1.2"', generate_json("1.2")
      assert_equal '"#13"', generate_json(MooObj.new(13))
      assert_equal '"E_PERM"', generate_json(E_PERM)
      assert_equal '[]', generate_json([])
      assert_equal '{}', generate_json({})
    end
  end

  def test_that_parsing_json_works_for_simple_values_in_default_mode
    run_test_as('wizard') do
      assert_equal 1, parse_json('1')
      assert_equal 1.1, parse_json('1.1')
      assert_equal "1.2", parse_json('\"1.2\"')
      assert_equal [], parse_json('[]')
      assert_equal({}, parse_json('{}'))
    end
  end

  def test_that_parsing_json_fails_for_obvious_errors_in_default_mode
    run_test_as('wizard') do
      assert_equal E_INVARG, parse_json('#13')
      assert_equal E_INVARG, parse_json('E_PERM')
    end
  end

  def test_that_generating_json_works_for_simple_values_in_common_subset_mode
    run_test_as('wizard') do
      assert_equal '1', generate_json(1, 'common-subset')
      assert_equal '1.1', generate_json(1.1, 'common-subset')
      assert_equal '"1.2"', generate_json("1.2", 'common-subset')
      assert_equal '"#13"', generate_json(MooObj.new(13), 'common-subset')
      assert_equal '"E_PERM"', generate_json(E_PERM, 'common-subset')
      assert_equal '[]', generate_json([], 'common-subset')
      assert_equal '{}', generate_json({}, 'common-subset')
    end
  end

  def test_that_parsing_json_works_for_simple_values_in_common_subset_mode
    run_test_as('wizard') do
      assert_equal 1, parse_json('1', 'common-subset')
      assert_equal 1.1, parse_json('1.1', 'common-subset')
      assert_equal "1.2", parse_json('\"1.2\"', 'common-subset')
      assert_equal [], parse_json('[]', 'common-subset')
      assert_equal({}, parse_json('{}'), 'common-subset')
    end
  end

  def test_that_parsing_json_fails_for_obvious_errors_in_common_subset_mode
    run_test_as('wizard') do
      assert_equal E_INVARG, parse_json('#13', 'common-subset')
      assert_equal E_INVARG, parse_json('E_PERM', 'common-subset')
    end
  end

  def test_that_generating_json_works_for_simple_values_in_embedded_types_mode
    run_test_as('wizard') do
      assert_equal '1', generate_json(1, 'embedded-types')
      assert_equal '1.1', generate_json(1.1, 'embedded-types')
      assert_equal '"1.2"', generate_json("1.2", 'embedded-types')
      assert_equal '"#13|obj"', generate_json(MooObj.new(13), 'embedded-types')
      assert_equal '"E_PERM|err"', generate_json(E_PERM, 'embedded-types')
      assert_equal '[]', generate_json([], 'embedded-types')
      assert_equal '{}', generate_json({}, 'embedded-types')
    end
  end

  def test_that_parsing_json_works_for_simple_values_in_embedded_types_mode
    run_test_as('wizard') do
      assert_equal 1, parse_json('1', 'embedded-types')
      assert_equal 1.1, parse_json('1.1', 'embedded-types')
      assert_equal "1.2", parse_json('\"1.2\"', 'embedded-types')
      assert_equal [], parse_json('[]', 'embedded-types')
      assert_equal({}, parse_json('{}'), 'embedded-types')
    end
  end

  def test_that_parsing_json_fails_for_obvious_errors_in_embedded_types_mode
    run_test_as('wizard') do
      assert_equal E_INVARG, parse_json('#13', 'embedded-types')
      assert_equal E_INVARG, parse_json('E_PERM', 'embedded-types')
    end
  end

  def test_that_parsing_json_works_for_simple_values_with_type_info_in_embedded_types_mode
    run_test_as('wizard') do
      assert_equal 1, parse_json('\"1|int\"', 'embedded-types')
      assert_equal 1.1, parse_json('\"1.1|float\"', 'embedded-types')
      assert_equal "1.2", parse_json('\"1.2|str\"', 'embedded-types')
      assert_equal MooObj.new("#13"), parse_json('\"#13|obj\"', 'embedded-types')
      assert_equal E_PERM, parse_json('\"E_PERM|err\"', 'embedded-types')
    end
  end

  def test_that_parsing_json_with_type_info_does_not_work_in_common_subset_mode
    run_test_as('wizard') do
      assert_equal "1|int", parse_json('\"1|int\"', 'common-subset')
      assert_equal "1.1|float", parse_json('\"1.1|float\"', 'common-subset')
      assert_equal "1.2|str", parse_json('\"1.2|str\"', 'common-subset')
      assert_equal "#13|obj", parse_json('\"#13|obj\"', 'common-subset')
      assert_equal "E_PERM|err", parse_json('\"E_PERM|err\"', 'common-subset')
    end
  end

  def test_that_generating_json_works_for_complex_values_in_default_mode
    run_test_as('wizard') do
      assert_equal '[1,1.1,"1.2","#13","E_ARGS",[2,2.2,"#-1","foo"],{"E_PERM":"E_PERM"}]', generate_json([1, 1.1, "1.2", MooObj.new(13), E_ARGS, [2, 2.2, :nothing, "foo"], {E_PERM => E_PERM}])
      assert_equal '{"11":11,"#13":[1,2,3,"E_QUOTA"],"foo":"bar","33.3":33.3}', generate_json({11 => 11, 33.3 => 33.3, MooObj.new(13) => [1, 2, 3, E_QUOTA], "foo" => "bar"})
    end
  end

  def test_that_generating_json_works_for_complex_values_in_common_subset_mode
    run_test_as('wizard') do
      assert_equal '[1,1.1,"1.2","#13","E_ARGS",[2,2.2,"#-1","foo"],{"E_PERM":"E_PERM"}]', generate_json([1, 1.1, "1.2", MooObj.new(13), E_ARGS, [2, 2.2, :nothing, "foo"], {E_PERM => E_PERM}], 'common-subset')
      assert_equal '{"11":11,"#13":[1,2,3,"E_QUOTA"],"foo":"bar","33.3":33.3}', generate_json({11 => 11, 33.3 => 33.3, MooObj.new(13) => [1, 2, 3, E_QUOTA], "foo" => "bar"}, 'common-subset')
    end
  end

  def test_that_generating_json_works_for_complex_values_in_embedded_types_mode
    run_test_as('wizard') do
      assert_equal '[1,1.1,"1.2","#13|obj","E_ARGS|err",[2,2.2,"#-1|obj","foo"],{"E_PERM|err":"E_PERM|err"}]', generate_json([1, 1.1, "1.2", MooObj.new(13), E_ARGS, [2, 2.2, :nothing, "foo"], {E_PERM => E_PERM}], 'embedded-types')
      assert_equal '{"11|int":11,"#13|obj":[1,2,3,"E_QUOTA|err"],"foo":"bar","33.3|float":33.3}', generate_json({11 => 11, 33.3 => 33.3, MooObj.new(13) => [1, 2, 3, E_QUOTA], "foo" => "bar"}, 'embedded-types')
    end
  end

  def test_that_parsing_json_works_for_complex_values_in_default_mode
    run_test_as('wizard') do
      assert_equal [1, 1.1, "1.2", "#13", "E_ARGS", [2, 2.2, "foo"], {"1" => "1"}], parse_json('[1, 1.1, \"1.2\", \"#13\", \"E_ARGS\", [2, 2.2, \"foo\"], {\"1\": \"1\"}]')
      assert_equal({"11" => 11, "33.3" => 33.3, "#13" => [1, 2, 3, "E_QUOTA"], "foo" => "bar"}, parse_json('{\"11\": 11, \"33.3\": 33.3, \"#13\": [1, 2, 3, \"E_QUOTA\"], \"foo\": \"bar\"}'))
    end
  end

  def test_that_parsing_json_works_for_complex_values_in_common_subset_mode
    run_test_as('wizard') do
      assert_equal [1, 1.1, "1.2", "#13", "E_ARGS", [2, 2.2, "foo"], {"1" => "1"}], parse_json('[1, 1.1, \"1.2\", \"#13\", \"E_ARGS\", [2, 2.2, \"foo\"], {\"1\": \"1\"}]', 'common-subset')
      assert_equal({"11" => 11, "33.3" => 33.3, "#13" => [1, 2, 3, "E_QUOTA"], "foo" => "bar"}, parse_json('{\"11\": 11, \"33.3\": 33.3, \"#13\": [1, 2, 3, \"E_QUOTA\"], \"foo\": \"bar\"}'), 'common-subset')
    end
  end

  def test_that_parsing_json_works_for_complex_values_in_embedded_types_mode
    run_test_as('wizard') do
      assert_equal [1, 1.1, "1.2", MooObj.new('#13'), E_ARGS, [2, 2.2, "foo"], {1 => "1"}], parse_json('[1, 1.1, \"1.2\", \"#13|obj\", \"E_ARGS|err\", [2, 2.2, \"foo\"], {\"1|int\": \"1\"}]', 'embedded-types')
      assert_equal({11.1 => 11, "33.3" => 33.3, MooObj.new('#13') => [1, 2, 3, E_QUOTA], "foo" => "bar"}, parse_json('{\"11.1|float\": 11, \"33.3\": 33.3, \"#13|obj\": [1, 2, 3, \"E_QUOTA|err\"], \"foo\": \"bar\"}', 'embedded-types'))
    end
  end

  def test_that_parsing_json_fails_for_various_reasons
    run_test_as('wizard') do
      assert_equal E_INVARG, parse_json('[1, 1.1, \"1.2\", blah]')
      assert_equal E_INVARG, parse_json('{11: 11, \"33.3\": 33.3, \"foo\": \"bar\"}')
      assert_equal E_INVARG, parse_json('[')
      assert_equal E_INVARG, parse_json('{')
      assert_equal E_INVARG, parse_json('\"')
      assert_equal E_INVARG, parse_json('[12abc]')
      assert_equal E_INVARG, parse_json('1..2')
      assert_equal E_INVARG, parse_json('..')
      assert_equal E_INVARG, parse_json('@$*&#*')
      assert_equal E_INVARG, parse_json('[{[{[')
    end
  end

  def test_for_things_I_hate_that_work
    run_test_as('wizard') do
      assert_equal 12, parse_json('12abc')
      assert_equal 1.2, parse_json('1.2abc')
    end
  end

  def test_that_small_numbers_parse_to_integers
    run_test_as('programmer') do
      assert_equal 1234567890, parse_json("1234567890")
      assert_equal 123456789, parse_json("123456789")
    end
  end

  def test_that_large_numbers_parse_to_floats
    run_test_as('programmer') do
      assert_equal 123456789012.0, parse_json("123456789012")
      assert_equal 12345678901.0, parse_json("12345678901")
    end
  end

  def test_that_even_larger_numbers_parse_to_floats_with_exponents
    run_test_as('programmer') do
      assert_equal 1.23456789012346e+29, parse_json("123456789012345678901234567890")
      assert_equal 1.23456789012346e+19, parse_json("12345678901234567890")
    end
  end

  def test_that_max_int_is_a_boundary
    run_test_as('programmer') do
      assert_equal 2147483647, parse_json("2147483647")
      assert_equal 2147483648.0, parse_json("2147483648")
    end
  end

  def test_that_min_int_is_a_boundary
    run_test_as('programmer') do
      assert_equal -2147483648, parse_json("-2147483648")
      assert_equal -2147483649.0, parse_json("-2147483649")
    end
  end

  def test_that_parsing_types_only_works_for_well_defined_types
    run_test_as('wizard') do
      assert_equal "", parse_json('\"\"', 'embedded-types')
      assert_equal "|", parse_json('\"|\"', 'embedded-types')
      assert_equal "|x", parse_json('\"|x\"', 'embedded-types')
      assert_equal "|in", parse_json('\"|in\"', 'embedded-types')
      assert_equal "|intx", parse_json('\"|intx\"', 'embedded-types')
      assert_equal 0, parse_json('\"|int\"', 'embedded-types')
      assert_equal 0, parse_json('\"|float\"', 'embedded-types')
      assert_equal "", parse_json('\"|str\"', 'embedded-types')
      assert_equal MooObj.new("#0"), parse_json('\"|obj\"', 'embedded-types')
      assert_equal E_NONE, parse_json('\"|err\"', 'embedded-types')
    end
  end

  def test_that_its_an_error_to_specify_anything_other_than_common_subset_or_embedded_types
    run_test_as('wizard') do
      assert_equal E_TYPE, generate_json(1, 1)
      assert_equal E_TYPE, generate_json(1, 1.23)
      assert_equal E_INVARG, generate_json(1, 'foo-bar')
      assert_equal E_TYPE, generate_json(1, :nothing)
      assert_equal E_TYPE, generate_json(1, E_PERM)
      assert_equal E_TYPE, generate_json(1, [])
      assert_equal E_TYPE, generate_json(1, {})
    end
  end

  def test_that_the_argument_to_parse_json_must_be_a_string
    run_test_as('wizard') do
      assert_equal E_TYPE, parse_json(1)
      assert_equal E_TYPE, parse_json(1.1)
      assert_equal E_TYPE, parse_json(E_ARGS)
      assert_equal E_TYPE, parse_json(:nothing)
      assert_equal E_TYPE, parse_json([])
      assert_equal E_TYPE, parse_json({})
    end
  end

  def test_that_generate_json_escapes_control_characters
    run_test_as('wizard') do
      assert_equal "{\"foo\":\"bar\\\"baz\"}", generate_json({"foo" => "bar\\\"baz"})
      assert_equal "{\"foo\":\"bar\\\\baz\"}", generate_json({"foo" => "bar\\\\baz"})
      assert_equal "{\"foo\":\"bar/baz\"}", generate_json({"foo" => "bar\\\/baz"})
      assert_equal "{\"foo\":\"bar/baz\"}", generate_json({"foo" => "bar\/baz"})
      assert_equal "{\"foo\":\"bar/baz\"}", generate_json({"foo" => "bar/baz"})

      assert_equal '"bar\\bbaz"', _(%q|generate_json("bar\x08baz")|)
      assert_equal '"bar\\fbaz"', _(%q|generate_json("bar\x0Cbaz")|)
      assert_equal '"bar\\nbaz"', _(%q|generate_json("bar\nbaz")|)
      assert_equal '"bar\\rbaz"', _(%q|generate_json("bar\rbaz")|)
      assert_equal "{\"foo\":\"bar\\tbaz\"}", generate_json({"foo" => "bar\tbaz"})
      assert_equal '"\\u0000\\u0001\\u001B\\u001F "', _(%q|generate_json("\0\x01\e\x1F\x20")|)
      assert_equal 1, _(%q|generate_json("\x7F") == "\"\x7F\""|)

      # "~XX" is ordinary text
      assert_equal "{\"foo\":\"bar~08baz\"}", generate_json({"foo" => "bar~08baz"})
      assert_equal "{\"foo\":\"bar~0Abaz\"}", generate_json({"foo" => "bar~0Abaz"})
      assert_equal "{\"foo\":\"~10 dollars\"}", generate_json({"foo" => "~10 dollars"})
      assert_equal "{\"foo\":\"bar~20baz\"}", generate_json({"foo" => "bar~20baz"})
      assert_equal "{\"foo\":\"bar~zzbaz\"}", generate_json({"foo" => "bar~zzbaz"})
      assert_equal "{\"foo\":\"bar~f\"}", generate_json({"foo" => "bar~f"})
      assert_equal "{\"foo\":\"bar~\"}", generate_json({"foo" => "bar~"})
    end
  end

  def test_that_parse_json_turns_escapes_into_characters
    run_test_as('wizard') do
      assert_equal({"foo" => "bar\"baz"}, parse_json('{\"foo\":\"bar\\\\\\"baz\"}'))
      assert_equal({"foo" => "bar\\baz"}, parse_json('{\"foo\":\"bar\\\\\\\\baz\"}'))
      assert_equal({"foo" => "bar/baz"}, parse_json('{\"foo\":\"bar\\\\/baz\"}'))
      assert_equal({"foo" => "bar/baz"}, parse_json('{\"foo\":\"bar\\/baz\"}'))
      assert_equal({"foo" => "bar/baz"}, parse_json('{\"foo\":\"bar/baz\"}'))

      assert_equal 1, _(%q|parse_json("\"bar\\\\bbaz\"") == "bar\x08baz"|)
      assert_equal 1, _(%q|parse_json("\"bar\\\\fbaz\"") == "bar\x0Cbaz"|)
      assert_equal 1, _(%q|parse_json("\"bar\\\\nbaz\"") == "bar\nbaz"|)
      assert_equal 1, _(%q|parse_json("\"bar\\\\rbaz\"") == "bar\rbaz"|)
      assert_equal({"foo" => "bar\tbaz"}, parse_json('{\"foo\":\"bar\\\\tbaz\"}'))

      # ignore other escapes... this includes \u (Unicode) for the time being
      assert_equal(E_INVARG, parse_json('{\"foo\":\"bar\\\\ubaz\"}'))
      assert_equal(E_INVARG, parse_json('{\"foo\":\"bar\\\\abaz\"}'))
      assert_equal(E_INVARG, parse_json('{\"foo\":\"bar\\\\zbaz\"}'))
      assert_equal(E_INVARG, parse_json('{\"foo\":\"bar\\\\\"}'))
    end
  end

  def test_that_json_with_unicode_escapes_parse_into_characters
    run_test_as('programmer') do
      assert_equal 1, _(%q|parse_json("[\"\\\\u000A\",\"\\\\u000D\",\"\\\\u001b\",\"\\\\u007f\",\"\\\\u0000\"]") == {"\n", "\r", "\e", "\x7F", "\0"}|)
      assert_equal 1, _(%q|parse_json("[\"\\\\u0080\",\"\\\\u00f8\",\"\\\\u0200\",\"\\\\u07ff\"]") == {"\u{80}", "\u{F8}", "\u{200}", "\u{7FF}"}|)
      assert_equal 1, _(%q|parse_json("[\"\\\\u0800\",\"\\\\uffff\"]") == {"\u{800}", "\u{FFFF}"}|)
      assert_equal 1, _(%q|parse_json("[\"\\\\ud800\\\\udc00\",\"\\\\ud834\\\\udd1e\",\"\\\\udbff\\\\udfff\"]") == {"\u{10000}", "\u{1D11E}", "\u{10FFFF}"}|)
      assert_equal [4, 0x200, 0x10000], eval(%q|x = parse_json("[\"\\\\u000A\\\\u0200\\\\u000D\\\\ud800\\\\udc00\"]")[1]; return {length(x), ord(x[2]), ord(x[4])};|)
    end
  end

  def test_that_a_surrogate_on_its_own_parses_into_the_replacement_character
    run_test_as('programmer') do
      # high alone, low alone, high before an ordinary escape, two highs and a low
      assert_equal [0xFFFD], eval(%q|x = parse_json("\"\\\\ud800\""); return {ord(x)};|)
      assert_equal [0xFFFD], eval(%q|x = parse_json("\"\\\\udc00\""); return {ord(x)};|)
      assert_equal [0xFFFD, 0x41, 0x62], eval(%q|x = parse_json("\"\\\\ud800\\\\u0041b\""); return {ord(x[1]), ord(x[2]), ord(x[3])};|)
      assert_equal [2, 0xFFFD, 0x1D11E], eval(%q|x = parse_json("\"\\\\ud800\\\\ud834\\\\udd1e\""); return {length(x), ord(x[1]), ord(x[2])};|)
      assert_equal [0xFFFD, 0x78], eval(%q|x = parse_json("\"\\\\ud800x\""); return {ord(x[1]), ord(x[2])};|)
    end
  end

  def test_that_non_ascii_characters_pass_through_json_unescaped
    run_test_as('programmer') do
      assert_equal 1, _(%q|generate_json("\u{F8}\u{1D11E}") == "\"\u{F8}\u{1D11E}\""|)
      assert_equal 1, _(%q|parse_json("\"\u{F8}\u{1D11E}\"") == "\u{F8}\u{1D11E}"|)
    end
  end

  def test_that_every_string_round_trips
    run_test_as('programmer') do
      assert_equal 1, eval(%q|x = "a\0b\nc\rd\te\ef\x01g\x1F\"h\\\\i/~0A~10 \u{F8}\u{800}\u{1D11E}"; return equal(x, parse_json(generate_json(x)));|)
      assert_equal 1, eval(%q|x = [chr(1, 2, 3) -> {"~00", chr(127, 128, 65533)}]; return equal(x, parse_json(generate_json(x)));|)
    end
  end

  def test_that_round_tripping_works
    run_test_as('wizard') do
      assert(simplify(command(%Q|; x = ["foo" -> "bar\\\"baz"]; return x == parse_json(generate_json(x)); |)))
      assert(simplify(command(%Q|; x = ["foo" -> "bar\\\\baz"]; return x == parse_json(generate_json(x)); |)))
      assert(simplify(command(%Q|; x = ["foo" -> "bar\\\/baz"]; return x == parse_json(generate_json(x)); |)))
      assert(simplify(command(%Q|; x = ["foo" -> "bar\/baz"]; return x == parse_json(generate_json(x)); |)))
      assert(simplify(command(%Q|; x = ["foo" -> "bar/baz"]; return x == parse_json(generate_json(x)); |)))

      assert(simplify(command(%Q|; x = ["foo" -> "bar~08baz"]; return x == parse_json(generate_json(x)); |)))
      assert(simplify(command(%Q|; x = ["foo" -> "bar~0Cbaz"]; return x == parse_json(generate_json(x)); |)))
      assert(simplify(command(%Q|; x = ["foo" -> "bar~0Abaz"]; return x == parse_json(generate_json(x)); |)))
      assert(simplify(command(%Q|; x = ["foo" -> "bar~0Dbaz"]; return x == parse_json(generate_json(x)); |)))
      assert(simplify(command(%Q|; x = ["foo" -> "bar~09baz"]; return x == parse_json(generate_json(x)); |)))

      assert(simplify(command(%q|; x = "{\\"foo\\": \\"bar\\\\\\"baz\\"}"; return x == generate_json(parse_json(x)); |)))
      assert(simplify(command(%q|; x = "{\\"foo\\": \\"bar\\\\\\\baz\\"}"; return x == generate_json(parse_json(x)); |)))
      assert(simplify(command(%q|; x = "{\\"foo\\": \\"bar\\\\\\/baz\\"}"; return x == generate_json(parse_json(x)); |)))
      assert(simplify(command(%q|; x = "{\\"foo\\": \\"bar\\\\/baz\\"}"; return x == generate_json(parse_json(x)); |)))
      assert(simplify(command(%q|; x = "{\\"foo\\": \\"bar/baz\\"}"; return x == generate_json(parse_json(x)); |)))

      assert(simplify(command(%q|; x = "{\\"foo\\": \\"bar\\\\\\bbaz\\"}"; return x == generate_json(parse_json(x)); |)))
      assert(simplify(command(%q|; x = "{\\"foo\\": \\"bar\\\\\\fbaz\\"}"; return x == generate_json(parse_json(x)); |)))
      assert(simplify(command(%q|; x = "{\\"foo\\": \\"bar\\\\\\nbaz\\"}"; return x == generate_json(parse_json(x)); |)))
      assert(simplify(command(%q|; x = "{\\"foo\\": \\"bar\\\\\\rbaz\\"}"; return x == generate_json(parse_json(x)); |)))
      assert(simplify(command(%q|; x = "{\\"foo\\": \\"bar\\\\\\tbaz\\"}"; return x == generate_json(parse_json(x)); |)))
    end
  end

  def test_that_round_tripping_works_on_fuzzy_inputs
    run_test_as('wizard') do
      with_mutating_binary_string("~A7~CED~8E~D2L~16a~F6~F2~01UZ2~BC~B0)~EC~02~86v~CD~9B~05~E66~F3.vx<~F0") do |g|
        100.times do
          assert(simplify(command(%Q|; x = "#{g.next}"; return x == parse_json(generate_json(x)); |)))
        end
      end
    end
  end

  def test_that_calling_generate_json_on_anonymous_objects_does_not_crash_the_server
    run_test_as('programmer') do
      assert_equal E_INVARG, simplify(command(%q|; return generate_json(create($nothing, 1)); |))
      assert_equal E_INVARG, simplify(command(%q|; return generate_json(create($nothing, 1), "common-subset"); |))
      assert_equal E_INVARG, simplify(command(%q|; return generate_json(create($nothing, 1), "embedded-types"); |))
      assert_equal E_INVARG, simplify(command(%q|; return generate_json({create($nothing, 1)}); |))
      assert_equal E_INVARG, simplify(command(%q|; return generate_json({create($nothing, 1)}, "common-subset"); |))
      assert_equal E_INVARG, simplify(command(%q|; return generate_json({create($nothing, 1)}, "embedded-types"); |))
      assert_equal E_INVARG, simplify(command(%q|; return generate_json(["one" -> create($nothing, 1)]); |))
      assert_equal E_INVARG, simplify(command(%q|; return generate_json(["one" -> create($nothing, 1)], "common-subset"); |))
      assert_equal E_INVARG, simplify(command(%q|; return generate_json(["one" -> create($nothing, 1)], "embedded-types"); |))
      assert_equal E_TYPE, simplify(command(%q|; return generate_json([create($nothing, 1) -> "one"]); |))
      assert_equal E_TYPE, simplify(command(%q|; return generate_json([create($nothing, 1) -> "one"], "common-subset"); |))
      assert_equal E_TYPE, simplify(command(%q|; return generate_json([create($nothing, 1) -> "one"], "embedded-types"); |))
    end
  end

  def test_that_json_generated_from_a_float_is_represented_as_a_float
    run_test_as('programmer') do
      assert_equal "1.0", generate_json(1.0)
    end
  end

  def generate_json(value, mode = nil)
    if mode.nil?
      simplify command %Q|; return generate_json(#{value_ref(value)});|
    else
      simplify command %Q|; return generate_json(#{value_ref(value)}, #{value_ref(mode)});|
    end
  end

  def parse_json(value, mode = nil)
    if mode.nil?
      simplify command %Q|; return parse_json(#{value_ref(value)});|
    else
      simplify command %Q|; return parse_json(#{value_ref(value)}, #{value_ref(mode)});|
    end
  end

  def value_ref(value)
    case value
    when String
      "\"#{value}\""
    when Symbol
      "$#{value.to_s}"
    when MooErr
      value.to_s
    when MooObj
      "##{value.to_s}"
    when Array
      '{' + value.map { |o| value_ref(o).to_s }.join(', ') + '}'
    when Hash
      '[' + value.map { |a, b| value_ref(a).to_s + " -> " + value_ref(b).to_s }.join(', ') + ']'
    else
      value
    end
  end

end
