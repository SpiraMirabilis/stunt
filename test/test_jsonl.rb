require 'fileutils'
require 'json'
require 'open3'
require 'tmpdir'

require 'test_helper'

# The moo-jsonl dump format (-J), version 3, which this server shares with
# mooR and ToastStunt.  The tests start servers of their own, mostly in
# emergency mode, and compare text dumps: a database written as moo-jsonl
# and read back must give the same text dump as the database itself.
# test/jsonl/ holds fixtures from mooR's crates/jsonl.

class TestJsonl < Test::Unit::TestCase

  MOO = ENV['MOO'] || 'build/moo'

  private

  # Runs the server in emergency mode on the given databases, feeding it
  # the given commands.  Returns the evaluation results and the log lines.
  def emergency(args, commands = [], env = {}, ok = true)
    out, status = Open3.capture2e(env, "#{MOO} -e #{args} 0", :stdin_data => (commands + ['quit']).join("\n") + "\n")
    lines = out.lines.map(&:chomp)
    if ok
      assert status.success?, out
    else
      assert !status.success?, out
    end
    [lines.select { |l| l.start_with?('=> ') }.map { |l| l[3..-1] }, lines]
  end

  # Loads a moo-jsonl file given as text and evaluates EXPRESSIONS.
  def load_jsonl(dir, text, expressions = [], env = {}, ok = true)
    File.write("#{dir}/in.jsonl", text)
    emergency("#{dir}/in.jsonl #{dir}/out.db", expressions.map { |e| ";#{e}" }, env, ok)
  end

  def run_moo(args, env = {})
    out, status = Open3.capture2e(env, "timeout 120 #{MOO} #{args} 9899")
    lines = out.lines.map(&:chomp)
    assert status.success?, out
    lines
  end

  def results(log)
    log.map { |l| l[/> RESULT (.*)$/, 1] }.compact
  end

  def at_start(db, code)
    emergency("#{db} #{db}", [
      %q|;add_verb(#0, {player, "xd", "server_started"}, {"this", "none", "this"})|,
      %Q|;set_verb_code(#0, "server_started", {#{code.map(&:inspect).join(', ')}})|
    ])
  end

  def records(path)
    File.readlines(path).map { |l| JSON.parse(l) }
  end

  def header(features = [], max_object = 2, players = [{ 'obj' => 2 }])
    { 't' => 'header', 'format' => 'moo-jsonl', 'version' => 3,
      'source' => { 'server' => 'test', 'version' => '1', 'dialect' => 'test' },
      'features' => features, 'max_object' => max_object, 'players' => players }
  end

  def object(id, extra = {})
    { 't' => 'object', 'id' => { 'obj' => id }, 'name' => "Object #{id}", 'flags' => ['read'],
      'owner' => { 'obj' => 2 }, 'location' => { 'obj' => -1 },
      'parents' => id == 1 ? [] : [{ 'obj' => 1 }], 'verbs' => [], 'properties' => [],
      'overrides' => [] }.merge(extra)
  end

  # A small world: #0, #1 the root and #2 a wizard, or OBJECTS, plus EXTRA
  # records.
  def world(extra = [], features = [], max_object = 2, players = [{ 'obj' => 2 }], objects = nil)
    objects ||= [object(0), object(1, 'flags' => %w[read fertile]),
                 object(2, 'flags' => %w[player programmer wizard])]
    recs = [header(features, max_object, players)] + objects + extra
    recs << { 't' => 'end', 'objects' => recs.count { |r| r['t'] == 'object' } }
    recs.map(&:to_json).join("\n") + "\n"
  end

  # A world with properties, overrides, contents in an order of their
  # own, multiple inheritance, recycled objects, verbs of every kind,
  # values of every type, and anonymous objects shared between values.
  RICH_WORLD = [
    ';;a = create(#1); b = create(#1); c = create({a, b}); d = create(c); e = create(#1); recycle(e); f = create(#1); g = create(#1); recycle(g); return {a, b, c, d, f};',
    ';;add_property(#7, "pa", 1, {#3, "rc"}); add_property(#8, "pb", "b", {#4, "r"}); add_property(#9, "pc", {}, {#3, ""}); return 1;',
    ';;#9.owner = #4; set_property_info(#9, "pa", {#4, "rwc"}); #10.pa = 42; set_property_info(#10, "pb", {#3, "w"}); clear_property(#10, "pc"); return 1;',
    ';;move(#10, #2); move(#12, #2); move(#7, #2); move(#8, #2); return #2.contents;',
    ';;add_property(#0, "vals", 0, {#3, "rw"}); #0.vals = {0, -1, 2147483647, -2147483647, #-1, #100, 1.5, -0.0, 1e300, "", "abc", "\u{e9}t\u{e9}", b"\x00\xff", $#red, $#00FF7F, E_PERM, {}, {1, {2, {3}}}, [], ["a" -> 1, 2 -> {3}, #4 -> ["b" -> 2.5], 1.5 -> 1, E_ARGS -> b"x", $#red -> 1]}; return 1;',
    ';;add_property(#5, "ap", 0, {#3, "rw"}); add_property(#0, "keep", 0, {#3, "rw"}); a = create(#5, 1); a2 = create(#5, 1); a.ap = {a2, "x"}; #0.keep = {a, {a}, ["k" -> a], a2}; return 1;',
    ';;add_verb(#7, {#3, "rwxd", "foo f*oo bar"}, {"this", "at/to", "any"}); add_verb(#7, {#4, "x", "unprog"}, {"none", "none", "none"}); add_verb(#7, {#3, "rd", "src"}, {"any", "on top of/on/onto/upon", "this"}); set_verb_code(#7, "src", {"  return   1 +  2;", "\"comment\";"}); set_verb_code(#7, "foo", {"return {this, args};"}); return 1;',
    ';;fork (3600) x = #0.keep; endfork return 1;',
    ';;#4.programmer = 0; set_player_flag(#8, 1); return players();'
  ]

  public

  def test_that_a_database_survives_conversion_to_jsonl_and_back
    Dir.mktmpdir('moo-test') do |dir|
      emergency("-T Test.db #{dir}/direct.db")
      emergency("-J Test.db #{dir}/a.jsonl")
      emergency("-T #{dir}/a.jsonl #{dir}/back.db")
      assert FileUtils.compare_file("#{dir}/direct.db", "#{dir}/back.db")
      # in place
      emergency("-J #{dir}/a.jsonl #{dir}/a.jsonl")
      emergency("-T #{dir}/a.jsonl #{dir}/again.db")
      assert FileUtils.compare_file("#{dir}/direct.db", "#{dir}/again.db")
    end
  end

  def test_that_a_dump_named_gz_is_compressed
    Dir.mktmpdir('moo-test') do |dir|
      emergency("-T Test.db #{dir}/direct.db")
      _, log = emergency("-J Test.db #{dir}/a.jsonl.gz")
      omit('built without zlib') if log.any? { |l| l =~ /Built without zlib/ }
      assert_equal "\x1f\x8b".b, File.binread("#{dir}/a.jsonl.gz", 2)
      emergency("-T #{dir}/a.jsonl.gz #{dir}/back.db")
      assert FileUtils.compare_file("#{dir}/direct.db", "#{dir}/back.db")
    end
  end

  def test_that_everything_in_a_world_survives
    Dir.mktmpdir('moo-test') do |dir|
      out, _ = emergency("-T Test.db #{dir}/w.db", RICH_WORLD)
      assert_equal '{#3, #4, #10, #12, #7, #8}', out[3]
      assert_equal '{#3, #4, #8}', out.last
      # (A text dump read back changes the line numbers of queued tasks
      # forked from programs without source, so the comparison is with
      # the database read back as text.)
      emergency("-T #{dir}/w.db #{dir}/direct.db")
      emergency("-J #{dir}/w.db #{dir}/w.jsonl")
      emergency("-T #{dir}/w.jsonl #{dir}/back.db")
      assert FileUtils.compare_file("#{dir}/direct.db", "#{dir}/back.db")

      recs = records("#{dir}/w.jsonl")
      h = recs.first
      assert_equal ['header', 'moo-jsonl', 3, 12], [h['t'], h['format'], h['version'], h['max_object']]
      assert_equal({ 'server' => 'stunt', 'dialect' => 'stunt' }, h['source'].reject { |k, _| k == 'version' })
      assert_equal %w[anon anonymous_flag bytes color float map multiple_inheritance], h['features']
      assert_equal [3, 4, 8], h['players'].map { |p| p['obj'] }
      assert_equal({ 't' => 'end', 'objects' => recs.count { |r| r['t'] == 'object' } }, recs.last)
      by_id = recs.select { |r| r['t'] == 'object' }.map { |r| [r['id'], r] }.to_h
      # recycled objects have no record
      assert_nil by_id[{ 'obj' => 11 }]
      assert_nil by_id[{ 'obj' => 13 }]
      # contents in their own order; children derived (one: no hint)
      assert_equal [3, 4, 10, 12, 7, 8], by_id[{ 'obj' => 2 }]['contents'].map { |o| o['obj'] }
      assert_nil by_id[{ 'obj' => 9 }]['children']
      assert_equal [7, 8], by_id[{ 'obj' => 9 }]['parents'].map { |o| o['obj'] }
      # an override records only what differs from the definer's slot,
      # whose owner a `c' property takes from the object
      assert_equal [{ 'definer' => { 'obj' => 7 }, 'name' => 'pa', 'value' => 42 },
                    { 'definer' => { 'obj' => 8 }, 'name' => 'pb', 'owner' => { 'obj' => 3 }, 'perms' => 'w' }],
                   by_id[{ 'obj' => 10 }]['overrides'].reject { |p| p['name'] == 'pc' }
      # (#9 is owned by #4 too, so its slot's owner is the baseline)
      assert_equal [{ 'definer' => { 'obj' => 7 }, 'name' => 'pa', 'perms' => 'rwc' }],
                   by_id[{ 'obj' => 9 }]['overrides'].select { |p| p['name'] == 'pa' }
      assert_equal [{ 'name' => 'pc', 'owner' => { 'obj' => 3 }, 'perms' => '', 'value' => [] }],
                   by_id[{ 'obj' => 9 }]['properties']
      verbs = by_id[{ 'obj' => 7 }]['verbs']
      assert_equal({ 'names' => %w[foo f*oo bar], 'owner' => { 'obj' => 3 }, 'perms' => 'rwxd',
                     'args' => %w[this any], 'prep' => 'at/to', 'code' => ['return {this, args};'],
                     'code_form' => 'source' }, verbs[0])
      assert_equal [nil, nil], [verbs[1]['code'], verbs[1]['code_form']]
      assert_equal ['  return   1 +  2;', '"comment";'], verbs[2]['code']
      assert_equal 'on top of/on/onto/upon', verbs[2]['prep']
      vals = by_id[{ 'obj' => 0 }]['properties'].find { |p| p['name'] == 'vals' }['value']
      assert_equal [2147483647, { 'obj' => -1 }, { 'float' => 1.5 }, { 'float' => -0.0 }, 'été',
                    { 'bytes' => 'AP8=' }, { 'color' => 'red' }, { 'color' => '00FF7F' }, { 'err' => 'E_PERM' }],
                   vals.values_at(2, 4, 6, 7, 11, 12, 13, 14, 15)
      keep = by_id[{ 'obj' => 0 }]['properties'].find { |p| p['name'] == 'keep' }['value']
      assert_equal [{ 'anon' => 0 }, [{ 'anon' => 0 }], { 'map' => [['k', { 'anon' => 0 }]] }, { 'anon' => 1 }], keep
    end
  end

  def test_that_the_other_backends_convert_to_and_from_jsonl
    Dir.mktmpdir('moo-test') do |dir|
      emergency("-T Test.db #{dir}/w.db", RICH_WORLD)
      emergency("-T #{dir}/w.db #{dir}/direct.db")
      emergency("-J #{dir}/w.db #{dir}/w.jsonl")
      [['-S', 'sqlite'], ['-M', 'mdbx']].each do |flag, ext|
        out, status = Open3.capture2e("#{MOO} -e #{flag} #{dir}/w.jsonl #{dir}/w.#{ext} 0", :stdin_data => "quit\n")
        next if out =~ /built without the #{ext} (database )?backend/
        assert status.success?, out
        emergency("-T #{dir}/w.#{ext} #{dir}/from_#{ext}.db")
        assert FileUtils.compare_file("#{dir}/direct.db", "#{dir}/from_#{ext}.db"), ext
        emergency("-J #{dir}/w.#{ext} #{dir}/from_#{ext}.jsonl")
        emergency("-T #{dir}/from_#{ext}.jsonl #{dir}/back_#{ext}.db")
        assert FileUtils.compare_file("#{dir}/direct.db", "#{dir}/back_#{ext}.db"), ext
      end
    end
  end

  def test_that_suspended_tasks_keep_what_only_they_refer_to
    Dir.mktmpdir('moo-test') do |dir|
      db = "#{dir}/s.db"
      emergency("-T Test.db #{db}", [
        ';add_property(#5, "ap", 0, {#3, "rw"})',
        ';add_property(#0, "phase", 0, {#3, "rw"})'
      ])
      at_start(db, [
        'if (#0.phase == 0)',
        '  #0.phase = 1;',
        '  fork (0)',
        '    a = create(#5, 1); a.ap = {"task-only", 1}; b = create(#5, 1); b.ap = a;',
        '    suspend();',
        '    server_log("RESULT " + toliteral({a.ap, b.ap == a, typeof(a) == ANON, valid(a), valid(b)}));',
        '    shutdown();',
        '  endfork',
        '  fork (0) suspend(1); shutdown(); endfork',
        'else',
        '  for t in (queued_tasks()) resume(t[1]); endfor',
        'endif'
      ])
      run_moo("#{db} #{db}")
      emergency("-T #{db} #{dir}/direct.db")
      emergency("-J #{db} #{dir}/s.jsonl")
      emergency("-T #{dir}/s.jsonl #{dir}/back.db")
      assert FileUtils.compare_file("#{dir}/direct.db", "#{dir}/back.db")

      # The task's anonymous objects follow the runtime record.
      recs = records("#{dir}/s.jsonl")
      rt = recs.index { |r| r['t'] == 'runtime' }
      assert_equal 'stunt', recs[rt]['server']
      assert_equal [{ 'anon' => 0 }, { 'anon' => 1 }], recs[rt + 1..-2].map { |r| r['id'] }
      assert_equal 'end', recs.last['t']

      log = run_moo("#{dir}/s.jsonl #{dir}/out.db")
      assert_equal ['{{"task-only", 1}, 1, 1, 1, 1}'], results(log)
    end
  end

  def test_that_moor_fixtures_load
    Dir.mktmpdir('moo-test') do |dir|
      out, log = emergency("test/jsonl/minimal.jsonl #{dir}/m.db", [
        ';toliteral({#0.root, #2.description, #1.description, property_info(#2, "description"), verb_info(#0, "do_login_command"), verb_args(#0, 1), verb_code(#0, 1), players(), children(#1), max_object()})'
      ])
      assert log.any? { |l| l =~ /written by moor 1.0.0, dialect moor/ }
      assert_equal '"{#1, \"A wizard.\", \"You see nothing special.\", {#2, \"rc\"}, {#2, \"rxd\", \"do_login_command\"}, {\"this\", \"none\", \"this\"}, {\"return #2;\"}, {#2}, {#0, #2}, #2}"', out[0]

      out, _ = emergency("test/jsonl/anonymous_objects.jsonl #{dir}/a.db", [
        ';toliteral({#1.ref_a.tag, #1.ref_a == #1.ref_b[1], typeof(#1.ref_a) == ANON, valid(#1.ref_a), parents(#1.ref_a)})'
      ])
      assert_equal '"{\"shared\", 1, 1, 1, {#1}}"', out[0]
    end
  end

  def test_that_what_this_server_lacks_fails_the_load_or_is_replaced
    Dir.mktmpdir('moo-test') do |dir|
      # mooR's every-value fixture has UUID objects, lambdas and more
      _, log = emergency("test/jsonl/all_values.jsonl #{dir}/v.db", [], {}, false)
      assert log.any? { |l| l =~ /READ_JSONL_FILE: line 1: the dump uses bool, which Stunt does not have/ }
      _, log = emergency("test/jsonl/all_values.jsonl #{dir}/v.db", [], { 'MOO_JSONL_POLICY' => 'substitute' }, false)
      assert log.any? { |l| l =~ /the dump uses flyweight, which Stunt does not have/ }

      waif = { 'waif' => { 'id' => 0, 'class' => { 'obj' => 1 }, 'owner' => { 'obj' => 2 }, 'props' => { 'wp' => 'x' } } }
      props = [
        { 'name' => 's', 'owner' => { 'obj' => 2 }, 'perms' => 'rwo', 'value' => { 'sym' => 'MixedCase' } },
        { 'name' => 'e', 'owner' => { 'obj' => 2 }, 'perms' => 'r',
          'value' => [{ 'err' => 'E_Custom' }, { 'err' => { 'name' => 'E_PERM', 'msg' => 'no', 'value' => 1 } }, { 'err' => { 'name' => 'e_args' } }] },
        { 'name' => 'm', 'owner' => { 'obj' => 2 }, 'perms' => 'r', 'value' => { 'map' => [['A', 1], ['a', 2], ['b', 3], [{ 'anon' => 0 }, 4]] } },
        { 'name' => 'c', 'owner' => { 'obj' => 2 }, 'perms' => 'r', 'value' => { 'color' => '#ff00aa' } },
        { 'name' => 'b', 'owner' => { 'obj' => 2 }, 'perms' => 'r', 'value' => [true, false] },
        { 'name' => 'wv', 'owner' => { 'obj' => 2 }, 'perms' => 'r', 'value' => [waif, { 'waif' => { 'ref' => 0 } }] }
      ]
      verbs = [{ 'names' => ['n'], 'owner' => { 'obj' => 2 }, 'perms' => 'rx', 'args' => %w[this none], 'prep' => 'none',
                 'code' => nil, 'code_form' => nil, 'native' => { 'library' => 'x', 'function' => 'y' } },
               { 'names' => ['bad'], 'owner' => { 'obj' => 2 }, 'perms' => 'rx', 'args' => %w[this none], 'prep' => 'none',
                 'code' => ['let x = {y} => y;'], 'code_form' => 'source' }]
      anon = { 't' => 'object', 'id' => { 'anon' => 0 }, 'name' => '', 'flags' => [], 'owner' => { 'obj' => 2 },
               'location' => { 'obj' => -1 }, 'parents' => [{ 'obj' => 1 }], 'verbs' => [], 'properties' => [], 'overrides' => [] }
      objects = [object(0, 'properties' => props, 'verbs' => verbs), object(1, 'flags' => %w[read fertile]),
                 object(2, 'flags' => %w[player programmer wizard])]
      text = world([anon], %w[anon bool clobber custom_errors error_payloads map native_verbs symbol waif], 2, [{ 'obj' => 2 }], objects)
      _, log = load_jsonl(dir, text, [], {}, false)
      assert log.any? { |l| l =~ /the dump uses bool, which Stunt does not have \(with MOO_JSONL_POLICY=substitute/ }

      out, log = load_jsonl(dir, text, [
        'toliteral({#0.s, property_info(#0, "s"), #0.e, #0.m, #0.c, #0.b, #0.wv, verb_code(#0, "n"), verb_code(#0, "bad")})'
      ], { 'MOO_JSONL_POLICY' => 'substitute' })
      assert_equal '"{\"MixedCase\", {#2, \"rw\"}, {E_NONE, E_PERM, E_ARGS}, [\"a\" -> 2, \"b\" -> 3], $#FF00AA, {1, 0}, {#-1, #-1}, {}, {}}"', out[0]
      summary = log.find { |l| l =~ /Substituted what Stunt cannot represent/ }
      assert_match(/bool 2, clobber 1, custom_errors 1, error_payloads 1, map_key_anonymous 1, map_key_collision 1, native_verbs 1, symbol 1, unparsable_verbs 1, waif 2/, summary)

      # numbers this server has no room for
      text = world([], [], 2, [{ 'obj' => 2 }],
                   [object(0, 'properties' => [{ 'name' => 'n', 'owner' => { 'obj' => 2 }, 'perms' => 'r', 'value' => 2147483648 }]),
                    object(1), object(2, 'flags' => ['player'])])
      _, log = load_jsonl(dir, text, [], {}, false)
      assert log.any? { |l| l =~ /the integer 2147483648 does not fit in 32 bits/ }
      # (ToastStunt sets #0.maxint to its own maximum)
      out, log = load_jsonl(dir, text, ['#0.n'], { 'MOO_JSONL_POLICY' => 'substitute' })
      assert_equal '2147483647', out[0]
      assert log.any? { |l| l =~ /Substituted what Stunt cannot represent: integer_out_of_range 1/ }
    end
  end

  def test_that_damaged_dumps_are_refused
    Dir.mktmpdir('moo-test') do |dir|
      _, log = emergency("test/jsonl/truncated.jsonl #{dir}/t.db", [], {}, false)
      assert log.any? { |l| l =~ /truncated file \(no end record\)/ }

      good = world
      lines = good.lines
      {
        lines[0..-2].join + %Q|{"t":"end","objects":4}\n| => /the end record counts 4 objects, but there are 3/,
        good + %Q|{"t":"object"}\n| => /a record after the end record/,
        lines[0] + lines[1] + lines[1] + lines[2..-1].join => /two records for #0/,
        good.sub('"version":3', '"version":2') => /unsupported moo-jsonl version 2/,
        good.sub('"format":"moo-jsonl"', '"format":"stunt-jsonl"') => /not a moo-jsonl file/,
        good.sub('"parents":[{"obj":1}]', '"parents":[{"anon":0}]') => /a parent is not \{"obj":N\}/,
        good.sub('"name":"Object 0","flags":["read"]', '"name":"Object 0","flags":["read","sticky"]') => /the object flag "sticky" is not one Stunt has/,
        good.sub('"properties":[]', '"properties":[{"name":"p","owner":{"obj":2},"perms":"r","value":{"none":true}}]') => /a clear property has no "value"/,
        good.sub('"max_object":2', '"max_object":1') => /#2 is not between #0 and max_object/
      }.each do |text, message|
        _, log = load_jsonl(dir, text, [], {}, false)
        assert log.any? { |l| l =~ message }, "#{message.inspect} in:\n#{log.join("\n")}"
      end
    end
  end

  def test_that_players_must_match_the_player_flag
    Dir.mktmpdir('moo-test') do |dir|
      text = world([], [], 2, [{ 'obj' => 0 }, { 'obj' => 2 }, { 'obj' => 2 }])
      _, log = load_jsonl(dir, text, [], {}, false)
      assert log.any? { |l| l =~ /the header's players are not the objects with the player flag/ }
      out, _ = load_jsonl(dir, text, ['toliteral({players(), is_player(#0)})'], { 'MOO_JSONL_POLICY' => 'substitute' })
      assert_equal '"{{#0, #2}, 1}"', out[0]
    end
  end

  def test_that_order_hints_order_what_locations_and_parents_give
    Dir.mktmpdir('moo-test') do |dir|
      objects = [object(0, 'location' => { 'obj' => 1 }),
                 object(1, 'flags' => %w[read fertile], 'contents' => [{ 'obj' => 3 }, { 'obj' => 99 }, { 'obj' => 0 }],
                        'children' => [{ 'obj' => 3 }, { 'obj' => 2 }, { 'obj' => 3 }]),
                 object(2, 'flags' => %w[player programmer wizard], 'location' => { 'obj' => 1 }),
                 object(3, 'location' => { 'obj' => 1 }),
                 object(4, 'parents' => [{ 'obj' => 1 }, { 'obj' => 3 }])]
      out, log = load_jsonl(dir, world([], ['multiple_inheritance'], 4, [{ 'obj' => 2 }], objects),
                            ['toliteral({#1.contents, children(#1), children(#3), parents(#4)})'])
      assert_equal '"{{#3, #0, #2}, {#3, #2, #0, #4}, {#4}, {#1, #3}}"', out[0]
      assert log.any? { |l| l =~ /Ignored 1 entry of #1.contents/ }
      assert log.any? { |l| l =~ /Ignored 1 entry of #1.children/ }
    end
  end

  def test_that_toaststunt_s_last_move_is_ignored
    Dir.mktmpdir('moo-test') do |dir|
      objects = [object(0, 'last_move' => { 'source' => { 'obj' => 1 }, 'time' => 1700000000 }),
                 object(1, 'flags' => %w[read fertile]), object(2, 'flags' => %w[player programmer wizard])]
      out, _ = load_jsonl(dir, world([], [], 2, [{ 'obj' => 2 }], objects), ['#0.name'])
      assert_equal '"Object 0"', out[0]
    end
  end
end
