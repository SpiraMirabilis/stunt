require 'open3'
require 'tmpdir'

require 'test_helper'

# An SQLite database loads a verb's code when the verb is first used.
# If the stored code does not parse, the verb must raise E_VERBNF when
# called, instead of running as an empty verb, and the server must keep
# running.  The tests build an SQLite copy of Test.db, damage one verb's
# code with the sqlite3 command-line tool, and talk to the server in
# emergency mode, so they need no network port.

class TestUnloadableVerbs < Test::Unit::TestCase

  private

  # Runs the server in emergency mode on the given databases, feeding it
  # the given commands.  Returns the evaluation results and the log lines.
  def emergency(args, commands)
    out, status = Open3.capture2e("#{ENV["MOO"] || "build/moo"} -e #{args} 0", :stdin_data => (commands + ['quit']).join("\n") + "\n")
    assert status.success?
    lines = out.lines.map(&:chomp)
    [lines.select { |l| l.start_with?('=> ') }.map { |l| l[3..-1] }, lines]
  end

  def sqlite(db, sql)
    out, status = Open3.capture2e('sqlite3', db, sql)
    assert status.success?, out
    out.chomp
  end

  # Yields the path of a database in which #0:broken has code that does
  # not parse.  FLAGS are the verb's permission flags.
  def with_broken_verb(flags)
    omit('the sqlite3 command-line tool is not installed') unless system('which sqlite3 > /dev/null 2>&1')
    Dir.mktmpdir('moo-test') do |dir|
      db = File.join(dir, 'broken.sqlite')
      results, _ = emergency("-S Test.db #{db}", [
        %Q|;add_verb(#0, {#2, "#{flags}", "broken"}, {"this", "none", "this"})|,
        %q|;set_verb_code(#0, "broken", {"return 17;"})|,
        %q|;#0:broken()|,
        %q|;length(verbs(#0))|
      ])
      assert_equal '17', results[2]
      index = results[3].to_i - 1
      assert_equal "return 17;\n", sqlite(db, "SELECT CAST(code AS TEXT) FROM verbs WHERE object = 0 AND idx = #{index}")
      sqlite(db, "UPDATE verbs SET code = CAST('this is ( not code' AS BLOB) WHERE object = 0 AND idx = #{index}")
      yield db, index
    end
  end

  public

  def test_that_calling_a_verb_whose_code_does_not_parse_raises_E_VERBNF
    with_broken_verb('xd') do |db, _|
      results, log = emergency("#{db} #{db}", [
        %q|;;try return #0:broken(); except e (ANY) return e[1..3]; endtry|,
        %q|;1 + 1|
      ])
      assert_equal '{E_VERBNF, "Verb code could not be loaded", {#0, "broken"}}', results[0]
      # the server went on to the next command
      assert_equal '2', results[1]
      assert log.any? { |l| l =~ /SQLITE: Unparsable program for verb \d+ of object 0/ }
    end
  end

  def test_that_the_error_is_raised_even_without_the_debug_flag
    with_broken_verb('x') do |db, _|
      results, _ = emergency("#{db} #{db}", [
        %q|;;try return #0:broken(); except e (ANY) return e[1..3]; endtry|
      ])
      assert_equal '{E_VERBNF, "Verb code could not be loaded", {#0, "broken"}}', results[0]
    end
  end

  def test_that_an_uncaught_error_aborts_only_the_task
    with_broken_verb('xd') do |db, _|
      results, log = emergency("#{db} #{db}", [
        %q|;#0:broken()|,
        %q|;1 + 1|
      ])
      assert_equal ['*Aborted*', '2'], results
      assert log.any? { |l| l =~ /#0:broken \(this == #0\), line 1:  Verb code could not be loaded/ }
    end
  end

  def test_that_the_stored_code_is_left_alone
    with_broken_verb('xd') do |db, index|
      emergency("#{db} #{db}", [%q|;;try #0:broken(); except (ANY) endtry|])
      assert_equal 'this is ( not code', sqlite(db, "SELECT CAST(code AS TEXT) FROM verbs WHERE object = 0 AND idx = #{index}")
      # and the error is still there after a restart
      results, _ = emergency("#{db} #{db}", [%q|;;try return #0:broken(); except e (ANY) return e[1]; endtry|])
      assert_equal 'E_VERBNF', results[0]
    end
  end

  def test_that_the_verb_works_again_after_it_is_reprogrammed
    with_broken_verb('xd') do |db, _|
      results, _ = emergency("#{db} #{db}", [
        %q|;set_verb_code(#0, "broken", {"return 23;"})|,
        %q|;#0:broken()|
      ])
      assert_equal ['{}', '23'], results
      results, _ = emergency("#{db} #{db}", [%q|;#0:broken()|])
      assert_equal ['23'], results
    end
  end

  def test_that_other_verbs_on_the_object_still_work
    with_broken_verb('xd') do |db, _|
      results, _ = emergency("#{db} #{db}", [
        %q|;;try #0:broken(); except (ANY) endtry return verb_code(#0, "handle_uncaught_error") != {};|
      ])
      assert_equal ['1'], results
    end
  end

end
