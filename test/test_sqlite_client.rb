require 'test_helper'

# The SQLite client built-ins: sqlite_open() and friends.  Databases live
# in the fileio directory, `files/'.

class TestSqliteClient < Test::Unit::TestCase

  DB = 'test_sqlite_client.tmp'

  def setup
    cleanup
  end

  def teardown
    cleanup
  end

  def cleanup
    Dir.glob("files/test_sqlite_client*").each { |f| File.delete(f) }
  end

  def test_that_the_functions_fail_for_non_wizards
    run_test_as('programmer') do
      assert_equal E_PERM, eval(%q|return sqlite_open("x");|)
      assert_equal E_PERM, eval(%q|return sqlite_open("x", "rwc");|)
      assert_equal E_PERM, eval(%q|return sqlite_close(1);|)
      assert_equal E_PERM, eval(%q|return sqlite_query(1, "select 1");|)
      assert_equal E_PERM, eval(%q|return sqlite_prepare(1, "select 1");|)
      assert_equal E_PERM, eval(%q|return sqlite_next_row(1);|)
      assert_equal E_PERM, eval(%q|return sqlite_column_names(1);|)
      assert_equal E_PERM, eval(%q|return sqlite_finalize(1);|)
      assert_equal E_PERM, eval(%q|return sqlite_status(1);|)
      assert_equal E_PERM, eval(%q|return sqlite_handles();|)
      assert_equal E_PERM, eval(%q|return sqlite_delete("x");|)
    end
    assert !File.exist?('files/x')
  end

  def test_that_a_database_can_be_created_opened_and_deleted
    run_test_as('wizard') do
      # "rw" is the default and does not create
      assert_equal E_FILE, eval(%Q|return sqlite_open("#{DB}");|)
      assert_equal E_FILE, eval(%Q|return sqlite_open("#{DB}", "rw");|)
      assert !File.exist?("files/#{DB}")
      assert_equal E_INVARG, eval(%Q|return sqlite_open("#{DB}", "w");|)

      assert_equal 1, eval(%Q|h = sqlite_open("#{DB}", "rwc"); r = typeof(h) == INT && h in sqlite_handles(); sqlite_query(h, "create table t (a, b)"); sqlite_close(h); return r && !(h in sqlite_handles());|)
      assert File.exist?("files/#{DB}")

      assert_equal '{{1, "one"}}', eval(%Q|h = sqlite_open("#{DB}"); sqlite_query(h, "insert into t values (1, 'one')"); r = sqlite_query(h, "select * from t"); sqlite_close(h); return toliteral(r);|)

      assert_equal 0, eval(%Q|sqlite_delete("#{DB}"); return 0;|)
      assert !File.exist?("files/#{DB}")
      assert_equal E_FILE, eval(%Q|return sqlite_delete("#{DB}");|)
    end
  end

  def test_that_a_closed_handle_is_invalid
    run_test_as('wizard') do
      assert_equal E_INVARG, eval(%q|return sqlite_close(987654);|)
      assert_equal E_INVARG, eval(%q|return sqlite_query(987654, "select 1");|)
      assert_equal E_INVARG, eval(%q|return sqlite_prepare(987654, "select 1");|)
      assert_equal E_INVARG, eval(%q|return sqlite_status(987654);|)
      assert_equal E_INVARG, eval(%Q|h = sqlite_open("#{DB}", "rwc"); sqlite_close(h); return sqlite_query(h, "select 1");|)
    end
  end

  def test_that_values_of_every_type_go_in_and_come_out
    run_test_as('wizard') do
      assert_equal 1, eval(%Q|h = sqlite_open("#{DB}", "rwc"); sqlite_query(h, "create table t (a, b, c, d, e, f)"); s = "h" + chr(233) + "llo" + chr(0) + "x" + chr(128512); row = {-7, 2.5, s, b"\\x00\\xffz", E_NONE, ""}; sqlite_query(h, "insert into t values (?, ?, ?, ?, ?, ?)", row); r = sqlite_query(h, "select * from t"); sqlite_close(h); return r == {row};|)
      # the types as SQLite sees them
      assert_equal '{{"integer", "real", "text", "blob", "null", "text"}}', eval(%Q|h = sqlite_open("#{DB}"); r = sqlite_query(h, "select typeof(a), typeof(b), typeof(c), typeof(d), typeof(e), typeof(f) from t"); sqlite_close(h); return toliteral(r);|)
      # the text is stored as UTF-8, NUL included
      assert_equal '{{12, 3}}', eval(%Q|h = sqlite_open("#{DB}"); r = sqlite_query(h, "select length(cast(c as blob)), length(d) from t"); sqlite_close(h); return toliteral(r);|)
    end
  end

  def test_that_objects_integers_and_empty_values_convert
    run_test_as('wizard') do
      assert_equal '{{5, -1}}', eval(%Q|h = sqlite_open("#{DB}", "rwc"); r = sqlite_query(h, "select ?, ?", {#5, #-1}); sqlite_close(h); return toliteral(r);|)
      # an integer that does not fit becomes a float
      assert_equal '{{2147483647, -2147483648, 5000000000.0}}', eval(%Q|h = sqlite_open("#{DB}"); r = sqlite_query(h, "select 2147483647, -2147483648, 5000000000"); sqlite_close(h); return toliteral(r);|)
      assert_equal '{{"", b"", E_NONE}}', eval(%Q|h = sqlite_open("#{DB}"); r = sqlite_query(h, "select ?, ?, ?", {"", b"", E_NONE}); sqlite_close(h); return toliteral(r);|)
      # text that is not UTF-8 comes back as bytes
      assert_equal 'b"\\xFFA"', eval(%Q|h = sqlite_open("#{DB}"); r = sqlite_query(h, "select cast(x'ff41' as text)"); sqlite_close(h); return toliteral(r[1][1]);|)
      # no rows
      assert_equal '{}', eval(%Q|h = sqlite_open("#{DB}"); r = sqlite_query(h, "select 1 where 0"); sqlite_close(h); return toliteral(r);|)
    end
  end

  def test_that_parameters_are_checked
    run_test_as('wizard') do
      pre = %Q|h = sqlite_open("#{DB}", "rwc"); try |
      post = %Q| except e (ANY) sqlite_close(h); return {e[1], e[2]}; endtry sqlite_close(h); return r;|
      assert_equal [E_INVARG, 'Wrong number of parameters'], eval(pre + %q|r = sqlite_query(h, "select ?");| + post)
      assert_equal [E_INVARG, 'Wrong number of parameters'], eval(pre + %q|r = sqlite_query(h, "select ?", {});| + post)
      assert_equal [E_INVARG, 'Wrong number of parameters'], eval(pre + %q|r = sqlite_query(h, "select ?", {1, 2});| + post)
      assert_equal [E_INVARG, 'Wrong number of parameters'], eval(pre + %q|r = sqlite_query(h, "select 1", {1});| + post)
      assert_equal [E_TYPE, 'Unsupported parameter type'], eval(pre + %q|r = sqlite_query(h, "select ?", {{}});| + post)
      assert_equal [E_TYPE, 'Unsupported parameter type'], eval(pre + %q|r = sqlite_query(h, "select ?", {E_PERM});| + post)
      assert_equal [E_TYPE, 'Parameters must be a list or a map'], eval(pre + %q|r = sqlite_query(h, "select ?", 1);| + post)
      assert_equal [E_INVARG, 'No such parameter'], eval(pre + %q|r = sqlite_query(h, "select :a", ["b" -> 1]);| + post)
      assert_equal [E_INVARG, 'Wrong number of parameters'], eval(pre + %q|r = sqlite_query(h, "select :a, :b", ["a" -> 1]);| + post)
      assert_equal [E_INVARG, 'Parameter names must be strings'], eval(pre + %q|r = sqlite_query(h, "select :a", [1 -> 1]);| + post)
    end
  end

  def test_that_parameters_can_be_named
    run_test_as('wizard') do
      assert_equal '{{1, "two", 3, 1}}', eval(%Q|h = sqlite_open("#{DB}", "rwc"); r = sqlite_query(h, "select :a, @b, $c, :a", ["a" -> 1, "@b" -> "two", "c" -> 3]); sqlite_close(h); return toliteral(r);|)
    end
  end

  def test_that_a_parameter_is_never_read_as_sql
    run_test_as('wizard') do
      assert_equal %q|{{"x'); drop table t; --"}}|, eval(%Q|h = sqlite_open("#{DB}", "rwc"); sqlite_query(h, "create table t (a)"); sqlite_query(h, "insert into t values (?)", {"x'); drop table t; --"}); r = sqlite_query(h, "select a from t"); sqlite_close(h); return toliteral(r);|)
    end
  end

  def test_that_rows_can_be_maps
    run_test_as('wizard') do
      assert_equal '{["x" -> 1, "y" -> "a"], ["x" -> 2, "y" -> "b"]}', eval(%Q|h = sqlite_open("#{DB}", "rwc"); r = sqlite_query(h, "select 1 as x, 'a' as y union all select 2, 'b'", {}, 1); sqlite_close(h); return toliteral(r);|)
    end
  end

  def test_that_a_cursor_gives_one_row_at_a_time
    run_test_as('wizard') do
      assert_equal '{{"n", "s"}, {1, "a"}, {2, "b"}, 0, E_INVARG, E_INVARG}', eval(%Q|h = sqlite_open("#{DB}", "rwc"); c = sqlite_prepare(h, "select 1 as n, 'a' as s union all select ?, ?", {2, "b"}); r = {sqlite_column_names(c), sqlite_next_row(c), sqlite_next_row(c), sqlite_next_row(c)}; r = {@r, `sqlite_next_row(c) ! E_INVARG', `sqlite_column_names(c) ! E_INVARG'}; sqlite_close(h); return toliteral(r);|)
    end
  end

  def test_that_a_cursor_can_be_finalized_early
    run_test_as('wizard') do
      assert_equal '{1, 0, E_INVARG, E_INVARG}', eval(%Q|h = sqlite_open("#{DB}", "rwc"); c = sqlite_prepare(h, "select 1 union all select 2"); sqlite_next_row(c); n1 = sqlite_status(h)["cursors"]; sqlite_finalize(c); r = {n1, sqlite_status(h)["cursors"], `sqlite_next_row(c) ! E_INVARG', `sqlite_finalize(c) ! E_INVARG'}; sqlite_close(h); return toliteral(r);|)
    end
  end

  def test_that_closing_a_database_finalizes_its_cursors
    run_test_as('wizard') do
      assert_equal E_INVARG, eval(%Q|h = sqlite_open("#{DB}", "rwc"); c = sqlite_prepare(h, "select 1"); sqlite_close(h); return sqlite_next_row(c);|)
      # and the file is no longer in use
      assert_equal 0, eval(%Q|sqlite_delete("#{DB}"); return 0;|)
    end
  end

  def test_that_status_reports_changes
    run_test_as('wizard') do
      assert_equal %Q|{"#{DB}", "rw", 2, 7, 0}|, eval(%Q|h = sqlite_open("#{DB}", "rwc"); sqlite_query(h, "create table t (a integer primary key, b)"); sqlite_query(h, "insert into t values (6, 'x')"); sqlite_query(h, "insert into t (b) values ('y'), ('z')"); s = sqlite_status(h); sqlite_close(h); return toliteral({s["path"], s["mode"], s["changes"], s["last_insert_rowid"] - 1, s["cursors"]});|)
      assert_equal '"ro"', eval(%Q|h = sqlite_open("#{DB}", "ro"); s = sqlite_status(h); sqlite_close(h); return toliteral(s["mode"]);|)
    end
  end

  def test_that_sql_errors_are_raised
    run_test_as('wizard') do
      pre = %Q|h = sqlite_open("#{DB}", "rwc"); sqlite_query(h, "create table if not exists t (a integer primary key)"); try |
      post = %Q| except e (ANY) sqlite_close(h); return {e[1], typeof(e[2]) == STR && e[2] == e[3][2], e[3][1]}; endtry sqlite_close(h); return r;|
      # SQLITE_ERROR
      assert_equal [E_INVARG, 1, 1], eval(pre + %q|r = sqlite_query(h, "selec 1");| + post)
      assert_equal [E_INVARG, 1, 1], eval(pre + %q|r = sqlite_prepare(h, "select * from nowhere");| + post)
      # SQLITE_CONSTRAINT_PRIMARYKEY, from the one-call form and from a cursor
      assert_equal [E_INVARG, 1, 1555], eval(pre + %q|sqlite_query(h, "insert into t values (1)"); r = sqlite_query(h, "insert into t values (1)");| + post)
      assert_equal [E_INVARG, 1, 1555], eval(pre + %q|c = sqlite_prepare(h, "insert into t values (1)"); r = sqlite_next_row(c);| + post)
      # the message alone
      assert_equal 'near "selec": syntax error', eval(%Q|h = sqlite_open("#{DB}"); try sqlite_query(h, "selec 1"); except e (ANY) sqlite_close(h); return e[2]; endtry|)
    end
  end

  def test_that_only_one_statement_is_run
    run_test_as('wizard') do
      assert_equal [E_INVARG, 'Only one SQL statement per call'], eval(%Q|h = sqlite_open("#{DB}", "rwc"); try sqlite_query(h, "select 1; select 2"); except e (ANY) sqlite_close(h); return {e[1], e[2]}; endtry|)
      assert_equal [E_INVARG, 'No SQL statement'], eval(%Q|h = sqlite_open("#{DB}"); try sqlite_query(h, "  "); except e (ANY) sqlite_close(h); return {e[1], e[2]}; endtry|)
      assert_equal '{{1}}', eval(%Q|h = sqlite_open("#{DB}"); r = sqlite_query(h, "select 1;  "); sqlite_close(h); return toliteral(r);|)
      assert_equal E_INVARG, eval(%Q|h = sqlite_open("#{DB}"); r = `sqlite_query(h, "select 1" + chr(0) + "2") ! E_INVARG'; sqlite_close(h); return r;|)
    end
  end

  def test_that_a_read_only_database_cannot_be_changed
    run_test_as('wizard') do
      eval(%Q|h = sqlite_open("#{DB}", "rwc"); sqlite_query(h, "create table t (a)"); sqlite_close(h);|)
      assert_equal [E_INVARG, 8], eval(%Q|h = sqlite_open("#{DB}", "ro"); try sqlite_query(h, "insert into t values (1)"); except e (ANY) sqlite_close(h); return {e[1], e[3][1]}; endtry|)
      # "ro" does not create either
      assert_equal E_FILE, eval(%q|return sqlite_open("test_sqlite_client_none.tmp", "ro");|)
      assert !File.exist?('files/test_sqlite_client_none.tmp')
    end
  end

  def test_that_pathnames_are_checked
    run_test_as('wizard') do
      ['', '..', '../Test.db', 'a/../b', 'a/./b', 'x/.hidden'].each do |path|
        assert_equal [E_INVARG, 'Invalid pathname', path], eval(%Q|try sqlite_open("#{path}", "rwc"); except e (ANY) return e[1..3]; endtry|)
        assert_equal [E_INVARG, 'Invalid pathname', path], eval(%Q|try sqlite_delete("#{path}"); except e (ANY) return e[1..3]; endtry|)
      end
      assert_equal E_INVARG, eval(%q|return sqlite_open("a" + chr(0) + "b", "rwc");|)
      assert_equal E_INVARG, eval(%q|return sqlite_delete("a" + chr(0) + "b");|)
      # a leading slash still means the fileio directory
      assert_equal 1, eval(%Q|h = sqlite_open("/#{DB}", "rwc"); sqlite_close(h); return 1;|)
      assert File.exist?("files/#{DB}")
    end
  end

  def test_that_something_else_than_a_database_is_refused
    run_test_as('wizard') do
      File.write('files/test_sqlite_client_text.tmp', "this is not a database\n" * 100)
      assert_equal [E_FILE, 'file is not a database', 'test_sqlite_client_text.tmp'], eval(%q|try sqlite_open("test_sqlite_client_text.tmp"); except e (ANY) return e[1..3]; endtry|)
      assert_equal '{}', eval(%q|return toliteral(sqlite_handles());|)
      Dir.mkdir('files/test_sqlite_client_dir.tmp')
      begin
        assert_equal E_FILE, eval(%q|return sqlite_open("test_sqlite_client_dir.tmp", "rwc");|)
        assert_equal [E_INVARG, 'Not a file'], eval(%q|try sqlite_delete("test_sqlite_client_dir.tmp"); except e (ANY) return e[1..2]; endtry|)
        assert File.directory?('files/test_sqlite_client_dir.tmp')
      ensure
        Dir.rmdir('files/test_sqlite_client_dir.tmp')
      end
    end
  end

  def test_that_an_open_database_cannot_be_deleted
    run_test_as('wizard') do
      assert_equal [E_INVARG, 'That database is open'], eval(%Q|h = sqlite_open("#{DB}", "rwc"); try sqlite_delete("#{DB}"); except e (ANY) sqlite_close(h); return e[1..2]; endtry|)
      assert File.exist?("files/#{DB}")
    end
  end

  def test_that_deleting_removes_the_files_next_to_the_database
    run_test_as('wizard') do
      eval(%Q|h = sqlite_open("#{DB}", "rwc"); sqlite_query(h, "create table t (a)"); sqlite_close(h);|)
      File.write("files/#{DB}-wal", '')
      File.write("files/#{DB}-shm", '')
      File.write("files/#{DB}-journal", '')
      eval(%Q|sqlite_delete("#{DB}");|)
      assert_equal [], Dir.glob("files/#{DB}*")
    end
  end

  def test_that_the_number_of_open_databases_is_limited
    run_test_as('wizard') do
      assert_equal [16, E_QUOTA, 'Too many SQLite databases open'], eval(%Q|hs = {}; r = 0; try while (1) hs = {@hs, sqlite_open("#{DB}", "rwc")}; endwhile except e (ANY) r = {length(hs), e[1], e[2]}; endtry for h in (hs) sqlite_close(h); endfor return r;|)
      assert_equal '{}', eval(%q|return toliteral(sqlite_handles());|)
    end
  end

  def test_that_the_number_of_cursors_is_limited
    run_test_as('wizard') do
      assert_equal [64, E_QUOTA, 'Too many SQLite cursors open'], eval(%Q|h = sqlite_open("#{DB}", "rwc"); n = 0; r = 0; try while (1) sqlite_prepare(h, "select 1"); n = n + 1; endwhile except e (ANY) r = {n, e[1], e[2]}; endtry sqlite_close(h); return r;|)
      # closing the database freed them all
      assert_equal 1, eval(%Q|h = sqlite_open("#{DB}"); c = sqlite_prepare(h, "select 1"); sqlite_close(h); return 1;|)
    end
  end

  def test_that_sql_cannot_reach_other_files
    outside = File.expand_path('test_sqlite_client_outside.tmp')
    File.delete(outside) if File.exist?(outside)
    run_test_as('wizard') do
      pre = %Q|h = sqlite_open("#{DB}", "rwc"); sqlite_query(h, "create table if not exists t (a)"); try |
      post = %Q| except e (ANY) sqlite_close(h); return e[1]; endtry sqlite_close(h); return r;|
      assert_equal E_INVARG, eval(pre + %Q|r = sqlite_query(h, "attach database '#{outside}' as o");| + post)
      assert_equal E_INVARG, eval(pre + %Q|r = sqlite_query(h, "attach database ? as o", {"#{outside}"});| + post)
      assert_equal E_INVARG, eval(pre + %Q|r = sqlite_query(h, "attach database 'files/test_sqlite_client_two.tmp' as o");| + post)
      assert_equal E_INVARG, eval(pre + %Q|r = sqlite_query(h, "attach database ':memory:' as o");| + post)
      assert_equal E_INVARG, eval(pre + %Q|r = sqlite_query(h, "vacuum into '#{outside}'");| + post)
      assert_equal E_INVARG, eval(pre + %Q|r = sqlite_query(h, "detach database main");| + post)
      assert_equal E_INVARG, eval(pre + %Q|r = sqlite_query(h, "select load_extension('#{outside}')");| + post)
      # an ordinary VACUUM works
      assert_equal '{}', eval(pre + %q|r = toliteral(sqlite_query(h, "vacuum"));| + post)
    end
    assert !File.exist?(outside)
    assert !File.exist?('files/test_sqlite_client_two.tmp')
  ensure
    File.delete(outside) if File.exist?(outside)
  end

  def test_that_the_servers_own_database_is_refused
    # The server runs in the directory of the tests, with its database
    # outside the fileio directory: reach it through symbolic links.
    live = File.expand_path(ENV['TEST_DB'] || 'Test.db')
    links = {
      'test_sqlite_client_live.tmp' => live,
      'test_sqlite_client_wal.tmp' => live + '-wal',
      'test_sqlite_client_lck.tmp' => live + '-lck',
      'test_sqlite_client_panic.tmp' => live + '.PANIC',
    }
    links.each { |name, target| File.symlink(target, "files/#{name}") }
    # (an SQLite or MDBX database changes while its server runs)
    hdr = File.binread(live, 28)
    live_mutates = hdr && (hdr.start_with?('SQLite format 3') ||
      (hdr.bytesize >= 28 && (hdr.getbyte(10) & 0x08) != 0 &&
       (hdr.byteslice(20, 8).unpack1('Q<') >> 8) == 0x59659DBDEF4C11))
    before = File.binread(live) unless live_mutates
    run_test_as('wizard') do
      links.each_key do |name|
        ['rw', 'rwc', 'ro'].each do |mode|
          assert_equal [E_PERM, "That is the server's own database", name], eval(%Q|try sqlite_open("#{name}", "#{mode}"); except e (ANY) return e[1..3]; endtry|)
        end
        assert_equal [E_PERM, "That is the server's own database", name], eval(%Q|try sqlite_delete("#{name}"); except e (ANY) return e[1..3]; endtry|)
      end
      assert_equal '{}', eval(%q|return toliteral(sqlite_handles());|)
    end
    assert File.exist?(live)
    assert_equal before, File.binread(live) if before
    assert !File.exist?(live + '.PANIC')
  end

  def test_that_a_large_result_is_refused
    run_test_as('wizard') do
      evaluate('add_property($server_options, "max_concat_catchable", 1, {player, "r"})')
      evaluate('add_property($server_options, "max_list_value_bytes", 100000, {player, "r"})')
      evaluate('add_property($server_options, "max_string_concat", 2000, {player, "r"})')
      evaluate('load_server_options()')
      begin
        many = 'with recursive c(x) as (select 1 union all select x + 1 from c where x < 100000) select x from c'
        assert_equal E_QUOTA, eval(%Q|h = sqlite_open("#{DB}", "rwc"); r = `sqlite_query(h, "#{many}") ! E_QUOTA'; sqlite_close(h); return r;|)
        assert_equal 100, eval(%Q|h = sqlite_open("#{DB}"); r = length(sqlite_query(h, "#{many} limit 100")); sqlite_close(h); return r;|)
        # one value that is too long, as text and as a blob
        assert_equal E_QUOTA, eval(%Q|h = sqlite_open("#{DB}"); r = `sqlite_query(h, "select hex(zeroblob(1001))") ! E_QUOTA'; sqlite_close(h); return r;|)
        assert_equal E_QUOTA, eval(%Q|h = sqlite_open("#{DB}"); r = `sqlite_query(h, "select zeroblob(2001)") ! E_QUOTA'; sqlite_close(h); return r;|)
        assert_equal E_QUOTA, eval(%Q|h = sqlite_open("#{DB}"); c = sqlite_prepare(h, "select zeroblob(2001)"); r = `sqlite_next_row(c) ! E_QUOTA'; sqlite_close(h); return r;|)
        assert_equal 2000, eval(%Q|h = sqlite_open("#{DB}"); r = length(sqlite_query(h, "select zeroblob(2000)")[1][1]); sqlite_close(h); return r;|)
        assert_equal 2000, eval(%Q|h = sqlite_open("#{DB}"); r = length(sqlite_query(h, "select hex(zeroblob(1000))")[1][1]); sqlite_close(h); return r;|)
      ensure
        evaluate('delete_property($server_options, "max_concat_catchable")')
        evaluate('delete_property($server_options, "max_list_value_bytes")')
        evaluate('delete_property($server_options, "max_string_concat")')
        evaluate('load_server_options()')
      end
    end
  end

  def test_that_a_query_that_runs_too_long_ends_the_task
    run_test_as('wizard') do
      # The query never ends by itself; it runs in a forked task, which
      # is aborted when it runs out of seconds.
      forever = 'with recursive c(x) as (select 1 union all select x + 1 from c) select count(*) from c'
      started = Time.now
      h = eval(%Q|h = sqlite_open("#{DB}", "rwc"); fork (0) sqlite_query(h, "#{forever}"); endfork return h;|)
      # the server answers again, and the database is still open
      assert_equal '{{1}}', eval(%Q|suspend(0); r = sqlite_query(#{h}, "select 1"); sqlite_close(#{h}); return toliteral(r);|)
      elapsed = Time.now - started
      assert elapsed > 1, "the query did not run (#{elapsed} s)"
      assert elapsed < 60, "the query was not interrupted (#{elapsed} s)"
    end
  end

end
