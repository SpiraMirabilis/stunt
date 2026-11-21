require 'test_helper'

# Strings inside the server are UTF-8.  A connection has a text encoding
# ("utf-8", "latin-1" or "ascii"): input is converted from it and output
# to it.  These tests write raw bytes to the socket and look at the raw
# bytes that come back.

class TestEncodings < Test::Unit::TestCase

  private

  # Send bytes exactly as given, followed by a newline, and collect the
  # reply the way command() does.
  def raw_command(bytes)
    @sock.write(bytes.b + "\n".b)
    replies
  end

  def replies
    acc = []
    state = :looking
    while (state != :done)
      line = @sock.gets.chomp.b
      state = :found and next if line == '-=!-^-!=-' and (state == :looking or state == :found)
      state = :done and next if line == '-=!-v-!=-' and state == :found
      acc << line and next if state == :found
    end
    acc
  end

  # The character codes of the string literal whose contents are the
  # given raw bytes.
  def codes_of(bytes)
    r = raw_command('; r = {}; for c in ("'.b + bytes.b + '") r = {@r, ord(c)}; endfor return r;'.b)
    simplify(r[0].force_encoding('UTF-8'))
  end

  # The raw bytes sent for a string given as a MOO expression.
  def bytes_for(expr)
    r = raw_command("; notify(player, #{expr}); return 0;")
    assert_equal 2, r.length
    r[0]
  end

  def set_encoding(name)
    assert_equal 0, _(%Q|set_connection_option(player, "encoding", "#{name}")|)
  end

  public

  def test_that_a_connection_is_utf8_by_default
    run_test_as('programmer') do
      assert_equal 'utf-8', _(%q|connection_option(player, "encoding")|)
      assert_equal 1, _(%q|{"encoding", "utf-8"} in connection_options(player) > 0|)
    end
  end

  def test_that_utf8_input_becomes_characters
    run_test_as('programmer') do
      assert_equal [0xE9], codes_of("é")
      assert_equal [0x61, 0xE9, 0x20AC, 0x1F600, 0x7A], codes_of("aé€\u{1F600}z")
      assert_equal [0xA0, 0x7FF, 0x800, 0xFFFD, 0x10000, 0x10FFFF], codes_of(" ߿ࠀ�\u{10000}\u{10FFFF}")
    end
  end

  def test_that_a_character_split_across_two_writes_arrives_whole
    run_test_as('programmer') do
      @sock.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_NODELAY, 1)
      line = '; r = {}; for c in ("'.b + "a€\u{1F600}b".b + '") r = {@r, ord(c)}; endfor return r;'.b + "\n".b
      # cut inside the euro sign and again inside the emoji
      cut1 = line.index("\xE2".b) + 1
      cut2 = line.index("\xF0".b) + 2
      [line[0...cut1], line[cut1...cut2], line[cut2..-1]].each do |part|
        @sock.write(part)
        @sock.flush
        sleep 0.2
      end
      assert_equal [0x61, 0x20AC, 0x1F600, 0x62], simplify(replies[0])
    end
  end

  def test_that_invalid_utf8_input_is_dropped
    run_test_as('programmer') do
      # a byte that is never valid, a lone continuation byte
      assert_equal [0x61, 0x62, 0x63], codes_of("a\xFFb\x80c".b)
      # a start byte without its continuation, before ASCII and before another character
      assert_equal [0x61, 0x62], codes_of("a\xC3b".b)
      assert_equal [0x61, 0xE9, 0x62], codes_of("a\xE2\x82\xC3\xA9b".b)
      # overlong forms, a surrogate, a value above U+10FFFF
      assert_equal [0x61, 0x62], codes_of("a\xC0\x80\xC1\xBF\xE0\x80\x80b".b)
      assert_equal [0x61, 0x62], codes_of("a\xED\xA0\x80b".b)
      assert_equal [0x61, 0x62], codes_of("a\xF4\x90\x80\x80\xF5\x80\x80\x80b".b)
    end
  end

  def test_that_control_characters_in_input_are_dropped
    run_test_as('programmer') do
      assert_equal [0x61, 0x62, 0x09, 0x63], codes_of("a\x01\x1B\x00b\tc".b)
      # U+0080 to U+009F are control characters as well
      assert_equal [0x61, 0x62, 0xA0], codes_of("a\u0080\u0085\u009Fb ")
    end
  end

  def test_that_backspace_removes_a_whole_character
    run_test_as('programmer') do
      assert_equal [0x61, 0x62], codes_of("a€\x08b".b)
      assert_equal [0x61, 0x62], codes_of("a\u{1F600}\x7Fb".b)
      assert_equal [0xE9, 0x62], codes_of("é€\x08b".b)
      assert_equal [0x62], codes_of("aé\x08\x08b".b)
    end
  end

  def test_that_utf8_output_is_sent_as_is
    run_test_as('programmer') do
      assert_equal "café € \u{1F600}".b, bytes_for(%q|"caf\u{e9} \u{20ac} \u{1F600}"|)
      assert_equal "ÿ".b, bytes_for(%q|chr(255)|)
    end
  end

  def test_that_a_latin1_connection_converts_both_ways
    run_test_as('programmer') do
      set_encoding('latin-1')
      assert_equal 'latin-1', _(%q|connection_option(player, "encoding")|)
      assert_equal [0x61, 0xE9, 0xFF, 0xA0, 0x62], codes_of("a\xE9\xFF\xA0b".b)
      # 0x80 to 0x9F are control characters in Latin-1
      assert_equal [0x61, 0x62], codes_of("a\x80\x85\x9Fb".b)
      # two bytes that would be one character in UTF-8 are two here
      assert_equal [0xC3, 0xA9], codes_of("\xC3\xA9".b)
      assert_equal "caf\xE9".b, bytes_for(%q|"caf\u{e9}"|)
      assert_equal "\xFF\xFB\x01".b, bytes_for(%q|chr(255, 251, 1)|)
      # characters Latin-1 lacks become question marks
      assert_equal "a?b?c".b, bytes_for(%q|"a\u{20ac}b\u{1F600}c"|)
      assert_equal "\xFF?".b, bytes_for(%q|"\u{ff}\u{100}"|)
    end
  end

  def test_that_an_ascii_connection_drops_and_replaces
    run_test_as('programmer') do
      set_encoding('ascii')
      assert_equal 'ascii', _(%q|connection_option(player, "encoding")|)
      assert_equal [0x61, 0x62], codes_of("a\xE9\xC3\xA9\xFFb".b)
      assert_equal "caf? ?".b, bytes_for(%q|"caf\u{e9} \u{20ac}"|)
      assert_equal "plain".b, bytes_for(%q|"plain"|)
    end
  end

  def test_that_the_encoding_can_be_changed_back
    run_test_as('programmer') do
      set_encoding('latin-1')
      assert_equal [0xC3, 0xA9], codes_of("\xC3\xA9".b)
      set_encoding('utf-8')
      assert_equal [0xE9], codes_of("\xC3\xA9".b)
      assert_equal "é".b, bytes_for(%q|"\u{e9}"|)
    end
  end

  def test_that_encoding_names_are_checked
    run_test_as('programmer') do
      [['UTF-8', 'utf-8'], ['utf8', 'utf-8'], ['Latin1', 'latin-1'], ['ISO-8859-1', 'latin-1'], ['US-ASCII', 'ascii']].each do |name, canonical|
        set_encoding(name)
        assert_equal canonical, _(%q|connection_option(player, "encoding")|)
      end
      assert_equal E_INVARG, _(%q|set_connection_option(player, "encoding", "utf-16")|)
      assert_equal E_INVARG, _(%q|set_connection_option(player, "encoding", "")|)
      assert_equal E_INVARG, _(%q|set_connection_option(player, "encoding", "utf-8\0")|)
      assert_equal E_INVARG, _(%q|set_connection_option(player, "encoding", 1)|)
      # a refused name leaves the encoding alone
      assert_equal 'ascii', _(%q|connection_option(player, "encoding")|)
    end
  end

  def test_that_the_encoding_belongs_to_one_connection
    run_test_as('programmer') do
      set_encoding('latin-1')
    end
    run_test_as('programmer') do
      assert_equal 'utf-8', _(%q|connection_option(player, "encoding")|)
    end
  end

  def test_that_server_options_set_the_default_encoding
    begin
      run_test_as('wizard') do
        evaluate('add_property($server_options, "default_encoding", "latin-1", {player, "r"})')
      end
      run_test_as('programmer') do
        assert_equal 'latin-1', _(%q|connection_option(player, "encoding")|)
        assert_equal [0xE9], codes_of("\xE9".b)
        assert_equal "\xE9".b, bytes_for(%q|"\u{e9}"|)
      end
      # a value that is not an encoding name means the built-in default
      run_test_as('wizard') do
        evaluate('$server_options.default_encoding = "klingon"')
      end
      run_test_as('programmer') do
        assert_equal 'utf-8', _(%q|connection_option(player, "encoding")|)
      end
      run_test_as('wizard') do
        evaluate('$server_options.default_encoding = 17')
      end
      run_test_as('programmer') do
        assert_equal 'utf-8', _(%q|connection_option(player, "encoding")|)
      end
    ensure
      run_test_as('wizard') do
        evaluate('delete_property($server_options, "default_encoding")')
      end
    end
  end

  def test_that_binary_connections_ignore_the_encoding
    run_test_as('programmer') do
      set_encoding('latin-1')
      # binary output is sent byte for byte
      r = raw_command(%q|; set_connection_option(player, "binary", 1); notify(player, "~C3~A9~FF~0A"); set_connection_option(player, "binary", 0); return 0;|)
      assert_equal "\xC3\xA9\xFF".b, r[0]
    end
  end

  def test_that_text_files_are_utf8
    run_test_as('wizard') do
      assert_equal [3, 0xE9, 0x20AC, 0x1F600], eval(%q|fh = file_open("test_encodings.tmp", "w-tn"); file_writeline(fh, "\u{e9}\u{20ac}\u{1F600}"); file_close(fh); fh = file_open("test_encodings.tmp", "r-tn"); s = file_readline(fh); file_close(fh); return {length(s), ord(s[1]), ord(s[2]), ord(s[3])};|)
      # the bytes in the file are the UTF-8 form
      assert_equal '~C3~A9~E2~82~AC~F0~9F~98~80', eval(%q|fh = file_open("test_encodings.tmp", "r-bn"); s = file_readline(fh); file_close(fh); return s;|)
      # bytes that are not UTF-8, and control characters, are dropped on reading
      assert_equal 'abcd', eval(%q|fh = file_open("test_encodings.tmp", "w-bn"); file_write(fh, "a~FFb~C3c~C2~85~1Bd~0A"); file_close(fh); fh = file_open("test_encodings.tmp", "r-tn"); s = file_readline(fh); file_close(fh); return s;|)
      eval(%q|file_remove("test_encodings.tmp");|)
    end
  end

end
