project('stunt', ['c', 'cpp'],
  version: '10',
  meson_version: '>=1.1',
  default_options: [
    'buildtype=debugoptimized',
    'warning_level=1',
    # The sources use GNU extensions, so not plain c++17.
    'cpp_std=gnu++17',
  ],
)

fs = import('fs')
cc = meson.get_compiler('c')
cxx = meson.get_compiler('cpp')

# The sources say `#include "config.h"', which finds a file next to the
# including source before it looks in the build directory.  A header left
# behind by the old in-tree build would silently replace the generated one.
foreach stale : ['config.h', 'y.tab.h', 'version_src.h']
  if fs.exists(meson.project_source_root() / stale)
    error('@0@ exists in the source directory, left by an in-tree build.  Remove it; this build generates its own.'.format(stale))
  endif
endforeach

add_project_arguments('-Wno-narrowing', language: 'cpp')

# ---------------------------------------------------------------------------
# Libraries
# ---------------------------------------------------------------------------

threads_dep = dependency('threads')
m_dep = cc.find_library('m', required: false)
crypt_dep = cc.find_library('crypt', required: false)

# pkg-config first; without it, look for the library and header directly.
sqlite_dep = dependency('sqlite3', required: false)
if not sqlite_dep.found()
  sqlite_dep = cc.find_library('sqlite3', has_headers: 'sqlite3.h', required: false)
endif
if not sqlite_dep.found()
  error('SQLite was not found.  Install its development package (Debian/Ubuntu: libsqlite3-dev).')
endif

# moosql.h includes <mysql.h>, so the include directory must come from
# pkg-config or from mysql_config.
mysql_opt = get_option('mysql')
mysql_dep = dependency('', required: false)
if not mysql_opt.disabled()
  foreach name : ['mysqlclient', 'libmariadb']
    if not mysql_dep.found()
      mysql_dep = dependency(name, required: false)
    endif
  endforeach
  if not mysql_dep.found()
    mysql_config = find_program('mysql_config', 'mariadb_config', required: false)
    if mysql_config.found()
      mysql_dep = declare_dependency(
        compile_args: run_command(mysql_config, '--cflags', check: true).stdout().split(),
        link_args: run_command(mysql_config, '--libs', check: true).stdout().split(),
      )
    endif
  endif
  if mysql_dep.found() and not cc.has_header('mysql.h', dependencies: mysql_dep)
    mysql_dep = dependency('', required: false)
  endif
  if mysql_opt.enabled() and not mysql_dep.found()
    error('-Dmysql=enabled, but the MySQL client library was not found.  Install its development package (Debian/Ubuntu: libmysqlclient-dev).')
  endif
endif

# ---------------------------------------------------------------------------
# config.h
#
# The macros and what they mean are described in config.h.meson.  Only what a
# current system can differ in is tested.  Everything else there stays
# undefined: the NDECL_* and *_NEEDS_HELP macros (headers that lack
# declarations), the FIFO and non-blocking tests (for the System V networking
# configurations), HAVE_SIGEMPTYSET and HAVE_TZNAME (which the `configure'
# script this replaces never defined either).
# ---------------------------------------------------------------------------

conf = configuration_data()

# Was defined by `configure' on every system; nothing uses it.
conf.set('_ALL_SOURCE', 1)

foreach header, macro : {
  'memory.h':         'NEED_MEMORY_H',
  'sys/select.h':     'NEED_SELECT_H',
  'sys/bsdtypes.h':   'NEED_BSDTYPES_H',
  'stdlib.h':         'HAVE_STDLIB_H',
  'sys/cdefs.h':      'HAVE_SYS_CDEFS_H',
  'unistd.h':         'HAVE_UNISTD_H',
  'machine/endian.h': 'HAVE_MACHINE_ENDIAN_H',
}
  if cc.has_header(header)
    conf.set(macro, 1)
  endif
endforeach

foreach func : [
  'strftime', 'mkfifo', 'remove', 'rename', 'select', 'poll', 'strerror',
  'strtoul', 'random', 'lrand48', 'waitpid', 'wait2', 'wait3', 'sigprocmask',
  'sigsetmask', 'sigrelse', 'matherr',
]
  if cc.has_function(func, dependencies: m_dep)
    conf.set('HAVE_' + func.to_upper(), 1)
  endif
endforeach

if cc.has_function('crypt', dependencies: crypt_dep)
  conf.set('HAVE_CRYPT', 1)
endif

if cc.has_member('struct tm', 'tm_zone', prefix: '#include <time.h>')
  conf.set('HAVE_TM_ZONE', 1)
endif

# Defined unless <sys/ioctl.h> and <stropts.h> can be included together
# (also when there is no <stropts.h>, where it does not matter).
if not cc.compiles('''
     #include <sys/ioctl.h>
     #include <stropts.h>
     ''', name: '<sys/ioctl.h> together with <stropts.h>')
  conf.set('UNDEF_IO_IN_STROPTS_H', 1)
endif

random_device = get_option('random_device')
if random_device == '' and fs.exists('/dev/random')
  random_device = '/dev/random'
endif
if random_device != ''
  conf.set('HAVE_RANDOM_DEVICE', 1)
  conf.set_quoted('RANDOM_DEVICE', random_device)
endif

if mysql_dep.found()
  conf.set('ENABLE_MYSQL', 1)
endif

mdbx_opt = get_option('mdbx')
mdbx_dep = dependency('', required: false)
mdbx_vendored = false
if not mdbx_opt.disabled()
  mdbx_dep = dependency('libmdbx', required: false)
  if mdbx_dep.found() and not cxx.has_header('mdbx.h++', dependencies: mdbx_dep)
    mdbx_dep = dependency('', required: false)
  endif
  if not mdbx_dep.found() and fs.exists(meson.project_source_root() / 'mdbx/mdbx.c')
    mdbx_vendored = true
  endif
  if mdbx_opt.enabled() and not mdbx_dep.found() and not mdbx_vendored
    error('-Dmdbx=enabled, but libmdbx was not found and vendored mdbx/ is missing.')
  endif
endif

lz4_opt = get_option('lz4')
lz4_dep = dependency('', required: false)
if not lz4_opt.disabled()
  lz4_dep = dependency('liblz4', required: false)
  if not lz4_dep.found()
    lz4_dep = cc.find_library('lz4', has_headers: 'lz4.h', required: false)
  endif
  if lz4_opt.enabled() and not lz4_dep.found()
    error('-Dlz4=enabled, but liblz4 was not found.  Install its development package (Debian/Ubuntu: liblz4-dev).')
  endif
endif

# zlib reads and writes gzip-compressed moo-jsonl dumps.
zlib_opt = get_option('zlib')
zlib_dep = dependency('', required: false)
if not zlib_opt.disabled()
  zlib_dep = dependency('zlib', required: false)
  if not zlib_dep.found()
    zlib_dep = cc.find_library('z', has_headers: 'zlib.h', required: false)
  endif
  if zlib_opt.enabled() and not zlib_dep.found()
    error('-Dzlib=enabled, but zlib was not found.  Install its development package (Debian/Ubuntu: zlib1g-dev).')
  endif
endif

if mdbx_dep.found() or mdbx_vendored
  conf.set('ENABLE_MDBX', 1)
endif
if zlib_dep.found()
  conf.set('ENABLE_ZLIB', 1)
endif
if lz4_dep.found()
  conf.set('ENABLE_LZ4', 1)
endif

configure_file(input: 'config.h.meson', output: 'config.h', configuration: conf)

# version.cc includes this for source control information; see
# version_src.txt.  By default it is empty.
version_src = get_option('version_src')
if version_src == ''
  configure_file(output: 'version_src.h', configuration: configuration_data())
else
  configure_file(input: version_src, output: 'version_src.h', copy: true)
endif

# ---------------------------------------------------------------------------
# Sources
# ---------------------------------------------------------------------------

bison = find_program('bison')

# tokens.h includes y.tab.h.
parser = custom_target('parser',
  input: 'parser.y',
  output: ['parser.cc', 'y.tab.h'],
  command: [bison, '-y', '--defines=@OUTPUT1@', '-o', '@OUTPUT0@', '@INPUT@'],
)

c_sources = files(
  'http_parser.c',
  'linenoise.c',
  'regexpr.c',
  'sosemanuk.c',
  'crypt/crypt_blowfish.c',
  'crypt/crypt_gensalt.c',
  'crypt/x86.S',
  'nettle/hmac.c',
  'nettle/hmac-md5.c',
  'nettle/hmac-ripemd160.c',
  'nettle/hmac-sha1.c',
  'nettle/hmac-sha224.c',
  'nettle/hmac-sha256.c',
  'nettle/hmac-sha384.c',
  'nettle/hmac-sha512.c',
  'nettle/md5.c',
  'nettle/md5-compress.c',
  'nettle/md5-meta.c',
  'nettle/memxor.c',
  'nettle/ripemd160.c',
  'nettle/ripemd160-compress.c',
  'nettle/ripemd160-meta.c',
  'nettle/sha1.c',
  'nettle/sha1-compress.c',
  'nettle/sha1-meta.c',
  'nettle/sha224-meta.c',
  'nettle/sha256.c',
  'nettle/sha256-compress.c',
  'nettle/sha256-meta.c',
  'nettle/sha384-meta.c',
  'nettle/sha512.c',
  'nettle/sha512-compress.c',
  'nettle/sha512-meta.c',
  'nettle/write-be32.c',
  'nettle/write-le32.c',
  'nettle/write-le64.c',
  'yajl/yajl.c',
  'yajl/yajl_alloc.c',
  'yajl/yajl_buf.c',
  'yajl/yajl_encode.c',
  'yajl/yajl_gen.c',
  'yajl/yajl_lex.c',
  'yajl/yajl_parser.c',
  'yajl/yajl_version.c',
)

# The networking sources (net_multi.cc, net_bsd_tcp.cc and so on) are not
# listed: network.cc, net_proto.cc and net_mplex.cc include the ones that
# options.h selects.
#
# keywords.cc is generated from keywords.gperf, and kept in the source tree;
# `ninja keywords' regenerates it.
cxx_sources = files(
  'ast.cc',
  'base64.cc',
  'bin_codec.cc',
  'code_gen.cc',
  'collection.cc',
  'color.cc',
  'crypto.cc',
  'database.cc',
  'dbio.cc',
  'decompile.cc',
  'disassemble.cc',
  'eval_env.cc',
  'eval_vm.cc',
  'exec.cc',
  'execute.cc',
  'extensions.cc',
  'fileio.cc',
  'flatfile_db_dump.cc',
  'flatfile_db_json.cc',
  'flatfile_db_jsonl.cc',
  'flatfile_db_objects.cc',
  'flatfile_db_properties.cc',
  'flatfile_db_verbs.cc',
  'functions.cc',
  'garbage.cc',
  'json.cc',
  'keywords.cc',
  'list.cc',
  'log.cc',
  'map.cc',
  'match.cc',
  'name_lookup.cc',
  'net_mplex.cc',
  'net_proto.cc',
  'network.cc',
  'numbers.cc',
  'objects.cc',
  'paged_db.cc',
  'parse_cmd.cc',
  'pattern.cc',
  'preps.cc',
  'program.cc',
  'property.cc',
  'quota.cc',
  'server.cc',
  'sqlite_client.cc',
  'sqlite_store.cc',
  'storage.cc',
  'str_intern.cc',
  'streams.cc',
  'sym_table.cc',
  'system.cc',
  'tasks.cc',
  'timers.cc',
  'unparse.cc',
  'utf8.cc',
  'utils.cc',
  'verbs.cc',
  'version.cc',
)

moo_deps = [threads_dep, m_dep, crypt_dep, sqlite_dep]
if zlib_dep.found()
  moo_deps += zlib_dep
endif
moo_libs = []

if mysql_dep.found()
  # moosql.cc was always compiled without -Wall.
  moo_libs += static_library('moosql', 'moosql.cc',
    dependencies: mysql_dep,
    override_options: ['warning_level=0'],
    pic: false,
  )
  moo_deps += mysql_dep
endif

if mdbx_vendored
  mdbx_lib = static_library('mdbx_vendored',
    ['mdbx/mdbx.c', 'mdbx/mdbx.c++'],
    c_args: ['-DNDEBUG', '-DMDBX_BUILD_CXX=1', '-DMDBX_BUILD_SHARED_LIBRARY=0', '-DMDBX_DEBUG=0', '-DMDBX_BUILD_FLAGS="meson"'],
    cpp_args: ['-DNDEBUG', '-DMDBX_BUILD_CXX=1', '-DMDBX_BUILD_SHARED_LIBRARY=0', '-DMDBX_DEBUG=0', '-DMDBX_BUILD_FLAGS="meson"'],
    dependencies: [threads_dep],
    override_options: ['warning_level=0'],
    pic: false,
  )
  moo_libs += mdbx_lib
  cxx_sources += files('mdbx_store.cc')
elif mdbx_dep.found()
  moo_deps += mdbx_dep
  cxx_sources += files('mdbx_store.cc')
endif

if lz4_dep.found()
  moo_deps += lz4_dep
endif

executable('moo', c_sources, cxx_sources, parser,
  dependencies: moo_deps,
  link_with: moo_libs,
  install: true,
)

# ---------------------------------------------------------------------------
# Things that are not built unless asked for by name
# ---------------------------------------------------------------------------

# ninja keywords: regenerate keywords.cc after changing keywords.gperf.
gperf = find_program('gperf', required: false)
if gperf.found()
  run_target('keywords',
    command: ['sh', '-c',
      '"$1" --language=C++ --ignore-case --readonly-tables --struct-type ' +
      '--omit-struct-type \'--key-positions=1,3,$\' "$2" ' +
      '| sed -e \'s/#include <ctype.h>/#include "my-ctype.h"/\' > "$3.new" ' +
      '&& test -s "$3.new" && mv "$3.new" "$3"',
      'keywords', gperf,
      meson.project_source_root() / 'keywords.gperf',
      meson.project_source_root() / 'keywords.cc',
    ],
  )
endif

# Simple clients for the single-user networking configurations.
executable('client_bsd', 'client_bsd.c', build_by_default: false)
executable('client_sysv', 'client_sysv.c', build_by_default: false)

# The programmer's manual: ninja ProgrammersManual.info (.txt, .html, .pdf,
# .dvi, .ps), for the formats whose tools are installed.
manual = files('ProgrammersManual.texinfo')
makeinfo = find_program('makeinfo', required: false)
if makeinfo.found()
  makeinfo_opts = ['--fill-column', '79', '--no-split']
  custom_target('manual-info',
    input: manual,
    output: 'ProgrammersManual.info',
    command: [makeinfo, makeinfo_opts, '-D', 'INFO', '-D', 'INDEX', '-o', '@OUTPUT@', '@INPUT@'],
  )
  manual_no_info = custom_target('manual-no-info',
    input: manual,
    output: 'ProgrammersManual.tex-no-info',
    command: ['sed',
      '-e', '/^@node/d',
      '-e', '/^@set INDEX/d',
      '-e', '/^@menu/,/^@end menu/d',
      '-e', '/^@setfilename/s/info/txt/',
      '-e', 's/@ref{\\([^,}]*,\\)*\\([^}]*\\)}/the section "\\2"/',
      '-e', 's/@pxref{\\([^,}]*,\\)*\\([^}]*\\)}/see the section "\\2"/',
      '-e', 's/@xref{\\([^,}]*,\\)*\\([^}]*\\)}/See the section "\\2"/',
      '@INPUT@',
    ],
    capture: true,
  )
  custom_target('manual-txt',
    input: manual_no_info,
    output: 'ProgrammersManual.txt',
    command: [makeinfo, makeinfo_opts, '-o', '@OUTPUT@', '@INPUT@'],
  )
endif
texi2html = find_program('texi2html', required: false)
if texi2html.found()
  custom_target('manual-html',
    input: manual,
    output: 'ProgrammersManual.html',
    command: [texi2html, '-menu', '-split', 'none',
      '-init_file', files('t2hinit.pl'), '-expand', 'info',
      '-output', '@OUTPUT@', '@INPUT@'],
  )
endif
texi2pdf = find_program('texi2pdf', required: false)
if texi2pdf.found()
  custom_target('manual-pdf',
    input: manual,
    output: 'ProgrammersManual.pdf',
    command: [texi2pdf, '--clean', '--batch', '-o', '@OUTPUT@', '@INPUT@'],
  )
endif
texi2dvi = find_program('texi2dvi', required: false)
if texi2dvi.found()
  manual_dvi = custom_target('manual-dvi',
    input: manual,
    output: 'ProgrammersManual.dvi',
    command: [texi2dvi, '--clean', '--batch', '-o', '@OUTPUT@', '@INPUT@'],
  )
  dvips = find_program('dvips', required: false)
  if dvips.found()
    custom_target('manual-ps',
      input: manual_dvi,
      output: 'ProgrammersManual.ps',
      command: [dvips, '-o', '@OUTPUT@', '@INPUT@'],
    )
  endif
endif
