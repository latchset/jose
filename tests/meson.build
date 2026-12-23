scripts = [
  'jose-alg',
  'jose-fmt',
  'jose-b64-enc',
  'jose-b64-dec',
  'jose-jwk-eql',
  'jose-jwk-exc',
  'jose-jwk-gen',
  'jose-jwk-pub',
  'jose-jwk-use',
  'jose-jwk-thp',
  'jose-jws-fmt',
  'jose-jws-ver',
  'jose-jws-sig',
  'jose-jwe-fmt',
  'jose-jwe-dec',
  'jose-jwe-enc',
  'jose-jwk-encap',
  'jose-jwk-decap',
]

progs = [
  'alg_hash',
  'alg_pick',
  'alg_sign',
  'alg_encr',
  'alg_wrap',
  'alg_comp',
  'alg_kem',
  'api_b64',
  'api_jws',
  'api_jwe',
  'api_jwe_io',
  'api_mem',
  'assert_on',
]

e = environment()
e.prepend('PATH', meson.current_build_dir() + '/../cmd', separator: ':')
e.set('VECTORS', meson.current_source_dir() + '/vectors')
e.set('CVE_2023_50967', meson.current_source_dir() + '/cve-2023-50967')

# Valgrind wraps every test. The wrapper itself decides whether to run
# it: JOSE_NO_VALGRIND turns it off, and so does macOS, which has no
# valgrind. See tests/valgrind.sh.
valgrind = find_program(join_paths(meson.current_source_dir(), 'valgrind.sh'))


# The test programs check their results with assert(), so it has to stay
# enabled however the rest of the project is built: b_ndebug=false covers
# the meson option, and -UNDEBUG covers a -DNDEBUG that comes in through
# CFLAGS. tests/issue-75 does the same.
foreach p: progs
  exe = executable(p, p + '.c', dependencies: libjose_dep,
                   override_options: ['b_ndebug=false'], c_args: ['-UNDEBUG'])
  # Valgrind makes these slower. alg_sign and alg_wrap already run
  # close to three minutes on Ubuntu jammy.
  if p == 'api_b64'
    to = 1800
  else
    to = 600
  endif
  test(p, valgrind, args: [exe], timeout: to)
endforeach

foreach s: scripts
  # A path string, not find_program(): Meson before 1.6.0 does not
  # accept a program in test(args:).
  exe = join_paths(meson.current_source_dir(), s)
  # Each command the script starts is a separate valgrind run, so these
  # take much longer than the tests themselves.
  test(s, valgrind, args: [exe], env: e, timeout: 2400)
endforeach

subdir('issue-75')
