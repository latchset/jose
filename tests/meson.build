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


# The test programs check their results with assert(), so it has to stay
# enabled however the rest of the project is built: b_ndebug=false covers
# the meson option, and -UNDEBUG covers a -DNDEBUG that comes in through
# CFLAGS. tests/issue-75 does the same.
foreach p: progs
  exe = executable(p, p + '.c', dependencies: libjose_dep,
                   override_options: ['b_ndebug=false'], c_args: ['-UNDEBUG'])
  if p == 'api_b64'
    to = 1800
  else
    to = 180
  endif
  test(p, exe, timeout: to)
endforeach

foreach s: scripts
  exe = find_program('./' + s)
  test(s, exe, env: e, timeout: 900)
endforeach

subdir('issue-75')
