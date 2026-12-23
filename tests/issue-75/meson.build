e = environment()

openssl = dependency('openssl', version: '>= 1.1.0',  required: false)
if openssl.found()
  issue75 = executable('issue75', 'issue-75.c',
                       dependencies: [libjose_dep, openssl],
                       override_options: ['b_ndebug=false'],
                       c_args: ['-UNDEBUG'])
  test('issue75', valgrind, args: [issue75],
       workdir : meson.current_source_dir(), env: e, timeout: 30)
endif
