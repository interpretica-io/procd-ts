# Copyright (C) 2025-2026 Interpretica Unipessoal Lda
project('procd-ts', 'c',
    version: '1.0.0',
    default_options: 'werror=true'
)
te_path = get_option('te_path')
te_libdir = get_option('te_libdir')
add_project_arguments(get_option('te_cflags').split(), language: 'c')
add_project_link_arguments(get_option('te_ldflags').split(), language: 'c')
cc = meson.get_compiler('c')
te_tests_info_sh = find_program(join_paths(te_path, 'te_tests_info.sh'))
test_deps = [
    dependency('threads'),
    cc.find_library('m'),
]
te_libs = [
    'tapi_job',
    'tapi_rpc',
    'rcfrpc',
    'tapi',
    'confapi',
    'conf_oid',
    'rcfapi',
    'rpcxdr',
    'rpc_types',
    'logger_ten',
    'ipc',
    'tools',
    'ndn',
    'asn',
    'logger_core',
]
foreach lib : te_libs
    test_deps += cc.find_library(lib, dirs: te_libdir)
endforeach
lib_dir = include_directories('lib')
dep_tirpc = dependency('libtirpc', required: false)
test_deps += [ dep_tirpc ]
subdir('lib')
test_deps += declare_dependency(include_directories: lib_dir,
                                link_with: [ ts_lib ])
tests = [ 'prologue', 'epilogue' ]
package_dir = 'procd-ts'
package_tests_c = []
foreach test : tests
    test_exe = test
    test_c = test + '.c'
    package_tests_c += [ test_c ]
    executable(test_exe, test_c, install: true, install_dir: package_dir,
               dependencies: test_deps)
endforeach
install_data([ 'mainpage.dox', 'package.xml' ],
             install_dir: package_dir)
mydir = package_dir
foreach group : [ 'seccomp', 'mounts' ]
    package_dir = join_paths(mydir, group)
    package_tests_c = []
    subdir(group)
endforeach
