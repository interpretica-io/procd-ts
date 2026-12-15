# Copyright (C) 2025-2026 Interpretica Unipessoal Lda
# SPDX-License-Identifier: Apache-2.0
#
# procd-ts agent RPC library: the procd_seccomp_probe RPC. It goes into the
# RPC provider of the agent (see conf/builder.conf). procd_ts_seccomp is the
# pkg-config module that harness/build-live.sh writes: the two builds of
# jail/seccomp-oci.c and the libubox libraries they need.

sources += files(
    'rpcs_procd.c',
)

deps += [ dependency('procd_ts_seccomp') ]

te_libs += [
    'rpcserver',
    'agentlib',
]
