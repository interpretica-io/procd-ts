#!/bin/bash
export TS_TOPDIR="$(cd "$(dirname "$(which "$0")")"/.. ; pwd -P)"
[ -e "./scripts/env.sh" ] && source "./scripts/env.sh"
if test -z "${TE_BASE}" ; then
	echo "Path to Test Environment sources must be set"
	exit 1
fi
# Native (non-docker) build tree, matching run.sh, so this wrapper works
# standalone (guess.sh derives TE_INSTALL from TE_BUILD).
: "${TE_BUILD:=${TS_TOPDIR}/build-host}"
export TE_BUILD
. $TE_BASE/scripts/guess.sh
# The installed rgt tools live under ${TE_INSTALL}/default.
if [ -n "${TE_INSTALL}" ] ; then
	export PATH="${TE_INSTALL}/default/bin:${PATH}"
	export LD_LIBRARY_PATH="${TE_INSTALL}/default/lib:${LD_LIBRARY_PATH}"
fi
$TE_BASE/scripts/html-log.sh $@
