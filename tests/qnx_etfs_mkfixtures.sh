#!/bin/sh
# The ETFS fixtures are built together with the EFS ones (same tool build,
# same source tree); see tests/qnx_efs_mkfixtures.sh for tools and versions.
exec sh "$(dirname "$0")/qnx_efs_mkfixtures.sh" "$@"
