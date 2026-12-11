#!/bin/sh
# Puts the checker on the runner: the download and its signature and checksum verification are those of the vendored install.sh
# (an exact copy of checker/install.sh). A pinned version is kept in the runner's tool cache and reused.
set -eu

case "${RUNNER_OS:-}" in
Windows)
	echo "::error::this action runs on Linux, macOS and FreeBSD runners (download the Windows build from the releases instead)"
	exit 1
	;;
esac

version="${INPUT_VERSION:-latest}"
case "$version" in
"" | *[!0-9A-Za-z.-]* | .* | *..*)
	echo "::error::version has unexpected characters (use latest or a release such as 0.3.0)"
	exit 1
	;;
esac

base="${RUNNER_TOOL_CACHE:-${RUNNER_TEMP:?RUNNER_TEMP is not set}}/exitdial/$version"
bin="$base/.local/bin/exitdial"
if [ "$version" = latest ] || [ ! -x "$bin" ]; then
	mkdir -p "$base"
	# --install puts the verified binary in $HOME/.local/bin; HOME points into the tool cache for this call only
	HOME="$base" EXITDIAL_VERSION="$version" sh "$GITHUB_ACTION_PATH/install.sh" --install --no-run
fi
"$bin" version
echo "bin=$bin" >>"$GITHUB_OUTPUT"
dirname "$bin" >>"$GITHUB_PATH"
