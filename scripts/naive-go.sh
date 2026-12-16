#!/bin/sh
# Run a Naive-enabled Go build or test without modifying the source tree.
set -eu
if [ "$#" -lt 1 ]; then
    echo 'usage: scripts/naive-go.sh {build|test|tidy} [go arguments...]' >&2
    exit 2
fi
command=$1
shift
case "$command" in
    build|test|tidy) ;;
    *) echo 'supported commands: build, test, tidy' >&2; exit 2 ;;
esac
for arg do
    case "$arg" in
        -tags|-tags=*|-overlay|-overlay=*|-modfile|-modfile=*)
            echo 'set additional tags with NAIVE_GO_TAGS; -tags, -overlay and -modfile are managed by this script' >&2
            exit 2 ;;
    esac
done
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
cd "$root"
overlay=$(mktemp "${TMPDIR:-/tmp}/mihomo-naive-overlay.XXXXXXXX")
trap 'rm -f "$overlay"' EXIT HUP INT TERM
hostos=$(go env GOHOSTOS)
hostarch=$(go env GOHOSTARCH)
# The helper must run on the host even when cross-compiling.
GOFLAGS='' GOOS="$hostos" GOARCH="$hostarch" CGO_ENABLED=0 go run -mod=readonly ./tools/naiveoverlay "$root" > "$overlay"
tags=with_naive,with_naive_bridge
if [ -n "${NAIVE_GO_TAGS:-}" ]; then
    tags="$tags,$NAIVE_GO_TAGS"
fi
if [ "$command" = tidy ]; then
    go mod tidy -modfile="$root/naive.mod" -overlay="$overlay" "$@"
    exit
fi
go "$command" -modfile="$root/naive.mod" -mod=readonly -overlay="$overlay" -tags="$tags" "$@"
