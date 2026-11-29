#!/bin/bash
# Differential test: bgpkt vs rustbgpd-wire 0.23.0 on a shared corpus.
#
# Usage: run_diff.sh <source-dir> <build-dir>
#
# Builds the Rust oracle with cargo and the C driver against the
# already-built libbgpkt.a in <build-dir>, runs both over
# vectors.txt (identical accept/reject expected) and
# vectors_strict.txt (oracle accepts, bgpkt rejects by spec), and
# diffs the canonical dumps. Any unexplained mismatch fails.
# When the oracle cannot be built (offline, no cargo registry),
# prints SKIP and exits 0 so an offline tree stays green; the
# manual verification run records the real result instead.
set -u

SRC="$1"
BUILD="$2"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

export PATH="$HOME/.cargo/bin:$PATH"

if ! command -v cargo >/dev/null 2>&1; then
    echo "SKIP: cargo not found, oracle unavailable"
    exit 0
fi

# Build the oracle. --offline: the crate must already be in the
# local registry (cargo fetch at setup time).
if ! (cd "$SRC/tools/differential" && \
      cargo build --release --offline 2>"$TMP/cargo.log"); then
    echo "SKIP: oracle build failed (see below); differential not run"
    tail -5 "$TMP/cargo.log"
    exit 0
fi
ORACLE="$SRC/tools/differential/target/release/bgpkt-oracle"

# Build the C driver against the library built by CMake.
CC="${CC:-cc}"
if ! $CC -std=c99 -Wall -Wextra -Werror -I"$SRC/include" \
    "$SRC/tools/differential/bgpkt_diff.c" \
    "$BUILD/libbgpkt.a" -o "$TMP/bgpkt_diff" 2>"$TMP/cc.log"; then
    echo "FAIL: C driver build failed"
    cat "$TMP/cc.log"
    exit 1
fi

fail=0
check() {
    # $1 = vectors file, $2 = mode (same|strict)
    local file="$1" mode="$2"
    "$ORACLE" "$file" > "$TMP/oracle.out" 2>"$TMP/oracle.err"
    if [ $? -ne 0 ]; then
        echo "FAIL: oracle crashed on $file"
        cat "$TMP/oracle.err"
        fail=1
        return
    fi
    "$TMP/bgpkt_diff" "$file" > "$TMP/bgpkt.out" 2>"$TMP/bgpkt.err"
    if [ $? -ne 0 ]; then
        echo "FAIL: bgpkt driver crashed on $file"
        cat "$TMP/bgpkt.err"
        fail=1
        return
    fi
    local total match
    total="$(wc -l < "$TMP/oracle.out")"
    if [ "$mode" = same ]; then
        if ! diff -u "$TMP/oracle.out" "$TMP/bgpkt.out" > "$TMP/diff.out"; then
            echo "FAIL: $file: oracle and bgpkt disagree"
            cat "$TMP/diff.out"
            fail=1
        else
            match="$total"
            echo "OK: $file: $match/$total vectors match"
        fi
    else
        # strict: every line must be "oracle accepts, bgpkt ERR".
        # A line where the oracle rejects, or bgpkt accepts, fails.
        : > "$TMP/strict.out"
        while IFS='|' read -r o b; do
            case "$o" in
                *" ERR")
                    echo "MISMATCH (strict): oracle rejected: $o" >> "$TMP/strict.out"
                    ;;
                *)
                    case "$b" in
                        *" ERR") ;;
                        *)
                            echo "MISMATCH (strict): oracle: $o | bgpkt: $b" >> "$TMP/strict.out"
                            ;;
                    esac
                    ;;
            esac
        done < <(paste -d'|' "$TMP/oracle.out" "$TMP/bgpkt.out")
        if [ -s "$TMP/strict.out" ]; then
            echo "FAIL: $file: strict expectations not met"
            cat "$TMP/strict.out"
            fail=1
        else
            echo "OK: $file: $total/$total vectors strictly rejected by bgpkt"
        fi
    fi
}

check "$SRC/tools/differential/vectors.txt" same
if [ -f "$SRC/tools/differential/vectors_strict.txt" ]; then
    check "$SRC/tools/differential/vectors_strict.txt" strict
fi

exit $fail
