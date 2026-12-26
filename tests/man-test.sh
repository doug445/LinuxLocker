#!/usr/bin/env bash
#
# LinuxLocker — universal in-place LUKS2 encryption for Linux (x86_64 / aarch64)
# https://github.com/doug445/LinuxLocker
#
# Copyright (c) 2026 William MacKinnon <spilled-bowline0j@icloud.com>
# SPDX-License-Identifier: MIT
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.
#
# ============================================================================
# man-test.sh — the man pages: complete, readable, true to the options the
# commands take, and installed.
#
# What it proves:
#   1. every command has one page, and every page belongs to a command
#   2. groff has nothing to say about a page, whatis can read its NAME line,
#      and the pages it refers to exist
#   3. a page names every long option its command accepts, and that of
#      luks-deploy.sh every variable in its header
#   4. man/install.sh puts every page in place and takes it away again, whole
#      or by group, and every installer calls it
#
#   and that wrong arguments are refused, not ignored or waited on for ever.
#
# No root, no device: it installs into a temporary directory.
# Requires: groff, lexgrog (man-db).
# ============================================================================
set -uo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO" || exit 1
PASS=0; FAIL=0
pass() { echo "  PASS: $*"; PASS=$((PASS+1)); }
fail() { echo "  FAIL: $*"; FAIL=$((FAIL+1)); }
for c in groff lexgrog; do command -v "$c" >/dev/null || { echo "missing tool: $c (groff, man-db)"; exit 1; }; done
WORK=$(mktemp -d "${TMPDIR:-/tmp}/linuxlocker-man-test.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

# page | the script it describes
PAGES=(
  "linuxlocker.sh.8|bin/linuxlocker.sh"
  "luks-deploy.sh.8|bin/luks-deploy.sh"
  "luks-tune.sh.8|bin/luks-tune.sh"
  "post-encryption-setup.sh.8|bin/post-encryption-setup.sh"
  "save-luks-recovery-bundle.sh.8|bin/save-luks-recovery-bundle.sh"
  "linuxlocker-diag.sh.8|bin/linuxlocker-diag.sh"
  "luks-fetch-cache.1|extras/bin/luks-fetch-cache"
)

echo "== 1. one page per command =="
listed=$(printf '%s\n' "${PAGES[@]%%|*}" | sort)
there=$(cd man && ls -- *.[0-9] | sort)
if [ "$listed" = "$there" ]; then pass "the pages are the ones listed here (${#PAGES[@]})"
else fail "man/ and the list in this test differ:"; diff <(echo "$listed") <(echo "$there"); fi
for f in bin/*.sh extras/bin/*; do
    case "$f" in *.bak|bin/lib-*) continue ;; esac      # the libraries are not commands
    if printf '%s\n' "${PAGES[@]#*|}" | grep -qxF "$f"; then pass "$f has a page"; else fail "$f has no page"; fi
done

echo "== 2. and 3. each page =="
for row in "${PAGES[@]}"; do
    p="man/${row%%|*}"; src="${row#*|}"; name="${p#man/}"; sec="${name##*.}"; name="${name%.*}"; bad=""
    out=$(groff -man -ww -Tutf8 -z "$p" 2>&1) || bad+=" [groff failed]"
    [ -z "$out" ] || bad+=" [groff: $out]"
    lexgrog "$p" 2>/dev/null | grep -qF "\"$name - " || bad+=" [whatis cannot read NAME]"
    text=$(sed 's/\\f[BIR]//g; s/\\-/-/g' "$p")
    grep -q "^\.TH ${name^^} $sec " <<< "$text" || bad+=" [.TH is not ${name^^} $sec]"
    while IFS= read -r ref; do        # a page of ours, under the right section
        r="${ref%(*}"; s="${ref##*(}"; s="${s%)}"
        if compgen -G "man/$r.[0-9]" >/dev/null && [ ! -f "man/$r.$s" ]; then bad+=" [refers to $ref]"; fi
    done < <(grep -oE '[a-z][a-z0-9.-]*\([0-9]\)' <<< "$text" | sort -u)
    # The options are the case labels.
    code=$(grep -vE '^[[:space:]]*#' "$src")
    opts=$(grep -oE '(^[[:space:]]*| in |;; )("")?-?[-a-zA-Z|"]*--[a-z][-a-z|=*]*\)' <<< "$code" | grep -oE -- '--[a-z][a-z-]+')
    # The other way round for the knobs of luks-deploy.sh: its header is the list.
    if [ "$name" = luks-deploy.sh ]; then
        opts+=$'\n'$(sed -n '/^# Non-interactive use:/,/^# The one prompt without a pin/p' "$src" | grep -oE '\bLUKS_[A-Z_0-9]*[A-Z0-9]\b' | sort -u)
    fi
    while IFS= read -r o; do
        [ -n "$o" ] || continue
        grep -qE -- "(^|[^a-zA-Z_-])$o([^a-zA-Z_-]|\$)" <<< "$text" || bad+=" [does not mention $o]"
    done < <(sort -u <<< "$opts")
    [ -z "${SHOW_OPTIONS:-}" ] || echo "    $name:" $opts
    if [ -z "$bad" ]; then pass "$p"; else fail "$p:$bad"; fi
done

echo "== wrong arguments =="
while read -r want f args; do      # as they are, before anything asks for root
    # shellcheck disable=SC2086 # a list of words
    timeout 10 bash "$f" $args </dev/null >/dev/null 2>&1; rc=$?
    if [ "$rc" -eq "$want" ]; then pass "$f $args: exit $rc"; else fail "$f $args: exit $rc, not $want"; fi
done <<'LIST'
1 bin/linuxlocker-diag.sh -o
2 extras/install.sh --unistall
0 extras/install.sh --help
2 man/install.sh --bogus
LIST

echo "== 4. installing =="
export LINUXLOCKER_MANDIR="$WORK/man"
out=$(bash man/install.sh 2>&1); rc=$?; bad=""
for p in $there; do cmp -s "man/$p" "$WORK/man/man${p##*.}/$p" || bad+=" $p"; done
if [ "$rc" -eq 0 ] && [ -z "$bad" ]; then pass "man/install.sh installs every page"
else fail "man/install.sh: exit $rc, missing:$bad; $out"; fi
bash man/install.sh --uninstall luks-fetch-cache >/dev/null 2>&1
if [ ! -e "$WORK/man/man1/luks-fetch-cache.1" ] && [ -e "$WORK/man/man8/luks-deploy.sh.8" ]; then pass "--uninstall GROUP takes that group only"
else fail "--uninstall luks-fetch-cache took the wrong pages"; fi
bash man/install.sh --uninstall >/dev/null 2>&1; left=$(find "$WORK/man" -type f)
if [ -z "$left" ]; then pass "--uninstall leaves nothing"; else fail "left behind: $left"; fi
unset LINUXLOCKER_MANDIR
while read -r f g n; do       # script, group, calls (an install and an uninstall)
    got=$(grep -cE "(man/install\.sh|MAN_INSTALL)\" (--uninstall )?$g( |;|\$)" "$f")
    if [ "$got" -eq "$n" ]; then pass "$f installs the pages of $g"; else fail "$f calls man/install.sh for $g $got times, not $n"; fi
done <<'LIST'
bin/post-encryption-setup.sh commands 1
extras/install.sh luks-fetch-cache 2
LIST

echo
echo "man-test: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
