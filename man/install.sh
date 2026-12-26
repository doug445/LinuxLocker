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
# man/install.sh — install the man pages
# ============================================================================
# extras/install.sh and post-encryption-setup.sh call this for the pages of what
# they set up. Run it yourself to have every page at once, or to take
# them away again:
#
#     sudo ./man/install.sh                      every page
#     sudo ./man/install.sh GROUP...             the pages of these parts only
#     sudo ./man/install.sh --uninstall [GROUP...]
#
# GROUP is one of: commands luks-fetch-cache. "commands" is everything in bin/.
# Start with: man linuxlocker.sh
# Without installing anything, a page can be read with: man ./man/luks-deploy.sh.8
# ============================================================================
set -uo pipefail

export PATH=/usr/sbin:/usr/bin:/sbin:/bin
G='\033[0;32m'; RED='\033[0;31m'; N='\033[0m'
ok(){ echo -e "  ${G}[ok]${N} $*"; }; err(){ echo -e "  ${RED}[fail]${N} $*" >&2; }

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# LINUXLOCKER_MANDIR is for tests/man-test.sh, and for a prefix of your own.
DEST=${LINUXLOCKER_MANDIR:-/usr/local/share/man}
GROUPS_ALL="commands luks-fetch-cache"

pages() {
    case "$1" in
        commands)         echo "linuxlocker.sh.8 luks-deploy.sh.8 luks-tune.sh.8 post-encryption-setup.sh.8 save-luks-recovery-bundle.sh.8 linuxlocker-diag.sh.8" ;;
        luks-fetch-cache) echo "luks-fetch-cache.1" ;;
        *) return 1 ;;
    esac
}

UNINSTALL=0; WANT=()
for a in "$@"; do
    case "$a" in
        --uninstall) UNINSTALL=1 ;;
        -h|--help)
            sed -n '/^# man\/install.sh —/,/^# Without installing/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
            exit 0 ;;
        *) pages "$a" >/dev/null || { err "unknown argument: $a (accepted: $GROUPS_ALL, --uninstall, --help)"; exit 2; }
           WANT+=("$a") ;;
    esac
done
[ -n "${LINUXLOCKER_MANDIR:-}" ] || [ "$(id -u)" -eq 0 ] || { err "run as root: sudo $0"; exit 1; }
# shellcheck disable=SC2206 # a list of words
[ "${#WANT[@]}" -gt 0 ] || WANT=($GROUPS_ALL)

rc=0; n=0
for g in "${WANT[@]}"; do
    for p in $(pages "$g"); do
        to="$DEST/man${p##*.}/$p"
        if [ "$UNINSTALL" -eq 1 ]; then
            rm -f "$to" && n=$((n+1)) || { err "could not remove $to"; rc=1; }
        else
            install -D -m 0644 "$HERE/$p" "$to" && n=$((n+1)) || { err "could not install $to"; rc=1; }
        fi
    done
done
[ "$n" -eq 0 ] || ok "$n man page(s) $([ "$UNINSTALL" -eq 1 ] && echo "removed from" || echo "installed in") $DEST (${WANT[*]})"
exit "$rc"
