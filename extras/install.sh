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
# extras/install.sh — disk-encryption status readout for fastfetch (optional)
# ============================================================================
# Installs luks-fetch-cache: prints an aligned one-line-per-volume summary of
# every LUKS and BitLocker volume attached to the box (KDF, cipher, key size,
# protector types). No key material is ever exposed — only public header
# metadata from `cryptsetup luksDump` / `bitlkDump`.
#
# fastfetch itself is installed too if it is missing, using the distro's
# package manager (detected via ../bin/lib-deps.sh).
#
#     sudo ./extras/install.sh              # install fastfetch (if needed),
#                                           # the readout, and the udev rule that
#                                           # keeps it current
#     sudo ./extras/install.sh --uninstall  # removes the readout only, never
#                                           # fastfetch itself
#
# After installing, add this to ~/.config/fastfetch/config.jsonc:
#
#   { "type": "command", "key": "Disk Encryption", "text": "luks-fetch-cache 1" },
#   { "type": "command", "key": " ", "splitLines": true, "text": "luks-fetch-cache 2-" }
#
# The second one shows every volume after the first, however many there are. It
# needs fastfetch 2.56 or later; for an older one, see extras/README.md. The
# script reads this config back for its layout: the key, keyWidth and separator
# set the indent of the continuation lines, so rename the key freely.
# ============================================================================
set -uo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

G='\033[0;32m'; Y='\033[1;33m'; RED='\033[0;31m'; B='\033[1m'; N='\033[0m'
ok(){ echo -e "  ${G}[ok]${N} $*"; }; warn(){ echo -e "  ${Y}[warn]${N} $*"; }; err(){ echo -e "  ${RED}[fail]${N} $*"; }

# Strict arguments: anything unrecognised used to fall through to a full
# install, so "install.sh --help", or a mistyped --uninstall, installed.
case "${1:-}" in
    ""|--uninstall) ;;
    -h|--help)
        sed -n '/^# extras\/install.sh —/,/^# set the indent/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
        exit 0 ;;
    *) err "unknown option: $1 (no argument installs; --uninstall removes; --help)"; exit 2 ;;
esac
[ "$#" -le 1 ] || { err "unexpected argument: $2"; exit 2; }

[ "$(id -u)" -eq 0 ] || { err "run as root: sudo $0"; exit 1; }
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
BIN=/usr/local/bin
UNITS=/etc/systemd/system
RULE=/etc/udev/rules.d/90-luks-fetch-cache.rules
# Up to 1.7.0 a timer renewed the cache every 15 minutes.
drop_timer(){
    [ -e "$UNITS/luks-fetch-cache.timer" ] || return 0
    systemctl disable --now luks-fetch-cache.timer >/dev/null 2>&1
    rm -f "$UNITS/luks-fetch-cache.timer"
}

if [ "${1:-}" = "--uninstall" ]; then
    rm -f "$RULE"; udevadm control --reload 2>/dev/null
    drop_timer
    systemctl disable --now luks-fetch-cache.service >/dev/null 2>&1
    rm -f "$UNITS/luks-fetch-cache.service"
    rm -f "$BIN/luks-fetch-cache" /var/cache/luks-fetch.txt
    [ ! -x "$HERE/../man/install.sh" ] || "$HERE/../man/install.sh" --uninstall luks-fetch-cache
    systemctl daemon-reload
    ok "luks-fetch-cache removed (fastfetch itself is left installed)"
    exit 0
fi

# ── fastfetch itself ────────────────────────────────────────────────────────
# The readout is a fastfetch module, so make sure fastfetch exists. Detection
# and package naming come from the shared dependency library; without it (or
# without a repo that carries fastfetch — e.g. Debian 12 or RHEL sans EPEL)
# this degrades to a warning with a pointer, never a hard failure: the cache
# script works standalone and fastfetch can be added later.
if command -v fastfetch >/dev/null 2>&1; then
    ok "fastfetch already installed ($(fastfetch --version 2>/dev/null | head -1 || echo version unknown))"
else
    echo -e "${B}fastfetch not found — installing...${N}"
    if [ -f "$HERE/../bin/lib-deps.sh" ]; then
        # shellcheck source=../bin/lib-deps.sh
        . "$HERE/../bin/lib-deps.sh"
        ll_detect_os
        if ll_detect_pkg_mgr && ll_ensure_tools fastfetch:fastfetch; then
            ok "fastfetch installed via $LL_PKG_MGR"
        else
            warn "could not install fastfetch with ${LL_PKG_MGR:-any package manager} —"
            warn "your distro may not package it (Debian 12, RHEL without EPEL...)."
            warn "Grab a package from https://github.com/fastfetch-cli/fastfetch/releases"
            warn "and re-run fastfetch setup later; the readout below installs anyway."
        fi
    else
        warn "../bin/lib-deps.sh not found — install fastfetch with your package manager."
    fi
fi

echo -e "${B}Installing luks-fetch-cache...${N}"
mkdir -p "$BIN"
cp -f "$HERE/bin/luks-fetch-cache" "$BIN/luks-fetch-cache" && chmod 0755 "$BIN/luks-fetch-cache" \
    && ok "installed $BIN/luks-fetch-cache" || { err "install failed"; exit 1; }
if [ ! -x "$HERE/../man/install.sh" ] || ! "$HERE/../man/install.sh" luks-fetch-cache; then
    warn "the man page was not installed"
fi
cp -f "$HERE/systemd/luks-fetch-cache.service" "$UNITS/"
drop_timer
systemctl daemon-reload
# An early version was enabled by itself. The rule starts it now, at boot as well.
systemctl disable luks-fetch-cache.service >/dev/null 2>&1
# udev wants the full path of systemctl, which is not the same on every distro.
SC=$(command -v systemctl)
if [ -n "$SC" ] && mkdir -p "${RULE%/*}" \
    && sed "s|/usr/bin/systemctl|$SC|" "$HERE/udev/90-luks-fetch-cache.rules" > "$RULE" && udevadm control --reload; then
    ok "installed $RULE (renews the readout whenever a drive comes, goes or changes)"
else
    warn "could not install $RULE: the readout will not follow the drives"
fi
systemctl start luks-fetch-cache.service || warn "luks-fetch-cache.service failed"

echo
echo -e "${B}Current readout:${N}"
"$BIN/luks-fetch-cache" | sed 's/^/    /'
echo
echo -e "${B}Now wire it into fastfetch${N} — add to ~/.config/fastfetch/config.jsonc:"
echo '    { "type": "command", "key": "Disk Encryption", "text": "luks-fetch-cache 1" },'
echo '    { "type": "command", "key": " ", "splitLines": true, "text": "luks-fetch-cache 2-" }'
echo "(needs fastfetch 2.56 or later; for an older one, see extras/README.md)"
