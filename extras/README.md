# extras — `luks-fetch-cache`

Optional. An aligned, one-line-per-volume summary of every LUKS and BitLocker
encrypted volume attached to the machine, for use as a fastfetch module. The
installer also installs **fastfetch itself** if it is missing, using your
distro's package manager  (via `bin/lib-deps.sh`).

```bash
sudo ./install.sh
sudo ./install.sh --uninstall     # removes the readout; fastfetch stays
```

Example output:

```
nvme0n1p3  LUKS2 argon2id, 2 GiB, 4 threads, t=8, sha512
sdb1       LUKS2 argon2id, 1 GiB, 4 threads, t=9, sha512
sdc2       BitLocker v2 AES-256 XTS, 476.9 GiB, recovery+passphrase
```

Only **public header metadata** is read — `cryptsetup luksDump` and `bitlkDump`
report cipher, key size and KDF parameters. No key material is exposed.

## Wiring it into fastfetch

Add to `~/.config/fastfetch/config.jsonc`:

```jsonc
{ "type": "command", "key": "Disk Encryption", "text": "luks-fetch-cache 1" },
{ "type": "command", "key": " ", "splitLines": true, "text": "luks-fetch-cache 2-" }
```

Two modules are enough for any number of volumes: the first shows line 1 under the
key, the second line 2 and all after it, one below the other. With one volume the
second prints nothing, and fastfetch skips it. Run `luks-fetch-cache` without
`sudo` here: it reads a cache, which is always current (see Notes).

`splitLines` needs fastfetch 2.56 or later. An older one shows a single line for
each module, so it needs a module per line: `luks-fetch-cache 2`,
`luks-fetch-cache 3` and so on. With more volumes than modules, the last line then
carries `(+N more)` rather than dropping them silently.

The script reads that config back and takes its layout from it: the first module's
`key` and `keyWidth` (or `display.key.width`) and the `display.separator` give the
indent for the continuation lines, so the alignment follows whatever you name the
key. The config is the calling user's (`$SUDO_USER`'s through `sudo`), else the
system one; without one, or without python3, the defaults are 17 columns and
unlimited lines. Overrides:
`LUKS_FETCH_CONFIG`, `LUKS_FETCH_KEYPAD`, `LUKS_FETCH_SLOTS`.

## Notes

- There is no timer. A udev rule starts `luks-fetch-cache.service` at boot and
  whenever a drive or partition is attached, removed or changed, and the service
  writes the cache, `/var/cache/luks-fetch.txt`. A new passphrase or KDF counts as
  a change. A drive shows up about a second after you plug it in, and idle USB
  disks are left alone.
- Concurrent per-line calls serialize on a lock; the first one rescans, the rest
  slice the fresh cache.
- Volumes that GRUB itself unlocks (rare; encrypted `/boot` setups) can be
  tagged `(GRUB boot)` in the output via the `GRUB_UUIDS` environment variable —
  see the header of `bin/luks-fetch-cache` for the KDF constraints that
  distinction carries.
- If your distro doesn't package fastfetch (Debian 12, RHEL without EPEL),
  the installer says so and continues — grab a package from
  [fastfetch releases](https://github.com/fastfetch-cli/fastfetch/releases)
  and the readout is already in place.
