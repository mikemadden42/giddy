# giddy (Blood port)

A port of giddy to Blood. The interactive view uses
Blood's native `tui` package in place of ratatui. Scanning (ARP cache, paced
subnet sweep, mDNS, SSDP/UPnP, NetBIOS, Ubiquiti discovery, SSH/HTTP banners,
reverse DNS) and the `--once` / `--format table|json|csv` output behave like
the Rust version. On the same network, `--format json` produces identical
output apart from the timestamp.

## Build

```sh
make          # build/giddy, plus build/oui.tsv.gz beside it
make test     # unit tests, including headless renders of the TUI
./build/giddy --once --format json
```

Requires Blood 0.0.28, the version `package.lock` was resolved with. A newer
toolchain refuses to build until you run `blood pkg update`. Supported on macOS
and Linux. Experimental: the Rust version in the repository root is the main one.

## Differences from the Rust build

- The OUI registry isn't embedded in the binary. giddy looks for
  `oui.tsv.gz` in these places, in order:
  - `$GIDDY_OUI`
  - next to the executable
  - `../share/giddy/`
  - `../data/`
  - `~/.local/share/giddy/`
  - `./data/`

  Without it, manufacturers show as blank.
- On macOS, `make` ad-hoc signs the binary with the identifier
  `io.github.mikemadden42.giddy`. As with the Rust build, an unsigned binary
  can't read the ARP table, so MACs and manufacturers would be missing.
- Clipboard copy (`y`/`Y`) writes OSC 52 directly to the terminal. It doesn't
  add the tmux or screen passthrough wrapping.
