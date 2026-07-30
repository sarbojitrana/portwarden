# portwarden

A small CLI that watches this machine's listening TCP/UDP sockets and flags
anything that isn't in an approved baseline — including a port whose owning
process changed (port squatting).

Reads `/proc/net/{tcp,tcp6,udp,udp6}` directly and resolves inodes to PIDs
via `/proc/[pid]/fd`, so it has no runtime dependencies. Run with `sudo` for
full process visibility across all users; unprivileged runs still show
proto/port for sockets you don't own, just without PID/process.

## Usage

```
portwarden scan                    # list current listeners
portwarden baseline save           # save current listeners as the approved baseline
portwarden diff                    # compare current listeners against the baseline
portwarden watch --interval 5s     # poll and print alerts as new listeners appear
```

Baseline defaults to `$XDG_CONFIG_HOME/portwarden/baseline.json`
(`~/.config/portwarden/baseline.json`). Override with `--baseline PATH` /
`--out PATH`. Add `--json` to `scan` or `diff` for machine-readable output.

## Build from source

```
go build -o portwarden ./cmd/portwarden
```

## Packaging

Packaging configs live in [packaging/](packaging/):

- `packaging/nfpm.yaml` — builds a `.deb` (and `.rpm`/`.apk`) via [nfpm](https://nfpm.goreleaser.com/), no `dpkg` required to build.
- `packaging/PKGBUILD` — Arch/`makepkg` build script, for AUR or a local repo.
- `.goreleaser.yaml` — ties both together plus GitHub releases via [GoReleaser](https://goreleaser.com/).

See [packaging/README.md](packaging/README.md) for exact build commands and
how end users install via `apt` or `pacman`.
