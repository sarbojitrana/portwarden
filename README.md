# portwarden

A small CLI that watches this machine's listening TCP/UDP sockets and flags
anything that isn't in an approved baseline — a new port, a baselined port
whose owning process or user changed (port squatting), or a baselined service
that stopped listening.

Reads `/proc/net/{tcp,tcp6,udp,udp6}` directly and resolves inodes to PIDs
via `/proc/[pid]/fd`, so it has no runtime dependencies. Run with `sudo` for
full process visibility across all users; unprivileged runs still show
proto/port/scope for sockets you don't own, just without PID/process.

## Usage

```
portwarden scan                    # list current listeners
portwarden scan --exposed          # only sockets reachable off this machine
portwarden baseline save           # save current listeners as the approved baseline
portwarden baseline show           # print the baseline
portwarden baseline add tcp:8080   # approve one port (--process pins the owner)
portwarden baseline rm tcp:8080    # unapprove one port
portwarden baseline ignore udp:*   # never report these ports (--rm to undo)
portwarden diff                    # compare current listeners against the baseline
portwarden watch --interval 5s     # poll and alert on drift
```

### Filters

`scan`, `diff`, `watch` and `baseline save` all accept:

| flag | effect |
| --- | --- |
| `--proto tcp\|udp` | one protocol (matches both address families) |
| `--port 8080`, `--port 8000-8100` | one port or range |
| `--scope loopback\|private\|world` | by how far the bind address reaches |
| `--exposed` | shorthand for "not loopback" |
| `--user NAME` | sockets owned by one user |

Every socket is classified as `loopback` (127.0.0.0/8, `::1`), `private`
(RFC1918, link-local) or `world` (a routable address, or `0.0.0.0`/`::`,
which binds every interface).

### Baseline file

Defaults to `$PORTWARDEN_BASELINE`, else `/etc/portwarden/baseline.json` when
running as root, else `$XDG_CONFIG_HOME/portwarden/baseline.json`. Override
per-command with `--baseline PATH` (`--out PATH` for `baseline save`).

Entries match on protocol + port; an entry that records a process or user also
alerts when that owner changes. Ignore rules are `PORT`, `LO-HI`,
`PROTO:PORT`, `PROTO:LO-HI` or `PROTO:*`, and suppress a port in both
directions — useful for ephemeral ranges that would otherwise churn:

```sh
portwarden baseline ignore udp:* tcp:32768-60999
```

Baselines written by earlier versions (a bare JSON array) still load.

### Scripting

`--json` on `scan`, `diff` and `baseline show` prints machine-readable output.
`diff` exits `0` when clean, `3` when drift is found (`1` error, `2` usage), so
it drops into cron or CI directly:

```sh
portwarden diff --exposed --json || notify-send "port drift on $(hostname)"
```

`watch` takes `--json` for one event per line, and `--exec CMD` to run a shell
command per alert with the details in the environment:

```sh
portwarden watch --exec 'logger -t portwarden "$PORTWARDEN_EVENT $PORTWARDEN_KEY $PORTWARDEN_PROCESS"'
```

`$PORTWARDEN_EVENT` is `new`, `changed` or `missing`; also set are `_KEY`,
`_ADDR`, `_SCOPE`, `_PID`, `_PROCESS`, `_USER`, `_FIELD`, `_WAS` and `_NOW`.
An alert fires once per occurrence and again if the condition clears and
returns. `watch` reloads the baseline when the file changes, so approving a
port takes effect without a restart.

## Build from source

```
go build -o portwarden ./cmd/portwarden
go test ./...
```

## Packaging

Packaging configs live in [packaging/](packaging/):

- `packaging/nfpm.yaml` — builds a `.deb` (and `.rpm`/`.apk`) via [nfpm](https://nfpm.goreleaser.com/), no `dpkg` required to build.
- `packaging/PKGBUILD` — Arch/`makepkg` build script, for AUR or a local repo.
- `packaging/portwarden.service` — systemd unit running `watch` against the system baseline.
- `.goreleaser.yaml` — ties both together plus GitHub releases via [GoReleaser](https://goreleaser.com/).

See [packaging/README.md](packaging/README.md) for exact build commands and
how end users install via `apt` or `pacman`. Once installed:

```sh
sudo portwarden baseline save          # writes /etc/portwarden/baseline.json
sudo systemctl enable --now portwarden # alerts land in the journal
```
