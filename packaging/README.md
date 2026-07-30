# Packaging

Two independent paths, both driven off the same Go source — pick per distro.

## Debian/Ubuntu (`.deb`) via nfpm

[nfpm](https://nfpm.goreleaser.com/) is a pure-Go `.deb`/`.rpm`/`.apk` builder —
no `dpkg`/`fakeroot` toolchain required, so it builds fine even from Arch (or CI).

Run these from the repo root — nfpm resolves `contents[].src` relative to
the current directory, not the config file's location.

```sh
go install github.com/goreleaser/nfpm/v2/cmd/nfpm@latest

# build the binary nfpm will package
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o dist/portwarden ./cmd/portwarden

VERSION=0.1.0 nfpm package --config packaging/nfpm.yaml --packager deb --target ./portwarden_0.1.0_amd64.deb
```

End users install it with `apt` once the `.deb` is hosted in a repo you
control (e.g. a `reprepro`-managed repo on GitHub Pages) or installed directly:

```sh
sudo apt install ./portwarden_0.1.0_amd64.deb
# or, once a repo is added:
sudo apt install portwarden
```

## Arch/pacman via PKGBUILD

`packaging/PKGBUILD` builds from a tagged GitHub release tarball. Once a
`v0.1.0` tag/release exists on GitHub:

```sh
cd packaging
makepkg -si          # build + install locally
```

To make it installable via plain `sudo pacman -S portwarden`, publish it to
the [AUR](https://aur.archlinux.org/) (`portwarden` as a source package, or
`portwarden-bin` shipping the prebuilt binary) — AUR helpers like `yay` or
`paru` then resolve `pacman -S portwarden` transparently. `.goreleaser.yaml`
has a commented-out `aurs:` pipe that auto-publishes `portwarden-bin` to the
AUR on every tagged release once `AUR_KEY` (an SSH deploy key for the AUR
package repo) is set as a GitHub Actions secret.

## One-shot release via GoReleaser

With a GitHub remote and a `vX.Y.Z` tag pushed, `.goreleaser.yaml` builds
linux/amd64+arm64 binaries, the `.deb`/`.rpm`/`.apk` via the nfpm integration,
a GitHub Release with all artifacts, and (once uncommented) the AUR update —
all in one command:

```sh
goreleaser release --clean
```
