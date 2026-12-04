#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# FoxByte installer. Installs the `fox` command.
#
#   macOS:  also installs Lima (the VM runner) if it is missing, then runs
#           `fox setup`, which creates a local Linux VM and brings everything up
#   Linux:  then run `sudo fox start` (makes the storage pool, pulls the image, brings
#           everything up). ZFS and Docker must be installed first: start checks
#           for them but does not install them.
#
# Usage:
#   curl -fsSL https://get.thefoxbyte.com/install.sh | sh
#
# The Enterprise edition (paid) is a different binary from the same release. It
# needs a licence to unlock its features, and behaves exactly like Standard
# without one:
#
#   curl -fsSL .../install.sh | FOX_EDITION=enterprise sh
#   sh install.sh --edition enterprise        # when the script is downloaded first
#
# Every download is checked against the release's SHA256SUMS before it is
# installed: these binaries are run as root, and a truncated or altered download
# must never reach $PREFIX/bin. Anything that cannot be verified stops the
# install (FOX_NO_VERIFY=1 deliberately skips the check).
#
# Env overrides:
#   FOX_EDITION   standard | enterprise          (default: standard)
#   FOX_VERSION   release tag to install         (default: latest)
#   FOX_REPO      GitHub owner/repo              (default: thefoxbyte/foxbyte)
#   FOX_DIST      install from a local dir of prebuilt binaries instead of downloading
#   FOX_PREFIX    install prefix                 (default: /usr/local)
#   FOX_BASE_URL  release download base URL      (default: GitHub releases)
#   FOX_NO_VERIFY set to 1 to skip checksum verification
#   FOX_REQUIRE_SIGNATURE  set to 1 to refuse to install when the signature cannot be checked here
#                 (only matters while this script carries no P-256 key; once it does, that is the rule)
#   FOX_ALLOW_UNSIGNED     set to 1 to install a release whose signature cannot be checked (checksums are still checked)
#   FOX_LIMA      macOS: auto | brew | release | skip   (default: auto — Homebrew if
#                 present, else Lima's own release; skip leaves Lima to you)
#   FOX_LIMA_BASE_URL  macOS: where to download Lima's release from (a mirror must
#                 serve the same files: they are checked against the checksums below)
#   FOX_NO_SETUP  macOS: set to 1 to stop after installing, without running `fox setup`
#   FOX_SETUP     macOS: set to 1 to run `fox setup` even with no terminal (unattended
#                 provisioning), or on a FoxByte VM that already exists. Without it,
#                 setup runs only from a terminal, and only when there is no VM yet.
#   FOX_TTY       the terminal `fox setup` reads from (default /dev/tty)
set -eu

# generated from brand.json -- do not edit by hand, run `make brand`
PRODUCT="FoxByte"
CLI="fox"
SLUG="foxbyte"
ENV_PREFIX="FOX_"
STATE_DIR=".fox"
DEFAULT_REPO="thefoxbyte/foxbyte"
# end generated

EDITION="${FOX_EDITION:-standard}"
# --edition too, for a downloaded copy run directly. A piped install has no
# arguments, so the environment variable is the one that matters there.
while [ $# -gt 0 ]; do
	case "$1" in
		--edition)   EDITION="${2:-}"; shift 2 ;;
		--edition=*) EDITION="${1#*=}"; shift ;;
		-h|--help)
			printf 'usage: install.sh [--edition standard|enterprise]\n'
			exit 0 ;;
		*) printf 'error: unknown argument: %s\n' "$1" >&2; exit 2 ;;
	esac
done

LIMA_MODE="${FOX_LIMA:-auto}"
case "$LIMA_MODE" in
	auto|brew|release|skip) ;;
	*) printf 'error: unknown FOX_LIMA: %s (expected auto, brew, release or skip)\n' "$LIMA_MODE" >&2; exit 2 ;;
esac

REPO="${FOX_REPO:-$DEFAULT_REPO}"
VERSION="${FOX_VERSION:-latest}"
PREFIX="${FOX_PREFIX:-/usr/local}"
BINDIR="$PREFIX/bin"
SHAREDIR="$PREFIX/share/$SLUG"

say()  { printf '\033[36m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[33mwarning:\033[0m %s\n' "$*" >&2; }
err()  { printf '\033[31merror:\033[0m %s\n' "$*" >&2; exit 1; }

# sudo helper: use sudo only if we can't create/write the install dir ourselves.
SUDO=""
if [ "$(id -u)" -ne 0 ] && ! ( install -d "$BINDIR" >/dev/null 2>&1 && [ -w "$BINDIR" ] ); then
	command -v sudo >/dev/null 2>&1 && SUDO="sudo" || err "need root or sudo to install into $BINDIR"
fi

# Detect OS + arch and map to our release-asset naming.
os="$(uname -s)"
case "$os" in
	Darwin) os="darwin" ;;
	Linux)  os="linux" ;;
	*)      err "unsupported OS: $os (macOS and Linux are supported)" ;;
esac
arch="$(uname -m)"
case "$arch" in
	arm64|aarch64) arch="arm64" ;;
	x86_64|amd64)  arch="amd64" ;;
	*)             err "unsupported architecture: $arch" ;;
esac

# The download's name carries the edition; the installed command is `fox` either
# way, so nothing downstream has to care which one is on the machine.
case "$EDITION" in
	standard)   BIN="$CLI" ;;
	enterprise) BIN="$CLI-enterprise" ;;
	*) err "unknown edition: $EDITION (expected 'standard' or 'enterprise')" ;;
esac

asset="$BIN-$os-$arch"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# fetch <url> <dest>
#
# The timeouts are the point of this function, not decoration. curl's default
# connect timeout is 300 seconds per address, and the release asset host
# resolves to three of them — so a network fault that lets connections stall
# instead of refusing them leaves this waiting for up to a quarter of an hour.
# With the metadata downloads below hiding curl's stderr, that looked exactly
# like a hang with no output at all, and was reported as one.
#
# --speed-limit catches the other shape: a transfer that opens and then stalls
# part-way. There is deliberately no --max-time — the largest asset is several
# hundred megabytes, and a slow but working connection has to be allowed to
# finish.
fetch() {
	if command -v curl >/dev/null 2>&1; then
		curl -fSL --connect-timeout 15 --retry 2 --retry-delay 2 \
			--speed-limit 1024 --speed-time 60 "$1" -o "$2"
	elif command -v wget >/dev/null 2>&1; then
		wget -qO "$2" --connect-timeout=15 --tries=3 --read-timeout=60 "$1"
	else
		err "need curl or wget"
	fi
}

# Resolve the download URL for a release asset.
asset_url() { # asset_url <asset-name>
	if [ -n "${FOX_BASE_URL:-}" ]; then
		echo "$FOX_BASE_URL/$1"
	elif [ "$VERSION" = "latest" ]; then
		echo "https://github.com/$REPO/releases/latest/download/$1"
	else
		echo "https://github.com/$REPO/releases/download/$VERSION/$1"
	fi
}

# --- integrity -------------------------------------------------------------
# The release publishes SHA256SUMS next to its binaries. It travels over the
# same TLS connection as the files, so it proves integrity (a complete,
# unaltered download), not authorship. SHA256SUMS.sig proves authorship: an
# Ed25519 signature by the FoxByte release key, whose public half is below —
# in this script, which comes from the repository, not from the release.
# SHA256SUMS.p256.sig is the same proof by a second key, for machines whose
# openssl cannot do Ed25519.

VERIFY=1
[ "${FOX_NO_VERIFY:-}" = "1" ] && VERIFY=0
# A local dir is the user's own build; there is no release to check it against.
[ -n "${FOX_DIST:-}" ] && VERIFY=0

sha256_of() { # sha256_of <file>
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | awk '{print $1}'
	elif command -v shasum >/dev/null 2>&1; then
		shasum -a 256 "$1" | awk '{print $1}'
	else
		echo ""
	fi
}

# "latest" is turned into the tag it stands for before anything is fetched
# (finding SUP-4). The signed SHA256SUMS names the version it was made for, and
# that is only worth something against the tag being installed; it also keeps
# every file of one install from the same release, should a new one be
# promoted part-way through. GitHub answers /releases/latest with a redirect
# to /releases/tag/<tag>, which is read without following it.
resolve_latest() {
	latest_url="https://github.com/$REPO/releases/latest"
	loc=""
	if command -v curl >/dev/null 2>&1; then
		loc="$(curl -fsS -o /dev/null --connect-timeout 15 --retry 2 -w '%{redirect_url}' "$latest_url" 2>/dev/null)" || loc=""
	elif command -v wget >/dev/null 2>&1; then
		loc="$(wget --max-redirect=0 -S -O /dev/null --connect-timeout=15 "$latest_url" 2>&1 | sed -n 's/^ *[Ll]ocation: *//p' | tr -d '\r' | head -n 1)"
	fi
	latest_tag="${loc##*/tag/}"
	case "$loc" in */tag/*) ;; *) latest_tag="" ;; esac
	case "$latest_tag" in
		""|*[!A-Za-z0-9._-]*) err "could not find which release is the latest one of $REPO.
Nothing was installed. Retry, or name the release with FOX_VERSION=<tag>." ;;
	esac
	VERSION="$latest_tag"
}
if [ "$VERSION" = "latest" ] && [ -z "${FOX_BASE_URL:-}" ] && [ -z "${FOX_DIST:-}" ]; then
	resolve_latest
fi

SUMS=""
if [ "$VERIFY" = "1" ]; then
	# Before this, the checksums and the signature were both fetched with curl's
	# stderr discarded and nothing printed beforehand, so the script's first
	# visible output came only once both had arrived. On a bad connection that is
	# minutes of apparent silence, which is indistinguishable from a hang.
	say "Checking the $VERSION release (checksums, then signature)…"
	SUMS="$tmp/SHA256SUMS"
	fetch "$(asset_url SHA256SUMS)" "$SUMS" 2>/dev/null || err "could not fetch SHA256SUMS for $VERSION.
Nothing was installed. Retry, or set FOX_NO_VERIFY=1 to install without checking (not recommended)."
fi

# The release key's public half. Written by `go run ./cmd/releasesign generate
# --write`, with fox's own copy (internal/update/signing.go).
RELEASE_PUBLIC_KEY='-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAaTn8b2xj53r7QjOK+K2//RBU+4OBHoxzuclxGK04WZc=
-----END PUBLIC KEY-----'

# The second release key's public half: ECDSA P-256 over SHA-256, which
# macOS's LibreSSL can check where it cannot check Ed25519 (finding SUP-5).
# Written by `go run ./cmd/releasesign generate-p256 --write`, with fox's and
# install.ps1's copies.
#
# Empty until the maintainer makes that key (README, "Verifying a release").
# While it is empty, a machine that cannot check Ed25519 installs with a
# warning, as it always has. Once it is set, such a machine checks P-256
# instead, and refuses a release it cannot check (unless FOX_ALLOW_UNSIGNED=1).
RELEASE_P256_PUBLIC_KEY=''

can_check_ed25519() {
	command -v openssl >/dev/null 2>&1 && openssl list -public-key-algorithms 2>/dev/null | grep -qi ed25519
}

check_signature() {
	[ "$VERIFY" = "1" ] || return 0
	if [ "${FOX_ALLOW_UNSIGNED:-}" = "1" ]; then
		warn "FOX_ALLOW_UNSIGNED=1: not checking who published $VERSION (every file is still checked against SHA256SUMS)"
		return 0
	fi
	[ -n "$RELEASE_PUBLIC_KEY" ] || err "this installer carries no release public key, so it cannot check who published $VERSION.
Nothing was installed. Set FOX_ALLOW_UNSIGNED=1 to install on checksums alone."
	fetch "$(asset_url SHA256SUMS.sig)" "$tmp/SHA256SUMS.sig" 2>/dev/null || err "$VERSION has no SHA256SUMS.sig: it was not signed with the $PRODUCT release key.
Nothing was installed. (Releases published before signing began have none: set FOX_ALLOW_UNSIGNED=1 to install one on checksums alone.)"
	# Ed25519 first: every signed release has it.
	if can_check_ed25519; then
		printf '%s\n' "$RELEASE_PUBLIC_KEY" > "$tmp/release.pub"
		if openssl pkeyutl -verify -pubin -inkey "$tmp/release.pub" -rawin -in "$SUMS" -sigfile "$tmp/SHA256SUMS.sig" >/dev/null 2>&1; then
			say "SHA256SUMS is signed with the $PRODUCT release key"
			return 0
		fi
		err "SHA256SUMS of $VERSION is not signed with the $PRODUCT release key — it was not published by $PRODUCT, or it was altered.
Nothing was installed."
	fi
	# Then P-256, which LibreSSL can check.
	if [ -n "$RELEASE_P256_PUBLIC_KEY" ]; then
		command -v openssl >/dev/null 2>&1 || err "there is no openssl here, so the signature of $VERSION cannot be checked.
Nothing was installed. Install openssl and re-run, or set FOX_ALLOW_UNSIGNED=1 to install on checksums alone."
		fetch "$(asset_url SHA256SUMS.p256.sig)" "$tmp/SHA256SUMS.p256.sig" 2>/dev/null || err "$VERSION has no SHA256SUMS.p256.sig, and this machine's openssl cannot check the Ed25519 signature it does have.
Nothing was installed. Install OpenSSL 3 (macOS: brew install openssl, then put it first on PATH) and re-run.
(Releases from before the P-256 signature have none: set FOX_ALLOW_UNSIGNED=1 to install one on checksums alone.)"
		printf '%s\n' "$RELEASE_P256_PUBLIC_KEY" > "$tmp/release-p256.pub"
		if openssl dgst -sha256 -verify "$tmp/release-p256.pub" -signature "$tmp/SHA256SUMS.p256.sig" "$SUMS" >/dev/null 2>&1; then
			say "SHA256SUMS is signed with the $PRODUCT release key (P-256)"
			return 0
		fi
		err "SHA256SUMS of $VERSION is not signed with the $PRODUCT P-256 release key — it was not published by $PRODUCT, or it was altered.
Nothing was installed."
	fi
	# No P-256 key in this installer yet: what installs did before it existed.
	[ "${FOX_REQUIRE_SIGNATURE:-}" = "1" ] && err "this machine's openssl cannot check Ed25519 signatures (FOX_REQUIRE_SIGNATURE=1).
Nothing was installed. Install OpenSSL 3 (macOS: brew install openssl, then put it first on PATH) and re-run."
	warn "the signature of $VERSION was not checked: this machine's openssl cannot check Ed25519 signatures (macOS ships LibreSSL).
  Every file is still checked against SHA256SUMS, and $CLI checks signatures on every update.
  To check this install too: install OpenSSL 3 and re-run, or set FOX_REQUIRE_SIGNATURE=1 to refuse."
	return 0
}
check_signature

# The version the signed SHA256SUMS names (finding SUP-4), held to the tag being
# installed: the tag is not signed, so an old release put up again under a
# newer tag would otherwise install. The line is a checksum of 64 zeros for a
# "file" called VERSION=<tag>, which is why verify_file below never mistakes
# it for one. Releases from FIRST_VERSIONED_RELEASE on all carry it, so one of
# those without it is refused; older ones never had it, and stay installable
# by naming them with FOX_VERSION. Keep in step with internal/update/select.go.
FIRST_VERSIONED_RELEASE="2.3.0"
ZERO_SUM="0000000000000000000000000000000000000000000000000000000000000000"

# ver_cmp <a> <b> prints -1, 0 or 1, ordered as fox orders versions (a
# pre-release before its release), and fails if either is not a version.
ver_cmp() {
	awk -v a="$1" -v b="$2" '
	function parse(s, v,   n, i, parts, pre) {
		sub(/^[vV]/, "", s)
		pre = ""
		i = index(s, "-")
		if (i) { pre = substr(s, i + 1); s = substr(s, 1, i - 1); if (pre == "") return 0 }
		n = split(s, parts, ".")
		if (s == "" || n > 3) return 0
		for (i = 1; i <= 3; i++) {
			if (i <= n) { if (parts[i] !~ /^[0-9]+$/) return 0; v[i] = parts[i] + 0 } else v[i] = 0
		}
		v[4] = pre
		return 1
	}
	BEGIN {
		x[0] = 0; y[0] = 0
		if (!parse(a, x) || !parse(b, y)) exit 1
		for (i = 1; i <= 3; i++) if (x[i] != y[i]) { print (x[i] < y[i] ? -1 : 1); exit 0 }
		if (x[4] == y[4]) print 0
		else if (x[4] == "") print 1
		else if (y[4] == "") print -1
		else print (x[4] < y[4] ? -1 : 1)
	}'
}

check_version() {
	[ "$VERIFY" = "1" ] || return 0
	signed="$(awk -v z="$ZERO_SUM" '{ sub(/\r$/, "") } $1 == z && $2 ~ /^\*?VERSION=/ { v = $2; sub(/^\*?VERSION=/, "", v); print v }' "$SUMS" | sort -u)"
	case "$signed" in
		*"
"*) err "SHA256SUMS of $VERSION names more than one version.
Nothing was installed." ;;
	esac
	if [ "$VERSION" = "latest" ]; then
		# Only with FOX_BASE_URL and no FOX_VERSION: a mirror the user chose,
		# and no tag to hold the file to.
		[ -z "$signed" ] || say "SHA256SUMS is for $signed"
		return 0
	fi
	if [ -n "$signed" ]; then
		[ "$(ver_cmp "$signed" "$VERSION" 2>/dev/null)" = "0" ] || err "SHA256SUMS of $VERSION is signed for $signed: it is a different release, published under the $VERSION tag.
Nothing was installed."
		return 0
	fi
	[ "$(ver_cmp "$VERSION" "$FIRST_VERSIONED_RELEASE" 2>/dev/null)" = "-1" ] || err "SHA256SUMS of $VERSION does not say which version it is, and every release from v$FIRST_VERSIONED_RELEASE on does.
It may be an older release published again under a newer tag. Nothing was installed."
}
check_version

verify_file() { # verify_file <asset-name> <path>
	[ "$VERIFY" = "1" ] || return 0
	want="$(awk -v n="$1" -v z="$ZERO_SUM" '{ f = $2; sub(/^\*/, "", f) } $1 == z && f ~ /^VERSION=/ { next } f == n { print $1; exit }' "$SUMS")"
	[ -n "$want" ] || { rm -f "$2"; err "$1 is not listed in SHA256SUMS for $VERSION.
Nothing was installed. Set FOX_NO_VERIFY=1 to install without checking (not recommended)."; }
	got="$(sha256_of "$2")"
	[ -n "$got" ] || { rm -f "$2"; err "need sha256sum or shasum to verify downloads.
Nothing was installed. Set FOX_NO_VERIFY=1 to install without checking (not recommended)."; }
	if [ "$got" != "$want" ]; then
		rm -f "$2"
		err "checksum mismatch for $1 — the download does not match the release.
  expected $want
  got      $got
Nothing was installed."
	fi
	say "verified $1"
}

# Get the host binary (from a local dist dir, or a GitHub release).
if [ -n "${FOX_DIST:-}" ]; then
	say "Installing from local dir $FOX_DIST"
	[ -f "$FOX_DIST/$asset" ] || err "missing $FOX_DIST/$asset"
	cp "$FOX_DIST/$asset" "$tmp/$CLI"
else
	say "Downloading $asset ($VERSION)…"
	fetch "$(asset_url "$asset")" "$tmp/$CLI" || err "download failed — check the release exists for $os/$arch"
	verify_file "$asset" "$tmp/$CLI"
fi
chmod +x "$tmp/$CLI"

say "Installing $CLI to $BINDIR"
$SUDO install -d "$BINDIR"
$SUDO install -m 0755 "$tmp/$CLI" "$BINDIR/$CLI"

# On macOS the engine runs in a Linux VM; stash the matching Linux binary so
# `fox setup` can install it into the VM without another download.
if [ "$os" = "darwin" ]; then
	# Same edition as the launcher above. A Standard engine under an Enterprise
	# launcher would offer commands the engine does not have, and the mismatch
	# would read as a bug rather than a mixed install.
	linux_asset="$BIN-linux-$arch"
	say "Fetching the Linux engine binary ($linux_asset) for the VM…"
	if [ -n "${FOX_DIST:-}" ] && [ -f "$FOX_DIST/$linux_asset" ]; then
		cp "$FOX_DIST/$linux_asset" "$tmp/$linux_asset"
	elif fetch "$(asset_url "$linux_asset")" "$tmp/$linux_asset"; then
		# It runs as root inside the VM, so it is held to the same standard as
		# the launcher: verified, or not installed at all.
		verify_file "$linux_asset" "$tmp/$linux_asset"
	else
		rm -f "$tmp/$linux_asset"
		warn "could not download $linux_asset; \`fox setup\` will fetch it instead"
	fi
	if [ -f "$tmp/$linux_asset" ]; then
		$SUDO install -d "$SHAREDIR"
		$SUDO install -m 0755 "$tmp/$linux_asset" "$SHAREDIR/$linux_asset"
	fi
fi

echo
say "Installed $CLI $("$BINDIR/$CLI" version 2>/dev/null | awk '{print $2}') ($EDITION edition)"

# --- Lima (macOS) ------------------------------------------------------------
# On macOS the engine runs in a Lima VM, so the installer sets Lima up too and
# then runs `fox setup`: one command from nothing to a running FoxByte.
#
# Homebrew's Lima when brew is here, because brew then keeps it updated;
# otherwise Lima's own release, pinned to the version and checksums below. The
# checksums are part of this script, not fetched next to the download, so an
# altered or truncated archive is refused the way a FoxByte binary is. To move
# to a newer Lima, copy its Darwin lines from that release's SHA256SUMS.
LIMA_VERSION="2.2.1"
LIMA_SHA256_ARM64="9e9eacce88f37e185c346bad73aa6136f738d8cdf8c3bb23cd42b071824bc66e"
LIMA_SHA256_X86_64="6b776e4bc41f358e6ee01fefcc78e2eb26f11635a0fcff632234af77a566c6c4"

lima_from_brew() {
	say "Installing Lima with Homebrew (brew install lima)…"
	brew install lima || { warn "brew install lima failed"; return 1; }
}

lima_from_release() {
	case "$arch" in
		arm64) lima_arch="arm64";  want="$LIMA_SHA256_ARM64" ;;
		*)     lima_arch="x86_64"; want="$LIMA_SHA256_X86_64" ;;
	esac
	lima_file="lima-$LIMA_VERSION-Darwin-$lima_arch.tar.gz"
	lima_base="${FOX_LIMA_BASE_URL:-https://github.com/lima-vm/lima/releases/download/v$LIMA_VERSION}"
	say "Downloading Lima $LIMA_VERSION ($lima_file)…"
	fetch "$lima_base/$lima_file" "$tmp/$lima_file" || { warn "could not download $lima_file"; return 1; }
	got="$(sha256_of "$tmp/$lima_file")"
	if [ -z "$got" ] || [ "$got" != "$want" ]; then
		rm -f "$tmp/$lima_file"
		warn "checksum mismatch for $lima_file — the download is not Lima $LIMA_VERSION as released
  expected $want
  got      ${got:-(no sha256sum or shasum here)}"
		return 1
	fi
	say "verified $lima_file"
	# Unpacked here first, then copied in: extracting straight into $PREFIX would
	# also apply the archive's own permissions to $PREFIX itself.
	mkdir "$tmp/lima"
	tar -xzf "$tmp/$lima_file" -C "$tmp/lima" || { warn "could not unpack $lima_file"; return 1; }
	[ -f "$tmp/lima/bin/limactl" ] || { warn "$lima_file has no bin/limactl"; return 1; }
	say "Installing Lima to $PREFIX"
	for d in bin libexec share; do
		[ -d "$tmp/lima/$d" ] || continue
		$SUDO install -d "$PREFIX/$d" || return 1
		$SUDO cp -R "$tmp/lima/$d/." "$PREFIX/$d/" || { warn "could not copy Lima into $PREFIX/$d"; return 1; }
	done
	case ":$PATH:" in
		*":$BINDIR:"*) ;;
		*) warn "$BINDIR is not on your PATH; add it, or $CLI will not find Lima's limactl" ;;
	esac
}

# ensure_lima leaves limactl on PATH, or says why not and returns 1.
ensure_lima() {
	if command -v limactl >/dev/null 2>&1; then
		say "Lima is already installed ($(limactl --version 2>/dev/null || echo limactl))"
		return 0
	fi
	[ "$LIMA_MODE" = "skip" ] && return 1
	mac_major="$(sw_vers -productVersion 2>/dev/null | cut -d. -f1)"
	if [ -n "$mac_major" ] && [ "$mac_major" -lt 13 ] 2>/dev/null; then
		warn "this installer sets Lima up on macOS 13 or later, and this Mac runs macOS $mac_major"
		return 1
	fi
	use_brew=0
	case "$LIMA_MODE" in
		brew)
			command -v brew >/dev/null 2>&1 || { warn "FOX_LIMA=brew, but Homebrew is not installed"; return 1; }
			use_brew=1 ;;
		auto)
			# Homebrew refuses to run as root, so a root install takes the release.
			command -v brew >/dev/null 2>&1 && [ "$(id -u)" -ne 0 ] && use_brew=1 ;;
	esac
	if [ "$use_brew" = 1 ]; then
		lima_from_brew || return 1
	else
		lima_from_release || return 1
	fi
	PATH="$BINDIR:$PATH"
	export PATH
	command -v limactl >/dev/null 2>&1 || { warn "Lima was installed, but limactl is not on PATH"; return 1; }
	say "Lima is installed ($(limactl --version 2>/dev/null || echo limactl))"
}

# The terminal, when there is one: under `curl | sh` this script's own stdin
# is the pipe it is being read from, so `fox setup` reads from here instead.
TTY_DEV="${FOX_TTY:-/dev/tty}"
have_tty() { (exec <"$TTY_DEV") 2>/dev/null; }

# run_setup runs `fox setup`, from the terminal when there is one.
run_setup() {
	say "Setting up $PRODUCT ($CLI setup)…"
	if have_tty; then
		"$BINDIR/$CLI" setup <"$TTY_DEV"
	else
		"$BINDIR/$CLI" setup </dev/null
	fi
}

# setup_vm prints the VM `fox setup` would use, then "existing" or "new".
#
# The fox just installed is asked, so the installer keeps no list of its own of
# the names setup looks for. But this script is newer than the releases it
# installs, and through v2.2.1 fox has no `setup --which`: it ignores the flag
# and sets everything up, unseen. Those are never asked; the names they look for
# are fixed, so they are looked for here.
setup_vm() {
	case "$("$BINDIR/$CLI" version </dev/null 2>/dev/null | awk '{print $2}')" in
		1.*|2.0|2.0.*|2.1|2.1.*|2.2|2.2.1) ;;
		*) "$BINDIR/$CLI" setup --which </dev/null 2>/dev/null || true; return 0 ;;
	esac
	vms="$(limactl list --format '{{.Name}}' </dev/null 2>/dev/null || true)"
	for vm in ${FOX_LIMA_INSTANCE:-fox oxyndb odb vectoradb vdb default}; do # legacy: retired instance names
		if printf '%s\n' "$vms" | grep -Fqx -- "$vm"; then
			echo "$vm existing"
			return 0
		fi
	done
	echo "${FOX_LIMA_INSTANCE:-fox} new"
}

# next_steps ends an install that leaves `fox setup` to the person.
next_steps() {
	cat <<EOF

Next step (one time, as yourself):
  fox setup      # creates a local Linux VM, provisions it, and starts $PRODUCT

Then day-to-day:
  fox status · fox branch create qa · fox stop
EOF
}

if [ "$os" = "darwin" ]; then
	if ! ensure_lima; then
		if [ "$LIMA_MODE" = "skip" ]; then
			cat <<EOF

FOX_LIMA=skip: Lima (the VM runner macOS needs) was left to you. Then:
  brew install lima
  fox setup      # creates a local Linux VM, provisions it, and starts $PRODUCT
EOF
			exit 0
		fi
		err "$CLI is installed, but Lima (the VM runner macOS needs) is not.
Install it yourself, then finish with fox setup:
  brew install lima
  fox setup"
	fi
	if [ "${FOX_NO_SETUP:-}" = "1" ] || [ "$(id -u)" -eq 0 ]; then
		[ "$(id -u)" -eq 0 ] && [ "${FOX_NO_SETUP:-}" != "1" ] && warn "not running $CLI setup as root: the VM must belong to you, not root"
		next_steps
		exit 0
	fi
	vm_line="$(setup_vm)"
	vm_name="${vm_line% *}"
	vm_state="${vm_line##* }"
	if [ "$vm_state" = "existing" ] && [ "$vm_name" = "default" ] && [ -z "${FOX_LIMA_INSTANCE:-}" ]; then
		# A plain "default" VM may be the person's own, for other work: setup
		# would install Docker and ZFS into it. Theirs to choose, every time.
		warn "there is a Lima VM named \"default\" and no $PRODUCT VM: $CLI setup would use it, installing Docker and ZFS into it"
		cat <<EOF

$CLI and Lima are installed. Choose where $PRODUCT runs, then set it up:
  FOX_LIMA_INSTANCE=$CLI fox setup      # a VM of its own (recommended)
  FOX_LIMA_INSTANCE=default fox setup  # in your "default" VM
EOF
		exit 0
	fi
	if [ "$vm_state" = "existing" ] && [ "${FOX_SETUP:-}" != "1" ]; then
		# An install that is already there: re-running the installer updates
		# the command, and leaves the running VM as it is.
		cat <<EOF

$PRODUCT's VM "$vm_name" is already set up, so the installer left it as it is.
To bring the engine inside it up to this version:
  fox setup

Day-to-day:
  fox status · fox branch create qa · fox stop
EOF
		exit 0
	fi
	if ! have_tty && [ "${FOX_SETUP:-}" != "1" ]; then
		# No terminal (a CI job, a provisioning tool): setup takes several
		# minutes and may want to ask things, so it is not started unasked.
		say "No terminal here, so $CLI setup was not run (set FOX_SETUP=1 to run it unattended)"
		next_steps
		exit 0
	fi
	if ! run_setup; then
		err "$CLI setup did not finish. $CLI and Lima are installed: run
  fox setup
again to pick up where it stopped."
	fi
	cat <<EOF

$PRODUCT is running. Day-to-day:
  fox status · fox branch create qa · fox stop
EOF
else
	# fox start checks for ZFS and Docker but does not install them: on a
	# server, which packages and where they come from is the owner's choice.
	# So say so here, and name what is missing on this machine.
	missing=""
	command -v zpool >/dev/null 2>&1 || missing="zfsutils-linux"
	command -v docker >/dev/null 2>&1 || missing="${missing:+$missing }docker.io"
	cat <<EOF

$PRODUCT needs ZFS and Docker on this machine; \`sudo $CLI start\` checks for them
but does not install them.
EOF
	if [ -n "$missing" ]; then
		cat <<EOF
Missing here: $missing. On Debian or Ubuntu:
  sudo apt-get install -y $missing
(elsewhere, install your distribution's ZFS and Docker packages)
EOF
	fi
	cat <<EOF

Next step:
  sudo $CLI start   # makes the storage pool, pulls the Postgres image, brings everything up

Then day-to-day:
  fox status · fox branch create qa · fox stop
EOF
fi
