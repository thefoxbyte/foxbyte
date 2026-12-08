#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Make the test VM's install a new one that is encrypted at rest (B3), so the
# other suites can run on it:
#   make test-vm-encrypted && make integration
#
# It uninstalls whatever is there, sets encryption at rest up with the
# `command` provider and a key-encryption key in /var/tmp (it survives the
# VM's reboots; /tmp does not), and starts the stack. A suite that uninstalls
# at its end (integration's section 12) leaves a plain machine again: run
# this before each suite that should see an encrypted install.
set -euo pipefail

. "$(cd "$(dirname "$0")" && pwd)/lib/test_guard.sh" || exit 2
. "$(cd "$(dirname "$0")" && pwd)/lib/brand.sh"

S="${FOX_BIN:-/tmp/fox}"
K=/var/tmp/test-vm-kek

$S uninstall --yes >/dev/null 2>&1 || true
[ -s "$K" ] || (umask 077; head -c 32 /dev/urandom | base64 >"$K")
[ -f "$S.licence.json" ] && $S license activate "$S.licence.json" >/dev/null
$S encryption setup --provider command \
	--wrap "openssl enc -aes-256-cbc -pbkdf2 -salt -pass file:$K" \
	--unwrap "openssl enc -d -aes-256-cbc -pbkdf2 -pass file:$K" \
	--key-id test-vm-kek --yes >/dev/null
$S start >/dev/null
[ -f "$S.licence.json" ] && $S license activate "$S.licence.json" >/dev/null
$S encryption status | head -4
