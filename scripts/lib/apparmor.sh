# SPDX-License-Identifier: AGPL-3.0-or-later
#
# fox_aa prints the security option fox gives its own containers, for the
# containers a test starts itself (a source database, a second object store).
# On Ubuntu's kernels from 7.0.0-42 on, a container under Docker's own
# docker-default hangs before it starts (internal/branch/apparmor.go), so a
# test's source would never answer. Prints nothing where fox-default is not
# loaded, leaving Docker's default as before. Used unquoted:
#   sudo docker run -d $(fox_aa) --name src …
fox_aa() {
	if sudo grep -q '^fox-default ' /sys/kernel/security/apparmor/profiles 2>/dev/null; then
		echo "--security-opt apparmor=fox-default"
	fi
}
