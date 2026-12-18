#!/bin/bash
# Fetches the released packages vx-cadno replaces, into the directory named by
# $1, for the replacement scenarios in test/packages/install-verify.sh.
#
# vx-cadno is openvox-ca renamed (#738), and installing it replaces the
# openvox-ca package: the deb Conflicts with, Replaces and Provides it, and the
# rpm Obsoletes it. What carries an operator's host across that swap -- the
# configuration directory, the environment file, the debconf answers, whether
# the service was enabled and running -- is in the maintainer scripts of both
# packages at once, and in the order dpkg and rpm run them. The magefile specs
# stub both package managers; only installing the real v1.0.0-beta1 and then
# this build over it tests the order.
#
# v1.0.0-beta1 because it is the last release under the old name, and the one
# every host to be swapped is running. Each download is checked against the
# digest pinned below, taken from that release's checksums.txt: a re-uploaded
# asset fails here rather than being installed.

set -euo pipefail

if [[ $# -ne 1 ]]; then
    printf 'usage: %s <output-dir>\n' "$0" >&2
    exit 2
fi
out=$1

release=https://github.com/voxpupuli/openvox-ca/releases/download/v1.0.0-beta1
pinned=(
    '3a59483a12a979e42820479cc6a6f25b2e5a6354b876925b52e1765a04f9a9aa  openvox-ca_1.0.0.beta1-1_amd64.deb'
    '7a6de4e624c149163e9be9ea47b089aec07c702072845477629c1a6eb4059dc3  openvox-ca_1.0.0.beta1-1_arm64.deb'
    '9706fa3f34f194008e114cb2ddde3fb67b8d96c38577b742a7e351f121cae2e8  openvox-ca-1.0.0.beta1-1.aarch64.rpm'
    '000963c73b5c2ebe02aaaa99b3ad2adbcebc4527504e73aaf4fcc8dad5a7a809  openvox-ca-1.0.0.beta1-1.x86_64.rpm'
)

mkdir -p "$out"
for line in "${pinned[@]}"; do
    name=${line##* }
    curl -fsSL --retry 3 -o "$out/$name" "$release/$name"
done
(cd "$out" && printf '%s\n' "${pinned[@]}" | sha256sum -c --quiet -)
