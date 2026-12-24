#!/bin/bash
# Install-and-verify for the deb and rpm packages (openvox-ca#254).
#
#   test/packages/install-verify.sh deb|rpm <dist-dir>
#
# <dist-dir> holds what `mage build:packages` wrote, <dist-dir>/upgrade what
# test/packages/build-upgrade.sh wrote, and <dist-dir>/replaced the openvox-ca
# release test/packages/fetch-replaced.sh fetched. The package for the container
# engine's own architecture is the one installed, so CI runs this once per
# format on an amd64 and an arm64 runner.
#
# A package that installs cleanly and produces a CA nothing can talk to looks
# exactly like a working one, so this installs each package into a container
# booted with systemd as PID 1 and judges it from the installed state: it
# starts the units, talks TLS to the CA through the certificate the package
# linked, takes over a CA placed before install, upgrades, removes and purges.
# systemd has to be PID 1 because almost everything that matters here -- the
# first-boot oneshot, deb-systemd-invoke and policy-rc.d, presets,
# record-environment -- happens only under a running systemd.
#
# Each scenario gets a fresh container from one image per format. The image
# holds systemd and the tools the assertions use, and installs none of the
# packages' own dependencies, so one that the base image lacks and
# packaging/nfpm.yaml forgot fails the install here rather than on an
# operator's host. That covers only what the base lacks: ucf on Debian,
# hostname on EL, which the main scenario asserts are absent before it
# installs. passwd, shadow-utils and Debian's hostname are in the base images,
# so a dependency on them dropped from nfpm.yaml would pass here unnoticed.
#
# Needs docker able to run --privileged containers, which GitHub's runners and
# Docker Desktop both can. CONTAINER_ENGINE names another docker-compatible
# command, such as podman; only docker has been exercised. Run from the project
# root. Output: TAP. Exit 0 when every assertion passes, 1 otherwise.

# The single-quoted scripts below are run by sh inside the container, so their
# $(...) is meant to expand there and not here.
# shellcheck disable=SC2016

set -uo pipefail

if [[ $# -ne 2 || ( $1 != deb && $1 != rpm ) ]]; then
    printf 'usage: %s deb|rpm <dist-dir>\n' "$0" >&2
    exit 2
fi
FORMAT=$1
DIST=$2
ENGINE=${CONTAINER_ENGINE:-docker}

# The boot wait and every command run in a container are bounded with
# timeout(1), which older macOS releases lack; Homebrew's coreutils installs
# it, also as gtimeout.
if ! TIMEOUT=$(command -v timeout || command -v gtimeout); then
    printf 'Bail out! no timeout command on PATH: install coreutils (Homebrew also names it gtimeout)\n'
    exit 1
fi

# -- TAP ---------------------------------------------------------------------
T=0
FAILURES=0
SCENARIO_FAILURES=0

pass() {
    T=$((T + 1))
    printf 'ok %d - %s\n' "$T" "$1"
}

# fail DESCRIPTION [DIAGNOSTIC] reports a failure, its diagnostic (already
# TAP-commented), and on a scenario's first failure the units' journal. At the
# first failure rather than at the scenario's end: a unit that wedges starting
# blocks each later step until in_c's bound gives up on it, and a few of those
# outlast the CI job, which would then be killed before the end ever printed it.
fail() {
    T=$((T + 1))
    FAILURES=$((FAILURES + 1))
    SCENARIO_FAILURES=$((SCENARIO_FAILURES + 1))
    printf 'not ok %d - %s\n' "$T" "$1"
    [[ -n ${2:-} ]] && printf '%s\n' "$2"
    if [[ $SCENARIO_FAILURES -eq 1 && -n $C ]]; then
        printf '# journal of %s at its first failure:\n' "$C"
        in_c 'journalctl --no-pager -u vx-cadno-first-boot -u vx-cadno' 2>&1 | tail -n 150 | sed 's/^/#   /'
    fi
}

# check DESCRIPTION SCRIPT runs SCRIPT with sh inside the current container
# and passes when it exits zero. On failure its output is shown as a TAP
# diagnostic, so an assertion explains itself without a second run.
check() {
    local out
    if out=$(in_c "$2" 2>&1); then
        pass "$1"
    else
        fail "$1" "$([[ -n $out ]] && printf '%s\n' "$out" | sed 's/^/#   /')"
    fi
}

# -- The packages ------------------------------------------------------------
# Docker reports the architecture as .Architecture, podman as .Host.Arch.
engine_arch=$("$ENGINE" info --format '{{.Architecture}}' 2>/dev/null) ||
    engine_arch=$("$ENGINE" info --format '{{.Host.Arch}}' 2>/dev/null)
case "$engine_arch" in
x86_64 | amd64) DEB_ARCH=amd64 RPM_ARCH=x86_64 ;;
aarch64 | arm64) DEB_ARCH=arm64 RPM_ARCH=aarch64 ;;
*)
    printf 'Bail out! %s reports an unsupported or unreadable architecture: "%s"\n' "$ENGINE" "$engine_arch"
    exit 1
    ;;
esac

# A leg labelled for one architecture must not quietly test another: CI names
# the architecture it expects, and a runner that disagrees is a wiring fault.
# Required under GitHub Actions, so that losing packages.yml's env line fails
# the leg instead of switching the comparison off.
if [[ ${GITHUB_ACTIONS:-} == true && -z ${VX_CADNO_PKGTEST_ARCH:-} ]]; then
    printf 'Bail out! VX_CADNO_PKGTEST_ARCH is unset; packages.yml must name the architecture each leg expects\n'
    exit 1
fi
if [[ -n ${VX_CADNO_PKGTEST_ARCH:-} && $VX_CADNO_PKGTEST_ARCH != "$DEB_ARCH" ]]; then
    printf 'Bail out! expected to run on %s, but the container engine is %s\n' \
        "$VX_CADNO_PKGTEST_ARCH" "$DEB_ARCH"
    exit 1
fi

# pick DIR NAME prints the one NAME package for this format and architecture
# in DIR, or a TAP bail line and a non-zero status, for the caller to print: it
# runs in a command substitution, where neither its output nor its exit
# reaches the terminal by itself.
pick() {
    local matches
    if [[ $FORMAT == deb ]]; then
        matches=("$1"/"$2"_*_"$DEB_ARCH".deb)
    else
        matches=("$1"/"$2"-[0-9]*."$RPM_ARCH".rpm)
    fi
    if [[ ${#matches[@]} -ne 1 || ! -f ${matches[0]} ]]; then
        printf 'Bail out! expected exactly one %s package for %s in %s, found: %s\n' \
            "$FORMAT" "$DEB_ARCH" "$1" "${matches[*]}"
        return 1
    fi
    printf '%s\n' "${matches[0]}"
}

# Staged under fixed names, so every assertion below can say /pkgs/first.deb
# rather than carry a version around.
STAGE=.test-output/packages/$FORMAT-$DEB_ARCH
rm -rf "$STAGE" && mkdir -p "$STAGE"
# "replaced" is openvox-ca v1.0.0-beta1, the package vx-cadno replaces.
for which in first upgrade replaced; do
    dir=$DIST name=vx-cadno
    [[ $which == upgrade ]] && dir=$DIST/upgrade
    [[ $which == replaced ]] && dir=$DIST/replaced name=openvox-ca
    if ! pkg=$(pick "$dir" "$name"); then
        printf '%s\n' "$pkg"
        exit 1
    fi
    cp "$pkg" "$STAGE/$which.$FORMAT" || exit 1
done
STAGE=$(cd "$STAGE" && pwd)

VERSION=$(sed -n 's/^const Version = "\([^"]*\)"$/\1/p' internal/version/version.go)

# -- The image ---------------------------------------------------------------
IMAGE=vx-cadno-pkgtest:$FORMAT
if [[ $FORMAT == deb ]]; then
    # debconf-utils for debconf-set-selections and debconf-communicate.
    # Pinned by digest, which Renovate moves (see renovate.json).
    dockerfile='FROM docker.io/library/debian:trixie@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2
RUN apt-get update && apt-get install -y --no-install-recommends \
        systemd systemd-sysv dbus curl openssl debconf-utils procps
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]'
else
    # cpio to unpack the rpm for the takeover scenario's pre-placed CA.
    # ubi-init boots systemd as PID 1, like the deb leg's image. Pinned by
    # digest, which Renovate moves (see renovate.json). The repository
    # metadata is kept rather than cleaned, so each scenario's install
    # resolves dependencies from it instead of fetching it again.
    dockerfile='FROM registry.access.redhat.com/ubi10/ubi-init:10.3@sha256:95ccefb39c2ca210b20f30da27d6340af6da28f1a23f9c81731351c42c567094
RUN dnf install -y systemd openssl procps-ng cpio
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]'
fi
printf '# building %s\n' "$IMAGE"
if ! build_log=$(printf '%s\n' "$dockerfile" | "$ENGINE" build -q -t "$IMAGE" - 2>&1); then
    printf '%s\n' "$build_log" | sed 's/^/# /'
    printf 'Bail out! could not build %s\n' "$IMAGE"
    exit 1
fi

# -- Containers --------------------------------------------------------------
C=
CONTAINERS=()
cleanup() {
    [[ ${#CONTAINERS[@]} -gt 0 ]] && "$ENGINE" rm -f "${CONTAINERS[@]}" >/dev/null 2>&1
}
trap cleanup EXIT

# in_c SCRIPT runs SCRIPT with sh inside the current container, for at most
# IN_C_TIMEOUT seconds. The bound is the harness's own, not the units': a
# blocking systemctl start waits for the unit's TimeoutStartSec, which is 900s
# and would let one wedged start spend most of the CI job's twenty minutes
# before fail() could print the journal. 300s is ample for every step here,
# key generation and a package's own start included, and is the figure the
# harness was first built around. Exit 124 says the bound fired.
#
# No -i: nothing here feeds the container stdin, and under timeout(1), which
# puts its child in a background process group, an attached terminal stdin
# would stop docker exec on SIGTTIN in a run from a shell.
IN_C_TIMEOUT=300
in_c() {
    "$TIMEOUT" "$IN_C_TIMEOUT" "$ENGINE" exec "$C" sh -c "$1"
}

# start SCENARIO HOSTNAME boots a fresh container and makes it current.
start() {
    C=vx-cadno-pkgtest-$FORMAT-$1-$$
    SCENARIO_FAILURES=0
    CONTAINERS+=("$C")
    printf '# -- %s (hostname %s)\n' "$1" "$2"
    "$ENGINE" run -d --name "$C" --hostname "$2" \
        --privileged --cgroupns=private --tmpfs /run --tmpfs /run/lock \
        -v "$STAGE:/pkgs:ro" "$IMAGE" >/dev/null || {
        printf 'Bail out! could not start %s\n' "$C"
        exit 1
    }
    # "degraded" is fine: some unit irrelevant to a container (modules-load,
    # say) failing is not this test's concern. Anything else after the wait
    # means systemd never finished booting.
    # Retried, because straight after `run` there may be no systemd to ask
    # yet, and then --wait has nothing to wait on and answers nothing. Bounded
    # by one deadline rather than a count of tries, each of which could block,
    # so a boot that hangs still reaches the diagnostics below well inside the
    # CI job's own timeout.
    local state='' left deadline=$((SECONDS + 180))
    while ((SECONDS < deadline)); do
        # At least 1: the clock can reach the deadline after the test above,
        # and `timeout 0` means no limit at all.
        left=$((deadline - SECONDS))
        ((left < 1)) && left=1
        state=$("$TIMEOUT" "$left" "$ENGINE" exec "$C" systemctl is-system-running --wait 2>/dev/null)
        [[ $state == running || $state == degraded ]] && break
        sleep 1
    done
    if [[ $state != running && $state != degraded ]]; then
        # Shown now, because the exit below runs the trap that removes the
        # container, and with it systemd's own account of why it stopped.
        printf '# container state: %s\n' "$("$ENGINE" inspect -f '{{.State.Status}} (exit {{.State.ExitCode}})' "$C" 2>&1)"
        "$ENGINE" logs "$C" 2>&1 | tail -n 80 | sed 's/^/#   /'
        printf 'Bail out! systemd in %s did not boot: %s\n' "$C" "${state:-no answer}"
        exit 1
    fi
}

# -- Package operations ------------------------------------------------------
# Each prints the package manager's output into $LOG and returns its status,
# so a scenario can both judge the exit and grep what the scripts said.
LOG=
pm() {
    LOG=$(in_c "$1" 2>&1)
}

if [[ $FORMAT == deb ]]; then
    # stdin from /dev/null and the noninteractive frontend: any prompt would
    # either take its default or fail, never wait. The conffile options are
    # what an unattended upgrade passes: keep the operator's file, leave the
    # package's beside it.
    APT='DEBIAN_FRONTEND=noninteractive apt-get -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold'
    install_first() { pm "$APT install /pkgs/first.deb </dev/null"; }
    install_upgrade() { pm "$APT install /pkgs/upgrade.deb </dev/null"; }
    remove_pkg() { pm "$APT remove vx-cadno </dev/null"; }
    purge_pkg() { pm "$APT purge vx-cadno </dev/null"; }
    replaced_install() { pm "$APT install /pkgs/replaced.deb </dev/null"; }
    file_version() { in_c "dpkg-deb -f $1 Version"; }
else
    install_first() { pm 'dnf install -y /pkgs/first.rpm'; }
    install_upgrade() { pm 'dnf install -y /pkgs/upgrade.rpm'; }
    remove_pkg() { pm 'dnf remove -y vx-cadno'; }
    replaced_install() { pm 'dnf install -y /pkgs/replaced.rpm'; }
    file_version() { in_c "rpm -qp --qf '%{VERSION}-%{RELEASE}' $1"; }
fi

# judge DESCRIPTION reports the last package operation's status, with its
# output as the diagnostic when it failed.
judge() {
    local status=$?
    if [[ $status -eq 0 ]]; then
        pass "$1"
    else
        fail "$1 (exit $status)" "$(printf '%s\n' "$LOG" | tail -n 60 | sed 's/^/#   /')"
    fi
}

unsaid() {
    if grep -qF -- "$2" <<<"$LOG"; then
        fail "$1" "$(printf '#   expected the output not to contain: %s\n' "$2"
            printf '%s\n' "$LOG" | tail -n 40 | sed 's/^/#   /')"
    else
        pass "$1"
    fi
}

said() {
    if grep -qF -- "$2" <<<"$LOG"; then
        pass "$1"
    else
        fail "$1" "$(printf '#   expected the output to contain: %s\n' "$2"
            printf '%s\n' "$LOG" | tail -n 40 | sed 's/^/#   /')"
    fi
}

SSL=/etc/puppetlabs/puppet/ssl

# -- Shared assertions -------------------------------------------------------

# payload checks what a fresh install put on disk.
payload() {
    check "both binaries are installed 0755 in /usr/bin" \
        'test "$(stat -c %a /usr/bin/vx-cadno) $(stat -c %a /usr/bin/vx-cadno-ctl)" = "755 755"'
    check "vx-cadno --version reports $VERSION" \
        "/usr/bin/vx-cadno --version | grep -E '(^| )$VERSION( |\$)'"
    check "vx-cadno-ctl --version reports $VERSION" \
        "/usr/bin/vx-cadno-ctl --version | grep -E '(^| )$VERSION( |\$)'"
    check "the puppet account exists, with no login shell" \
        'getent group puppet && getent passwd puppet | grep -E ":/etc/puppetlabs/puppet:/usr/sbin/nologin$"'
    check "both units are installed, rendered for /usr/bin" \
        'test -f /usr/lib/systemd/system/vx-cadno-first-boot.service &&
         grep -x "ExecStart=/usr/bin/vx-cadno" /usr/lib/systemd/system/vx-cadno.service &&
         ! grep -n "@BINDIR@" /usr/lib/systemd/system/vx-cadno.service'
    check "first-boot and write-ctl-config are installed executable" \
        'test -x /usr/libexec/vx-cadno/first-boot && test -x /usr/libexec/vx-cadno/write-ctl-config'
    if [[ $FORMAT == deb ]]; then
        check "the deb ships both Debian drop-ins and no record-environment" \
            'test -f /usr/lib/systemd/system/vx-cadno.service.d/00-debian.conf &&
             test -f /usr/lib/systemd/system/vx-cadno-first-boot.service.d/00-debian.conf &&
             test ! -e /usr/libexec/vx-cadno/record-environment'
    else
        check "the rpm ships record-environment and no Debian drop-ins" \
            'test -x /usr/libexec/vx-cadno/record-environment &&
             test ! -e /usr/lib/systemd/system/vx-cadno.service.d &&
             test ! -e /usr/lib/systemd/system/vx-cadno-first-boot.service.d'
    fi
    check "systemd-analyze verify accepts both units" \
        'systemd-analyze verify vx-cadno.service vx-cadno-first-boot.service'
    check "config.yaml is 0640 root:puppet" \
        'test "$(stat -c "%a %U:%G" /etc/vx-cadno/config.yaml)" = "640 root:puppet"'
    if [[ $FORMAT == rpm ]]; then
        # The deb starts the CA as it installs, so only here is this the state
        # before provisioning.
        check "no ctl.yaml before provisioning" 'test ! -e /etc/vx-cadno/ctl.yaml'
        # rpm removes only the directories a package owns (openvox-ca#640).
        check "the rpm owns /etc/vx-cadno and /usr/libexec/vx-cadno" \
            'rpm -qf /etc/vx-cadno | grep -q "^vx-cadno-" &&
             rpm -qf /usr/libexec/vx-cadno | grep -q "^vx-cadno-"'
    fi
    # The packages make this one rather than ship it, so the mode is
    # packaging/scripts/ssl-dirs's.
    check "the CA directory is 0770 puppet:puppet" \
        "test \"\$(stat -c '%a %U:%G' $SSL/ca)\" = '770 puppet:puppet'"
    check "the migration guide the takeover warning names is installed" \
        'test -s /usr/share/doc/vx-cadno/docs/migrating-from-puppet-server.md'
}

# serves NAME [CACERT] asserts the CA answers TLS on NAME:8141, verified
# against CACERT (by default the certs/ca.pem the package linked), and that
# what it serves as its CA certificate is the one in the CA directory. No -k,
# and --resolve rather than trusting whatever /etc/hosts says about NAME.
serves() {
    local cacert=${2:-$SSL/certs/ca.pem}
    check "the CA serves verifiably as $1 on 8141, trusted through $cacert" \
        "curl -fsS --resolve $1:8141:127.0.0.1 --cacert $cacert \
            https://$1:8141/puppet-ca/v1/certificate/ca -o /root/served.pem &&
         test \"\$(openssl x509 -in /root/served.pem -noout -fingerprint -sha256)\" = \
              \"\$(openssl x509 -in $SSL/ca/ca_crt.pem -noout -fingerprint -sha256)\""
}

# ctl_reaches NAME asserts that the packaged vx-cadno-ctl, run with no flags
# and no environment, reaches the packaged server (openvox-ca#639): that
# provisioning wrote /etc/vx-cadno/ctl.yaml for NAME, root's own, and that
# the CLI reading it authenticates as an admin -- list is admin-only -- and
# sees this host's own certificate.
ctl_reaches() {
    check "provisioning wrote /etc/vx-cadno/ctl.yaml 0644 root:root, for https://$1:8141" \
        "test \"\$(stat -c '%a %U:%G' /etc/vx-cadno/ctl.yaml)\" = '644 root:root' &&
         grep -x 'server_url: https://$1:8141' /etc/vx-cadno/ctl.yaml"
    check "the packaged vx-cadno-ctl lists this CA's certificates with no flags" \
        "env -i PATH=/usr/bin:/bin /usr/bin/vx-cadno-ctl list --all >/root/ctl-list.txt 2>&1 &&
         grep -q '$1' /root/ctl-list.txt || { cat /root/ctl-list.txt; false; }"
}

unit_state() {
    check "vx-cadno.service is $1 and $2" \
        "test \"\$(systemctl is-enabled vx-cadno.service 2>&1)\" = $1 &&
         test \"\$(systemctl is-active vx-cadno.service 2>&1)\" = $2"
}

# remember_ca records the CA's key and certificate digests; ca_unchanged
# asserts they still match. The takeover cases depend on byte identity: a CA
# re-minted under the same name would serve just as verifiably.
remember_ca() {
    check "the CA's certificate and key digests are recorded" \
        "sha256sum $SSL/ca/ca_crt.pem $SSL/ca/ca_key.pem >/root/ca.sha256 && test \$(wc -l </root/ca.sha256) -eq 2"
}
ca_unchanged() {
    check "the CA certificate and key are byte-identical $1" 'sha256sum -c --quiet /root/ca.sha256'
}

# remember_pid and restarted assert that an upgrade restarts the service onto
# the new package: a CA left running the old one passes every other check
# after an upgrade, because it was already serving.
remember_pid() {
    check "the running service's PID is recorded" \
        'systemctl show -p MainPID --value vx-cadno.service >/root/mainpid && test "$(cat /root/mainpid)" != 0'
}
restarted() {
    check "the upgrade restarted the service" \
        'pid=$(systemctl show -p MainPID --value vx-cadno.service) &&
         test "$pid" != 0 && test "$pid" != "$(cat /root/mainpid)"'
}

# stopped asserts that removing the package stopped both units and left no
# vx-cadno process running from the deleted binary. The unit file going is
# rpm's or dpkg's doing whatever the maintainer scripts did, so it proves
# nothing about them; these do.
stopped() {
    check "$1 stops both units and leaves no vx-cadno process" \
        '! systemctl is-active --quiet vx-cadno.service &&
         ! systemctl is-active --quiet vx-cadno-first-boot.service &&
         ! pgrep -x vx-cadno'
}

# environment NAME asserts the running service was given NAME through the
# install-time environment file. Read from the process, because a file on disk
# that the unit does not read would otherwise pass.
environment() {
    check "the running service has VX_CADNO_CERTNAME=$1 from $2" \
        "tr '\\0' '\\n' </proc/\$(systemctl show -p MainPID --value vx-cadno)/environ |
            grep -x VX_CADNO_CERTNAME=$1"
}

# place_ca DIR mints a CA into DIR with the packaged vx-cadno-ctl, unpacked
# rather than installed, before the package is: the state of a host that ran
# OpenVox Server's CA. The account is created first, as Server's own package
# would have, and owns the tree, as Server leaves it.
place_ca() {
    local unpack
    if [[ $FORMAT == deb ]]; then
        unpack='dpkg-deb -x /pkgs/first.deb /root/unpacked'
    else
        unpack='cd /root/unpacked && rpm2cpio /pkgs/first.rpm | cpio -idm --quiet'
    fi
    check "a CA is placed in $1 before install" \
        "mkdir -p /root/unpacked && ($unpack) &&
         { getent group puppet >/dev/null || groupadd --system puppet; } &&
         { getent passwd puppet >/dev/null ||
             useradd --system -g puppet -d /etc/puppetlabs/puppet -s /usr/sbin/nologin puppet; } &&
         mkdir -p $1 &&
         /root/unpacked/usr/bin/vx-cadno-ctl setup --cadir $1 --hostname foreign.example.test &&
         chown -R puppet:puppet /etc/puppetlabs"
}

# exports_crl turns the current host, already serving, into one OpenVox Server
# set up -- ssl/ca a link to the real CA directory, crl.pem a copy that nothing
# updates, puppetserver.service installed -- and follows step 8 of the migration
# guide on it (vx-cadno#825). The drop-in grants the parent of a linked CA
# directory, which made that directory read-only until the unit bind-mounted
# it: the service started and then refused every revocation. So the revocation
# is the check, and only systemd itself can make it.
exports_crl() {
    local cadir=/etc/puppetlabs/puppetserver/ca
    # The latest run's journal alone: earlier ones warned, as they should.
    local log='journalctl --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$(systemctl show -p InvocationID --value vx-cadno-first-boot.service)" >/root/first-boot.log &&
         grep -F "provisioning complete" /root/first-boot.log'
    check "the host is laid out as OpenVox Server leaves it" \
        "systemctl stop vx-cadno.service && mkdir -p ${cadir%/*} && mv $SSL/ca $cadir && ln -s $cadir $SSL/ca &&
         rm $SSL/crl.pem && install -o puppet -g puppet -m 0644 $cadir/ca_crl.pem $SSL/crl.pem &&
         printf '[Service]\nExecStart=/bin/true\n' >/etc/systemd/system/puppetserver.service"
    check "provisioning warns that no export keeps OpenVox Server's CRL current" \
        "systemctl restart vx-cadno-first-boot.service && systemctl start vx-cadno.service &&
         $log && grep -F 'checks agents against $SSL/crl.pem' /root/first-boot.log"
    # The shipped block, uncommented, with an interval short enough to wait for.
    check "the shipped file_export block is uncommented and its directory granted" \
        "sed -i -e '/^# file_export:/,\$ s/^# //' /etc/vx-cadno/config.yaml &&
         sed -i -e 's/^file_export:/&\n  interval_sec: 1/' /etc/vx-cadno/config.yaml &&
         mkdir -p /etc/systemd/system/vx-cadno.service.d &&
         printf '[Service]\nReadWritePaths=-%s\nReadOnlyPaths=-%s/private_keys -%s/certs\n' $SSL $SSL $SSL \
             >/etc/systemd/system/vx-cadno.service.d/crl-export.conf &&
         systemctl daemon-reload"
    check "provisioning no longer warns" \
        "systemctl restart vx-cadno-first-boot.service vx-cadno.service &&
         $log && ! grep -F 'checks agents against' /root/first-boot.log"
    check "a certificate can be issued and revoked through the linked CA directory" \
        "for i in \$(seq 20); do vx-cadno-ctl list >/dev/null 2>&1 && break; sleep 1; done
         vx-cadno-ctl generate --certname revoked.example.test >/root/revoked.pem &&
         vx-cadno-ctl revoke --certname revoked.example.test"
    check "and the revocation reaches the CRL OpenVox Server reads" \
        "serial=\$(openssl x509 -in /root/revoked.pem -noout -serial | cut -d= -f2) && test -n \"\$serial\" &&
         for i in \$(seq 20); do
             openssl crl -in $SSL/crl.pem -noout -text | grep -qi \"Serial Number: 0*\$serial\" && exit 0; sleep 1
         done; false"
}

# -- Symlinks under /etc/puppetlabs ------------------------------------------

# OpenVox Server keeps its CA here and makes ssl/ca a symlink to it.
SERVER_CA=/etc/puppetlabs/puppetserver/ca

# place_linked_ca puts OpenVox Server's CA and its symlink on the host as its
# own package and `puppetserver ca setup` leave them. 0750 rather than the 0770
# the packages use for the directory they make, so a package that applied its
# own mode through the symlink shows.
place_linked_ca() {
    place_ca "$SERVER_CA"
    check "$SSL/ca is OpenVox Server's symlink to it" \
        "chmod 0750 $SERVER_CA && mkdir -p $SSL && ln -s $SERVER_CA $SSL/ca &&
         chown -h puppet:puppet $SSL $SSL/ca &&
         sha256sum $SERVER_CA/ca_crt.pem $SERVER_CA/ca_key.pem >/root/ca.sha256"
}

# still_linked WHEN asserts that the symlink, the directory it points at and
# the CA in it are as place_linked_ca left them (vx-cadno#823, #837).
still_linked() {
    check "OpenVox Server's symlink and CA directory are untouched $1" \
        "ls -ld $SSL/ca $SERVER_CA
         test \"\$(readlink $SSL/ca)\" = $SERVER_CA &&
         test \"\$(stat -c '%U:%G' $SSL/ca)\" = puppet:puppet &&
         test \"\$(stat -c '%a %U:%G' $SERVER_CA)\" = '750 puppet:puppet' &&
         sha256sum -c --quiet /root/ca.sha256"
}

# linked_scenario LIST takes one host from an install beside OpenVox Server
# through every package operation, on either format. LIST is the command that
# lists the installed package's files. Each step that failed did so silently,
# with the package manager reporting success.
linked_scenario() {
    start linked ca.example.test
    if [[ $FORMAT == deb ]]; then
        check "no policy-rc.d forbids starts on this host" 'rm -f /usr/sbin/policy-rc.d'
    fi
    place_linked_ca
    install_first
    judge "installing beside OpenVox Server's CA succeeds"
    said "and says it is neither enabled nor started, naming OpenVox Server's directory" \
        "neither enabled nor started: $SERVER_CA already holds a CA"
    said "and names the migration guide" \
        "/usr/share/doc/vx-cadno/docs/migrating-from-puppet-server.md"
    unsaid "and does not suggest starting it straight away" "vx-cadno is installed but not running"
    check "and neither enables nor starts it" \
        'test "$(systemctl is-enabled vx-cadno.service)" != enabled && ! systemctl is-active --quiet vx-cadno.service'
    still_linked "after an install"
    # The helper is there to show that the listing worked: one that failed, or
    # was empty, has nothing under /etc/puppetlabs either.
    check "the package lists nothing under /etc/puppetlabs" \
        "files=\$($1) || { echo \"could not list the package: \$files\"; exit 1; }
         printf '%s\n' \"\$files\" | grep -qx /usr/libexec/vx-cadno/ssl-dirs ||
             { echo 'the listing lacks /usr/libexec/vx-cadno/ssl-dirs'; exit 1; }
         ! printf '%s\n' \"\$files\" | grep /etc/puppetlabs"

    install_upgrade
    judge "upgrading it succeeds"
    still_linked "after an upgrade"

    # Provisioning writes the node certificate through the symlink, outside the
    # tree ReadWritePaths= grants it.
    check "systemctl enable --now takes the CA over through the symlink" 'systemctl enable --now vx-cadno.service'
    serves ca.example.test
    still_linked "after taking it over"

    remove_pkg
    judge "removing the package succeeds"
    still_linked "after a removal"
    install_upgrade
    judge "reinstalling it succeeds"
    still_linked "after a reinstall"

    # The state beta1's removal left on hosts that have already upgraded to a
    # development build, or been left with it by hand: an empty directory that
    # OpenVox Server would create a new CA in.
    remove_pkg
    judge "removing the package again succeeds"
    check "$SSL/ca is an empty directory in place of the symlink" \
        "rm $SSL/ca && install -d -o puppet -g puppet -m 0770 $SSL/ca"
    install_upgrade
    judge "installing where the symlink has been lost succeeds"
    said "and says it has put the symlink back" "$SSL/ca is now a symlink to it"
    still_linked "after the repair"

    check "the symlink is lost again, with the package installed" \
        "systemctl stop vx-cadno.service vx-cadno-first-boot.service &&
         rm $SSL/ca && install -d -o puppet -g puppet -m 0770 $SSL/ca"
    check "provisioning refuses to create a second CA there" \
        "! systemctl start vx-cadno.service && test ! -e $SSL/ca/ca_crt.pem"
    check "and says how to put the symlink back" \
        "journalctl --no-pager -o cat -u vx-cadno-first-boot | grep -F 'ln -s $SERVER_CA $SSL/ca'"
    check "following it serves OpenVox Server's CA" \
        "mv $SSL/ca $SSL/ca.aside && ln -s $SERVER_CA $SSL/ca && chown -h puppet:puppet $SSL/ca &&
         systemctl restart vx-cadno-first-boot.service vx-cadno.service"
    serves ca.example.test
    still_linked "after the recovery"
}

# replace_linked_scenario NAME INSTALL replaces openvox-ca v1.0.0-beta1, which
# lists the symlink as its own directory, while it serves OpenVox Server's CA
# through it: the upgrade that lost the symlink. INSTALL is the command that
# installs /pkgs/first over it.
replace_linked_scenario() {
    start "$1" ca.example.test
    if [[ $FORMAT == deb ]]; then
        check "no policy-rc.d forbids starts on this host" 'rm -f /usr/sbin/policy-rc.d'
    fi
    place_linked_ca
    replaced_install
    judge "openvox-ca v1.0.0-beta1 installs beside OpenVox Server's CA"
    # beta1's oneshot cannot write through the symlink, so taking a CA over
    # needed a drop-in. Removed again before the swap, which would otherwise
    # decline to start vx-cadno over it.
    check "and serves it through the symlink, given write access to the directory" \
        "chmod 0750 $SERVER_CA &&
         mkdir -p /run/systemd/system/openvox-ca-first-boot.service.d &&
         printf '[Service]\nReadWritePaths=$SERVER_CA\n' >/run/systemd/system/openvox-ca-first-boot.service.d/ca.conf &&
         systemctl daemon-reload && systemctl enable --now openvox-ca.service &&
         rm -r /run/systemd/system/openvox-ca-first-boot.service.d && systemctl daemon-reload"
    still_linked "before the swap"
    pm "$2"
    judge "installing vx-cadno over it succeeds"
    still_linked "after the swap"
    unit_state enabled active
    serves ca.example.test
    check "nothing is left of the copy the preinstall took" 'test ! -e /var/lib/vx-cadno/saved-links'
    if [[ $FORMAT == deb ]]; then
        pm "$APT purge openvox-ca </dev/null"
        judge "purging openvox-ca afterwards succeeds"
        still_linked "after purging openvox-ca"
    fi
}

# linked_root_scenario NAME INSTALL is the same swap where the operator has made
# the whole ssl directory a symlink. Nothing on the host but the preinstall's
# copy says where it pointed.
linked_root_scenario() {
    start "$1" ca.example.test
    check "$SSL is a symlink to an agent's files elsewhere" \
        "mkdir -p /srv/ssl/certs /etc/puppetlabs/puppet && echo agent >/srv/ssl/certs/agent.pem &&
         ln -s /srv/ssl $SSL"
    replaced_install
    judge "openvox-ca v1.0.0-beta1 installs"
    pm "$2"
    judge "installing vx-cadno over it succeeds"
    check "the symlink still points there, and the files are intact" \
        "ls -ld $SSL; test \"\$(readlink $SSL)\" = /srv/ssl && grep -qx agent $SSL/certs/agent.pem"
    check "and the CA directory is there for the units" "test -d $SSL/ca"
}

# -- Debian ------------------------------------------------------------------
deb_scenarios() {
    # The main line: install, upgrade, remove, purge both ways, preseed.
    start main ca.example.test
    # The official image forbids starting daemons; this scenario is the host
    # that does not. policy-rc scenario below keeps one.
    check "no policy-rc.d forbids starts on this host" 'rm -f /usr/sbin/policy-rc.d'

    check "the image does not already carry ucf" '! dpkg -s ucf >/dev/null 2>&1'
    install_first
    judge "a non-interactive install succeeds"
    check "the install pulled in ucf, a declared dependency" 'dpkg -s ucf >/dev/null'
    payload
    unit_state enabled active
    check "provisioning minted a node certificate for the host's FQDN" \
        "test -f $SSL/certs/ca.example.test.pem && test \"\$(readlink $SSL/certs/vx-cadno-server.pem)\" = ca.example.test.pem"
    serves ca.example.test
    check "/etc/default/vx-cadno carries the detected name and the admin list" \
        'grep -x VX_CADNO_CERTNAME=ca.example.test /etc/default/vx-cadno &&
         grep -x VX_CADNO_PUPPET_SERVER=ca.example.test /etc/default/vx-cadno'
    environment ca.example.test /etc/default/vx-cadno
    ctl_reaches ca.example.test
    check "debconf-communicate reads the answer back" \
        'echo "get vx-cadno/ca-name" | debconf-communicate vx-cadno | grep -x "0 ca.example.test"'
    check "config.yaml is a dpkg conffile and /etc/default/vx-cadno is not" \
        "dpkg-query -W -f='\${Conffiles}\\n' vx-cadno | grep -q ' /etc/vx-cadno/config.yaml ' &&
         ! dpkg-query -W -f='\${Conffiles}\\n' vx-cadno | grep -q /etc/default/vx-cadno"
    check "ucf has registered /etc/default/vx-cadno to vx-cadno" \
        'ucfq -w /etc/default/vx-cadno | grep -q "^/etc/default/vx-cadno:vx-cadno:"'
    remember_ca

    check "config.yaml and /etc/default/vx-cadno carry a local edit" 'echo "# local edit (install-verify)" >>/etc/vx-cadno/config.yaml
          echo "# local edit (install-verify)" >>/etc/default/vx-cadno'
    remember_pid
    install_upgrade
    judge "an upgrade succeeds"
    check "the upgrade installed $(file_version /pkgs/upgrade.deb)" \
        "test \"\$(dpkg-query -W -f='\${Version}' vx-cadno)\" = '$(file_version /pkgs/upgrade.deb)'"
    check "the upgrade kept the edited config.yaml and left the new default as .dpkg-dist" \
        'grep -q "local edit (install-verify)" /etc/vx-cadno/config.yaml &&
         grep -q "build-upgrade.sh" /etc/vx-cadno/config.yaml.dpkg-dist'
    # apt's --force-confold reaches ucf as DPKG_FORCE, which outranks any
    # conflict policy the postinst could pass it, so this pins that the file
    # goes through ucf at all -- bypassing it is how an edit gets lost -- not
    # ucf's own choice. An unattended upgrade passes the same option.
    check "the upgrade kept the edit to /etc/default/vx-cadno and left the new rendering as .ucf-dist" \
        'grep -q "local edit (install-verify)" /etc/default/vx-cadno &&
         grep -q "build-upgrade.sh" /etc/default/vx-cadno.ucf-dist'
    unit_state enabled active
    restarted
    ca_unchanged "across the upgrade"
    serves ca.example.test

    remove_pkg
    judge "apt remove succeeds"
    check "apt remove leaves the unit masked" \
        'test "$(systemctl is-enabled vx-cadno.service 2>&1)" = masked'
    stopped "apt remove"
    ca_unchanged "after remove"
    check "apt remove keeps ctl.yaml, as it keeps configuration" 'test -f /etc/vx-cadno/ctl.yaml'

    install_upgrade
    judge "reinstalling after remove succeeds"
    unit_state enabled active
    ca_unchanged "after reinstall"
    serves ca.example.test

    purge_pkg
    judge "apt purge with the question at its default succeeds"
    check "the default purge keeps the CA directory" "test -f $SSL/ca/ca_key.pem"
    ca_unchanged "after the default purge"
    check "purge removes /etc/default/vx-cadno and unmasks the unit" \
        'test ! -e /etc/default/vx-cadno &&
         test "$(systemctl is-enabled vx-cadno.service 2>&1)" != masked'
    check "purge removes ctl.yaml, and /etc/vx-cadno with it" 'test ! -e /etc/vx-cadno'

    # A purge that kept the CA makes the next install a takeover, by design:
    # dpkg has forgotten the package, so nothing says whose the CA is.
    install_first
    judge "reinstalling after a purge that kept the CA succeeds"
    said "and says it is not starting the CA it found" "neither enabled nor started"
    said "naming where it found it" "$SSL/ca already holds a CA"
    check "and neither enables nor starts it" \
        'test "$(systemctl is-enabled vx-cadno.service)" != enabled && ! systemctl is-active --quiet vx-cadno.service'
    check "systemctl enable --now adopts it" 'systemctl enable --now vx-cadno.service'
    ca_unchanged "after adoption"
    serves ca.example.test

    check "purge_ca_data is preseeded true" 'echo "vx-cadno vx-cadno/purge_ca_data boolean true" | debconf-set-selections'
    purge_pkg
    judge "apt purge with purge_ca_data preseeded true succeeds"
    check "it removes the CA directory and provisioning's links" \
        "test ! -e $SSL/ca && test ! -e $SSL/certs/ca.pem && test ! -e $SSL/crl.pem &&
         test ! -e $SSL/certs/vx-cadno-server.pem && test ! -e $SSL/private_keys/vx-cadno-server.pem"
    check "and leaves the rest of the ssl tree" \
        "test -f $SSL/certs/ca.example.test.pem && test -f $SSL/private_keys/ca.example.test.pem"

    check "vx-cadno/ca-name is preseeded as named.example.test" 'echo "vx-cadno vx-cadno/ca-name string named.example.test" | debconf-set-selections'
    install_first
    judge "a preseeded install succeeds"
    unit_state enabled active
    check "it mints for the preseeded name, not the detected one" \
        "test \"\$(readlink $SSL/certs/vx-cadno-server.pem)\" = named.example.test.pem"
    check "/etc/default/vx-cadno carries the preseeded name" \
        'grep -x VX_CADNO_CERTNAME=named.example.test /etc/default/vx-cadno &&
         grep -x VX_CADNO_PUPPET_SERVER=named.example.test /etc/default/vx-cadno'
    environment named.example.test /etc/default/vx-cadno
    check "ctl.yaml names the preseeded name" \
        "grep -x 'server_url: https://named.example.test:8141' /etc/vx-cadno/ctl.yaml"
    check "debconf-communicate reads the preseeded answer back" \
        'echo "get vx-cadno/ca-name" | debconf-communicate vx-cadno | grep -x "0 named.example.test"'
    serves named.example.test

    # policy-rc.d forbidding starts, on a host whose name resolves to nothing
    # usable: the install succeeds and starts nothing, and the start that
    # follows provisions under the localhost fallback.
    start policy-rc localhost
    check "a policy-rc.d that forbids starts is in place" 'printf "#!/bin/sh\nexit 101\n" >/usr/sbin/policy-rc.d && chmod 0755 /usr/sbin/policy-rc.d'
    install_first
    judge "an install under a policy-rc.d that forbids starts succeeds"
    unit_state enabled inactive
    check "nothing was provisioned" "test ! -e $SSL/ca/ca_crt.pem"
    check "/etc/default/vx-cadno sets no name, since none was usable" \
        'test -f /etc/default/vx-cadno && ! grep -q "^VX_CADNO_" /etc/default/vx-cadno'
    localhost_fallback

    # A CA placed before install is adopted, not overwritten.
    start takeover ca.example.test
    check "no policy-rc.d forbids starts on this host" 'rm -f /usr/sbin/policy-rc.d'
    place_ca "$SSL/ca"
    remember_ca
    check "the placed CA certificate is kept to verify against" "cp $SSL/ca/ca_crt.pem /root/placed-ca.pem"
    install_first
    judge "installing onto a pre-placed CA succeeds"
    said "and does not start, naming the CA it found" "$SSL/ca already holds a CA"
    said "and the warning names the migration guide" \
        "/usr/share/doc/vx-cadno/docs/migrating-from-puppet-server.md"
    check "and neither enables nor starts it" \
        'test "$(systemctl is-enabled vx-cadno.service)" != enabled && ! systemctl is-active --quiet vx-cadno.service'
    ca_unchanged "after install"
    check "systemctl enable --now adopts it" 'systemctl enable --now vx-cadno.service'
    ca_unchanged "after adoption"
    serves ca.example.test /root/placed-ca.pem
    ctl_reaches ca.example.test

    # The other two takeover triggers, each on a first install. The first
    # purge removes the adopted CA so it cannot be the trigger; the second
    # is the default one, and keeps only the empty CA directory the
    # unstarted install left.
    check "purge_ca_data is preseeded true" 'echo "vx-cadno vx-cadno/purge_ca_data boolean true" | debconf-set-selections'
    purge_pkg
    judge "apt purge with purge_ca_data preseeded true succeeds"
    place_ca /etc/puppetlabs/puppetserver/ca
    install_first
    judge "installing beside OpenVox Server's own CA directory succeeds"
    said "and does not start, naming that directory" \
        "/etc/puppetlabs/puppetserver/ca already holds a CA"
    check "and neither enables nor starts it" \
        'test "$(systemctl is-enabled vx-cadno.service)" != enabled && ! systemctl is-active --quiet vx-cadno.service'
    purge_pkg
    judge "apt purge with the question at its default succeeds"
    check "OpenVox Server's CA directory is gone and a puppetserver.service unit is installed" 'rm -rf /etc/puppetlabs/puppetserver &&
          printf "[Service]\nExecStart=/bin/true\n" >/etc/systemd/system/puppetserver.service'
    install_first
    judge "installing where puppetserver.service is installed succeeds"
    said "and does not start, naming OpenVox Server" "OpenVox Server (puppetserver.service) is installed"
    check "and neither enables nor starts it" \
        'test "$(systemctl is-enabled vx-cadno.service)" != enabled && ! systemctl is-active --quiet vx-cadno.service'

    # OpenVox Server on the same host: its CRL, and its linked CA directory.
    start export ca.example.test
    check "no policy-rc.d forbids starts on this host" 'rm -f /usr/sbin/policy-rc.d'
    install_first
    judge "the package installs"
    exports_crl

    # vx-cadno replaces openvox-ca in one install (#738): apt removes
    # openvox-ca, keeping its configuration files, and vx-cadno's postinst
    # moves them and takes over the running service. Its CA directory is not
    # a takeover.
    start replace ca.example.test
    check "no policy-rc.d forbids starts on this host" 'rm -f /usr/sbin/policy-rc.d'
    pm "$APT install /pkgs/replaced.deb </dev/null"
    judge "openvox-ca v1.0.0-beta1 installs"
    check "and provisions and serves through its own serving links" \
        "systemctl is-active --quiet openvox-ca.service &&
         test \"\$(readlink $SSL/certs/openvox-ca-server.pem)\" = ca.example.test.pem"
    remember_ca
    check "its config.yaml and /etc/default/openvox-ca carry local edits" \
        'echo "# local edit (install-verify)" >>/etc/openvox-ca/config.yaml &&
         echo "# local edit (install-verify)" >>/etc/default/openvox-ca'
    # Answered yes before the swap, so that a swap which failed to answer it
    # no would leave the purge below deleting the CA, and ca_unchanged there
    # would fail. Left at the template's default, no, the purge keeps the CA
    # whatever the swap did, and the check could not fail.
    check "openvox-ca's purge question is preseeded yes" \
        'echo "openvox-ca openvox-ca/purge_ca_data boolean true" | debconf-set-selections'
    install_first
    judge "installing vx-cadno over it succeeds"
    check "apt removed openvox-ca and kept its configuration files" \
        "test \"\$(dpkg-query -W -f='\${db:Status-Status}' openvox-ca)\" = config-files"
    swapped .dpkg-dist
    check "the edited /etc/default/openvox-ca replaced the rendering, renamed, the rendering beside it" \
        'test ! -e /etc/default/openvox-ca &&
         grep -q "local edit (install-verify)" /etc/default/vx-cadno &&
         grep -x VX_CADNO_CERTNAME=ca.example.test /etc/default/vx-cadno &&
         ! grep -q OPENVOX_CA_ /etc/default/vx-cadno &&
         test -f /etc/default/vx-cadno.ucf-dist'
    environment ca.example.test /etc/default/vx-cadno
    check "debconf carried the name to vx-cadno/ca-name" \
        'echo "get vx-cadno/ca-name" | debconf-communicate vx-cadno | grep -x "0 ca.example.test"'
    # openvox-ca's purge asks whether to delete the CA directory, which is
    # vx-cadno's now; the swap answered it no.
    pm "$APT purge openvox-ca </dev/null"
    judge "purging openvox-ca afterwards succeeds"
    ca_unchanged "after purging openvox-ca"
    check "and leaves the serving links vx-cadno serves through" "test -L $SSL/certs/openvox-ca-server.pem"
    unit_state enabled active
    check "restarting both units on the swapped host links nothing new" \
        "systemctl restart vx-cadno-first-boot.service vx-cadno.service &&
         test ! -L $SSL/certs/vx-cadno-server.pem"
    serves ca.example.test

    linked_scenario 'dpkg -L vx-cadno'
    check "purge_ca_data is preseeded true" 'echo "vx-cadno vx-cadno/purge_ca_data boolean true" | debconf-set-selections'
    purge_pkg
    judge "apt purge with purge_ca_data preseeded true succeeds"
    still_linked "after a purge told to delete the CA"

    # apt removes openvox-ca before vx-cadno's preinst runs; dpkg -i after it.
    replace_linked_scenario replace-linked "$APT install /pkgs/first.deb </dev/null"
    replace_linked_scenario replace-linked-dpkg "DEBIAN_FRONTEND=noninteractive dpkg -i /pkgs/first.deb </dev/null"
    linked_root_scenario linked-root "DEBIAN_FRONTEND=noninteractive dpkg -i /pkgs/first.deb </dev/null"
    # Unpacked and no further, which is where a missing dependency or a lost
    # connection leaves it, with openvox-ca and the symlink gone. Then run again.
    linked_root_scenario linked-root-retried "export DEBIAN_FRONTEND=noninteractive
        dpkg --unpack /pkgs/first.deb </dev/null && test ! -e $SSL && test ! -L $SSL &&
        dpkg -i /pkgs/first.deb </dev/null"

    moved_cadir_scenario
    lost_link_scenario lost-link "an agent's CA alias goes through it" \
        "ln -s ../ca/ca_crt.pem $SSL/certs/ca.pem"
    lost_link_scenario lost-link-agent "an agent has its own CA certificate and CRL" \
        "echo agent >$SSL/certs/ca.pem && echo agent >$SSL/crl.pem &&
         ln -s ca.example.test.pem $SSL/certs/openvox-ca-server.pem"
}

# moved_cadir_scenario replaces openvox-ca where drop-ins keep the CA outside the
# ssl tree, once the operator has moved them as docs/upgrading.md says to, and an
# agent has its own files where provisioning's links were. ssl/ca was an empty
# directory, which apt has deleted, and none of that is a lost symlink.
moved_cadir_scenario() {
    start moved-cadir ca.example.test
    check "no policy-rc.d forbids starts on this host" 'rm -f /usr/sbin/policy-rc.d'
    check "/etc/puppetlabs exists" 'mkdir -p /etc/puppetlabs'
    place_ca /srv/ca
    check "openvox-ca's drop-ins keep the CA there" \
        "chown -R puppet:puppet /srv/ca && sha256sum /srv/ca/ca_crt.pem /srv/ca/ca_key.pem >/root/ca.sha256 &&
         cd /etc/systemd/system && for unit in openvox-ca openvox-ca-first-boot; do
             mkdir -p \$unit.service.d &&
             printf '[Service]\nEnvironment=OPENVOX_CA_CADIR=/srv/ca\nReadWritePaths=/srv/ca\n' >\$unit.service.d/ca.conf || exit 1
         done"
    replaced_install
    judge "openvox-ca v1.0.0-beta1 installs"
    check "and serves that CA, with $SSL/ca an empty directory" \
        "systemctl is-active openvox-ca.service && test -d $SSL/ca && test -z \"\$(ls -A $SSL/ca)\""
    check "the drop-ins move to vx-cadno's units, and an agent has its own CA certificate and CRL" \
        "cd /etc/systemd/system && for unit in ca ca-first-boot; do
             mv openvox-\$unit.service.d vx-cadno\${unit#ca}.service.d &&
             sed -i s/OPENVOX_CA_/VX_CADNO_/ vx-cadno\${unit#ca}.service.d/ca.conf || exit 1
         done
         cp --remove-destination /srv/ca/ca_crt.pem $SSL/certs/ca.pem &&
         cp --remove-destination /srv/ca/ca_crl.pem $SSL/crl.pem"
    install_first
    judge "installing vx-cadno over it with apt succeeds"
    unsaid "and reports no lost symlink" "likely a symlink"
    unit_state enabled active
    check "$SSL/ca is there again, empty" "test -d $SSL/ca && test -z \"\$(ls -A $SSL/ca)\""
    ca_unchanged "across the swap"
    check "and vx-cadno serves verifiably from it" \
        "curl -fsS --resolve ca.example.test:8141:127.0.0.1 --cacert /srv/ca/ca_crt.pem \
            https://ca.example.test:8141/puppet-ca/v1/certificate/ca >/dev/null"
}

# lost_link_scenario NAME DESCRIPTION SETUP: with apt, and a symlink to somewhere
# nothing on the host names, there is nothing to put back. What must not happen
# is an empty directory in its place with vx-cadno creating a new CA in it. SETUP
# leaves what is there to show that ssl/ca held a CA.
lost_link_scenario() {
    start "$1" ca.example.test
    check "no policy-rc.d forbids starts on this host" 'rm -f /usr/sbin/policy-rc.d'
    check "/etc/puppetlabs exists" 'mkdir -p /etc/puppetlabs'
    place_ca /srv/ca
    check "$SSL/ca is the operator's symlink to it, and $2" \
        "chown -R puppet:puppet /srv/ca && mkdir -p $SSL/certs && ln -s /srv/ca $SSL/ca &&
         $3 && chown -Rh puppet:puppet $SSL"
    replaced_install
    judge "openvox-ca v1.0.0-beta1 installs"
    check "it is enabled" 'systemctl enable openvox-ca.service'
    install_first
    judge "installing vx-cadno over it with apt succeeds"
    said "and says the symlink was most likely deleted" "likely a symlink that removing openvox-ca deleted"
    said "and that vx-cadno waits for it" "neither enabled nor started, because a symlink"
    check "and neither enables nor starts it" \
        'test "$(systemctl is-enabled vx-cadno.service)" != enabled && ! systemctl is-active --quiet vx-cadno.service'
    check "and creates no directory and no CA in its place" "test ! -e $SSL/ca && test ! -L $SSL/ca"
    check "and the CA it pointed at is intact" 'test -f /srv/ca/ca_key.pem'
}

# swapped asserts what replacing openvox-ca must carry over on either format:
# the same CA, serving, through the serving links openvox-ca provisioned, which
# the moved config.yaml still names, with that file's local edit and the new
# default beside it as $1, and nothing left in /etc/openvox-ca. Run straight
# after installing vx-cadno over a provisioned openvox-ca v1.0.0-beta1.
swapped() {
    unit_state enabled active
    ca_unchanged "across the swap"
    serves ca.example.test
    check "config.yaml moved to /etc/vx-cadno with its edit, the new default beside it as $1" \
        "grep -q 'local edit (install-verify)' /etc/vx-cadno/config.yaml &&
         test -f /etc/vx-cadno/config.yaml$1 && test ! -e /etc/openvox-ca"
    check "it still names openvox-ca's serving links, and only those are linked" \
        "grep -qx 'tls_cert: $SSL/certs/openvox-ca-server.pem' /etc/vx-cadno/config.yaml &&
         test \"\$(readlink $SSL/certs/openvox-ca-server.pem)\" = ca.example.test.pem &&
         test ! -e $SSL/certs/vx-cadno-server.pem && test ! -L $SSL/certs/vx-cadno-server.pem"
    ctl_reaches ca.example.test
}

# localhost_fallback starts the CA on a host named localhost and asserts the
# last tier of the name chain: it still provisions, under "localhost", says so
# in the marker, and serves verifiably under that name.
localhost_fallback() {
    check "starting it provisions despite no usable name" 'systemctl start vx-cadno.service'
    check "under the name localhost" \
        "test \"\$(readlink $SSL/certs/vx-cadno-server.pem)\" = localhost.pem"
    check "leaving the unresolved-certname marker" "test -s $SSL/vx-cadno-certname-unresolved"
    check "and the oneshot exited zero" \
        'test "$(systemctl show -p ExecMainStatus --value vx-cadno-first-boot)" = 0'
    serves localhost
    check "a fallback name is not written into ctl.yaml" 'test ! -e /etc/vx-cadno/ctl.yaml'
}

# -- EL ----------------------------------------------------------------------
rpm_scenarios() {
    start main ca.example.test
    check "the image does not already carry hostname" '! rpm -q hostname'
    install_first
    judge "dnf install succeeds"
    check "the install pulled in hostname, a declared dependency" 'rpm -q hostname'
    payload
    unit_state disabled inactive
    check "installing provisions nothing" "test ! -e $SSL/ca/ca_crt.pem"
    check "systemctl enable --now provisions and starts" 'systemctl enable --now vx-cadno.service'
    unit_state enabled active
    serves ca.example.test
    check "the shipped config.yaml is unmodified (rpm -V)" \
        '! rpm -V vx-cadno | grep " /etc/vx-cadno/config.yaml$"'
    check "/etc/sysconfig/vx-cadno is 0600 root:root" \
        'test "$(stat -c "%a %U:%G" /etc/sysconfig/vx-cadno)" = "600 root:root"'
    check "it records the provisioned name and the admin list" \
        'grep -x VX_CADNO_CERTNAME=ca.example.test /etc/sysconfig/vx-cadno &&
         grep -x VX_CADNO_PUPPET_SERVER=ca.example.test /etc/sysconfig/vx-cadno'
    environment ca.example.test /etc/sysconfig/vx-cadno
    ctl_reaches ca.example.test
    remember_ca

    # Once per host. A plain restart provisions nothing, so it only shows the
    # file is left alone. The run after it is the one that matters: with the
    # file and the serving links deleted it relinks the credential, as
    # re-minting under a corrected name does, which is the run first-boot
    # leaves its marker on -- so only record-environment's own record stands
    # between it and a rewrite. The service then starts without the file.
    check "the environment file's digest is recorded" 'sha256sum /etc/sysconfig/vx-cadno >/root/sysconfig.sha256'
    check "restarting an already-provisioned host leaves it unchanged" \
        'systemctl restart vx-cadno-first-boot.service vx-cadno.service && sha256sum -c --quiet /root/sysconfig.sha256'
    check "deleted, a run that relinks the serving credential does not write it again" \
        "rm /etc/sysconfig/vx-cadno $SSL/certs/vx-cadno-server.pem $SSL/private_keys/vx-cadno-server.pem &&
         systemctl restart vx-cadno-first-boot.service vx-cadno.service &&
         test -L $SSL/certs/vx-cadno-server.pem && test ! -e /etc/sysconfig/vx-cadno"
    unit_state enabled active
    serves ca.example.test

    check "config.yaml carries a local edit" 'echo "# local edit (install-verify)" >>/etc/vx-cadno/config.yaml'
    remember_pid
    install_upgrade
    judge "an upgrade succeeds"
    check "the upgrade installed $(file_version /pkgs/upgrade.rpm)" \
        "test \"\$(rpm -q --qf '%{VERSION}-%{RELEASE}' vx-cadno)\" = '$(file_version /pkgs/upgrade.rpm)'"
    check "the upgrade kept the edited config.yaml and left the new default as .rpmnew" \
        'grep -q "local edit (install-verify)" /etc/vx-cadno/config.yaml &&
         grep -q "build-upgrade.sh" /etc/vx-cadno/config.yaml.rpmnew'
    unit_state enabled active
    restarted
    ca_unchanged "across the upgrade"
    serves ca.example.test

    remove_pkg
    judge "dnf remove succeeds"
    ca_unchanged "after dnf remove"
    check "the rest of the ssl tree is intact" \
        "test -f $SSL/certs/ca.example.test.pem && test -f $SSL/private_keys/ca.example.test.pem && test -L $SSL/certs/ca.pem"
    stopped "dnf remove"
    check "dnf remove disables both units, leaving no link behind" \
        'test -z "$(find /etc/systemd/system -mindepth 2 -name "vx-cadno*" -print)" &&
         ! systemctl cat vx-cadno.service vx-cadno-first-boot.service >/dev/null 2>&1'
    check "dnf remove takes /usr/libexec/vx-cadno, and leaves ctl.yaml" \
        'test ! -e /usr/libexec/vx-cadno && test -f /etc/vx-cadno/ctl.yaml'

    start localhost localhost
    install_first
    judge "dnf install succeeds on a host with no usable name"
    check "enabling it" 'systemctl enable vx-cadno.service'
    localhost_fallback
    check "a fallback name is not recorded in /etc/sysconfig/vx-cadno" \
        'test ! -e /etc/sysconfig/vx-cadno'
    # Nothing here that the package did not ship, so nothing should outlive it.
    remove_pkg
    judge "dnf remove succeeds"
    check "dnf remove leaves neither /etc/vx-cadno nor /usr/libexec/vx-cadno behind" \
        'test ! -e /etc/vx-cadno && test ! -e /usr/libexec/vx-cadno'

    start takeover ca.example.test
    place_ca "$SSL/ca"
    remember_ca
    check "the placed CA certificate is kept to verify against" "cp $SSL/ca/ca_crt.pem /root/placed-ca.pem"
    install_first
    judge "installing onto a pre-placed CA succeeds"
    said "and names the CA it found" "$SSL/ca already holds a CA"
    unit_state disabled inactive
    ca_unchanged "after install"
    check "systemctl enable --now adopts it" 'systemctl enable --now vx-cadno.service'
    ca_unchanged "after adoption"
    serves ca.example.test /root/placed-ca.pem
    ctl_reaches ca.example.test

    # OpenVox Server on the same host: its CRL, and its linked CA directory.
    start export ca.example.test
    install_first
    judge "the package installs"
    check "enabling and starting it provisions" 'systemctl enable --now vx-cadno.service'
    exports_crl

    # vx-cadno replaces openvox-ca in one install (#738): dnf installs
    # vx-cadno, whose %post moves what openvox-ca left and takes over its
    # running service, then erases openvox-ca.
    start replace ca.example.test
    pm 'dnf install -y /pkgs/replaced.rpm'
    judge "openvox-ca v1.0.0-beta1 installs"
    check "enabling and starting it provisions" 'systemctl enable --now openvox-ca.service'
    check "it serves through its own serving links, recorded in /etc/sysconfig/openvox-ca" \
        "test \"\$(readlink $SSL/certs/openvox-ca-server.pem)\" = ca.example.test.pem &&
         grep -x OPENVOX_CA_CERTNAME=ca.example.test /etc/sysconfig/openvox-ca"
    remember_ca
    check "its config.yaml carries a local edit" 'echo "# local edit (install-verify)" >>/etc/openvox-ca/config.yaml'
    install_first
    judge "installing vx-cadno over it succeeds"
    check "dnf replaced openvox-ca" '! rpm -q openvox-ca && rpm -q vx-cadno'
    swapped .rpmnew
    check "/etc/sysconfig/openvox-ca moved to /etc/sysconfig/vx-cadno, renamed" \
        'test ! -e /etc/sysconfig/openvox-ca &&
         grep -x VX_CADNO_CERTNAME=ca.example.test /etc/sysconfig/vx-cadno &&
         grep -x VX_CADNO_PUPPET_SERVER=ca.example.test /etc/sysconfig/vx-cadno'
    check "the record that it was decided moved too, and /var/lib/openvox-ca went with openvox-ca" \
        'test -e /var/lib/vx-cadno/environment-recorded && test ! -e /var/lib/openvox-ca'
    environment ca.example.test /etc/sysconfig/vx-cadno

    linked_scenario 'rpm -ql vx-cadno'
    replace_linked_scenario replace-linked 'dnf install -y /pkgs/first.rpm'
    linked_root_scenario linked-root 'dnf install -y /pkgs/first.rpm'
}

started=$SECONDS
if [[ $FORMAT == deb ]]; then
    deb_scenarios
else
    rpm_scenarios
fi
printf '1..%d\n' "$T"
printf '# %s (%s): %d of %d failed, in %ds\n' "$FORMAT" "$DEB_ARCH" "$FAILURES" "$T" $((SECONDS - started))
[[ $FAILURES -eq 0 ]]
