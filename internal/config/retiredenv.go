// Copyright (C) 2026 Chris Boot
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License along
// with this program; if not, write to the Free Software Foundation, Inc.,
// 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.

package config

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Environment prefixes v1.0.0-beta1 read, before the rename to vx-cadno
// (#738). Nothing reads a variable under either any more, so RetiredEnv
// refuses one rather than let a setting the operator meant go unread.
const (
	RetiredServerEnvPrefix = "OPENVOX_CA_"
	RetiredCtlEnvPrefix    = "OPENVOX_CA_CTL_"
)

// retiredEnvName is the shape of a variable RetiredEnv considers: the prefix
// is checked separately, and anything else in the name is what a variable
// either binary reads could be spelt with. A name outside it was never one of
// ours, and is never echoed into the error.
var retiredEnvName = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)

// serviceLinkName matches the names Kubernetes gives the Docker-link variables
// it sets for each Service in a pod's namespace when service links are on:
// <SVC>_SERVICE_HOST, <SVC>_SERVICE_PORT and <SVC>_SERVICE_PORT_<PORTNAME>,
// and <SVC>_PORT_<port>_<PROTO> with its _PROTO, _PORT and _ADDR forms. A
// Service named openvox-ca, or openvox-ca-anything, produces them under the
// retired prefix without the operator setting anything.
var serviceLinkName = regexp.MustCompile(
	`_(SERVICE_HOST|SERVICE_PORT(_[A-Z0-9_]+)?|PORT_[0-9]+_(TCP|UDP|SCTP)(_PROTO|_PORT|_ADDR)?)$`)

// serviceLinkPortValue is the value of <SVC>_PORT, the one link variable whose
// name is also a setting (the listen port) and so has to be told apart by
// what it holds: a URL where the setting holds a number.
var serviceLinkPortValue = regexp.MustCompile(`^(tcp|udp|sctp)://`)

// isServiceLink reports whether name=value has the shape of a Kubernetes
// service-link variable.
func isServiceLink(name, value string) bool {
	return serviceLinkName.MatchString(name) ||
		(strings.HasSuffix(name, "_PORT") && serviceLinkPortValue.MatchString(value))
}

// RetiredEnv refuses an environment, given as os.Environ returns it, that sets
// a variable under oldPrefix. The error names every such variable together with
// the name it now has under newPrefix, and never its value, which may be a
// credential. A variable whose name also starts with one of skipPrefixes is
// left alone, as is one that is empty (the binaries treat empty as unset) or
// has the shape of a Kubernetes service link.
//
// A variable ignored without a word is the danger this exists for: a
// forgotten OPENVOX_CA_STORAGE_BACKEND would start the server on the default
// filesystem backend rather than the database it was meant to use.
func RetiredEnv(environ []string, oldPrefix, newPrefix string, skipPrefixes ...string) error {
	var names []string
	for _, entry := range environ {
		name, value, ok := strings.Cut(entry, "=")
		if !ok || value == "" || !strings.HasPrefix(name, oldPrefix) || !retiredEnvName.MatchString(name) {
			continue
		}
		if slices.ContainsFunc(skipPrefixes, func(p string) bool { return strings.HasPrefix(name, p) }) {
			continue
		}
		if isServiceLink(name, value) {
			continue
		}
		names = append(names, name)
	}
	if len(names) == 0 {
		return nil
	}
	slices.Sort(names)
	names = slices.Compact(names)
	renames := make([]string, len(names))
	for i, name := range names {
		renames[i] = fmt.Sprintf("%s to %s", name, newPrefix+strings.TrimPrefix(name, oldPrefix))
	}
	return fmt.Errorf("the environment sets %s, which is no longer read: v1.0.0-beta2 renamed the %s* "+
		"variables to %s* (see docs/upgrading.md). Rename %s",
		strings.Join(names, ", "), oldPrefix, newPrefix, strings.Join(renames, ", "))
}
