// Copyright (C) 2026 Chris Boot
// Copyright (C) 2026 Vox Pupuli and contributors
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
	"regexp"
	"slices"
	"strings"
)

// envNameShape is a variable name with nothing in it but what a name can be
// written with in a shell or a unit. A name outside it is not reported: it is
// not a misspelt setting, and may carry a value that lost its "=".
var envNameShape = regexp.MustCompile(`^[A-Za-z0-9_]+$`)

// UnknownEnv returns, sorted, the names under prefix that environ sets and
// known does not hold, given an environment as os.Environ returns it. Names
// only, for the caller to log: a value may be a credential.
//
// A misspelt variable is otherwise ignored without a word:
// VX_CADNO_ENCRYPT_CAKEY=true bootstrapped a CA with a plaintext key (#833).
// The caller warns rather than refuses, because an environment is shared:
// other programs may use names under the same prefix, where a config file
// holds nothing but this program's keys.
//
// Left alone are a name that starts with one of skipPrefixes, one that is
// empty, which the binaries treat as unset, and one with the shape of a
// Kubernetes service link, which nobody set by hand.
func UnknownEnv(environ []string, prefix string, known []string, skipPrefixes ...string) []string {
	var names []string
	for _, entry := range environ {
		name, value, ok := strings.Cut(entry, "=")
		if !ok || value == "" || !strings.HasPrefix(name, prefix) || !envNameShape.MatchString(name) ||
			slices.Contains(known, name) || isServiceLink(name, value) ||
			slices.ContainsFunc(skipPrefixes, func(p string) bool { return strings.HasPrefix(name, p) }) {
			continue
		}
		names = append(names, name)
	}
	slices.Sort(names)
	return slices.Compact(names)
}
