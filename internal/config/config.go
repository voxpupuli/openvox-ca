// Copyright (C) 2026 Trevor Vaughan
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
	"errors"
	"io/fs"
	"os"
)

// ResolveConfigFile returns the config file path to use:
// cliFlag → envVar → defaultPath (unless it does not exist) → "".
//
// Only a default path that does not exist resolves to "", and so to running
// on defaults. Any other failure to stat it -- a directory the process cannot
// traverse, a path component that is not a directory, a symlink loop --
// returns the path anyway, so that the caller's attempt to read it fails and
// names the path and the reason. Treating those as absent ignored the
// operator's configuration without a word, and the server then refused on
// some later default (plain HTTP, say) with advice that pointed away from the
// real fault (openvox-ca#656).
//
// A dangling symlink at the default path still counts as absent: os.Stat
// follows it and reports fs.ErrNotExist.
func ResolveConfigFile(cliFlag, envVar, defaultPath string) string {
	if cliFlag != "" {
		return cliFlag
	}
	if v := os.Getenv(envVar); v != "" {
		return v
	}
	if _, err := os.Stat(defaultPath); errors.Is(err, fs.ErrNotExist) {
		return ""
	}
	return defaultPath
}
