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
	"errors"
	"fmt"
	"io/fs"
	"os"
)

// RetiredConfigDir is the directory v1.0.0-beta1 read its configuration files
// from by default, before the rename to vx-cadno (#738). Nothing reads a file
// there any more, so RetiredDefaultConfig refuses one rather than let it go
// unread.
const RetiredConfigDir = "/etc/openvox-ca"

// RetiredDefaultConfig refuses to start on the default configuration while a
// file is left at retiredPath, the path v1.0.0-beta1 read by default. It
// applies only when nothing names a file explicitly: a non-empty cliFlag, or
// envVar set to a non-empty value, is a choice the operator has made, and the
// old file is then theirs to keep.
//
// The danger is a configuration ignored without a word. A host that kept its
// file at the old path would otherwise start on the built-in defaults, or on
// whatever file sits at defaultPath: the images ship one there, so a
// container with its own file mounted at the old path would start on the
// image's instead. The packages move the file on upgrade, so a packaged host
// meets this only if something put the file back.
//
// Only fs.ErrNotExist counts as absent, as in ResolveConfigFile: a path that
// cannot be examined is reported rather than assumed empty (openvox-ca#656).
// A file that is the same file as defaultPath, through a link either way, is
// not refused, since reading the default reads it.
func RetiredDefaultConfig(cliFlag, envVar, retiredPath, defaultPath string) error {
	if cliFlag != "" || os.Getenv(envVar) != "" {
		return nil
	}
	old, err := os.Stat(retiredPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("checking %s, which v1.0.0-beta2 no longer reads: %w", retiredPath, err)
	}
	if cur, err := os.Stat(defaultPath); err == nil && os.SameFile(old, cur) {
		return nil
	}
	return fmt.Errorf("%s is no longer read: v1.0.0-beta2 moved the configuration to %s (see docs/upgrading.md). "+
		"Move the file there, or delete it if %s already holds what you want; "+
		"or name the file to use with --config or %s", retiredPath, defaultPath, defaultPath, envVar)
}
