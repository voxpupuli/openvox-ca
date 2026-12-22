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
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
)

// minusOneIsUnset names the settings for which -1 is the documented spelling
// of "unset", because 0 already means something of its own: a limit that is
// switched off, a CA that may sign only leaf certificates, a predecessor
// revoked at once. Anything below -1 is still a mistake.
var minusOneIsUnset = []string{
	"ca_path_length",
	"ca_signing_concurrency",
	"csr_rate_limit",
	"ocsp_rate_limit",
	"superseded_cert_revoke_after_sec",
}

// CheckNotNegative refuses a negative number in any integer setting of cfg, a
// configuration struct such as ServerConfig, and names every one it finds.
//
// The code that uses these settings takes anything below 1 as "use the
// default", so a mistyped `crl_validity_days: -5` ran on a 30-day CRL with
// nothing said (#833).
//
// It walks the struct rather than a list of settings, so that a new integer
// setting is refused a negative value until somebody decides otherwise here.
// Structs nested by value are walked too. Slices and pointers are not:
// managed_certs and serving_cert entries validate themselves.
//
// skip names settings, by YAML key, that the caller checks later, once a flag
// has had the chance to replace the value.
func CheckNotNegative(cfg any, skip ...string) error {
	return errors.Join(negatives(reflect.Indirect(reflect.ValueOf(cfg)), "", skip)...)
}

func negatives(v reflect.Value, prefix string, skip []string) []error {
	var errs []error
	for i := range v.NumField() {
		field, value := v.Type().Field(i), v.Field(i)
		tag, _, _ := strings.Cut(field.Tag.Get("yaml"), ",")
		key := prefix + tag
		if value.Kind() == reflect.Struct {
			nested := prefix // an inline block, whose keys are its parent's
			if tag != "" {
				nested = key + "."
			}
			errs = append(errs, negatives(value, nested, skip)...)
			continue
		}
		if !value.CanInt() || value.Int() >= 0 || slices.Contains(skip, key) {
			continue
		}
		if slices.Contains(minusOneIsUnset, key) {
			if value.Int() < -1 {
				errs = append(errs, fmt.Errorf("%s must not be less than -1 (got %d): "+
					"set it to -1, or leave it unset, for the default", key, value.Int()))
			}
			continue
		}
		errs = append(errs, fmt.Errorf("%s must not be negative (got %d): "+
			"set it to 0, or leave it unset, for the default", key, value.Int()))
	}
	return errs
}
