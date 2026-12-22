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

package config_test

import (
	"fmt"
	"reflect"
	"slices"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/voxpupuli/vx-cadno/internal/config"
)

// integerSettings returns the YAML key of every integer setting in t, with
// one that belongs to a nested block written "block.key".
func integerSettings(t reflect.Type) []string {
	var keys []string
	for f := range t.Fields() {
		tag, _, _ := strings.Cut(f.Tag.Get("yaml"), ",")
		switch f.Type.Kind() {
		case reflect.Int, reflect.Int64:
			keys = append(keys, tag)
		case reflect.Struct:
			for _, k := range integerSettings(f.Type) {
				if tag != "" {
					k = tag + "." + k
				}
				keys = append(keys, k)
			}
		}
	}
	return keys
}

// settingYAML is a config file that sets key, as integerSettings spells it.
func settingYAML(key string, value int) []byte {
	if block, k, nested := strings.Cut(key, "."); nested {
		return fmt.Appendf(nil, "%s:\n  %s: %d\n", block, k, value)
	}
	return fmt.Appendf(nil, "%s: %d\n", key, value)
}

var _ = Describe("CheckNotNegative", func() {
	check := func(key string, value int) error {
		GinkgoHelper()
		var cfg config.ServerConfig
		Expect(config.DecodeStrict(settingYAML(key, value), &cfg, "vx-cadno")).To(Succeed())
		return config.CheckNotNegative(&cfg)
	}

	// Every integer setting there is, so that adding one brings it here. The
	// exceptions are written out rather than read from the package: adding to
	// them should be a decision somebody can see in a diff.
	It("refuses a negative value in every integer setting, naming it", func() {
		meansUnset := []string{
			"ca_path_length", "csr_rate_limit", "ca_signing_concurrency", "ocsp_rate_limit",
			"superseded_cert_revoke_after_sec",
		}

		keys := integerSettings(reflect.TypeFor[config.ServerConfig]())
		Expect(len(keys)).To(BeNumerically(">=", 35), "has this spec stopped finding the settings? %v", keys)
		Expect(keys).To(ContainElements(meansUnset), "an exception names no setting")
		for _, key := range keys {
			Expect(check(key, 0)).To(Succeed(), key)
			switch {
			case slices.Contains(meansUnset, key):
				Expect(check(key, -1)).To(Succeed(), key)
				Expect(check(key, -2)).To(MatchError(ContainSubstring(key+" must not be less than -1 (got -2)")), key)
			default:
				Expect(check(key, -1)).To(MatchError(ContainSubstring(key+" must not be negative (got -1)")), key)
			}
		}
	})

	It("names every offender, not only the first", func() {
		cfg := config.ServerConfig{CRLValidityDays: -5, LeafValidityDays: -1}
		cfg.SQLMaxOpenConns = -3
		Expect(config.CheckNotNegative(cfg)).To(MatchError(And(
			ContainSubstring("crl_validity_days"), ContainSubstring("leaf_validity_days"),
			ContainSubstring("sql_max_open_conns"))))
	})

	It("leaves a skipped setting to the caller, and only that one", func() {
		cfg := config.ServerConfig{Port: -1, CRLValidityDays: -5}
		err := config.CheckNotNegative(cfg, "port")
		Expect(err).To(MatchError(ContainSubstring("crl_validity_days")))
		Expect(err.Error()).NotTo(ContainSubstring("port"))
	})
})
