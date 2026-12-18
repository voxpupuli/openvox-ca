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

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/voxpupuli/openvox-ca/internal/ca"
	"github.com/voxpupuli/openvox-ca/internal/config"
)

// ctlConfig holds all configuration for vx-cadno-ctl.
// Fields are populated from (lowest → highest priority):
//
//	built-in defaults → config file → env vars → CLI flags
type ctlConfig struct {
	ServerURL  string `yaml:"server_url"`
	CACert     string `yaml:"ca_cert"`
	ClientCert string `yaml:"client_cert"`
	ClientKey  string `yaml:"client_key"`
	Verbose    bool   `yaml:"verbose"`
	Insecure   bool   `yaml:"insecure"`
}

// retiredCtlEnv refuses the variables vx-cadno-ctl read under the prefixes
// v1.0.0-beta2 retired: its own, and the one server variable it reads too, the
// CA key passphrase that import and migrate take by default. The server's
// other old variables are the server's to refuse.
func retiredCtlEnv(environ []string) error {
	oldPassphrase := config.RetiredServerEnvPrefix + strings.TrimPrefix(ca.DefaultPassphraseEnvVar, "VX_CADNO_")
	var passphrase []string
	for _, kv := range environ {
		if strings.HasPrefix(kv, oldPassphrase+"=") {
			passphrase = append(passphrase, kv)
		}
	}
	return errors.Join(
		config.RetiredEnv(environ, config.RetiredCtlEnvPrefix, "VX_CADNO_CTL_"),
		config.RetiredEnv(passphrase, config.RetiredServerEnvPrefix, "VX_CADNO_"),
	)
}

// loadCtlConfig applies built-in defaults, optionally loads a YAML config
// file, then overlays environment variables. configFile may be "" to skip file
// loading.
func loadCtlConfig(configFile string) (*ctlConfig, error) {
	// Before the file, so that a retired OPENVOX_CA_CTL_CONFIG is reported
	// for what it is rather than as whatever the default path then does.
	if err := retiredCtlEnv(os.Environ()); err != nil {
		return nil, err
	}

	cfg := &ctlConfig{
		ServerURL: "https://localhost:8140",
	}

	if configFile != "" {
		data, err := os.ReadFile(configFile)
		if err != nil {
			return nil, fmt.Errorf("reading config file %s: %w", configFile, err)
		}
		// Strict, like the server's: a misspelt key refuses to run rather
		// than leaving the real setting at its default.
		if err := config.DecodeStrict(data, cfg, "vx-cadno-ctl"); err != nil {
			return nil, fmt.Errorf("parsing config file %s: %w", configFile, err)
		}
	}

	if err := applyCtlEnv(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

// applyCtlEnv overlays VX_CADNO_CTL_* environment variables onto cfg. A
// boolean variable whose value does not parse is an error naming it.
func applyCtlEnv(cfg *ctlConfig) error {
	if v := os.Getenv("VX_CADNO_CTL_SERVER_URL"); v != "" {
		cfg.ServerURL = v
	}
	if v := os.Getenv("VX_CADNO_CTL_CA_CERT"); v != "" {
		cfg.CACert = v
	}
	if v := os.Getenv("VX_CADNO_CTL_CLIENT_CERT"); v != "" {
		cfg.ClientCert = v
	}
	if v := os.Getenv("VX_CADNO_CTL_CLIENT_KEY"); v != "" {
		cfg.ClientKey = v
	}
	return errors.Join(
		config.EnvBool("VX_CADNO_CTL_VERBOSE", &cfg.Verbose),
		config.EnvBool("VX_CADNO_CTL_INSECURE", &cfg.Insecure),
	)
}

// resolveConfigFile delegates to the shared config.ResolveConfigFile.
var resolveConfigFile = config.ResolveConfigFile

// defaultCtlConfigFile is the file vx-cadno-ctl reads when neither --config
// nor VX_CADNO_CTL_CONFIG names one. It sits beside the server's own
// config.yaml; mage test:magefile checks that it does, and that it is spelt
// out only here.
const defaultCtlConfigFile = "/etc/vx-cadno/ctl.yaml"

// ctlConfigEnvVar names the environment variable that overrides
// defaultCtlConfigFile (and is outranked by --config).
const ctlConfigEnvVar = "VX_CADNO_CTL_CONFIG"

// retiredCtlConfigFile is where v1.0.0-beta1's CLI read its configuration by
// default. A variable rather than a constant so that specs can point it at a
// file of their own.
var retiredCtlConfigFile = filepath.Join(config.RetiredConfigDir, "ctl.yaml")

// resolveCtlConfigFile resolves the configuration file vx-cadno-ctl reads,
// from --config, VX_CADNO_CTL_CONFIG or defaultCtlConfigFile, and refuses
// while a file is left where v1.0.0-beta1 read it by default. The retired
// environment is refused first, so that a retired OPENVOX_CA_CTL_CONFIG is
// reported as itself rather than as the file it was meant to name.
func resolveCtlConfigFile(flag string) (string, error) {
	if err := retiredCtlEnv(os.Environ()); err != nil {
		return "", err
	}
	if err := config.RetiredDefaultConfig(flag, ctlConfigEnvVar, retiredCtlConfigFile, defaultCtlConfigFile); err != nil {
		return "", err
	}
	return resolveConfigFile(flag, ctlConfigEnvVar, defaultCtlConfigFile), nil
}
