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

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/voxpupuli/openvox-ca/internal/ca"
	"github.com/voxpupuli/openvox-ca/internal/storage"
)

// The server is what calls CA.LogCAKeyAdvice (#768); the CA package's
// own specs pin what the advice says and which keys it covers, and this pins
// that the server says it, once, for the CA it loaded.
var _ = Describe("the serve command's advice about a P-256 CA key", func() {
	var caDir, logPath string

	BeforeEach(func() {
		clearServerEnv()
		caDir = GinkgoT().TempDir()
		logPath = filepath.Join(GinkgoT().TempDir(), "server.log")
		DeferCleanup(slog.SetDefault, slog.Default())
	})

	// Bootstrapped before serve starts, as an established CA would be, so the
	// server's own key settings (none here) decide nothing: the advice is
	// about the key it loads.
	bootstrap := func(cfg ca.KeyConfig) {
		GinkgoHelper()
		myCA := ca.New(storage.New(caDir), ca.AutosignConfig{Mode: "off"}, "ca.example.com")
		myCA.CAKeyConfig = cfg
		Expect(myCA.Init(context.Background())).To(Succeed())
	}

	start := func() {
		GinkgoHelper()
		path := serveConfig(caDir, GinkgoT().TempDir(), "127.0.0.1", freeLoopbackPort(), false)
		appendConfig(path, fmt.Sprintf("logfile: %s\n", logPath))
		startServe(path)
	}

	advice := func() []map[string]any {
		GinkgoHelper()
		data, err := os.ReadFile(logPath)
		Expect(err).NotTo(HaveOccurred())
		var out []map[string]any
		for _, line := range bytes.Split(data, []byte("\n")) {
			if len(bytes.TrimSpace(line)) == 0 {
				continue
			}
			var entry map[string]any
			Expect(json.Unmarshal(line, &entry)).To(Succeed())
			if msg, _ := entry["msg"].(string); strings.HasPrefix(msg, "The CA key is ECDSA") {
				out = append(out, entry)
			}
		}
		return out
	}

	It("logs it once at startup for a P-256 CA", func() {
		bootstrap(ca.KeyConfig{Algo: ca.KeyAlgoECDSA, Size: 256})
		start()

		records := advice()
		Expect(records).To(HaveLen(1))
		Expect(records[0]).To(HaveKeyWithValue("level", "WARN"))
		Expect(records[0]).To(HaveKeyWithValue("curve", "P-256"))
	})

	It("does not log it for a P-384 CA", func() {
		bootstrap(ca.KeyConfig{Algo: ca.KeyAlgoECDSA, Size: 384})
		start()

		Expect(advice()).To(BeEmpty())
	})
})
