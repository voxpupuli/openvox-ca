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

	"github.com/voxpupuli/openvox-ca/internal/storage"
	"github.com/voxpupuli/openvox-ca/internal/testutil"
)

// The serve command is what calls CA.WarnUnissuableSubjects; the CA package's
// own specs pin what the warning says, and this pins that the server says it.
var _ = Describe("the serve command's warning about certnames it no longer issues for", func() {
	var caDir, logPath string

	BeforeEach(func() {
		clearServerEnv()
		caDir = GinkgoT().TempDir()
		logPath = filepath.Join(GinkgoT().TempDir(), "server.log")
		bootstrapCAInDir(caDir, "ca.example.com")
		DeferCleanup(slog.SetDefault, slog.Default())
	})

	start := func() {
		GinkgoHelper()
		path := serveConfig(caDir, GinkgoT().TempDir(), "127.0.0.1", freeLoopbackPort(), false)
		appendConfig(path, fmt.Sprintf("logfile: %s\n", logPath))
		startServe(path)
	}

	// warnings returns every record of the warning in the server's log.
	warnings := func() []map[string]any {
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
			if msg, _ := entry["msg"].(string); strings.HasPrefix(msg, "The store holds certnames ending in") {
				out = append(out, entry)
			}
		}
		return out
	}

	It("logs it once at startup when the store holds a pending request for such a name", func() {
		csrPEM, err := testutil.GenerateCSR("node.example.")
		Expect(err).NotTo(HaveOccurred())
		Expect(storage.New(caDir).SaveCSR(context.Background(), "node.example.", csrPEM)).To(Succeed())

		start()

		records := warnings()
		Expect(records).To(HaveLen(1))
		Expect(records[0]).To(HaveKeyWithValue("level", "WARN"))
		Expect(records[0]).To(HaveKeyWithValue("requests", ConsistOf("node.example.")))
		Expect(records[0]).To(HaveKeyWithValue("requests_count", float64(1)))
	})

	It("does not log it when the store holds none", func() {
		start()

		Expect(warnings()).To(BeEmpty())
	})
})
