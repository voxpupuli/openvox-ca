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

package api_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/voxpupuli/vx-cadno/internal/api"
	"github.com/voxpupuli/vx-cadno/internal/ca"
	"github.com/voxpupuli/vx-cadno/internal/storage"
	"github.com/voxpupuli/vx-cadno/internal/testutil"
)

// vx_cadno_destructive_operations_total is what docs/ca-key-security.md and
// the mixin's VxCadnoDestructiveOperationsHigh alert read in place of the
// "High rate of destructive operations detected" warning, so every route that
// takes a credential out of service has to report to it, once per subject,
// and only when it did.
var _ = Describe("OnDestructiveOperation", func() {
	var (
		ctx      = context.Background()
		myCA     *ca.CA
		backend  *storageFaultBackend
		store    *storage.StorageService
		mux      http.Handler
		reported map[string]int
	)

	BeforeEach(func() {
		dir := GinkgoT().TempDir()
		backend = newStorageFaultBackend(storage.NewFilesystemBackend(dir))
		store = storage.NewWithBackend(backend, filepath.Join(dir, "private"))
		myCA = ca.New(store, ca.AutosignConfig{Mode: "off"}, "puppet.test")
		Expect(store.EnsureDirs(ctx)).To(Succeed())
		Expect(store.SaveCAKey(ctx, cachedKeyPEM)).To(Succeed())
		Expect(store.SaveCACert(ctx, cachedCrtPEM)).To(Succeed())
		Expect(store.UpdateCRL(ctx, cachedCrlPEM)).To(Succeed())
		Expect(store.WriteSerial(ctx, "0001")).To(Succeed())
		Expect(store.TouchInventory(ctx)).To(Succeed())
		Expect(myCA.Init(ctx)).To(Succeed())

		reported = map[string]int{}
		srv := api.New(myCA)
		srv.OnDestructiveOperation = func(operation string, subjects int) {
			Expect(api.DestructiveOperations).To(ContainElement(operation),
				"the counter publishes only the listed operations at zero")
			reported[operation] += subjects
		}
		mux = srv.Routes()
	})

	issue := func(subject string) string {
		GinkgoHelper()
		csrPEM, err := testutil.GenerateCSR(subject)
		Expect(err).NotTo(HaveOccurred())
		_, err = myCA.SaveRequest(ctx, subject, csrPEM)
		Expect(err).NotTo(HaveOccurred())
		certPEM, err := myCA.Sign(ctx, subject)
		Expect(err).NotTo(HaveOccurred())
		block, _ := pem.Decode(certPEM)
		Expect(block).NotTo(BeNil())
		cert, err := x509.ParseCertificate(block.Bytes)
		Expect(err).NotTo(HaveOccurred())
		return strings.ToUpper(cert.SerialNumber.Text(16))
	}

	serve := func(method, path, body string) int {
		GinkgoHelper()
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, withClientCert(httptest.NewRequest(method, path, strings.NewReader(body)),
			&x509.Certificate{Subject: pkix.Name{CommonName: "admin.test"}}))
		return rec.Code
	}

	It("counts a revocation by subject", func() {
		issue("node1.test")
		Expect(serve("PUT", "/puppet-ca/v1/certificate_status/node1.test",
			`{"desired_state":"revoked"}`)).To(Equal(http.StatusNoContent))
		Expect(reported).To(Equal(map[string]int{"revoke": 1}))
	})

	It("counts a revocation by serial", func() {
		// A superseded certificate, which the route revokes without force.
		old := issue("node1.test")
		Expect(store.DeleteCert(ctx, "node1.test")).To(Succeed())
		issue("node1.test")

		Expect(serve("PUT", "/puppet-ca/v1/certificate_status_by_serial/"+old,
			`{"desired_state":"revoked"}`)).To(Equal(http.StatusNoContent))
		Expect(reported).To(Equal(map[string]int{"revoke": 1}))
	})

	It("counts a clean", func() {
		issue("node1.test")
		Expect(serve("DELETE", "/puppet-ca/v1/certificate_status/node1.test", "")).
			To(Equal(http.StatusNoContent))
		Expect(reported).To(Equal(map[string]int{"clean": 1}))
	})

	It("counts a bulk clean once per subject it removed", func() {
		// Per subject, not per request, so that one request removing the
		// whole fleet reads as the whole fleet; and only the subjects it
		// removed, so a list of names that were never there reads as nothing.
		issue("node1.test")
		issue("node2.test")
		Expect(serve("PUT", "/puppet-ca/v1/clean",
			`{"certnames":["node1.test","node2.test","absent.test"]}`)).To(Equal(http.StatusOK))
		Expect(reported).To(Equal(map[string]int{"bulk-clean": 2}))
	})

	It("counts a bulk clean as one request towards the per-client warning", func() {
		// The alert description, the metric help and docs/ca-key-security.md
		// tell a responder that a single bulk clean does not log the warning.
		names := make([]string, 6)
		for i := range names {
			names[i] = fmt.Sprintf("node%d.test", i)
			issue(names[i])
		}
		body, err := json.Marshal(map[string][]string{"certnames": names})
		Expect(err).NotTo(HaveOccurred())
		var logs bytes.Buffer
		orig := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
		DeferCleanup(func() { slog.SetDefault(orig) })
		const warning = "High rate of destructive operations detected"

		Expect(serve("PUT", "/puppet-ca/v1/clean", string(body))).To(Equal(http.StatusOK))
		Expect(reported).To(Equal(map[string]int{"bulk-clean": 6}))
		Expect(logs.String()).NotTo(ContainSubstring(warning))

		// Five more requests make six, which is what trips it. Each removes a
		// subject, so this does not depend on how an empty clean counts.
		cleanOne := func(name string) {
			issue(name)
			Expect(serve("PUT", "/puppet-ca/v1/clean", fmt.Sprintf(`{"certnames":[%q]}`, name))).
				To(Equal(http.StatusOK))
		}
		for i := range 4 {
			cleanOne(fmt.Sprintf("later%d.test", i))
		}
		Expect(logs.String()).NotTo(ContainSubstring(warning))
		cleanOne("later4.test")
		Expect(reported).To(Equal(map[string]int{"bulk-clean": 11}))
		Expect(logs.String()).To(ContainSubstring(warning))
	})

	It("counts a clean that revoked the certificate and could not delete it", func() {
		// Out of service all the same, so a fault that stops only the deletes
		// must not hide a run of them.
		issue("node1.test")
		issue("node2.test")
		backend.del[storage.CertKey("node1.test")] = errStorageDown
		backend.del[storage.CertKey("node2.test")] = errStorageDown
		var logs bytes.Buffer
		orig := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
		DeferCleanup(func() { slog.SetDefault(orig) })

		Expect(serve("DELETE", "/puppet-ca/v1/certificate_status/node1.test", "")).
			To(Equal(http.StatusServiceUnavailable))
		Expect(serve("PUT", "/puppet-ca/v1/clean", `{"certnames":["node2.test"]}`)).
			To(Equal(http.StatusOK))
		Expect(reported).To(Equal(map[string]int{"clean": 1, "bulk-clean": 1}))
		Expect(logs.String()).To(ContainSubstring(
			`msg="Clean failed" subject=node1.test client.cn=admin.test`), "who took it out of service")
	})

	It("counts nothing for a clean that took nothing out of service", func() {
		issue("node1.test")
		csrPEM, err := testutil.GenerateCSR("pending.test")
		Expect(err).NotTo(HaveOccurred())
		Expect(store.SaveCSR(ctx, "pending.test", csrPEM)).To(Succeed())
		backend.put[storage.KeyCRL] = errStorageDown
		backend.del[storage.CSRKey("pending.test")] = errStorageDown
		for _, subject := range []string{"node1.test", "pending.test"} {
			Expect(serve("DELETE", "/puppet-ca/v1/certificate_status/"+subject, "")).
				To(Equal(http.StatusServiceUnavailable))
			Expect(serve("PUT", "/puppet-ca/v1/clean", `{"certnames":["`+subject+`"]}`)).
				To(Equal(http.StatusOK))
		}
		Expect(reported).To(BeEmpty())
	})

	It("counts nothing for a request that removed nothing", func() {
		Expect(serve("DELETE", "/puppet-ca/v1/certificate_status/absent.test", "")).
			To(Equal(http.StatusNotFound))
		Expect(serve("PUT", "/puppet-ca/v1/certificate_status/absent.test",
			`{"desired_state":"revoked"}`)).To(Equal(http.StatusNotFound))
		Expect(serve("PUT", "/puppet-ca/v1/certificate_status_by_serial/ABCDEF",
			`{"desired_state":"revoked"}`)).To(Equal(http.StatusNotFound))
		Expect(serve("PUT", "/puppet-ca/v1/clean", `{"certnames":["absent.test"]}`)).
			To(Equal(http.StatusOK))
		Expect(reported).To(BeEmpty())
	})

	It("lists exactly the operations the routes report", func() {
		// The label values are public API from v1.0.0-beta2, and the high-rate
		// warning's operation attribute spells them the same way so the two
		// can be joined.
		Expect(api.DestructiveOperations).To(ConsistOf("revoke", "clean", "bulk-clean"))
	})
})
