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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/voxpupuli/vx-cadno/internal/api"
	"github.com/voxpupuli/vx-cadno/internal/ca"
	"github.com/voxpupuli/vx-cadno/internal/storage"
	"github.com/voxpupuli/vx-cadno/internal/testutil"
)

const highRateWarning = "High rate of destructive operations detected"

// storeNodeCerts gives each named node a certificate signed by the CA
// certificate, in storage and in the inventory, and returns their serials in
// order. They share one key and skip the CSR, so a spec that needs enough nodes
// to cross the per-client threshold does not pay for an RSA key for each.
func storeNodeCerts(ctx context.Context, c *ca.CA, names ...string) []string {
	GinkgoHelper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	Expect(err).NotTo(HaveOccurred())
	serials := make([]string, 0, len(names))
	for _, name := range names {
		number, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 100))
		Expect(err).NotTo(HaveOccurred())
		tmpl := &x509.Certificate{
			SerialNumber: number,
			Subject:      pkix.Name{CommonName: name},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, c.CACert, &key.PublicKey, c.CAKey)
		Expect(err).NotTo(HaveOccurred())
		Expect(c.Storage.SaveCert(ctx, name,
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))).To(Succeed())
		serial := strings.ToUpper(number.Text(16))
		Expect(c.Storage.AppendInventoryRecord(ctx,
			storage.FormatInventoryLine(serial, tmpl.NotBefore, tmpl.NotAfter, name), nil)).To(Succeed())
		serials = append(serials, serial)
	}
	return serials
}

// nodeNames returns n certnames starting with prefix.
func nodeNames(prefix string, n int) []string {
	names := make([]string, n)
	for i := range names {
		names[i] = fmt.Sprintf("%s%d.test", prefix, i)
	}
	return names
}

// bulkCleanBody is a PUT /clean body naming names.
func bulkCleanBody(names ...string) string {
	GinkgoHelper()
	body, err := json.Marshal(map[string][]string{"certnames": names})
	Expect(err).NotTo(HaveOccurred())
	return string(body)
}

// vx_cadno_destructive_operations_total is what docs/ca-key-security.md and
// the mixin's VxCadnoDestructiveOperationsHigh alert read in place of the
// "High rate of destructive operations detected" warning. So each route has to
// report what it changed about a node, and the same change has to count the
// same whichever route made it (#883).
var _ = Describe("OnDestructiveOperation", func() {
	var (
		ctx      = context.Background()
		dir      string
		myCA     *ca.CA
		backend  *storageFaultBackend
		store    *storage.StorageService
		mux      http.Handler
		reported map[string]int
	)

	BeforeEach(func() {
		dir = GinkgoT().TempDir()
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
		srv.OnDestructiveOperation = func(operation string, nodes int) {
			Expect(api.DestructiveOperations).To(ContainElement(operation),
				"the counter publishes only the listed operations at zero")
			Expect(nodes).To(BeNumerically(">", 0))
			reported[operation] += nodes
		}
		mux = srv.Routes()
	})

	pending := func(subject string) {
		GinkgoHelper()
		csrPEM, err := testutil.GenerateCSR(subject)
		Expect(err).NotTo(HaveOccurred())
		Expect(store.SaveCSR(ctx, subject, csrPEM)).To(Succeed())
	}

	// loseInventory removes the inventory with its MAC, as a partial restore
	// does. With the MAC left behind, the missing file is tampering instead.
	loseInventory := func() {
		GinkgoHelper()
		inventory := storage.New(dir).InventoryPath()
		Expect(os.Remove(inventory)).To(Succeed())
		Expect(os.Remove(filepath.Join(filepath.Dir(inventory), ".inventory.hmac"))).To(Succeed())
	}

	serve := func(method, path, body string) int {
		GinkgoHelper()
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, withClientCert(httptest.NewRequest(method, path, strings.NewReader(body)),
			&x509.Certificate{Subject: pkix.Name{CommonName: "admin.test"}}))
		return rec.Code
	}

	const status = "/puppet-ca/v1/certificate_status/"
	revoke := func(subject string) int {
		GinkgoHelper()
		return serve("PUT", status+subject, `{"desired_state":"revoked"}`)
	}
	revokeSerial := func(serial string) int {
		GinkgoHelper()
		return serve("PUT", "/puppet-ca/v1/certificate_status_by_serial/"+serial,
			`{"desired_state":"revoked","force":true}`)
	}

	// The ways to clean one node. Each returns whether the clean finished: a
	// bulk clean answers 200 either way.
	cleanOne := func(subject string) bool {
		GinkgoHelper()
		code := serve("DELETE", status+subject, "")
		Expect(code).To(Or(Equal(http.StatusNoContent), Equal(http.StatusServiceUnavailable)))
		return code == http.StatusNoContent
	}
	cleanBulk := func(subject string) bool {
		GinkgoHelper()
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest("PUT", "/puppet-ca/v1/clean",
			strings.NewReader(bulkCleanBody(subject))))
		Expect(rec.Code).To(Equal(http.StatusOK))
		var body ca.CleanResult
		Expect(json.Unmarshal(rec.Body.Bytes(), &body)).To(Succeed())
		return len(body.Cleaned) == 1
	}
	// What `puppetserver ca clean` sends.
	revokeThenClean := func(subject string) bool {
		GinkgoHelper()
		Expect(revoke(subject)).To(Equal(http.StatusNoContent))
		return cleanOne(subject)
	}

	captureLogs := func() *bytes.Buffer {
		var logs bytes.Buffer
		orig := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
		DeferCleanup(func() { slog.SetDefault(orig) })
		return &logs
	}

	DescribeTable("counts cleaning a node with a signed certificate as one revoke and one clean",
		func(clean func(string) bool) {
			storeNodeCerts(ctx, myCA, "node1.test")
			Expect(clean("node1.test")).To(BeTrue())
			Expect(reported).To(Equal(map[string]int{"revoke": 1, "clean": 1}))
		},
		Entry("through PUT and then DELETE", revokeThenClean),
		Entry("through DELETE alone", cleanOne),
		Entry("through PUT /clean", cleanBulk),
	)

	DescribeTable("counts cleaning a certificate the inventory has lost as one of each too",
		// It is revoked by its own serial, not by looking the subject up.
		func(clean func(string) bool) {
			storeNodeCerts(ctx, myCA, "node1.test")
			loseInventory()
			Expect(clean("node1.test")).To(BeTrue())
			Expect(reported).To(Equal(map[string]int{"revoke": 1, "clean": 1}))
		},
		Entry("through DELETE", cleanOne),
		Entry("through PUT /clean", cleanBulk),
	)

	It("counts a bulk clean once per node it changed", func() {
		// Per node, not per request, so that one request removing the whole
		// fleet reads as the whole fleet; and only what it changed, so a list of
		// names that were never there reads as nothing.
		storeNodeCerts(ctx, myCA, "node1.test", "node2.test")
		pending("pending.test")
		Expect(serve("PUT", "/puppet-ca/v1/clean",
			bulkCleanBody("node1.test", "node2.test", "pending.test", "absent.test"))).To(Equal(http.StatusOK))
		Expect(reported).To(Equal(map[string]int{"revoke": 2, "clean": 3}))
	})

	It("counts a revocation by subject, and nothing for repeating it", func() {
		storeNodeCerts(ctx, myCA, "node1.test")
		Expect(revoke("node1.test")).To(Equal(http.StatusNoContent))
		Expect(reported).To(Equal(map[string]int{"revoke": 1}))
		Expect(revoke("node1.test")).To(Equal(http.StatusNoContent))
		Expect(reported).To(Equal(map[string]int{"revoke": 1}))
	})

	It("counts a revocation by serial, and nothing for repeating it", func() {
		serial := storeNodeCerts(ctx, myCA, "node1.test")[0]
		Expect(revokeSerial(serial)).To(Equal(http.StatusNoContent))
		Expect(reported).To(Equal(map[string]int{"revoke": 1}))
		Expect(revokeSerial(serial)).To(Equal(http.StatusNoContent))
		Expect(reported).To(Equal(map[string]int{"revoke": 1}))
	})

	DescribeTable("counts cleaning an already revoked certificate as a clean alone",
		func(clean func(string) bool) {
			storeNodeCerts(ctx, myCA, "node1.test")
			Expect(myCA.Revoke(ctx, "node1.test")).To(BeTrue(), "not through the API, so not counted")
			Expect(clean("node1.test")).To(BeTrue())
			Expect(reported).To(Equal(map[string]int{"clean": 1}))
		},
		Entry("through DELETE", cleanOne),
		Entry("through PUT /clean", cleanBulk),
	)

	DescribeTable("counts deleting a pending request as a clean alone",
		func(clean func(string) bool) {
			pending("pending.test")
			Expect(clean("pending.test")).To(BeTrue())
			Expect(reported).To(Equal(map[string]int{"clean": 1}))
		},
		Entry("through DELETE /certificate_status", cleanOne),
		Entry("through PUT /clean", cleanBulk),
		Entry("through DELETE /certificate_request", func(subject string) bool {
			return serve("DELETE", "/puppet-ca/v1/certificate_request/"+subject, "") == http.StatusNoContent
		}),
	)

	DescribeTable("counts the revoke of a clean that could not delete, and the clean of the retry",
		func(clean func(string) bool) {
			// Out of service all the same, so a fault that stops only the
			// deletes must not hide a run of them.
			storeNodeCerts(ctx, myCA, "node1.test")
			backend.del[storage.CertKey("node1.test")] = errStorageDown
			Expect(clean("node1.test")).To(BeFalse())
			Expect(reported).To(Equal(map[string]int{"revoke": 1}))

			clear(backend.del)
			Expect(clean("node1.test")).To(BeTrue())
			Expect(reported).To(Equal(map[string]int{"revoke": 1, "clean": 1}))
		},
		Entry("through DELETE", cleanOne),
		Entry("through PUT /clean", cleanBulk),
	)

	DescribeTable("counts the certificate a clean deleted, and the pending request the retry deleted",
		// Two cleans for one node, because each request deleted something.
		func(clean func(string) bool) {
			storeNodeCerts(ctx, myCA, "node1.test")
			pending("node1.test")
			backend.del[storage.CSRKey("node1.test")] = errStorageDown
			Expect(clean("node1.test")).To(BeFalse())
			Expect(reported).To(Equal(map[string]int{"revoke": 1, "clean": 1}))

			clear(backend.del)
			Expect(clean("node1.test")).To(BeTrue())
			Expect(reported).To(Equal(map[string]int{"revoke": 1, "clean": 2}))
		},
		Entry("through DELETE", cleanOne),
		Entry("through PUT /clean", cleanBulk),
	)

	It("names who made a clean that failed", func() {
		storeNodeCerts(ctx, myCA, "node1.test")
		backend.del[storage.CertKey("node1.test")] = errStorageDown
		logs := captureLogs()
		Expect(cleanOne("node1.test")).To(BeFalse())
		Expect(logs.String()).To(ContainSubstring(
			`msg="Clean failed" subject=node1.test client.cn=admin.test`))
	})

	Context("when a renewal left the node a second working certificate", func() {
		var replacement *x509.Certificate

		BeforeEach(func() {
			myCA.SupersedeAfter = time.Hour
			res, err := myCA.Generate(ctx, "node1.test", nil)
			Expect(err).NotTo(HaveOccurred())
			block, _ := pem.Decode(res.CertificatePEM)
			Expect(block).NotTo(BeNil())
			cert, err := x509.ParseCertificate(block.Bytes)
			Expect(err).NotTo(HaveOccurred())
			renewed, err := myCA.AutoRenew(ctx, cert)
			Expect(err).NotTo(HaveOccurred())
			block, _ = pem.Decode(renewed)
			Expect(block).NotTo(BeNil())
			replacement, err = x509.ParseCertificate(block.Bytes)
			Expect(err).NotTo(HaveOccurred())
			Expect(myCA.PendingSupersessions(ctx)).To(Equal(1))
		})

		DescribeTable("counts the node once, though both are revoked",
			func(act func(string) bool, want map[string]int) {
				Expect(act("node1.test")).To(BeTrue())
				Expect(myCA.PendingSupersessions(ctx)).To(BeZero(), "both were revoked")
				Expect(reported).To(Equal(want))
			},
			Entry("through PUT", func(subject string) bool { return revoke(subject) == http.StatusNoContent },
				map[string]int{"revoke": 1}),
			Entry("through DELETE", cleanOne, map[string]int{"revoke": 1, "clean": 1}),
			Entry("through PUT /clean", cleanBulk, map[string]int{"revoke": 1, "clean": 1}),
		)

		DescribeTable("counts the node when only the older certificate was still to be revoked",
			func(act func(string) bool, want map[string]int) {
				// By serial, which leaves the older one alone.
				Expect(myCA.RevokeSerial(ctx, replacement.SerialNumber.Text(16), true)).To(BeTrue())
				Expect(myCA.PendingSupersessions(ctx)).To(Equal(1))

				Expect(act("node1.test")).To(BeTrue())
				Expect(myCA.PendingSupersessions(ctx)).To(BeZero())
				Expect(reported).To(Equal(want))
			},
			Entry("through PUT", func(subject string) bool { return revoke(subject) == http.StatusNoContent },
				map[string]int{"revoke": 1}),
			Entry("through DELETE", cleanOne, map[string]int{"revoke": 1, "clean": 1}),
			Entry("through PUT /clean", cleanBulk, map[string]int{"revoke": 1, "clean": 1}),
		)

		// The superseded certificate is revoked first, so a request can revoke
		// it and then fail. That credential is out of service all the same.
		DescribeTable("counts the node when only the older certificate could be revoked",
			func(act func(string) bool) {
				crlWrites := 0
				backend.before = func(op, key string) error {
					if op == "put" && key == storage.KeyCRL {
						if crlWrites++; crlWrites == 2 {
							return errStorageDown
						}
					}
					return nil
				}
				Expect(act("node1.test")).To(BeFalse())
				Expect(crlWrites).To(Equal(2))
				Expect(reported).To(Equal(map[string]int{"revoke": 1}))
			},
			Entry("through PUT", func(subject string) bool { return revoke(subject) == http.StatusNoContent }),
			Entry("through DELETE", cleanOne),
			Entry("through PUT /clean", cleanBulk),
		)

		It("counts it when the inventory no longer lists the subject", func() {
			// A 404, and still a revocation.
			loseInventory()
			Expect(revoke("node1.test")).To(Equal(http.StatusNotFound))
			Expect(reported).To(Equal(map[string]int{"revoke": 1}))
		})

		It("counts the node once when a bulk clean names it twice and changes it both times", func() {
			// The first pass revokes the older certificate and fails. The second
			// revokes the newer one and deletes it, but not the request beside
			// it, which the third deletes.
			pending("node1.test")
			crlWrites, csrDeletes := 0, 0
			backend.before = func(op, key string) error {
				switch {
				case op == "put" && key == storage.KeyCRL:
					if crlWrites++; crlWrites == 2 {
						return errStorageDown
					}
				case op == "delete" && key == storage.CSRKey("node1.test"):
					if csrDeletes++; csrDeletes == 1 {
						return errStorageDown
					}
				}
				return nil
			}
			Expect(serve("PUT", "/puppet-ca/v1/clean",
				bulkCleanBody("node1.test", "node1.test", "node1.test"))).To(Equal(http.StatusOK))
			Expect(crlWrites).To(Equal(3))
			Expect(csrDeletes).To(Equal(2))
			Expect(reported).To(Equal(map[string]int{"revoke": 1, "clean": 1}))
		})
	})

	It("counts nothing for a clean that changed nothing", func() {
		storeNodeCerts(ctx, myCA, "node1.test")
		pending("pending.test")
		backend.put[storage.KeyCRL] = errStorageDown
		backend.del[storage.CSRKey("pending.test")] = errStorageDown
		for _, subject := range []string{"node1.test", "pending.test"} {
			Expect(cleanOne(subject)).To(BeFalse())
			Expect(cleanBulk(subject)).To(BeFalse())
		}
		Expect(serve("DELETE", "/puppet-ca/v1/certificate_request/pending.test", "")).
			To(Equal(http.StatusServiceUnavailable))
		Expect(reported).To(BeEmpty())
	})

	It("counts nothing for a request that found nothing", func() {
		Expect(serve("DELETE", status+"absent.test", "")).To(Equal(http.StatusNotFound))
		Expect(serve("DELETE", "/puppet-ca/v1/certificate_request/absent.test", "")).
			To(Equal(http.StatusNotFound))
		Expect(revoke("absent.test")).To(Equal(http.StatusNotFound))
		Expect(revokeSerial("ABCDEF")).To(Equal(http.StatusNotFound))
		Expect(cleanBulk("absent.test")).To(BeFalse())
		Expect(reported).To(BeEmpty())
	})

	It("lists exactly the operations the routes report", func() {
		// The label values are public API from v1.0.0-beta2, and the high-rate
		// warning's operation attribute spells revoke the same way so the two
		// can be joined.
		Expect(api.DestructiveOperations).To(ConsistOf("revoke", "clean"))
	})

	Describe("the per-client warning", func() {
		warnings := func(logs *bytes.Buffer) int { return strings.Count(logs.String(), highRateWarning) }

		It("is logged once for a bulk clean that revokes more than five nodes, naming the client", func() {
			names := nodeNames("node", 7)
			storeNodeCerts(ctx, myCA, names...)
			logs := captureLogs()
			Expect(serve("PUT", "/puppet-ca/v1/clean", bulkCleanBody(names...))).To(Equal(http.StatusOK))
			Expect(reported).To(Equal(map[string]int{"revoke": 7, "clean": 7}))
			Expect(warnings(logs)).To(Equal(1), "once for the request, not once per node")
			Expect(logs.String()).To(MatchRegexp(highRateWarning +
				`[^\n]*client\.cn=admin\.test[^\n]*client\.domain=unattributed[^\n]*operation=revoke`))
		})

		It("counts nodes across requests, so the sixth logs it however it was revoked", func() {
			names := nodeNames("node", 6)
			storeNodeCerts(ctx, myCA, names...)
			logs := captureLogs()
			Expect(serve("PUT", "/puppet-ca/v1/clean", bulkCleanBody(names[:3]...))).To(Equal(http.StatusOK))
			Expect(revokeThenClean(names[3])).To(BeTrue(), "one node, in two requests")
			Expect(cleanOne(names[4])).To(BeTrue())
			Expect(reported).To(Equal(map[string]int{"revoke": 5, "clean": 5}))
			Expect(warnings(logs)).To(BeZero())
			Expect(revoke(names[5])).To(Equal(http.StatusNoContent))
			Expect(warnings(logs)).To(Equal(1))
		})

		It("ignores cleans that revoked nothing", func() {
			names := nodeNames("node", 6)
			storeNodeCerts(ctx, myCA, names...)
			for _, name := range names {
				Expect(myCA.Revoke(ctx, name)).To(BeTrue())
			}
			logs := captureLogs()
			Expect(serve("PUT", "/puppet-ca/v1/clean", bulkCleanBody(names...))).To(Equal(http.StatusOK))
			Expect(reported).To(Equal(map[string]int{"clean": 6}))
			Expect(warnings(logs)).To(BeZero())
		})
	})
})
