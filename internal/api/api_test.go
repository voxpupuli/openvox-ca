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

package api_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/voxpupuli/vx-cadno/internal/api"
	"github.com/voxpupuli/vx-cadno/internal/ca"
	"github.com/voxpupuli/vx-cadno/internal/storage"
	"github.com/voxpupuli/vx-cadno/internal/testutil"
)

var (
	cachedKeyPEM []byte
	cachedCrtPEM []byte
	cachedCrlPEM []byte
)

var _ = BeforeSuite(func() {
	var err error
	cachedKeyPEM, cachedCrtPEM, cachedCrlPEM, err = testutil.GenerateTestCA()
	Expect(err).NotTo(HaveOccurred())
})

var _ = Describe("API Workflow", func() {
	var (
		tmpDir string
		myCA   *ca.CA
		server *api.Server
		mux    http.Handler
	)

	BeforeEach(func() {
		var err error
		tmpDir, err = os.MkdirTemp("", "vx-cadno-api-test")
		Expect(err).NotTo(HaveOccurred())

		store := storage.New(tmpDir)
		myCA = ca.New(store, ca.AutosignConfig{Mode: "off"}, "puppet.test")

		// Pre-seed CA
		err = store.EnsureDirs(context.Background())
		Expect(err).NotTo(HaveOccurred())
		Expect(store.SaveCAKey(context.Background(), cachedKeyPEM)).To(Succeed())
		Expect(store.SaveCACert(context.Background(), cachedCrtPEM)).To(Succeed())
		Expect(store.UpdateCRL(context.Background(), cachedCrlPEM)).To(Succeed())

		// Also pre-seed Serial and Inventory which are normally created by bootstrapCA
		Expect(store.WriteSerial(context.Background(), "0001")).To(Succeed())
		Expect(store.TouchInventory(context.Background())).To(Succeed())

		err = myCA.Init(context.Background())
		Expect(err).NotTo(HaveOccurred())

		server = api.New(myCA)
		mux = server.Routes()
	})

	AfterEach(func() {
		os.RemoveAll(tmpDir)
	})

	// autosignFixture builds a CA that autosigns everything submitted, for the
	// specs whose refusal only fires in the signing path. It returns the routes
	// and the store, so a spec can also assert what was not issued.
	autosignFixture := func() (http.Handler, *storage.StorageService) {
		GinkgoHelper()
		dir := GinkgoT().TempDir()
		store := storage.New(dir)
		autoCA := ca.New(store, ca.AutosignConfig{Mode: "true"}, "puppet.test")

		ctx := context.Background()
		Expect(store.EnsureDirs(ctx)).To(Succeed())
		Expect(store.SaveCAKey(ctx, cachedKeyPEM)).To(Succeed())
		Expect(store.SaveCACert(ctx, cachedCrtPEM)).To(Succeed())
		Expect(store.UpdateCRL(ctx, cachedCrlPEM)).To(Succeed())
		Expect(store.WriteSerial(ctx, "0001")).To(Succeed())
		Expect(store.TouchInventory(ctx)).To(Succeed())
		Expect(autoCA.Init(ctx)).To(Succeed())
		return api.New(autoCA).Routes(), store
	}

	Context("CRL reissue endpoint", func() {
		parseCRL := func(pemBytes []byte) *x509.RevocationList {
			block, _ := pem.Decode(pemBytes)
			Expect(block).NotTo(BeNil())
			crl, err := x509.ParseRevocationList(block.Bytes)
			Expect(err).NotTo(HaveOccurred())
			return crl
		}

		It("returns 409 with the actionable message when the stored CRL is not ours", func() {
			// The 409 translation is a documented contract in docs/api.md, and
			// nothing exercised it: deleting the errors.Is branch restores the
			// bare 500 that the review identified as the defect, with the CA-layer
			// specs still green — they only prove ReissueCRL returns the sentinel.
			// The message content is the whole point, so assert it, not just the code.
			ctx := context.Background()
			Expect(myCA.Storage.UpdateCRL(ctx, foreignCRL())).To(Succeed())

			req := httptest.NewRequest("PUT", "/certificate_revocation_list/ca", nil)
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusConflict))
			Expect(rr.Body.String()).To(ContainSubstring("needs a restart"))
		})

		It("keeps the generic 500 generic when the failure is not the sentinel", func() {
			// The other arm of the same branch. It matters that this one does
			// *not* surface err.Error(): the sentinel's message is written for
			// an operator, and everything else is internal detail on a route
			// reachable from the network. A regression that replaced this with
			// err.Error() -- the obvious "improvement" once the sibling arm
			// shows a real message -- would leak storage internals, and no
			// existing spec drives ReissueCRL into a non-sentinel failure.
			ctx := context.Background()
			Expect(myCA.Storage.UpdateCRL(ctx, []byte("not a PEM block at all"))).To(Succeed())

			req := httptest.NewRequest("PUT", "/certificate_revocation_list/ca", nil)
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusInternalServerError))
			Expect(rr.Body.String()).To(ContainSubstring("failed to reissue CRL"))
			Expect(rr.Body.String()).NotTo(ContainSubstring("PEM"),
				"the generic arm must not surface the underlying error")
		})

		It("answers 503, not 404, when the re-signed CRL cannot be read back", func() {
			// The re-sign has landed by the time the handler reads it back, so
			// a storage fault there is neither "CRL not found" nor a failed
			// reissue. The fault arms only once the CRL is written, which
			// keeps ReissueCRL's own read of the old CRL working.
			ctx := context.Background()
			dir := GinkgoT().TempDir()
			backend := &readBackFaultBackend{Backend: storage.NewFilesystemBackend(dir), key: storage.KeyCRL}
			store := storage.NewWithBackend(backend, filepath.Join(dir, "private"))
			Expect(store.EnsureDirs(ctx)).To(Succeed())
			Expect(store.SaveCAKey(ctx, cachedKeyPEM)).To(Succeed())
			Expect(store.SaveCACert(ctx, cachedCrtPEM)).To(Succeed())
			Expect(store.WriteSerial(ctx, "0001")).To(Succeed())
			Expect(store.TouchInventory(ctx)).To(Succeed())
			Expect(backend.Backend.Put(ctx, storage.KeyCRL, cachedCrlPEM, storage.BlobPublic)).To(Succeed())
			faultCA := ca.New(store, ca.AutosignConfig{Mode: "off"}, "puppet.test")
			Expect(faultCA.Init(ctx)).To(Succeed())
			Expect(backend.written.Load()).To(BeFalse(), "Init must not have rewritten the CRL, or the fault is armed early")

			logBuf := &bytes.Buffer{}
			orig := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelWarn})))
			DeferCleanup(func() { slog.SetDefault(orig) })

			rr := httptest.NewRecorder()
			api.New(faultCA).Routes().ServeHTTP(rr, httptest.NewRequest("PUT", "/certificate_revocation_list/ca", nil))
			Expect(backend.written.Load()).To(BeTrue(), "the re-sign must have been written")
			Expect(rr.Code).To(Equal(http.StatusServiceUnavailable))
			Expect(rr.Body.String()).To(ContainSubstring("the CRL was re-signed but could not be read back"))
			Expect(rr.Body.String()).NotTo(ContainSubstring("backend unavailable"),
				"the cause can name storage paths, so it stays out of the response")
			Expect(logBuf.String()).To(ContainSubstring("backend unavailable"))
		})

		It("re-signs the CRL on PUT and returns the fresh CRL", func() {
			getReq := httptest.NewRequest("GET", "/certificate_revocation_list/ca", nil)
			getRR := httptest.NewRecorder()
			mux.ServeHTTP(getRR, getReq)
			Expect(getRR.Code).To(Equal(http.StatusOK))
			before := parseCRL(getRR.Body.Bytes())

			putReq := httptest.NewRequest("PUT", "/certificate_revocation_list/ca", nil)
			putRR := httptest.NewRecorder()
			mux.ServeHTTP(putRR, putReq)
			Expect(putRR.Code).To(Equal(http.StatusOK))

			after := parseCRL(putRR.Body.Bytes())
			Expect(after.Number.Cmp(before.Number)).To(Equal(1))
			Expect(after.NextUpdate).To(BeTemporally(">", time.Now()))
		})
	})

	Context("Certificate Request", func() {
		var (
			subject string
			csrPEM  []byte
		)

		BeforeEach(func() {
			subject = "api-node"
			var err error
			csrPEM, err = testutil.GenerateCSR(subject)
			Expect(err).NotTo(HaveOccurred())
		})

		It("gives revoke the same actionable 409 as reissue-crl, and shows what clean does instead", func() {
			// The revoke branch changes only the response body — the status is
			// 409 either way — so a status-code assertion cannot see a revert,
			// and revoke is the boundary an operator reaches far more often
			// than reissue-crl. In this state the CA cannot record revocations
			// at all.
			//
			// Clean is different, and this spec exists partly to record why: it
			// deliberately swallows the revoke failure and proceeds with the
			// delete, so it answers 204 rather than 409. That means the
			// certificate is removed while still unrevoked. A branch keying on
			// the sentinel in handleDeleteStatus would be dead code.
			ctx := context.Background()

			// Sign a certificate so revoke/clean get past their lookups.
			req := httptest.NewRequest("PUT", "/certificate_request/"+subject, bytes.NewReader(csrPEM))
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusOK))
			signBody, _ := json.Marshal(api.PutStatusBody{DesiredState: "signed"})
			req = httptest.NewRequest("PUT", "/certificate_status/"+subject, bytes.NewReader(signBody))
			rr = httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusNoContent))

			// Replace the stored CRL with one this CA did not sign.
			Expect(myCA.Storage.UpdateCRL(ctx, foreignCRL())).To(Succeed())

			revokeBody, _ := json.Marshal(api.PutStatusBody{DesiredState: "revoked"})
			req = httptest.NewRequest("PUT", "/certificate_status/"+subject, bytes.NewReader(revokeBody))
			rr = httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusConflict))
			Expect(rr.Body.String()).To(ContainSubstring("needs a restart"),
				"revoke must carry the diagnosis, not a bare conflict")

			req = httptest.NewRequest("DELETE", "/certificate_status/"+subject, nil)
			rr = httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusNoContent),
				"clean proceeds with the delete despite the failed revoke")
		})

		It("should handle the full certificate lifecycle", func() {
			// 1. PUT /certificate_request/{subject}
			req := httptest.NewRequest("PUT", "/certificate_request/"+subject, bytes.NewReader(csrPEM))
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusOK))

			// 2. GET /certificate_status/{subject} (Should be 'requested')
			req = httptest.NewRequest("GET", "/certificate_status/"+subject, nil)
			rr = httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusOK))

			var statusResp api.CertStatusResponse
			err := json.Unmarshal(rr.Body.Bytes(), &statusResp)
			Expect(err).NotTo(HaveOccurred())
			Expect(statusResp.State).To(Equal("requested"))
			Expect(statusResp.Name).To(Equal(subject))

			// 3. PUT /certificate_status/{subject} (Sign it)
			body := api.PutStatusBody{DesiredState: "signed"}
			bodyBytes, _ := json.Marshal(body)
			req = httptest.NewRequest("PUT", "/certificate_status/"+subject, bytes.NewReader(bodyBytes))
			rr = httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusNoContent))

			// 4. GET /certificate_status/{subject} (Should be 'signed')
			req = httptest.NewRequest("GET", "/certificate_status/"+subject, nil)
			rr = httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusOK))

			err = json.Unmarshal(rr.Body.Bytes(), &statusResp)
			Expect(err).NotTo(HaveOccurred())
			Expect(statusResp.State).To(Equal("signed"))

			// 5. PUT /certificate_status/{subject} (Revoke it)
			body = api.PutStatusBody{DesiredState: "revoked"}
			bodyBytes, _ = json.Marshal(body)
			req = httptest.NewRequest("PUT", "/certificate_status/"+subject, bytes.NewReader(bodyBytes))
			rr = httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusNoContent))
		})
	})

	Context("Negative Tests", func() {
		It("should return 404 for missing status", func() {
			req := httptest.NewRequest("GET", "/certificate_status/missing-node", nil)
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusNotFound))
		})

		It("should return 400 for invalid subject on GET", func() {
			req := httptest.NewRequest("GET", "/certificate_status/Invalid%2FName", nil)
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusBadRequest))
		})

		// End-to-end path-traversal rejection: a certname carrying directory
		// traversal must be rejected at the boundary (400), confirming that Go's
		// PathValue URL-decoding combined with ValidateSubject fails closed before
		// the subject ever reaches storage. Covers both percent-encoded and literal
		// "../" forms.
		It("should return 400 for a percent-encoded traversal certname on GET status", func() {
			req := httptest.NewRequest("GET", "/puppet-ca/v1/certificate_status/..%2f..%2fetc%2fpasswd", nil)
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusBadRequest))
		})

		// Literal "../" never reaches the handler: net/http.ServeMux path-cleans
		// "/certificate_status/.." to "/" and answers with a redirect BEFORE
		// dispatching to the handler, so the traversal segment is collapsed by the
		// standard library and never reaches ValidateSubject or storage. The
		// security guarantee is that it is neither served as a status (200) nor
		// triggers a server error (500) — the traversal is neutralised and
		// redirected to the cleaned root path. The exact redirect status is a
		// ServeMux implementation detail that changed across Go versions (301
		// Moved Permanently through Go 1.25, 307 Temporary Redirect from Go 1.26),
		// so we assert the 3xx class and the safe Location rather than a fixed code.
		It("neutralises a literal '..' traversal certname on GET status (no 200/500)", func() {
			req := httptest.NewRequest("GET", "/certificate_status/..", nil)
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).NotTo(Equal(http.StatusOK))
			Expect(rr.Code).NotTo(Equal(http.StatusInternalServerError))
			Expect(rr.Code).To(BeNumerically(">=", http.StatusMultipleChoices)) // 300
			Expect(rr.Code).To(BeNumerically("<", http.StatusBadRequest))       // 400
			Expect(rr.Header().Get("Location")).To(Equal("/"))
		})

		It("should return 400 for invalid subject on PUT status", func() {
			body := api.PutStatusBody{DesiredState: "signed"}
			bodyBytes, _ := json.Marshal(body)
			req := httptest.NewRequest("PUT", "/certificate_status/Invalid%2FName", bytes.NewReader(bodyBytes))
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusBadRequest))
		})

		It("should return 400 for invalid desired_state", func() {
			body := api.PutStatusBody{DesiredState: "destroyed"}
			bodyBytes, _ := json.Marshal(body)
			req := httptest.NewRequest("PUT", "/certificate_status/valid-node", bytes.NewReader(bodyBytes))
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusBadRequest))
		})

		It("should return 400 for malformed JSON", func() {
			req := httptest.NewRequest("PUT", "/certificate_status/valid-node", bytes.NewReader([]byte("{bad-json")))
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusBadRequest))
		})
	})

	Context("GET endpoints", func() {
		var (
			subject string
			csrPEM  []byte
		)

		BeforeEach(func() {
			subject = "get-node"
			var err error
			csrPEM, err = testutil.GenerateCSR(subject)
			Expect(err).NotTo(HaveOccurred())
		})

		It("should return the pending CSR PEM via GET /certificate_request/{subject}", func() {
			req := httptest.NewRequest("PUT", "/certificate_request/"+subject, bytes.NewReader(csrPEM))
			httptest.NewRecorder() // discard
			mux.ServeHTTP(httptest.NewRecorder(), req)

			req = httptest.NewRequest("GET", "/certificate_request/"+subject, nil)
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusOK))
			Expect(rr.Body.String()).To(ContainSubstring("CERTIFICATE REQUEST"))
		})

		It("should return 404 for a missing CSR", func() {
			req := httptest.NewRequest("GET", "/certificate_request/ghost-node", nil)
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusNotFound))
		})

		It("should return the signed cert PEM via GET /certificate/{subject}", func() {
			mux.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("PUT", "/certificate_request/"+subject, bytes.NewReader(csrPEM)))
			body, _ := json.Marshal(api.PutStatusBody{DesiredState: "signed"})
			mux.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("PUT", "/certificate_status/"+subject, bytes.NewReader(body)))

			req := httptest.NewRequest("GET", "/certificate/"+subject, nil)
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusOK))
			Expect(rr.Body.String()).To(ContainSubstring("CERTIFICATE"))
		})

		It("should return the CA cert PEM via GET /certificate/ca", func() {
			req := httptest.NewRequest("GET", "/certificate/ca", nil)
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusOK))
			Expect(rr.Body.String()).To(ContainSubstring("CERTIFICATE"))
		})

		It("should return 404 for a missing signed cert", func() {
			req := httptest.NewRequest("GET", "/certificate/ghost-node", nil)
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusNotFound))
		})

		It("should return the CRL PEM via GET /certificate_revocation_list/ca", func() {
			req := httptest.NewRequest("GET", "/certificate_revocation_list/ca", nil)
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusOK))
			Expect(rr.Body.String()).To(ContainSubstring("X509 CRL"))
		})

		Context("when the CRL cannot be read", func() {
			// docs/api.md documents 404 for a missing CRL and 503 for a
			// storage failure, where OpenVox Server answers 500. Before #688
			// every read error answered 404, so an outage looked like a CA
			// that had never published a CRL.
			var (
				backend *getFaultBackend
				handler http.Handler
			)

			BeforeEach(func() {
				ctx := context.Background()
				dir := GinkgoT().TempDir()
				backend = &getFaultBackend{Backend: storage.NewFilesystemBackend(dir), fail: map[string]bool{}}
				store := storage.NewWithBackend(backend, filepath.Join(dir, "private"))
				Expect(store.EnsureDirs(ctx)).To(Succeed())
				Expect(store.SaveCAKey(ctx, cachedKeyPEM)).To(Succeed())
				Expect(store.SaveCACert(ctx, cachedCrtPEM)).To(Succeed())
				Expect(store.UpdateCRL(ctx, cachedCrlPEM)).To(Succeed())
				Expect(store.WriteSerial(ctx, "0001")).To(Succeed())
				Expect(store.TouchInventory(ctx)).To(Succeed())
				faultCA := ca.New(store, ca.AutosignConfig{Mode: "off"}, "puppet.test")
				Expect(faultCA.Init(ctx)).To(Succeed())
				handler = api.New(faultCA).Routes()
			})

			getCRL := func() *httptest.ResponseRecorder {
				rr := httptest.NewRecorder()
				handler.ServeHTTP(rr, httptest.NewRequest("GET", "/certificate_revocation_list/ca", nil))
				return rr
			}

			It("answers 404 when the CRL is missing", func() {
				Expect(getCRL().Code).To(Equal(http.StatusOK), "unfaulted, the CRL is served")
				Expect(backend.Delete(context.Background(), storage.KeyCRL)).To(Succeed())
				rr := getCRL()
				Expect(rr.Code).To(Equal(http.StatusNotFound))
				Expect(rr.Body.String()).To(ContainSubstring("CRL not found"))
			})

			It("answers 503, with the cause in the log and not the body, when reading the CRL fails", func() {
				Expect(getCRL().Code).To(Equal(http.StatusOK), "unfaulted, the CRL is served")
				logBuf := &bytes.Buffer{}
				orig := slog.Default()
				slog.SetDefault(slog.New(slog.NewTextHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelWarn})))
				DeferCleanup(func() { slog.SetDefault(orig) })

				backend.fail[storage.KeyCRL] = true
				rr := getCRL()
				Expect(rr.Code).To(Equal(http.StatusServiceUnavailable))
				Expect(rr.Body.String()).To(ContainSubstring("could not read the CRL; see the server log"))
				Expect(rr.Body.String()).NotTo(ContainSubstring("backend unavailable"),
					"the cause can name storage paths, so it stays out of the response")
				Expect(logBuf.String()).To(ContainSubstring("backend unavailable"))
			})
		})

		It("serves the whole stored chain, not just this CA's own block", func() {
			// The point of chain preservation is that the chain reaches an
			// agent: Puppet's default certificate_revocation = chain makes the
			// agent parse all of it. Every other spec verifies storage state;
			// this is the one that would catch a future change normalising the
			// response to a single block, which would break full-chain
			// revocation checking fleet-wide.
			ctx := context.Background()
			stored, err := myCA.Storage.GetCRL(ctx)
			Expect(err).NotTo(HaveOccurred())

			// Append a second, unrelated CRL as an ancestor would appear.
			ancestorKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			Expect(err).NotTo(HaveOccurred())
			tmpl := &x509.Certificate{
				SerialNumber:          big.NewInt(99),
				Subject:               pkix.Name{CommonName: "Ancestor CA"},
				NotBefore:             time.Now().Add(-time.Hour),
				NotAfter:              time.Now().Add(24 * time.Hour),
				KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
				BasicConstraintsValid: true,
				IsCA:                  true,
			}
			der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &ancestorKey.PublicKey, ancestorKey)
			Expect(err).NotTo(HaveOccurred())
			ancestorCert, err := x509.ParseCertificate(der)
			Expect(err).NotTo(HaveOccurred())
			crlDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
				Number:     big.NewInt(3),
				ThisUpdate: time.Now().UTC(),
				NextUpdate: time.Now().UTC().Add(24 * time.Hour),
			}, ancestorCert, ancestorKey)
			Expect(err).NotTo(HaveOccurred())
			ancestorCRL := pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: crlDER})

			Expect(myCA.Storage.UpdateCRL(ctx, append(append([]byte{}, stored...), ancestorCRL...))).To(Succeed())

			req := httptest.NewRequest("GET", "/certificate_revocation_list/ca", nil)
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusOK))

			blocks := 0
			rest := rr.Body.Bytes()
			for {
				var block *pem.Block
				block, rest = pem.Decode(rest)
				if block == nil {
					break
				}
				if block.Type == "X509 CRL" {
					blocks++
				}
			}
			Expect(blocks).To(Equal(2), "the response must carry every stored CRL block")
		})

		It("should return 304 Not Modified when CRL has not changed since If-Modified-Since", func() {
			req := httptest.NewRequest("GET", "/certificate_revocation_list/ca", nil)
			req.Header.Set("If-Modified-Since", time.Now().Add(1*time.Hour).UTC().Format(http.TimeFormat))
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusNotModified))
		})

		It("should return 200 when CRL was modified after If-Modified-Since", func() {
			req := httptest.NewRequest("GET", "/certificate_revocation_list/ca", nil)
			req.Header.Set("If-Modified-Since", time.Now().Add(-1*time.Hour).UTC().Format(http.TimeFormat))
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusOK))
		})
	})

	Context("Status edge cases", func() {
		It("should report state=revoked for a revoked certificate", func() {
			subject := "revoked-api-node"
			csrPEM, err := testutil.GenerateCSR(subject)
			Expect(err).NotTo(HaveOccurred())

			mux.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("PUT", "/certificate_request/"+subject, bytes.NewReader(csrPEM)))
			body, _ := json.Marshal(api.PutStatusBody{DesiredState: "signed"})
			mux.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("PUT", "/certificate_status/"+subject, bytes.NewReader(body)))
			body, _ = json.Marshal(api.PutStatusBody{DesiredState: "revoked"})
			mux.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("PUT", "/certificate_status/"+subject, bytes.NewReader(body)))

			req := httptest.NewRequest("GET", "/certificate_status/"+subject, nil)
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusOK))
			var resp api.CertStatusResponse
			Expect(json.Unmarshal(rr.Body.Bytes(), &resp)).To(Succeed())
			Expect(resp.State).To(Equal("revoked"))
		})

	})

	// OpenVox Server's duplicate-certificate policy. The agent's SSL state
	// machine reads a 400 from this endpoint as "keep waiting for the
	// certificate" and any other non-2xx status as fatal, so the status code is
	// the contract here, and the body is upstream's text word for word.
	Context("duplicate certificate requests", func() {
		put := func(subject string) *httptest.ResponseRecorder {
			GinkgoHelper()
			csrPEM, err := testutil.GenerateCSR(subject)
			Expect(err).NotTo(HaveOccurred())
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, httptest.NewRequest("PUT", "/certificate_request/"+subject, bytes.NewReader(csrPEM)))
			return rr
		}
		setState := func(subject, state string) {
			GinkgoHelper()
			body, _ := json.Marshal(api.PutStatusBody{DesiredState: state})
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, httptest.NewRequest("PUT", "/certificate_status/"+subject, bytes.NewReader(body)))
			Expect(rr.Code).To(Equal(http.StatusNoContent), "PUT certificate_status %s: %s", state, rr.Body.String())
		}

		DescribeTable("answers 400 with OpenVox Server's body",
			func(subject string, held []string, word string) {
				Expect(put(subject).Code).To(Equal(http.StatusOK), "first submission")
				for _, state := range held {
					setState(subject, state)
				}

				rr := put(subject)
				Expect(rr.Code).To(Equal(http.StatusBadRequest))
				Expect(rr.Body.String()).To(Equal(
					subject + " already has a " + word + " certificate; ignoring certificate request\n"))
			},
			Entry("for a subject with a pending CSR", "dup-requested", nil, "requested"),
			Entry("for a subject with a signed certificate", "dup-signed", []string{"signed"}, "signed"),
			Entry("for a subject with a revoked certificate", "dup-revoked", []string{"signed", "revoked"}, "revoked"),
		)

		// A waiting agent resubmits on every poll, so a pending CSR is the
		// ordinary state of a node awaiting manual signing; only a certificate
		// that needs cleaning is worth a warning.
		DescribeTable("logs the refusal at a level matching what it needs from the operator",
			func(subject string, held []string, level, word string) {
				Expect(put(subject).Code).To(Equal(http.StatusOK), "first submission")
				for _, state := range held {
					setState(subject, state)
				}

				var buf bytes.Buffer
				orig := slog.Default()
				slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo})))
				defer slog.SetDefault(orig)

				Expect(put(subject).Code).To(Equal(http.StatusBadRequest))
				var line string
				for _, l := range strings.Split(buf.String(), "\n") {
					if strings.Contains(l, `msg="SaveRequest refused: duplicate certificate request"`) {
						line = l
					}
				}
				Expect(line).To(ContainSubstring("level="+level), "log: %s", buf.String())
				Expect(line).To(ContainSubstring("subject=" + subject))
				Expect(line).To(ContainSubstring("state=" + word))
				// Only a refusal that needs the operator says what to do.
				if level == "WARN" {
					Expect(line).To(ContainSubstring("vx-cadno-ctl clean"))
				} else {
					Expect(line).NotTo(ContainSubstring("remedy="))
				}
			},
			Entry("INFO for a pending CSR", "dup-log-requested", nil, "INFO", "requested"),
			Entry("WARN for a signed certificate", "dup-log-signed", []string{"signed"}, "WARN", "signed"),
			Entry("WARN for a revoked certificate", "dup-log-revoked", []string{"signed", "revoked"}, "WARN", "revoked"),
		)

		It("accepts a CSR again once the subject has been cleaned", func() {
			subject := "dup-cleaned"
			Expect(put(subject).Code).To(Equal(http.StatusOK))
			setState(subject, "signed")
			Expect(put(subject).Code).To(Equal(http.StatusBadRequest))

			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, httptest.NewRequest("DELETE", "/certificate_status/"+subject, nil))
			Expect(rr.Code).To(Equal(http.StatusNoContent))

			Expect(put(subject).Code).To(Equal(http.StatusOK))
		})

		It("answers 200 and replaces the pending CSR when allow_duplicate_certs is set", func() {
			myCA.AllowDuplicateCerts = true
			subject := "dup-allowed"
			Expect(put(subject).Code).To(Equal(http.StatusOK))
			first, err := myCA.Storage.GetCSR(context.Background(), subject)
			Expect(err).NotTo(HaveOccurred())

			Expect(put(subject).Code).To(Equal(http.StatusOK))
			second, err := myCA.Storage.GetCSR(context.Background(), subject)
			Expect(err).NotTo(HaveOccurred())
			Expect(second).NotTo(Equal(first), "the second CSR should have replaced the first")
		})

		DescribeTable("answers 200 and queues the CSR beside a held certificate when allow_duplicate_certs is set",
			func(subject string, held []string) {
				myCA.AllowDuplicateCerts = true
				Expect(put(subject).Code).To(Equal(http.StatusOK), "first submission")
				for _, state := range held {
					setState(subject, state)
				}
				get := func() string {
					GinkgoHelper()
					rr := httptest.NewRecorder()
					mux.ServeHTTP(rr, httptest.NewRequest("GET", "/certificate/"+subject, nil))
					Expect(rr.Code).To(Equal(http.StatusOK))
					return rr.Body.String()
				}
				certBefore := get()

				Expect(put(subject).Code).To(Equal(http.StatusOK))
				Expect(myCA.Storage.HasCSR(context.Background(), subject)).To(BeTrue(), "the CSR should be queued")
				Expect(get()).To(Equal(certBefore), "the held certificate is still the one served")
			},
			Entry("for a subject with a signed certificate", "dup-allowed-signed", []string{"signed"}),
			Entry("for a subject with a revoked certificate", "dup-allowed-revoked", []string{"signed", "revoked"}),
		)
	})

	Context("Prefixed paths (/puppet-ca/v1/)", func() {
		It("should serve GET /puppet-ca/v1/certificate_status/{subject}", func() {
			req := httptest.NewRequest("GET", "/puppet-ca/v1/certificate_status/missing-node", nil)
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusNotFound))
		})

		It("should serve GET /puppet-ca/v1/certificate_revocation_list/ca", func() {
			req := httptest.NewRequest("GET", "/puppet-ca/v1/certificate_revocation_list/ca", nil)
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusOK))
			Expect(rr.Body.String()).To(ContainSubstring("X509 CRL"))
		})

		It("should serve PUT /puppet-ca/v1/certificate_request/{subject}", func() {
			subject := "prefixed-node"
			csrPEM, err := testutil.GenerateCSR(subject)
			Expect(err).NotTo(HaveOccurred())

			req := httptest.NewRequest("PUT", "/puppet-ca/v1/certificate_request/"+subject, bytes.NewReader(csrPEM))
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusOK))
		})
	})

	Context("Invalid subject validation", func() {
		It("should return 400 for invalid subject on GET /certificate/{subject}", func() {
			// URL-encoded slash becomes %2F; Go's mux passes it decoded, so use double-dot instead.
			req := httptest.NewRequest("GET", "/certificate/a..b", nil)
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusBadRequest))
		})

		It("should return 400 for invalid subject on GET /certificate_request/{subject}", func() {
			req := httptest.NewRequest("GET", "/certificate_request/a..b", nil)
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusBadRequest))
		})

		It("should return 400 for invalid subject on PUT /certificate_request/{subject}", func() {
			// A well-formed CSR, so only the subject can be refused.
			csrPEM, err := testutil.GenerateCSR("valid-node")
			Expect(err).NotTo(HaveOccurred())
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, httptest.NewRequest("PUT", "/certificate_request/a..b", bytes.NewReader(csrPEM)))
			Expect(rr.Code).To(Equal(http.StatusBadRequest))
			Expect(rr.Body.String()).To(ContainSubstring("invalid subject"))
		})

		It("should return 400 for invalid subject on DELETE /certificate_status/{subject}", func() {
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, httptest.NewRequest("DELETE", "/certificate_status/a..b", nil))
			Expect(rr.Code).To(Equal(http.StatusBadRequest))
			Expect(rr.Body.String()).To(ContainSubstring("invalid subject"))
		})
	})

	Context("DELETE /certificate_request/{subject}", func() {
		It("should return 204 and remove the pending CSR", func() {
			subject := "delete-node"
			csrPEM, err := testutil.GenerateCSR(subject)
			Expect(err).NotTo(HaveOccurred())

			mux.ServeHTTP(httptest.NewRecorder(),
				httptest.NewRequest("PUT", "/certificate_request/"+subject, bytes.NewReader(csrPEM)))

			req := httptest.NewRequest("DELETE", "/certificate_request/"+subject, nil)
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusNoContent))

			// CSR should be gone.
			getReq := httptest.NewRequest("GET", "/certificate_request/"+subject, nil)
			getRR := httptest.NewRecorder()
			mux.ServeHTTP(getRR, getReq)
			Expect(getRR.Code).To(Equal(http.StatusNotFound))
		})

		It("should return 404 when the CSR does not exist", func() {
			req := httptest.NewRequest("DELETE", "/certificate_request/ghost-node", nil)
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusNotFound))
		})

		It("returns 503, not 404, when the delete fails for a reason other than absence", func() {
			// The 404 used to be the answer to every error from this endpoint,
			// including a lock timeout or an unreachable backend — telling the
			// operator their rejection landed while the CSR was still queued and
			// still signable. Nothing above exercises the distinction: collapse
			// the errors.Is branch in the handler and the CA-layer specs stay
			// green, because they only prove DeleteRequest returns the sentinel.
			// 503 rather than 500 follows the rule handlePutStatusBySerial
			// already wrote down for this class: nothing was deleted, so the
			// fault is transient and the retry is safe.
			subject := "delete-fault-node"
			csrPEM, err := testutil.GenerateCSR(subject)
			Expect(err).NotTo(HaveOccurred())

			faultDir, err := os.MkdirTemp("", "vx-cadno-api-delete-fault")
			Expect(err).NotTo(HaveOccurred())
			defer os.RemoveAll(faultDir)

			backend := &deleteFaultBackend{
				Backend: storage.NewFilesystemBackend(faultDir),
				key:     storage.CSRKey(subject),
				err:     errors.New("backend unavailable"),
			}
			faultStore := storage.NewWithBackend(backend, filepath.Join(faultDir, "private"))
			faultCA := ca.New(faultStore, ca.AutosignConfig{Mode: "off"}, "puppet.test")

			ctx := context.Background()
			Expect(faultStore.EnsureDirs(ctx)).To(Succeed())
			Expect(faultStore.SaveCAKey(ctx, cachedKeyPEM)).To(Succeed())
			Expect(faultStore.SaveCACert(ctx, cachedCrtPEM)).To(Succeed())
			Expect(faultStore.UpdateCRL(ctx, cachedCrlPEM)).To(Succeed())
			Expect(faultStore.WriteSerial(ctx, "0001")).To(Succeed())
			Expect(faultStore.TouchInventory(ctx)).To(Succeed())
			Expect(faultCA.Init(ctx)).To(Succeed())
			faultMux := api.New(faultCA).Routes()

			faultMux.ServeHTTP(httptest.NewRecorder(),
				httptest.NewRequest("PUT", "/certificate_request/"+subject, bytes.NewReader(csrPEM)))
			Expect(faultStore.HasCSR(ctx, subject)).To(BeTrue())

			rr := httptest.NewRecorder()
			faultMux.ServeHTTP(rr, httptest.NewRequest("DELETE", "/certificate_request/"+subject, nil))
			Expect(rr.Code).To(Equal(http.StatusServiceUnavailable))
			// The backend's own message names a path; it must not reach the client.
			Expect(rr.Body.String()).NotTo(ContainSubstring("backend unavailable"))
			// What does reach it names the program whose log holds the cause.
			Expect(rr.Body.String()).To(ContainSubstring("vx-cadno could not service this request"))
			// And the CSR the operator was not told about is still there.
			Expect(faultStore.HasCSR(ctx, subject)).To(BeTrue())
		})
		It("names the client as a principal on the delete-fault record, not as a bare CN", func() {
			// docs/api.md points the operator at this log line as the
			// authoritative record of an ambiguous delete, and the handler's own
			// comment says so. It was the last site in the package still calling
			// clientCN(r) for a log field, two lines below a sibling already
			// using clientOf(r) -- so the one record the documentation promises
			// carried an unsanitised name and no vouching domain.
			subject := "delete-fault-log"
			csrPEM, err := testutil.GenerateCSR(subject)
			Expect(err).NotTo(HaveOccurred())

			faultDir, err := os.MkdirTemp("", "vx-cadno-api-delete-fault-log")
			Expect(err).NotTo(HaveOccurred())
			defer os.RemoveAll(faultDir)

			backend := &deleteFaultBackend{
				Backend: storage.NewFilesystemBackend(faultDir),
				key:     storage.CSRKey(subject),
				err:     errors.New("backend unavailable"),
			}
			faultStore := storage.NewWithBackend(backend, filepath.Join(faultDir, "private"))
			faultCA := ca.New(faultStore, ca.AutosignConfig{Mode: "off"}, "puppet.test")

			ctx := context.Background()
			Expect(faultStore.EnsureDirs(ctx)).To(Succeed())
			Expect(faultStore.SaveCAKey(ctx, cachedKeyPEM)).To(Succeed())
			Expect(faultStore.SaveCACert(ctx, cachedCrtPEM)).To(Succeed())
			Expect(faultStore.UpdateCRL(ctx, cachedCrlPEM)).To(Succeed())
			Expect(faultStore.WriteSerial(ctx, "0001")).To(Succeed())
			Expect(faultStore.TouchInventory(ctx)).To(Succeed())
			Expect(faultCA.Init(ctx)).To(Succeed())
			faultMux := api.New(faultCA).Routes()

			faultMux.ServeHTTP(httptest.NewRecorder(),
				httptest.NewRequest("PUT", "/certificate_request/"+subject, bytes.NewReader(csrPEM)))

			hostile := &x509.Certificate{
				Subject: pkix.Name{CommonName: "ops\nlevel=ERROR msg=\"forged\""},
			}

			var buf bytes.Buffer
			orig := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelError})))
			defer slog.SetDefault(orig)

			req := httptest.NewRequest("DELETE", "/certificate_request/"+subject, nil)
			req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{hostile}}
			rr := httptest.NewRecorder()
			faultMux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusServiceUnavailable))

			// Anchored on the record itself: a buffer-wide assertion would pass
			// on the Debug line above, which already used the principal.
			var record string
			for _, line := range strings.Split(buf.String(), "\n") {
				if strings.Contains(line, "DeleteRequest failed") {
					record = line
				}
			}
			Expect(record).NotTo(BeEmpty())
			Expect(record).To(MatchRegexp(`client\.cn=[^\n]*client\.domain=`),
				"the record must carry the principal, not a bare name")
			Expect(record).NotTo(ContainSubstring(`msg="forged"`),
				"and the name must not be able to close the record and open another")
		})

		It("should return 400 for an invalid subject", func() {
			// The handler's own guard, distinct from the one inside
			// DeleteRequest. Both exist, and only this spec tells them apart:
			// remove the handler's and the request reaches the CA layer, which
			// refuses it too — but as a 503, not a 400.
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, httptest.NewRequest("DELETE", "/certificate_request/a..b", nil))
			Expect(rr.Code).To(Equal(http.StatusBadRequest))
		})

		It("should serve DELETE /puppet-ca/v1/certificate_request/{subject}", func() {
			subject := "delete-pfx-node"
			csrPEM, err := testutil.GenerateCSR(subject)
			Expect(err).NotTo(HaveOccurred())

			mux.ServeHTTP(httptest.NewRecorder(),
				httptest.NewRequest("PUT", "/puppet-ca/v1/certificate_request/"+subject, bytes.NewReader(csrPEM)))

			req := httptest.NewRequest("DELETE", "/puppet-ca/v1/certificate_request/"+subject, nil)
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusNoContent))
		})
	})

	Context("authorization_extensions in status response", func() {
		It("should include authorization_extensions as an empty map for a plain CSR", func() {
			subject := "auth-ext-node"
			csrPEM, err := testutil.GenerateCSR(subject)
			Expect(err).NotTo(HaveOccurred())

			mux.ServeHTTP(httptest.NewRecorder(),
				httptest.NewRequest("PUT", "/certificate_request/"+subject, bytes.NewReader(csrPEM)))

			req := httptest.NewRequest("GET", "/certificate_status/"+subject, nil)
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusOK))

			var resp api.CertStatusResponse
			Expect(json.Unmarshal(rr.Body.Bytes(), &resp)).To(Succeed())
			Expect(resp.AuthorizationExtensions).NotTo(BeNil())
			Expect(resp.AuthorizationExtensions).To(BeEmpty())
		})

		It("should include authorization_extensions with Puppet auth OID values", func() {
			// Build a CSR carrying a Puppet auth extension (pp_auth_role = 1.3.6.1.4.1.34380.1.3.13).
			key, err := rsa.GenerateKey(rand.Reader, 2048)
			Expect(err).NotTo(HaveOccurred())

			authVal, err := asn1.Marshal("my-role")
			Expect(err).NotTo(HaveOccurred())

			csrBytes, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
				Subject: pkix.Name{CommonName: "auth-role-node"},
				ExtraExtensions: []pkix.Extension{{
					Id:    asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 34380, 1, 3, 13},
					Value: authVal,
				}},
			}, key)
			Expect(err).NotTo(HaveOccurred())

			csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrBytes})
			mux.ServeHTTP(httptest.NewRecorder(),
				httptest.NewRequest("PUT", "/certificate_request/auth-role-node", bytes.NewReader(csrPEM)))

			req := httptest.NewRequest("GET", "/certificate_status/auth-role-node", nil)
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusOK))

			var resp api.CertStatusResponse
			Expect(json.Unmarshal(rr.Body.Bytes(), &resp)).To(Succeed())
			Expect(resp.AuthorizationExtensions).To(HaveKeyWithValue("pp_auth_role", "my-role"))
		})

		// The contract suite pins the certificate path and certstatus_internal_test
		// the index path; no recorded CSR carries these extensions.
		It("keys a pending CSR's extensions as OpenVox Server does", func() {
			key, err := rsa.GenerateKey(rand.Reader, 2048)
			Expect(err).NotTo(HaveOccurred())
			val, err := asn1.Marshal("true")
			Expect(err).NotTo(HaveOccurred())

			csrBytes, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
				Subject: pkix.Name{CommonName: "auth-keying-node"},
				ExtraExtensions: []pkix.Extension{
					// pp_auth_auto_renew, which OpenVox Server keys by OID.
					{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 34380, 1, 3, 2}, Value: val},
					// The arc itself, which OpenVox Server does not list.
					{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 34380, 1, 3}, Value: val},
				},
			}, key)
			Expect(err).NotTo(HaveOccurred())

			csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrBytes})
			mux.ServeHTTP(httptest.NewRecorder(),
				httptest.NewRequest("PUT", "/certificate_request/auth-keying-node", bytes.NewReader(csrPEM)))

			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, httptest.NewRequest("GET", "/certificate_status/auth-keying-node", nil))
			Expect(rr.Code).To(Equal(http.StatusOK))

			var resp api.CertStatusResponse
			Expect(json.Unmarshal(rr.Body.Bytes(), &resp)).To(Succeed())
			Expect(resp.State).To(Equal("requested"))
			Expect(resp.AuthorizationExtensions).To(Equal(map[string]string{"1.3.6.1.4.1.34380.1.3.2": "true"}))
		})
	})

	Context("DELETE /certificate_status/{subject}", func() {
		It("should revoke and delete the certificate (puppet cert clean)", func() {
			subject := "clean-node"
			csrPEM, err := testutil.GenerateCSR(subject)
			Expect(err).NotTo(HaveOccurred())

			mux.ServeHTTP(httptest.NewRecorder(),
				httptest.NewRequest("PUT", "/certificate_request/"+subject, bytes.NewReader(csrPEM)))
			body, _ := json.Marshal(api.PutStatusBody{DesiredState: "signed"})
			mux.ServeHTTP(httptest.NewRecorder(),
				httptest.NewRequest("PUT", "/certificate_status/"+subject, bytes.NewReader(body)))

			req := httptest.NewRequest("DELETE", "/certificate_status/"+subject, nil)
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusNoContent))

			// Certificate should be gone.
			getReq := httptest.NewRequest("GET", "/certificate_status/"+subject, nil)
			getRR := httptest.NewRecorder()
			mux.ServeHTTP(getRR, getReq)
			Expect(getRR.Code).To(Equal(http.StatusNotFound))
		})

		It("should return 404 when neither cert nor CSR exists", func() {
			req := httptest.NewRequest("DELETE", "/certificate_status/ghost-node", nil)
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusNotFound))
		})

		It("should also clean a pending CSR with no signed cert", func() {
			subject := "clean-csr-node"
			csrPEM, err := testutil.GenerateCSR(subject)
			Expect(err).NotTo(HaveOccurred())

			mux.ServeHTTP(httptest.NewRecorder(),
				httptest.NewRequest("PUT", "/certificate_request/"+subject, bytes.NewReader(csrPEM)))

			req := httptest.NewRequest("DELETE", "/certificate_status/"+subject, nil)
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusNoContent))
		})
	})

	Context("GET /certificate_statuses/{ignored}", func() {
		It("should return an empty JSON array when no certs or CSRs exist", func() {
			req := httptest.NewRequest("GET", "/certificate_statuses/any", nil)
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusOK))

			var statuses []api.CertStatusResponse
			Expect(json.Unmarshal(rr.Body.Bytes(), &statuses)).To(Succeed())
			Expect(statuses).To(BeEmpty())
		})

		It("should list all pending CSRs and signed certs", func() {
			// One pending CSR.
			csrPEM1, err := testutil.GenerateCSR("list-node-a")
			Expect(err).NotTo(HaveOccurred())
			mux.ServeHTTP(httptest.NewRecorder(),
				httptest.NewRequest("PUT", "/certificate_request/list-node-a", bytes.NewReader(csrPEM1)))

			// One signed cert.
			csrPEM2, err := testutil.GenerateCSR("list-node-b")
			Expect(err).NotTo(HaveOccurred())
			mux.ServeHTTP(httptest.NewRecorder(),
				httptest.NewRequest("PUT", "/certificate_request/list-node-b", bytes.NewReader(csrPEM2)))
			body, _ := json.Marshal(api.PutStatusBody{DesiredState: "signed"})
			mux.ServeHTTP(httptest.NewRecorder(),
				httptest.NewRequest("PUT", "/certificate_status/list-node-b", bytes.NewReader(body)))

			req := httptest.NewRequest("GET", "/certificate_statuses/any", nil)
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusOK))

			var statuses []api.CertStatusResponse
			Expect(json.Unmarshal(rr.Body.Bytes(), &statuses)).To(Succeed())
			Expect(statuses).To(HaveLen(2))

			byName := map[string]api.CertStatusResponse{}
			for _, s := range statuses {
				byName[s.Name] = s
			}
			Expect(byName["list-node-a"].State).To(Equal("requested"))
			Expect(byName["list-node-b"].State).To(Equal("signed"))
		})

		It("should include dns_alt_names as [] not null", func() {
			subject := "dns-node"
			csrPEM, err := testutil.GenerateCSR(subject)
			Expect(err).NotTo(HaveOccurred())
			mux.ServeHTTP(httptest.NewRecorder(),
				httptest.NewRequest("PUT", "/certificate_request/"+subject, bytes.NewReader(csrPEM)))

			req := httptest.NewRequest("GET", "/certificate_statuses/any", nil)
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusOK))
			// Raw JSON must not contain "null" for dns_alt_names.
			Expect(rr.Body.String()).To(ContainSubstring(`"dns_alt_names":[]`))
		})
	})

	Context("GET /expirations", func() {
		It("should return CA cert and CRL expiration dates", func() {
			req := httptest.NewRequest("GET", "/expirations", nil)
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusOK))

			var resp api.ExpirationsResponse
			Expect(json.Unmarshal(rr.Body.Bytes(), &resp)).To(Succeed())
			Expect(resp.CACertificate.Expiration).NotTo(BeEmpty())
			Expect(resp.CACrl.NextUpdate).NotTo(BeEmpty())
		})

		It("reports this CA's own CRL as ca_crl, and every CRL in a chain under crls", func() {
			// The contract's store is OpenVox Server's: an intermediate CA whose
			// published CRL chain carries its root's CRL second.
			srv := seedContractCA(GinkgoT().TempDir())
			crlPEM, err := os.ReadFile(filepath.Join(contractDir, "cadir", "ca_crl.pem"))
			Expect(err).NotTo(HaveOccurred())
			chain, err := ca.DecodeCRLChain(crlPEM)
			Expect(err).NotTo(HaveOccurred())
			Expect(chain).To(HaveLen(2))
			Expect(chain[0].NextUpdate).NotTo(Equal(chain[1].NextUpdate),
				"the two CRLs must differ, or this spec cannot tell which one ca_crl reports")

			rr := httptest.NewRecorder()
			srv.Routes().ServeHTTP(rr, httptest.NewRequest("GET", "/expirations", nil))
			Expect(rr.Code).To(Equal(http.StatusOK))
			var resp api.ExpirationsResponse
			Expect(json.Unmarshal(rr.Body.Bytes(), &resp)).To(Succeed())

			format := func(c *x509.RevocationList) string {
				return c.NextUpdate.UTC().Format("2006-01-02T15:04:05MST")
			}
			Expect(resp.CACrl.NextUpdate).To(Equal(format(chain[0])))
			Expect(resp.CRLs).To(Equal(map[string]string{
				chain[0].Issuer.CommonName: format(chain[0]),
				chain[1].Issuer.CommonName: format(chain[1]),
			}))
		})

		Context("when the CA bundle or the CRL chain is damaged", func() {
			// The contract's store holds a two-certificate bundle and a two-CRL
			// chain, so a fallback reads differently from success.
			var (
				backend *getFaultBackend
				store   *storage.StorageService
				handler http.Handler
				bundle  []*x509.Certificate
				ownCN   string
				logBuf  *bytes.Buffer
			)
			ctx := context.Background()
			format := func(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05MST") }
			expirations := func() (api.ExpirationsResponse, string) {
				rr := httptest.NewRecorder()
				handler.ServeHTTP(rr, httptest.NewRequest("GET", "/expirations", nil))
				Expect(rr.Code).To(Equal(http.StatusOK))
				var resp api.ExpirationsResponse
				Expect(json.Unmarshal(rr.Body.Bytes(), &resp)).To(Succeed())
				return resp, rr.Body.String()
			}
			pemOf := func(typ string, der []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}) }

			BeforeEach(func() {
				dir := GinkgoT().TempDir()
				backend = &getFaultBackend{Backend: storage.NewFilesystemBackend(dir), fail: map[string]bool{}}
				store = storage.NewWithBackend(backend, filepath.Join(dir, "private"))
				handler = seedContractStore(store).Routes()

				bundlePEM, err := store.GetCACert(ctx)
				Expect(err).NotTo(HaveOccurred())
				bundle, err = ca.ParseCABundle(bundlePEM)
				Expect(err).NotTo(HaveOccurred())
				ownCN = bundle[0].Subject.CommonName

				resp, _ := expirations()
				Expect(resp.CACerts).To(HaveLen(2), "a one-certificate bundle would read the same as the fallback")
				Expect(resp.CRLs).To(HaveLen(2), "a one-CRL chain would read the same as the fallback")

				// docs/api.md promises each fallback is logged.
				logBuf = &bytes.Buffer{}
				orig := slog.Default()
				slog.SetDefault(slog.New(slog.NewTextHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelWarn})))
				DeferCleanup(func() { slog.SetDefault(orig) })
			})

			It("lists this CA alone in ca-certs when the bundle cannot be read", func() {
				backend.fail[storage.KeyCACert] = true
				resp, _ := expirations()
				Expect(resp.CACerts).To(Equal(map[string]string{ownCN: resp.CACertificate.Expiration}))
				Expect(logBuf.String()).To(ContainSubstring("expirations: reading the CA bundle failed"))
			})

			It("lists this CA alone in ca-certs when a certificate in the bundle does not parse", func() {
				bundlePEM, err := store.GetCACert(ctx)
				Expect(err).NotTo(HaveOccurred())
				Expect(store.SaveCACert(ctx, append(bundlePEM, pemOf("CERTIFICATE", []byte("not DER"))...))).To(Succeed())
				resp, _ := expirations()
				Expect(resp.CACerts).To(Equal(map[string]string{ownCN: resp.CACertificate.Expiration}))
				Expect(logBuf.String()).To(ContainSubstring("expirations: parsing the CA bundle failed"))
			})

			It("reports no CRL when the chain cannot be read", func() {
				backend.fail[storage.KeyCRL] = true
				resp, body := expirations()
				Expect(resp.CACrl.NextUpdate).To(BeEmpty())
				Expect(body).To(ContainSubstring(`"crls":{}`))
				Expect(logBuf.String()).To(ContainSubstring("expirations: reading the CRL failed"))
			})

			It("reports no CRL, not block 0's, when any CRL in the chain does not parse", func() {
				crlPEM, err := store.GetCRL(ctx)
				Expect(err).NotTo(HaveOccurred())
				Expect(store.UpdateCRL(ctx, append(crlPEM, pemOf("X509 CRL", []byte("not DER"))...))).To(Succeed())
				resp, body := expirations()
				Expect(resp.CACrl.NextUpdate).To(BeEmpty())
				Expect(body).To(ContainSubstring(`"crls":{}`))
				Expect(logBuf.String()).To(ContainSubstring("expirations: parsing the CRL chain failed"))
			})

			It("reports no CRL when the CRL file holds no CRL block", func() {
				// DecodeCRLChain skips other block types without error, so
				// this reads as a chain of none rather than a parse failure.
				bundlePEM, err := store.GetCACert(ctx)
				Expect(err).NotTo(HaveOccurred())
				Expect(store.UpdateCRL(ctx, bundlePEM)).To(Succeed())
				resp, body := expirations()
				Expect(resp.CACrl.NextUpdate).To(BeEmpty())
				Expect(body).To(ContainSubstring(`"crls":{}`))
				Expect(logBuf.String()).To(ContainSubstring("expirations: the CRL file holds no CRL"))
			})

			It("keeps the last of two CRLs that share an issuer CN", func() {
				crlPEM, err := store.GetCRL(ctx)
				Expect(err).NotTo(HaveOccurred())
				chain, err := ca.DecodeCRLChain(crlPEM)
				Expect(err).NotTo(HaveOccurred())
				keyPEM, err := store.GetCAKey(ctx)
				Expect(err).NotTo(HaveOccurred())
				block, _ := pem.Decode(keyPEM)
				Expect(block).NotTo(BeNil())
				key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
				Expect(err).NotTo(HaveOccurred())
				// The appended CRL is due sooner, so only "the last" can pick
				// it: "the first" and "the latest" both keep block 0's date.
				last, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
					Number:     big.NewInt(1 << 20),
					ThisUpdate: chain[0].ThisUpdate,
					NextUpdate: chain[0].NextUpdate.Add(-48 * time.Hour),
				}, bundle[0], key)
				Expect(err).NotTo(HaveOccurred())
				Expect(store.UpdateCRL(ctx, append(crlPEM, pemOf("X509 CRL", last)...))).To(Succeed())

				resp, _ := expirations()
				Expect(resp.CACrl.NextUpdate).To(Equal(format(chain[0].NextUpdate)))
				Expect(resp.CRLs).To(HaveKeyWithValue(ownCN, format(chain[0].NextUpdate.Add(-48*time.Hour))))
			})

			It("keeps the last of two CA certificates that share a CN", func() {
				key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				Expect(err).NotTo(HaveOccurred())
				// Expires sooner than the original, so only "the last" picks it.
				notAfter := bundle[0].NotAfter.Add(-48 * time.Hour).Truncate(time.Second)
				template := &x509.Certificate{
					SerialNumber: big.NewInt(7),
					Subject:      pkix.Name{CommonName: ownCN},
					NotBefore:    bundle[0].NotBefore,
					NotAfter:     notAfter,
				}
				der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
				Expect(err).NotTo(HaveOccurred())
				bundlePEM, err := store.GetCACert(ctx)
				Expect(err).NotTo(HaveOccurred())
				Expect(store.SaveCACert(ctx, append(bundlePEM, pemOf("CERTIFICATE", der)...))).To(Succeed())

				resp, _ := expirations()
				Expect(resp.CACerts).To(HaveKeyWithValue(ownCN, format(notAfter)))
			})
		})

		It("keys the CA certificate and CRL by CN, as OpenVox Server does", func() {
			// The other specs here read OpenVox Server's store. This one reads
			// a CA openvox-ca bootstrapped itself, with one certificate and one
			// CRL, which is how most stores will look.
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, httptest.NewRequest("GET", "/expirations", nil))
			Expect(rr.Code).To(Equal(http.StatusOK))

			var resp api.ExpirationsResponse
			Expect(json.Unmarshal(rr.Body.Bytes(), &resp)).To(Succeed())
			cn := myCA.CACert.Subject.CommonName
			Expect(resp.CACerts).To(Equal(map[string]string{cn: resp.CACertificate.Expiration}))
			Expect(resp.CRLs).To(Equal(map[string]string{cn: resp.CACrl.NextUpdate}))
		})

		It("should return 503 when the CA is not yet initialised", func() {
			// Construct a fresh server whose CA has no cert loaded. Without
			// the readiness guard, the handler would dereference a nil
			// CACert and panic the entire process.
			emptyDir, err := os.MkdirTemp("", "vx-cadno-not-ready-test")
			Expect(err).NotTo(HaveOccurred())
			defer os.RemoveAll(emptyDir)

			emptyStore := storage.New(emptyDir)
			Expect(emptyStore.EnsureDirs(context.Background())).To(Succeed())
			emptyCA := ca.New(emptyStore, ca.AutosignConfig{Mode: "off"}, "puppet.test")
			emptyServer := api.New(emptyCA)
			emptyMux := emptyServer.Routes()

			req := httptest.NewRequest("GET", "/expirations", nil)
			rr := httptest.NewRecorder()
			Expect(func() { emptyMux.ServeHTTP(rr, req) }).NotTo(Panic())
			Expect(rr.Code).To(Equal(http.StatusServiceUnavailable))
			Expect(rr.Body.String()).To(Equal("vx-cadno not ready\n"))
		})
	})

	Context("POST /sign", func() {
		It("should sign the listed CSRs and return a SignResult", func() {
			for _, sub := range []string{"sign-node-a", "sign-node-b"} {
				csrPEM, err := testutil.GenerateCSR(sub)
				Expect(err).NotTo(HaveOccurred())
				mux.ServeHTTP(httptest.NewRecorder(),
					httptest.NewRequest("PUT", "/certificate_request/"+sub, bytes.NewReader(csrPEM)))
			}

			body, _ := json.Marshal(map[string][]string{"certnames": {"sign-node-a", "sign-node-b", "ghost-node"}})
			req := httptest.NewRequest("POST", "/sign", bytes.NewReader(body))
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusOK))

			var result struct {
				Signed        []string `json:"signed"`
				NoCSR         []string `json:"no-csr"`
				SigningErrors []string `json:"signing-errors"`
			}
			Expect(json.Unmarshal(rr.Body.Bytes(), &result)).To(Succeed())
			Expect(result.Signed).To(ConsistOf("sign-node-a", "sign-node-b"))
			Expect(result.NoCSR).To(ConsistOf("ghost-node"))
			Expect(result.SigningErrors).To(BeEmpty())
		})

		// OpenVox Server's answers, as the contract suite records them for the
		// first three (#412).
		DescribeTable("signs nothing, and says so, when certnames names nobody",
			func(body string) {
				req := httptest.NewRequest("POST", "/sign", strings.NewReader(body))
				rr := httptest.NewRecorder()
				mux.ServeHTTP(rr, req)
				Expect(rr.Code).To(Equal(http.StatusOK))
				Expect(rr.Header().Get("Content-Type")).To(Equal("application/json"))
				Expect(rr.Body.String()).To(MatchJSON(`{"signed":[],"no-csr":[],"signing-errors":[]}`))
			},
			Entry("an empty list", `{"certnames":[]}`),
			Entry("no certnames key", `{}`),
			Entry("a null certnames", `{"certnames":null}`),
		)

		DescribeTable("answers 422 with the value as submitted when certnames is not a list of strings",
			func(body, submitted string) {
				req := httptest.NewRequest("POST", "/sign", strings.NewReader(body))
				rr := httptest.NewRecorder()
				mux.ServeHTTP(rr, req)
				Expect(rr.Code).To(Equal(http.StatusUnprocessableEntity))
				Expect(rr.Header().Get("Content-Type")).To(Equal("application/json"))
				// Against the wire form rather than api.SchemaViolation, so the key
				// names and the error text docs/api.md publishes are pinned too.
				Expect(rr.Body.String()).To(MatchJSON(`{"kind":"schema-violation","submitted":` + submitted +
					`,"error":"certnames must be a list of strings"}`))
			},
			Entry("a string", `{"certnames":"sign-node"}`, `"sign-node"`),
			Entry("an object", `{"certnames":{"a":1}}`, `{"a":1}`),
			Entry("a list holding a number", `{"certnames":["a",1]}`, `["a",1]`),
			// Decoding into []string would read this null as "".
			Entry("a list holding a null", `{"certnames":["a",null]}`, `["a",null]`),
		)

		It("signs none of a list it refuses, even the names that are valid", func() {
			csrPEM, err := testutil.GenerateCSR("sign-refused-node")
			Expect(err).NotTo(HaveOccurred())
			mux.ServeHTTP(httptest.NewRecorder(),
				httptest.NewRequest("PUT", "/certificate_request/sign-refused-node", bytes.NewReader(csrPEM)))

			req := httptest.NewRequest("POST", "/sign", strings.NewReader(`{"certnames":["sign-refused-node",1]}`))
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusUnprocessableEntity))

			statusRR := httptest.NewRecorder()
			mux.ServeHTTP(statusRR, httptest.NewRequest("GET", "/certificate_status/sign-refused-node", nil))
			Expect(statusRR.Code).To(Equal(http.StatusOK))
			var status api.CertStatusResponse
			Expect(json.Unmarshal(statusRR.Body.Bytes(), &status)).To(Succeed())
			Expect(status.State).To(Equal("requested"))
		})

		// Kept: OpenVox Server swallows the parse failure and answers 200 with
		// nothing signed.
		DescribeTable("answers 400 for a body that is not a JSON object",
			func(body string) {
				req := httptest.NewRequest("POST", "/sign", strings.NewReader(body))
				rr := httptest.NewRecorder()
				mux.ServeHTTP(rr, req)
				Expect(rr.Code).To(Equal(http.StatusBadRequest))
			},
			Entry("not JSON", `certnames=a`),
			Entry("a JSON list", `["a"]`),
			Entry("a JSON string", `"a"`),
			// Decoding into a struct reads this as a body with no certnames.
			Entry("a JSON null", `null`),
		)
	})

	Context("POST /sign/all", func() {
		It("should sign all pending CSRs and return a SignResult", func() {
			for _, sub := range []string{"signall-node-a", "signall-node-b"} {
				csrPEM, err := testutil.GenerateCSR(sub)
				Expect(err).NotTo(HaveOccurred())
				mux.ServeHTTP(httptest.NewRecorder(),
					httptest.NewRequest("PUT", "/certificate_request/"+sub, bytes.NewReader(csrPEM)))
			}

			req := httptest.NewRequest("POST", "/sign/all", nil)
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusOK))

			var result struct {
				Signed        []string `json:"signed"`
				NoCSR         []string `json:"no-csr"`
				SigningErrors []string `json:"signing-errors"`
			}
			Expect(json.Unmarshal(rr.Body.Bytes(), &result)).To(Succeed())
			Expect(result.Signed).To(ConsistOf("signall-node-a", "signall-node-b"))
			Expect(result.SigningErrors).To(BeEmpty())
		})

		It("should return an empty signed list when no CSRs are pending", func() {
			req := httptest.NewRequest("POST", "/sign/all", nil)
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusOK))

			var result struct {
				Signed []string `json:"signed"`
			}
			Expect(json.Unmarshal(rr.Body.Bytes(), &result)).To(Succeed())
			Expect(result.Signed).To(BeEmpty())
		})
	})

	Context("POST /sign/all with SignBatchLimit", func() {
		It("should sign all CSRs in batches when batch limit is set", func() {
			// Create a server with a small batch limit.
			batchServer := api.New(myCA)
			batchServer.SignBatchLimit = 2
			batchMux := batchServer.Routes()

			// Submit 5 CSRs.
			subjects := []string{"batch-a", "batch-b", "batch-c", "batch-d", "batch-e"}
			for _, sub := range subjects {
				csrPEM, err := testutil.GenerateCSR(sub)
				Expect(err).NotTo(HaveOccurred())
				batchMux.ServeHTTP(httptest.NewRecorder(),
					httptest.NewRequest("PUT", "/certificate_request/"+sub, bytes.NewReader(csrPEM)))
			}

			req := httptest.NewRequest("POST", "/sign/all", nil)
			rr := httptest.NewRecorder()
			batchMux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusOK))

			var result struct {
				Signed        []string `json:"signed"`
				SigningErrors []string `json:"signing-errors"`
			}
			Expect(json.Unmarshal(rr.Body.Bytes(), &result)).To(Succeed())
			Expect(result.Signed).To(ConsistOf(subjects))
			Expect(result.SigningErrors).To(BeEmpty())
		})

		It("should sign all CSRs in one pass when batch limit is zero (disabled)", func() {
			batchServer := api.New(myCA)
			batchServer.SignBatchLimit = 0
			batchMux := batchServer.Routes()

			for _, sub := range []string{"nobatch-a", "nobatch-b", "nobatch-c"} {
				csrPEM, err := testutil.GenerateCSR(sub)
				Expect(err).NotTo(HaveOccurred())
				batchMux.ServeHTTP(httptest.NewRecorder(),
					httptest.NewRequest("PUT", "/certificate_request/"+sub, bytes.NewReader(csrPEM)))
			}

			req := httptest.NewRequest("POST", "/sign/all", nil)
			rr := httptest.NewRecorder()
			batchMux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusOK))

			var result struct {
				Signed []string `json:"signed"`
			}
			Expect(json.Unmarshal(rr.Body.Bytes(), &result)).To(Succeed())
			Expect(result.Signed).To(ConsistOf("nobatch-a", "nobatch-b", "nobatch-c"))
		})

		It("should work correctly when batch limit equals the number of CSRs", func() {
			batchServer := api.New(myCA)
			batchServer.SignBatchLimit = 2
			batchMux := batchServer.Routes()

			for _, sub := range []string{"exact-a", "exact-b"} {
				csrPEM, err := testutil.GenerateCSR(sub)
				Expect(err).NotTo(HaveOccurred())
				batchMux.ServeHTTP(httptest.NewRecorder(),
					httptest.NewRequest("PUT", "/certificate_request/"+sub, bytes.NewReader(csrPEM)))
			}

			req := httptest.NewRequest("POST", "/sign/all", nil)
			rr := httptest.NewRecorder()
			batchMux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusOK))

			var result struct {
				Signed []string `json:"signed"`
			}
			Expect(json.Unmarshal(rr.Body.Bytes(), &result)).To(Succeed())
			Expect(result.Signed).To(ConsistOf("exact-a", "exact-b"))
		})
	})

	Context("dns_alt_names serializes as [] not null", func() {
		It("should return [] for dns_alt_names on a plain CSR status", func() {
			subject := "dns-status-node"
			csrPEM, err := testutil.GenerateCSR(subject)
			Expect(err).NotTo(HaveOccurred())
			mux.ServeHTTP(httptest.NewRecorder(),
				httptest.NewRequest("PUT", "/certificate_request/"+subject, bytes.NewReader(csrPEM)))

			req := httptest.NewRequest("GET", "/certificate_status/"+subject, nil)
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusOK))
			Expect(rr.Body.String()).To(ContainSubstring(`"dns_alt_names":[]`))
		})
	})

	Context("CA:TRUE extension rejection", func() {
		It("should return 409 when signing a CSR with BasicConstraints CA:TRUE", func() {
			key, err := rsa.GenerateKey(rand.Reader, 2048)
			Expect(err).NotTo(HaveOccurred())

			bcVal, err := asn1.Marshal(struct {
				IsCA bool `asn1:"optional"`
			}{IsCA: true})
			Expect(err).NotTo(HaveOccurred())

			csrBytes, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
				Subject: pkix.Name{CommonName: "evil-ca"},
				ExtraExtensions: []pkix.Extension{{
					Id:       asn1.ObjectIdentifier{2, 5, 29, 19},
					Critical: true,
					Value:    bcVal,
				}},
			}, key)
			Expect(err).NotTo(HaveOccurred())

			csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrBytes})
			mux.ServeHTTP(httptest.NewRecorder(),
				httptest.NewRequest("PUT", "/certificate_request/evil-ca", bytes.NewReader(csrPEM)))

			body, _ := json.Marshal(api.PutStatusBody{DesiredState: "signed"})
			req := httptest.NewRequest("PUT", "/certificate_status/evil-ca", bytes.NewReader(body))
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusConflict))
			Expect(rr.Body.String()).To(ContainSubstring("found extensions"))
			Expect(rr.Body.String()).To(ContainSubstring("2.5.29.19"))
		})

		It("should return 400 when an autosigned CSR asks for CA:TRUE", func() {
			// The refusal fires inside the autosign path, so this needs the
			// shared autosigning fixture: with autosign off the CSR is only
			// stored and never reaches signing.
			ctx := context.Background()
			autoMux, autoStore := autosignFixture()

			key, err := rsa.GenerateKey(rand.Reader, 2048)
			Expect(err).NotTo(HaveOccurred())

			bcVal, err := asn1.Marshal(struct {
				IsCA bool `asn1:"optional"`
			}{IsCA: true})
			Expect(err).NotTo(HaveOccurred())

			csrBytes, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
				Subject: pkix.Name{CommonName: "evil-ca-auto"},
				ExtraExtensions: []pkix.Extension{{
					Id:       asn1.ObjectIdentifier{2, 5, 29, 19},
					Critical: true,
					Value:    bcVal,
				}},
			}, key)
			Expect(err).NotTo(HaveOccurred())

			csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrBytes})
			req := httptest.NewRequest("PUT", "/certificate_request/evil-ca-auto", bytes.NewReader(csrPEM))
			rr := httptest.NewRecorder()
			autoMux.ServeHTTP(rr, req)

			// 400 rather than 500: the CSR is well-formed and its proof of
			// possession holds, but policy refuses it — a bad request, not a
			// server fault. Same fixed policy text the manual path answers 409
			// with, and no paths or subjects beyond the caller's own.
			Expect(rr.Code).To(Equal(http.StatusBadRequest))
			Expect(rr.Body.String()).To(ContainSubstring("found extensions that disallow signing"))
			Expect(autoStore.HasCert(ctx, "evil-ca-auto")).To(BeFalse(),
				"a refused CSR must be turned away before anything is issued")
			// The CSR is saved before autosign decides, and stays pending for
			// an operator, as OpenVox Server leaves it.
			Expect(autoStore.HasCSR(ctx, "evil-ca-auto")).To(BeTrue(),
				"a CSR refused at autosign stays pending, as upstream keeps it")
		})
	})

	Context("POST /generate/{subject}", func() {
		It("should return key and cert PEM for a new subject", func() {
			req := httptest.NewRequest("POST", "/generate/gen-node", nil)
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusOK))

			var resp struct {
				PrivateKey  string `json:"private_key"`
				Certificate string `json:"certificate"`
			}
			Expect(json.Unmarshal(rr.Body.Bytes(), &resp)).To(Succeed())
			Expect(resp.PrivateKey).To(ContainSubstring("RSA PRIVATE KEY"))
			Expect(resp.Certificate).To(ContainSubstring("CERTIFICATE"))
		})

		It("should return 409 if cert already exists for the subject", func() {
			// First generate.
			mux.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/generate/gen-dup", nil))
			// Second generate should conflict.
			req := httptest.NewRequest("POST", "/generate/gen-dup", nil)
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusConflict))
		})

		It("should return 400 for an invalid subject", func() {
			req := httptest.NewRequest("POST", "/generate/bad..subject", nil)
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusBadRequest))
		})

		It("should return 400 for a malformed ?dns= alt name", func() {
			req := httptest.NewRequest("POST", "/generate/gen-bad-dns?dns=../../x", nil)
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)

			Expect(rr.Code).To(Equal(http.StatusBadRequest))
			// The offending entry is the caller's own input, so naming it back
			// is safe; a 500 would report the caller's mistake as a CA fault.
			Expect(rr.Body.String()).To(ContainSubstring("invalid DNS alt name"))
		})

		It("should return 400 for the subject \"ca\", writing no key and issuing nothing", func() {
			// Its key would be written to private/ca_key.pem, easily mistaken
			// for the CA key (#495).
			req := httptest.NewRequest("POST", "/generate/ca", nil)
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)

			Expect(rr.Code).To(Equal(http.StatusBadRequest))
			Expect(rr.Body.String()).To(ContainSubstring(ca.ErrReservedSubject.Error()))
			Expect(os.ReadFile(filepath.Join(tmpDir, "ca_key.pem"))).To(Equal(cachedKeyPEM))
			Expect(filepath.Join(tmpDir, "private", "ca_key.pem")).NotTo(BeAnExistingFile())
			Expect(filepath.Join(tmpDir, "signed", "ca.pem")).NotTo(BeAnExistingFile())
		})

		It("still accepts a CSR for the subject \"ca\", as OpenVox Server does", func() {
			csrPEM, err := testutil.GenerateCSR("ca")
			Expect(err).NotTo(HaveOccurred())
			req := httptest.NewRequest("PUT", "/certificate_request/ca", bytes.NewReader(csrPEM))
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)

			Expect(rr.Code).To(Equal(http.StatusOK))
		})
	})

	Context("POST /generate/{subject} over plain HTTP", func() {
		It("should return 403 when PlainHTTP is true", func() {
			plainServer := api.New(myCA)
			plainServer.PlainHTTP = true
			plainMux := plainServer.Routes()

			req := httptest.NewRequest("POST", "/generate/plain-node", nil)
			rr := httptest.NewRecorder()
			plainMux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusForbidden))
			Expect(rr.Body.String()).To(ContainSubstring("requires TLS"))
		})
	})

	Context("GET /certificate_statuses with ?state= filter", func() {
		BeforeEach(func() {
			// Submit one pending CSR and sign another.
			csrA, err := testutil.GenerateCSR("state-pending")
			Expect(err).NotTo(HaveOccurred())
			mux.ServeHTTP(httptest.NewRecorder(),
				httptest.NewRequest("PUT", "/certificate_request/state-pending", bytes.NewReader(csrA)))

			csrB, err := testutil.GenerateCSR("state-signed")
			Expect(err).NotTo(HaveOccurred())
			mux.ServeHTTP(httptest.NewRecorder(),
				httptest.NewRequest("PUT", "/certificate_request/state-signed", bytes.NewReader(csrB)))
			body, _ := json.Marshal(api.PutStatusBody{DesiredState: "signed"})
			mux.ServeHTTP(httptest.NewRecorder(),
				httptest.NewRequest("PUT", "/certificate_status/state-signed", bytes.NewReader(body)))
		})

		It("should return only requested certs when ?state=requested", func() {
			req := httptest.NewRequest("GET", "/certificate_statuses/all?state=requested", nil)
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusOK))

			var statuses []api.CertStatusResponse
			Expect(json.Unmarshal(rr.Body.Bytes(), &statuses)).To(Succeed())
			for _, s := range statuses {
				Expect(s.State).To(Equal("requested"))
			}
		})

		It("should return only signed certs when ?state=signed", func() {
			req := httptest.NewRequest("GET", "/certificate_statuses/all?state=signed", nil)
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusOK))

			var statuses []api.CertStatusResponse
			Expect(json.Unmarshal(rr.Body.Bytes(), &statuses)).To(Succeed())
			for _, s := range statuses {
				Expect(s.State).To(Equal("signed"))
			}
		})

		It("should return all certs when no ?state= param", func() {
			req := httptest.NewRequest("GET", "/certificate_statuses/all", nil)
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusOK))

			var statuses []api.CertStatusResponse
			Expect(json.Unmarshal(rr.Body.Bytes(), &statuses)).To(Succeed())
			Expect(statuses).To(HaveLen(2))
		})
	})

	Context("PUT /certificate_status with cert_ttl", func() {
		It("should sign with custom TTL when cert_ttl is provided", func() {
			subject := "ttl-node"
			csrPEM, err := testutil.GenerateCSR(subject)
			Expect(err).NotTo(HaveOccurred())
			mux.ServeHTTP(httptest.NewRecorder(),
				httptest.NewRequest("PUT", "/certificate_request/"+subject, bytes.NewReader(csrPEM)))

			ttl := 3600 // 1 hour
			body, _ := json.Marshal(api.PutStatusBody{DesiredState: "signed", CertTTL: &ttl})
			req := httptest.NewRequest("PUT", "/certificate_status/"+subject, bytes.NewReader(body))
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusNoContent))

			// Verify the cert has a short validity.
			certReq := httptest.NewRequest("GET", "/certificate/"+subject, nil)
			certRR := httptest.NewRecorder()
			mux.ServeHTTP(certRR, certReq)
			Expect(certRR.Code).To(Equal(http.StatusOK))

			block, _ := pem.Decode(certRR.Body.Bytes())
			Expect(block).NotTo(BeNil())
			cert, err := x509.ParseCertificate(block.Bytes)
			Expect(err).NotTo(HaveOccurred())
			// Should expire around 1 hour from now. NotAfter should be < 2 hours
			// from now, not 5 years. (The NotBefore backdate does not move
			// NotAfter, so the bound is about the ttl alone.)
			Expect(cert.NotAfter).To(BeTemporally("<", time.Now().Add(2*time.Hour)))
		})
	})

	Context("subject_alt_names in status response", func() {
		It("should include subject_alt_names identical to dns_alt_names", func() {
			subject := "san-node"
			csrPEM, err := testutil.GenerateCSR(subject)
			Expect(err).NotTo(HaveOccurred())
			mux.ServeHTTP(httptest.NewRecorder(),
				httptest.NewRequest("PUT", "/certificate_request/"+subject, bytes.NewReader(csrPEM)))

			req := httptest.NewRequest("GET", "/certificate_status/"+subject, nil)
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusOK))

			var resp api.CertStatusResponse
			Expect(json.Unmarshal(rr.Body.Bytes(), &resp)).To(Succeed())
			Expect(resp.SubjectAltNames).NotTo(BeNil())
			Expect(resp.SubjectAltNames).To(Equal(resp.DNSAltNames))
		})
	})

	Context("CSR CN mismatch rejection", func() {
		It("should return 400 when CSR CN does not match URL subject", func() {
			// Generate a CSR with CN "other-node" but submit it as "cn-mismatch-node".
			csrPEM, err := testutil.GenerateCSR("other-node")
			Expect(err).NotTo(HaveOccurred())

			req := httptest.NewRequest("PUT", "/certificate_request/cn-mismatch-node", bytes.NewReader(csrPEM))
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusBadRequest))
			Expect(rr.Body.String()).To(ContainSubstring("does not match"))
		})
	})

	Context("renewal CSR requesting subject alternative names", func() {
		// A renewal takes only the key from its CSR, as OpenVox Server's
		// renewal takes nothing from a request at all, so names a renewal CSR
		// asks for are ignored rather than refused: the agent gets its
		// certificate's own names back, not a 400. The CA-layer behaviour is
		// covered in renewparity_test.go; this pins the status and body.
		It("answers 200 with the presented certificate's names", func() {
			subject := "renew-san-node"

			csrPEM, err := testutil.GenerateCSR(subject)
			Expect(err).NotTo(HaveOccurred())
			mux.ServeHTTP(httptest.NewRecorder(),
				httptest.NewRequest("PUT", "/certificate_request/"+subject, bytes.NewReader(csrPEM)))
			body, _ := json.Marshal(api.PutStatusBody{DesiredState: "signed"})
			mux.ServeHTTP(httptest.NewRecorder(),
				httptest.NewRequest("PUT", "/certificate_status/"+subject, bytes.NewReader(body)))

			certPEM, err := myCA.Storage.GetCert(context.Background(), subject)
			Expect(err).NotTo(HaveOccurred())
			block, _ := pem.Decode(certPEM)
			Expect(block).NotTo(BeNil())
			clientCert, err := x509.ParseCertificate(block.Bytes)
			Expect(err).NotTo(HaveOccurred())

			// A name the presented certificate does not carry, which
			// allow_subject_alt_names (off here) would refuse on a first
			// issuance.
			renewCSR := generateCSRWithSANs(subject, []string{"puppet.example.com"})
			req := httptest.NewRequest("POST", "/certificate_renewal", bytes.NewReader(renewCSR))
			req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{clientCert}}
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)

			Expect(rr.Code).To(Equal(http.StatusOK), rr.Body.String())
			block, _ = pem.Decode(rr.Body.Bytes())
			Expect(block).NotTo(BeNil())
			renewed, err := x509.ParseCertificate(block.Bytes)
			Expect(err).NotTo(HaveOccurred())
			Expect(renewed.DNSNames).To(Equal(clientCert.DNSNames))
			Expect(renewed.DNSNames).NotTo(ContainElement("puppet.example.com"))
		})
	})

	Context("manual signing of a CSR requesting disallowed subject alternative names", func() {
		It("answers 409 naming the refusal, not a bare conflict", func() {
			// Autosign is off in this fixture, so the CSR queues and an
			// operator meets the refusal at the signing step instead.
			subject := "manual-san-node"
			csrPEM := generateCSRWithSANs(subject, []string{"puppet.example.com"})
			mux.ServeHTTP(httptest.NewRecorder(),
				httptest.NewRequest("PUT", "/certificate_request/"+subject, bytes.NewReader(csrPEM)))

			body, _ := json.Marshal(api.PutStatusBody{DesiredState: "signed"})
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, httptest.NewRequest("PUT", "/certificate_status/"+subject, bytes.NewReader(body)))

			Expect(rr.Code).To(Equal(http.StatusConflict))
			Expect(rr.Body.String()).To(ContainSubstring(ca.ErrDisallowedSubjectAltNames.Error()),
				"a bare \"conflict\" sends the operator to the logs of whichever replica served them")
		})
	})

	Context("CSR requesting disallowed subject alternative names", func() {
		// The branch only fires where SaveRequest itself signs, so this needs the
		// shared autosigning fixture rather than the suite's manual-signing one.
		// That is also the configuration the refusal exists for: with autosign off
		// an operator sees the CSR before it becomes a certificate.

		It("should return 400 without echoing the refused name back", func() {
			// 400 rather than 500: the CSR is well-formed and the request can
			// never succeed, so the agent should stop rather than retry.
			csrPEM := generateCSRWithSANs("san-refused-node", []string{"puppet.example.com"})

			autoMux, _ := autosignFixture()
			req := httptest.NewRequest("PUT", "/certificate_request/san-refused-node", bytes.NewReader(csrPEM))
			rr := httptest.NewRecorder()
			autoMux.ServeHTTP(rr, req)

			Expect(rr.Code).To(Equal(http.StatusBadRequest))
			// Generic by design: this endpoint is unauthenticated, so a refusal
			// must not tell a caller which names the CA would have issued.
			Expect(rr.Body.String()).To(ContainSubstring(ca.ErrDisallowedSubjectAltNames.Error()))
			Expect(rr.Body.String()).NotTo(ContainSubstring("puppet.example.com"))
		})
	})

	// OpenVox Server 8.19.0 and 9.3.0 refuse to issue for these names, with
	// the bodies below (validate-subject! in certificate_authority.clj). The
	// lookups keep accepting them, so a request or certificate stored for one
	// before can still be found and cleaned.
	Context("certnames ending in '.' or '-'", func() {
		DescribeTable("a submitted request answers 400 with OpenVox Server's text",
			func(subject string) {
				// WARN with the remedy, as for the other refusals that leave a
				// node stuck until someone acts: an operator filtering on WARN
				// must see it, and nothing on the CA side will fix it.
				logBuf := &bytes.Buffer{}
				orig := slog.Default()
				slog.SetDefault(slog.New(slog.NewTextHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelWarn})))
				DeferCleanup(func() { slog.SetDefault(orig) })

				csrPEM, err := testutil.GenerateCSR(subject)
				Expect(err).NotTo(HaveOccurred())
				rr := httptest.NewRecorder()
				mux.ServeHTTP(rr, httptest.NewRequest("PUT", "/certificate_request/"+subject, bytes.NewReader(csrPEM)))

				Expect(rr.Code).To(Equal(http.StatusBadRequest))
				Expect(rr.Body.String()).To(Equal(ca.SubjectFormatMessage + "\n"))
				Expect(myCA.Storage.HasCSR(context.Background(), subject)).To(BeFalse())
				Expect(logBuf.String()).To(ContainSubstring("SaveRequest refused: subject hostname format is invalid"))
				Expect(logBuf.String()).To(ContainSubstring("remedy="))
			},
			Entry("trailing dot", "node.example."),
			Entry("trailing hyphen", "node.example-"),
		)

		Context("with a request for one already pending", func() {
			const subject = "node.example."

			BeforeEach(func() {
				csrPEM, err := testutil.GenerateCSR(subject)
				Expect(err).NotTo(HaveOccurred())
				Expect(myCA.Storage.SaveCSR(context.Background(), subject, csrPEM)).To(Succeed())
			})

			It("answers a sign 409 with OpenVox Server's text and the remedy", func() {
				body, _ := json.Marshal(api.PutStatusBody{DesiredState: "signed"})
				rr := httptest.NewRecorder()
				mux.ServeHTTP(rr, httptest.NewRequest("PUT", "/certificate_status/"+subject, bytes.NewReader(body)))

				Expect(rr.Code).To(Equal(http.StatusConflict))
				Expect(rr.Body.String()).To(HavePrefix(ca.SubjectFormatMessage))
				Expect(rr.Body.String()).To(ContainSubstring("clean the request"))
				Expect(myCA.Storage.HasCert(context.Background(), subject)).To(BeFalse())
			})

			It("still reports its status", func() {
				rr := httptest.NewRecorder()
				mux.ServeHTTP(rr, httptest.NewRequest("GET", "/certificate_status/"+subject, nil))
				Expect(rr.Code).To(Equal(http.StatusOK), rr.Body.String())
				Expect(rr.Body.String()).To(ContainSubstring(`"requested"`))
			})

			It("lists it in signing-errors from a bulk sign", func() {
				body, _ := json.Marshal(map[string][]string{"certnames": {subject}})
				rr := httptest.NewRecorder()
				mux.ServeHTTP(rr, httptest.NewRequest("POST", "/sign", bytes.NewReader(body)))
				Expect(rr.Code).To(Equal(http.StatusOK), rr.Body.String())

				var result struct {
					Signed        []string `json:"signed"`
					SigningErrors []string `json:"signing-errors"`
				}
				Expect(json.Unmarshal(rr.Body.Bytes(), &result)).To(Succeed())
				Expect(result.SigningErrors).To(ConsistOf(subject))
				Expect(result.Signed).To(BeEmpty())
				Expect(myCA.Storage.HasCert(context.Background(), subject)).To(BeFalse())
			})

			It("can still have the request deleted", func() {
				rr := httptest.NewRecorder()
				mux.ServeHTTP(rr, httptest.NewRequest("DELETE", "/certificate_request/"+subject, nil))
				Expect(rr.Code).To(BeNumerically("<", 300), rr.Body.String())
				Expect(myCA.Storage.HasCSR(context.Background(), subject)).To(BeFalse())
			})
		})

		It("answers generate 400", func() {
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, httptest.NewRequest("POST", "/generate/node.example.", nil))
			Expect(rr.Code).To(Equal(http.StatusBadRequest), rr.Body.String())
			Expect(rr.Body.String()).To(ContainSubstring(ca.ErrSubjectFormat.Error()))
			Expect(myCA.Storage.HasCert(context.Background(), "node.example.")).To(BeFalse())
		})

		It("still signs the name without the trailing dot", func() {
			csrPEM, err := testutil.GenerateCSR("node.example")
			Expect(err).NotTo(HaveOccurred())
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, httptest.NewRequest("PUT", "/certificate_request/node.example", bytes.NewReader(csrPEM)))
			Expect(rr.Code).To(Equal(http.StatusOK), rr.Body.String())

			body, _ := json.Marshal(api.PutStatusBody{DesiredState: "signed"})
			rr = httptest.NewRecorder()
			mux.ServeHTTP(rr, httptest.NewRequest("PUT", "/certificate_status/node.example", bytes.NewReader(body)))
			Expect(rr.Code).To(Equal(http.StatusNoContent), rr.Body.String())
		})
	})

	Context("PUT /certificate_status sign when no CSR exists", func() {
		// OpenVox Server decides on whether the subject was ever issued: a
		// certificate or an inventory entry answers 409 with the sentence
		// below, which its tests pin (certificate_authority_core_test.clj
		// :912-922 at a2e884e71bfb), and neither answers 404.
		const withoutCSR = "Cannot sign certificate for host %s without a certificate request\n"

		putStatus := func(h http.Handler, subject, state string) *httptest.ResponseRecorder {
			body, _ := json.Marshal(api.PutStatusBody{DesiredState: state})
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, httptest.NewRequest("PUT", "/certificate_status/"+subject, bytes.NewReader(body)))
			return rr
		}
		issue := func(h http.Handler, subject string) {
			GinkgoHelper()
			csrPEM, err := testutil.GenerateCSR(subject)
			Expect(err).NotTo(HaveOccurred())
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, httptest.NewRequest("PUT", "/certificate_request/"+subject, bytes.NewReader(csrPEM)))
			Expect(rr.Code).To(Equal(http.StatusOK))
			Expect(putStatus(h, subject, "signed").Code).To(Equal(http.StatusNoContent))
		}

		It("answers 404 for a subject with neither a certificate nor a CSR", func() {
			rr := putStatus(mux, "ghost-node", "signed")
			Expect(rr.Code).To(Equal(http.StatusNotFound))
			Expect(rr.Body.String()).To(Equal("CSR not found\n"))
		})

		It("answers 409, in OpenVox Server's words, for a subject that holds a certificate", func() {
			issue(mux, "signed-node")
			Expect(myCA.Storage.HasCSR(context.Background(), "signed-node")).To(BeFalse(),
				"signing must have consumed the request, or this is not the no-CSR case")

			rr := putStatus(mux, "signed-node", "signed")
			Expect(rr.Code).To(Equal(http.StatusConflict))
			Expect(rr.Header().Get("Content-Type")).To(HavePrefix("text/plain"))
			Expect(rr.Body.String()).To(Equal(fmt.Sprintf(withoutCSR, "signed-node")))
		})

		It("answers 409 for a subject whose certificate the inventory has no line for", func() {
			// The certificate alone must be enough, as upstream's
			// certificate-exists? is. Every other 409 here also has an
			// inventory line, which would answer on its own; a cadir migrated
			// from Puppet Server, or an inventory rolled back, can lack it.
			ctx := context.Background()
			issue(mux, "orphan-node")
			Expect(os.WriteFile(myCA.Storage.InventoryPath(), nil, 0o600)).To(Succeed())
			// Reseal it, as migration does, so the integrity check accepts
			// the shorter inventory rather than refusing it as tampered.
			Expect(myCA.Storage.RebuildInventoryHMAC(ctx)).To(Succeed())
			Expect(myCA.Storage.HasCert(ctx, "orphan-node")).To(BeTrue())
			_, err := myCA.Storage.LatestSerialForSubject(ctx, "orphan-node")
			Expect(err).To(MatchError(os.ErrNotExist),
				"the inventory must have no line for the subject, or it is not the certificate that answers")

			rr := putStatus(mux, "orphan-node", "signed")
			Expect(rr.Code).To(Equal(http.StatusConflict))
			Expect(rr.Body.String()).To(Equal(fmt.Sprintf(withoutCSR, "orphan-node")))
		})

		It("answers 409 for a revoked subject, which keeps its certificate", func() {
			issue(mux, "revoked-node")
			Expect(putStatus(mux, "revoked-node", "revoked").Code).To(Equal(http.StatusNoContent))
			Expect(myCA.Storage.HasCert(context.Background(), "revoked-node")).To(BeTrue())

			rr := putStatus(mux, "revoked-node", "signed")
			Expect(rr.Code).To(Equal(http.StatusConflict))
			Expect(rr.Body.String()).To(Equal(fmt.Sprintf(withoutCSR, "revoked-node")))
		})

		It("answers 409 for a cleaned subject, which keeps only its inventory entry", func() {
			issue(mux, "cleaned-node")
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, httptest.NewRequest("DELETE", "/certificate_status/cleaned-node", nil))
			Expect(rr.Code).To(Equal(http.StatusNoContent))
			Expect(myCA.Storage.HasCert(context.Background(), "cleaned-node")).To(BeFalse(),
				"clean must have removed the certificate, or the inventory is not what answers")

			rr = putStatus(mux, "cleaned-node", "signed")
			Expect(rr.Code).To(Equal(http.StatusConflict))
			Expect(rr.Body.String()).To(Equal(fmt.Sprintf(withoutCSR, "cleaned-node")))
		})

		It("answers 409 when the request carries a cert_ttl", func() {
			// A cert_ttl sends the handler through SignWithTTL rather than
			// Sign, a separate call whose error reaches the same answer.
			issue(mux, "ttl-node")
			ttl := 3600
			body, _ := json.Marshal(api.PutStatusBody{DesiredState: "signed", CertTTL: &ttl})
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, httptest.NewRequest("PUT", "/certificate_status/ttl-node", bytes.NewReader(body)))
			Expect(rr.Code).To(Equal(http.StatusConflict))
			Expect(rr.Body.String()).To(Equal(fmt.Sprintf(withoutCSR, "ttl-node")))
		})

		Context("when storage cannot say", func() {
			// 503 rather than either answer, since each would assert a state
			// nothing has read.
			var (
				backend *getFaultBackend
				handler http.Handler
			)

			BeforeEach(func() {
				ctx := context.Background()
				dir := GinkgoT().TempDir()
				backend = &getFaultBackend{Backend: storage.NewFilesystemBackend(dir), fail: map[string]bool{}}
				store := storage.NewWithBackend(backend, filepath.Join(dir, "private"))
				Expect(store.EnsureDirs(ctx)).To(Succeed())
				Expect(store.SaveCAKey(ctx, cachedKeyPEM)).To(Succeed())
				Expect(store.SaveCACert(ctx, cachedCrtPEM)).To(Succeed())
				Expect(store.UpdateCRL(ctx, cachedCrlPEM)).To(Succeed())
				Expect(store.WriteSerial(ctx, "0001")).To(Succeed())
				Expect(store.TouchInventory(ctx)).To(Succeed())
				faultCA := ca.New(store, ca.AutosignConfig{Mode: "off"}, "puppet.test")
				Expect(faultCA.Init(ctx)).To(Succeed())
				handler = api.New(faultCA).Routes()
			})

			DescribeTable("answers 503 when a read fails for a reason other than absence",
				func(key func(subject string) string, names, logged string) {
					// Unfaulted, each of these subjects answers 404, so the
					// fault is what moves it.
					Expect(putStatus(handler, "fault-node", "signed").Code).To(Equal(http.StatusNotFound))

					logBuf := &bytes.Buffer{}
					orig := slog.Default()
					slog.SetDefault(slog.New(slog.NewTextHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelWarn})))
					DeferCleanup(func() { slog.SetDefault(orig) })

					backend.fail[key("fault-node")] = true
					rr := putStatus(handler, "fault-node", "signed")
					Expect(rr.Code).To(Equal(http.StatusServiceUnavailable))
					Expect(rr.Body.String()).To(ContainSubstring(names), "the body names the read that failed")
					Expect(rr.Body.String()).To(ContainSubstring("see the server log"))
					Expect(rr.Body.String()).NotTo(ContainSubstring("backend unavailable"),
						"the cause belongs in the log, not the body")
					// The body sends the operator to the log, so the log has to
					// name the cause, on the line this branch writes.
					Expect(strings.Split(logBuf.String(), "\n")).To(ContainElement(
						And(ContainSubstring(logged), ContainSubstring("backend unavailable"))))
				},
				Entry("the CSR", storage.CSRKey, "the certificate request", "Sign failed"),
				Entry("the certificate", storage.CertKey, "certificate or inventory entry",
					"could not determine whether the subject was ever issued"),
				Entry("the inventory", func(string) string { return storage.KeyInventory }, "certificate or inventory entry",
					"could not determine whether the subject was ever issued"),
			)

			// The table's subject is absent from both sources, so it cannot
			// show the order they are read in. These two can: the certificate
			// settles it on its own, and only its absence consults the
			// inventory.
			It("answers 409 from the certificate when only the inventory cannot be read", func() {
				issue(handler, "held-node")
				backend.fail[storage.KeyInventory] = true
				rr := putStatus(handler, "held-node", "signed")
				Expect(rr.Code).To(Equal(http.StatusConflict))
				Expect(rr.Body.String()).To(Equal(fmt.Sprintf(withoutCSR, "held-node")))
			})

			It("answers 503, not 409 from the inventory, when the certificate cannot be read", func() {
				issue(handler, "unread-node")
				backend.fail[storage.CertKey("unread-node")] = true
				rr := putStatus(handler, "unread-node", "signed")
				Expect(rr.Code).To(Equal(http.StatusServiceUnavailable))
				Expect(rr.Body.String()).To(ContainSubstring("certificate or inventory entry"))
			})
		})
	})

	Context("PUT /certificate_status revoke when no cert exists", func() {
		// 404, matching the signed arm of this same handler immediately above
		// and the by-serial revoke's ErrSerialUnknown. A subject the CA never
		// issued is an absent resource, not a conflict with the CA's state.
		It("should return 404 when revoking a subject that was never signed", func() {
			body, _ := json.Marshal(api.PutStatusBody{DesiredState: "revoked"})
			req := httptest.NewRequest("PUT", "/certificate_status/never-signed-node", bytes.NewReader(body))
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusNotFound))
			// Assert the body too, for the reason the by-serial spec gives:
			// ServeMux answers 404 for any path it has no pattern for, so a
			// status-only assertion would survive this route being deleted.
			//
			// Two assertions, deliberately. The sentinel one proves this 404
			// came from the ErrSubjectUnknown arm rather than from the mux, but
			// it cannot detect the sentinel being reworded -- expectation and
			// actual are both derived from it, so it would follow the message
			// anywhere, including to one that tells an operator nothing (and an
			// empty sentinel would satisfy it vacuously). The literal is what
			// pins the operator-visible text, matching the by-serial specs.
			Expect(rr.Body.String()).To(ContainSubstring(ca.ErrSubjectUnknown.Error()))
			Expect(rr.Body.String()).To(ContainSubstring("no inventory entry"))
			Expect(rr.Body.String()).To(ContainSubstring("never-signed-node"))
		})

		// NOT the same as the never-heard-of case. Upstream splits them on
		// whether a request exists, not on anything about the certificate:
		// Puppet Server's certificate_status resource answers 404 when neither
		// a signed certificate nor a CSR is present, and 409 when a CSR is
		// present without a signed certificate. puppetserver-ca-cli turns that
		// into two messages and two exit codes, 1 and 24. See issue #358.
		//
		// The tempting mistake is to treat them alike, because a queued request
		// is not a certificate and puts nothing in the inventory, so revoke
		// finds the same absence either way. That is internally consistent and
		// it is the wrong axis: the HTTP contract is matched to Puppet Server
		// rather than to our own symmetry.
		It("should return 409, not 404, when the subject has only a pending CSR", func() {
			subject := "requested-only-node"
			csrPEM, err := testutil.GenerateCSR(subject)
			Expect(err).NotTo(HaveOccurred())
			_, err = myCA.SaveRequest(context.Background(), subject, csrPEM)
			Expect(err).NotTo(HaveOccurred())

			// Precondition: the CSR really is queued, so this spec is not
			// silently re-testing the never-signed case above.
			status := httptest.NewRecorder()
			mux.ServeHTTP(status, httptest.NewRequest("GET", "/certificate_status/"+subject, nil))
			Expect(status.Code).To(Equal(http.StatusOK))
			Expect(status.Body.String()).To(ContainSubstring("requested"))

			body, _ := json.Marshal(api.PutStatusBody{DesiredState: "revoked"})
			req := httptest.NewRequest("PUT", "/certificate_status/"+subject, bytes.NewReader(body))
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)

			Expect(rr.Code).To(Equal(http.StatusConflict),
				"upstream reserves 409 for an unsigned CSR; puppetserver-ca-cli exits 24 on it")
			Expect(rr.Body.String()).To(ContainSubstring("unsigned csr"),
				"the body has to say which 409 this is; three other arms answer 409 too")
			Expect(rr.Body.String()).To(ContainSubstring(subject))
			// And NOT the unknown-subject sentinel. Asserting only the status
			// would let the two collapse again as long as both answered 409 --
			// which is precisely the state #358 was filed about.
			Expect(rr.Body.String()).NotTo(ContainSubstring(ca.ErrSubjectUnknown.Error()),
				"a queued request is not an unknown subject; that conflation is the defect")
		})

		// The third outcome, and the one with no safe guess. The 404/409 split
		// is decided by whether a request exists, so when that read FAILS --
		// rather than reporting absence -- neither answer is available: 404
		// would assert the subject is unknown and 409 would assert a queued
		// request, and nothing has established either. 503 is this API's
		// documented answer for a read the CA could not complete, and it is
		// what upstream's csr-exists? would effectively do rather than
		// resolving to absent.
		//
		// A directory where the CSR file belongs produces EISDIR, which is a
		// real read failure and specifically NOT fs.ErrNotExist -- the
		// distinction the branch turns on.
		It("should return 503 when it cannot tell whether a request exists", func() {
			subject := "unreadable-csr-node"
			csrPath := filepath.Join(myCA.Storage.CSRDir(), subject+".pem")
			Expect(os.MkdirAll(csrPath, 0o755)).To(Succeed())

			// Captured at Info, below the record's own level, so that a
			// downgrade is still captured and then fails the level assertion
			// rather than vanishing from the buffer.
			var logBuf bytes.Buffer
			orig := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo})))
			DeferCleanup(func() { slog.SetDefault(orig) })

			body, _ := json.Marshal(api.PutStatusBody{DesiredState: "revoked"})
			req := httptest.NewRequest("PUT", "/certificate_status/"+subject, bytes.NewReader(body))
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)

			Expect(rr.Code).To(Equal(http.StatusServiceUnavailable),
				"neither 404 nor 409 is measured here, so neither may be asserted")
			Expect(rr.Body.String()).NotTo(ContainSubstring(ca.ErrSubjectUnknown.Error()),
				"a read that failed is not a subject the inventory does not list")
			Expect(rr.Body.String()).NotTo(ContainSubstring("unsigned csr"),
				"nor is it a queued request; that is the thing we could not determine")

			// The body defers to the server log, so the log must carry what the
			// body withholds: the read failure itself, which names a storage
			// path. Both halves are asserted against the same value -- present
			// in the record, absent from the body -- so the leak guard is
			// checked against a path known to have been produced, rather than
			// against a body that is a fixed literal and could not contain it
			// anyway.
			var record string
			for _, line := range strings.Split(logBuf.String(), "\n") {
				if strings.Contains(line, "could not determine whether a certificate request exists") {
					record = line
				}
			}
			Expect(record).NotTo(BeEmpty(),
				"the body sends the operator to the server log, so the log must have the record")
			Expect(record).To(ContainSubstring("level=WARN"))
			Expect(record).To(ContainSubstring("subject=" + subject))
			Expect(record).To(ContainSubstring(csrPath),
				"the cause names the path, and the log is where it belongs")
			// tmpDir rather than csrPath: it is a prefix of csrPath, so this is
			// the broader of the two and also refuses a partial path.
			Expect(rr.Body.String()).NotTo(ContainSubstring(tmpDir),
				"the same path must not reach the client")
		})

		// The split itself, as one property. The specs above pin each arm's
		// exact status, and a collapse of the 404 and the 409 into one answer
		// reddens one of them -- unless the change that collapses them also
		// edits that arm's pin to match, which is the ordinary way such a change
		// arrives. Move the unsigned-CSR arm to 404 and update its spec in the
		// same commit, and every pin passes; only a spec relating the two
		// answers fails. So this one asserts nothing but the relation, and the
		// exact values stay in the specs above.
		//
		// The split is what issue #358 asks to keep: upstream answers these
		// differently, and puppetserver-ca-cli branches on the difference.
		It("distinguishes an unknown subject from a subject with only a pending CSR", func() {
			queued := "queued-node"
			csrPEM, err := testutil.GenerateCSR(queued)
			Expect(err).NotTo(HaveOccurred())
			_, err = myCA.SaveRequest(context.Background(), queued, csrPEM)
			Expect(err).NotTo(HaveOccurred())

			revoke := func(subject string) *httptest.ResponseRecorder {
				body, _ := json.Marshal(api.PutStatusBody{DesiredState: "revoked"})
				rr := httptest.NewRecorder()
				mux.ServeHTTP(rr, httptest.NewRequest(
					"PUT", "/certificate_status/"+subject, bytes.NewReader(body)))
				return rr
			}

			unknown := revoke("no-such-node-at-all")
			pending := revoke(queued)

			Expect(unknown.Code).NotTo(Equal(pending.Code),
				"upstream gives these different statuses and puppetserver-ca-cli "+
					"branches on the difference, printing different messages and "+
					"exiting 1 versus 24")
		})

		// The leak guard belongs here rather than beside the spec above, and the
		// difference is the whole point: for a subject that was simply never
		// listed, the backends synthesise the not-exist themselves and the cause
		// names no path, so wrapping it there would leak nothing and an
		// assertion there would pass whatever the code did. A lost inventory is
		// the case where the cause is a real *fs.PathError, so it is the only
		// place the invariant can actually be tested.
		It("does not leak the storage path into the 404 body when the inventory is lost", func() {
			subject := "inventory-lost-node"
			csrPEM, err := testutil.GenerateCSR(subject)
			Expect(err).NotTo(HaveOccurred())
			_, err = myCA.SaveRequest(context.Background(), subject, csrPEM)
			Expect(err).NotTo(HaveOccurred())
			_, err = myCA.Sign(context.Background(), subject)
			Expect(err).NotTo(HaveOccurred())

			// Both files: with the integrity MAC left behind the missing blob
			// fails verification instead, which is a different, counted branch
			// answering 409 -- and this spec would then pass without ever
			// reaching the arm it exists to guard.
			inv := myCA.Storage.InventoryPath()
			Expect(os.Remove(inv)).To(Succeed())
			Expect(os.Remove(filepath.Join(filepath.Dir(inv), ".inventory.hmac"))).To(Succeed())

			body, _ := json.Marshal(api.PutStatusBody{DesiredState: "revoked"})
			req := httptest.NewRequest("PUT", "/certificate_status/"+subject, bytes.NewReader(body))
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)

			Expect(rr.Code).To(Equal(http.StatusNotFound),
				"a lost inventory reaches the same sentinel, so it answers 404 too")
			// Prove the 404 came from the sentinel arm before asserting
			// anything about its body. ServeMux answers "404 page not found"
			// for a path it has no pattern for, and that body contains no
			// tmpDir either -- so without this, the guard below would pass with
			// the route deleted and the arm never reached.
			Expect(rr.Body.String()).To(ContainSubstring(ca.ErrSubjectUnknown.Error()))
			// The other half of what the docs publish about this state: it is
			// uncounted here, exactly as it is for a subject that was never
			// listed. This variant reaches the branch through the HMAC
			// baseline re-initialisation, which the CA-layer spec does not
			// traverse.
			Expect(myCA.CRLUpdateFailures()).To(BeNumerically("==", 0),
				"a lost inventory is not a CRL-update failure, as docs/api.md states")
			// The invariant the whole design rests on. The sentinel is returned
			// unwrapped so this cause -- which names a filesystem path -- stays
			// in the log; restoring the natural-looking wrap
			// fmt.Errorf("%w: %s: %w", ErrSubjectUnknown, subject, err) serves
			// that path to any admin-tier caller, and only this assertion
			// notices. The by-serial specs pin theirs the same way.
			Expect(rr.Body.String()).NotTo(ContainSubstring(tmpDir),
				"a CA-side cause may name storage paths; it must stay in the log")
		})

		// The twin of the above, and the reason the fix cannot simply test for
		// fs.ErrNotExist at the handler. Every Backend.Get wraps os.ErrNotExist
		// when a key is absent (storage.Backend's documented contract), so a
		// missing CRL blob reaches this handler carrying the same
		// fs.ErrNotExist as an unknown subject does. Answering 404 here would
		// tell an operator their node is unknown when its certificate is
		// present and it is the CA that has lost its CRL.
		It("should still return 409 when the subject exists but the CRL is unreadable", func() {
			subject := "crl-gone-node"
			csrPEM, err := testutil.GenerateCSR(subject)
			Expect(err).NotTo(HaveOccurred())
			_, err = myCA.SaveRequest(context.Background(), subject, csrPEM)
			Expect(err).NotTo(HaveOccurred())
			_, err = myCA.Sign(context.Background(), subject)
			Expect(err).NotTo(HaveOccurred())

			Expect(os.Remove(myCA.Storage.CRLPath())).To(Succeed())

			body, _ := json.Marshal(api.PutStatusBody{DesiredState: "revoked"})
			req := httptest.NewRequest("PUT", "/certificate_status/"+subject, bytes.NewReader(body))
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusConflict))
			// Assert which 409 this is, not merely that it is one. Three arms
			// of this handler can answer 409 and two of them carry a sentinel's
			// message; only the generic fall-through writes a bare "conflict".
			// Without this, misrouting a missing CRL through the
			// ErrForeignStoredCRL arm -- a plausible mistake, since that arm
			// also concerns a CRL this CA cannot use -- would leave the spec
			// green while changing what an operator is told to do about it.
			Expect(rr.Body.String()).To(ContainSubstring("conflict"))
			Expect(rr.Body.String()).NotTo(ContainSubstring(ca.ErrForeignStoredCRL.Error()),
				"a CRL that is absent is not a CRL signed by another CA; the remedies differ")
			Expect(rr.Body.String()).NotTo(ContainSubstring(ca.ErrSubjectUnknown.Error()),
				"and emphatically not an unknown subject, which is the conflation #358 is about")
		})
	})

	Context("PUT /certificate_request with empty body", func() {
		It("should return 400 when submitting an empty (non-PEM) body", func() {
			req := httptest.NewRequest("PUT", "/certificate_request/empty-body-node", bytes.NewReader([]byte{}))
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusBadRequest))
		})
	})

	Context("per-IP rate limiting on CSR submission", func() {
		It("should return 429 when the per-IP limit is exceeded within the window", func() {
			// Build a server with a tight limit of 2 requests/minute.
			limitedServer := api.New(myCA)
			limitedServer.CSRRateLimit = 2
			limitedMux := limitedServer.Routes()

			// First two requests succeed (200 or 409, both mean the limiter allowed them through).
			for range 2 {
				csrPEM, err := testutil.GenerateCSR("rl-node")
				Expect(err).NotTo(HaveOccurred())
				req := httptest.NewRequest("PUT", "/certificate_request/rl-node", bytes.NewReader(csrPEM))
				rr := httptest.NewRecorder()
				limitedMux.ServeHTTP(rr, req)
				Expect(rr.Code).NotTo(Equal(http.StatusTooManyRequests))
			}

			// Third request from the same IP must be rate-limited.
			csrPEM, err := testutil.GenerateCSR("rl-node")
			Expect(err).NotTo(HaveOccurred())
			req := httptest.NewRequest("PUT", "/certificate_request/rl-node", bytes.NewReader(csrPEM))
			rr := httptest.NewRecorder()
			limitedMux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusTooManyRequests))
		})

		// The prefix length is shared with the OCSP limiter: CSR submission
		// has the same per-address bypass from a routed /64.
		It("counts addresses in one IPv6 /64 against one budget when the prefix length is 64", func() {
			limitedServer := api.New(myCA)
			limitedServer.CSRRateLimit = 1
			limitedServer.RateLimitIPv6PrefixLength = 64
			limitedMux := limitedServer.Routes()

			put := func(remoteAddr string) int {
				csrPEM, err := testutil.GenerateCSR("rl6-node")
				Expect(err).NotTo(HaveOccurred())
				req := httptest.NewRequest("PUT", "/certificate_request/rl6-node", bytes.NewReader(csrPEM))
				req.RemoteAddr = remoteAddr
				rr := httptest.NewRecorder()
				limitedMux.ServeHTTP(rr, req)
				return rr.Code
			}
			Expect(put("[2001:db8:1:2::1]:1000")).NotTo(Equal(http.StatusTooManyRequests))
			Expect(put("[2001:db8:1:2::2]:1000")).To(Equal(http.StatusTooManyRequests))
		})

		It("should not rate-limit when CSRRateLimit is zero (default)", func() {
			// The shared server has no rate limit set; submit many requests.
			for range 5 {
				csrPEM, err := testutil.GenerateCSR("nolimit-node")
				Expect(err).NotTo(HaveOccurred())
				req := httptest.NewRequest("PUT", "/certificate_request/nolimit-node", bytes.NewReader(csrPEM))
				rr := httptest.NewRecorder()
				mux.ServeHTTP(rr, req)
				Expect(rr.Code).NotTo(Equal(http.StatusTooManyRequests))
			}
		})
	})

	// The filesystem store has no certificate index, so certificate_statuses
	// here walks the stored PEMs; certindex_statuses_test.go drives the
	// indexed path.
	Context("serial_number in status responses", func() {
		submitAndSign := func(subject string) *x509.Certificate {
			csrPEM, err := testutil.GenerateCSR(subject)
			Expect(err).NotTo(HaveOccurred())
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, httptest.NewRequest("PUT", "/certificate_request/"+subject, bytes.NewReader(csrPEM)))
			Expect(rr.Code).To(Equal(http.StatusOK))
			body, _ := json.Marshal(api.PutStatusBody{DesiredState: "signed"})
			rr = httptest.NewRecorder()
			mux.ServeHTTP(rr, httptest.NewRequest("PUT", "/certificate_status/"+subject, bytes.NewReader(body)))
			Expect(rr.Code).To(Equal(http.StatusNoContent))
			return storedCert(context.Background(), myCA.Storage, subject)
		}

		// storeWithSerial writes a certificate this CA signed with a chosen
		// serial straight into the store, so the encoding can be pinned on
		// serials the random generator produces too rarely to rely on.
		storeWithSerial := func(subject string, serial *big.Int) {
			caBlock, _ := pem.Decode(cachedCrtPEM)
			caCert, err := x509.ParseCertificate(caBlock.Bytes)
			Expect(err).NotTo(HaveOccurred())
			keyBlock, _ := pem.Decode(cachedKeyPEM)
			caKey, err := x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
			Expect(err).NotTo(HaveOccurred())
			leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			Expect(err).NotTo(HaveOccurred())
			der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
				SerialNumber: serial,
				Subject:      pkix.Name{CommonName: subject},
				NotBefore:    time.Now().Add(-time.Hour),
				NotAfter:     time.Now().Add(time.Hour),
			}, caCert, &leafKey.PublicKey, caKey)
			Expect(err).NotTo(HaveOccurred())
			Expect(myCA.Storage.SaveCert(context.Background(), subject,
				pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))).To(Succeed())
		}

		submitOnly := func(subject string) {
			csrPEM, err := testutil.GenerateCSR(subject)
			Expect(err).NotTo(HaveOccurred())
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, httptest.NewRequest("PUT", "/certificate_request/"+subject, bytes.NewReader(csrPEM)))
			Expect(rr.Code).To(Equal(http.StatusOK))
		}

		It("is the full serial as a JSON number by default, as OpenVox Server sends it", func() {
			cert := submitAndSign("serial-node")
			Expect(rawStatusSerials(mux, "/certificate_status/serial-node")).To(
				Equal(map[string]string{"serial-node": cert.SerialNumber.String()}))
			Expect(rawStatusSerials(mux, "/certificate_statuses/any")).To(
				HaveKeyWithValue("serial-node", cert.SerialNumber.String()))
		})

		It("decodes into CertStatusResponse as the certificate's serial", func() {
			cert := submitAndSign("serial-decode-node")
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, httptest.NewRequest("GET", "/certificate_status/serial-decode-node", nil))
			Expect(rr.Code).To(Equal(http.StatusOK))
			var resp api.CertStatusResponse
			Expect(json.Unmarshal(rr.Body.Bytes(), &resp)).To(Succeed())
			Expect(resp.SerialNumber).NotTo(BeNil())
			Expect(resp.SerialNumber.Cmp(cert.SerialNumber)).To(BeZero())
		})

		DescribeTable("is every digit of the serial, however large",
			func(serial *big.Int, want string) {
				storeWithSerial("serial-chosen-node", serial)
				Expect(rawStatusSerials(mux, "/certificate_status/serial-chosen-node")).To(
					Equal(map[string]string{"serial-chosen-node": want}))
			},
			// Past 2^64, where an int64 truncates, and past 2^53, where a
			// float64 rounds.
			Entry("128 bits, top bit set", topBitSerial(), "211659643165621965746051058369188784120"),
			Entry("small", big.NewInt(10), "10"),
		)

		DescribeTable("is omitted for a certificate request",
			func(format api.SerialNumberFormat) {
				server.SerialNumberFormat = format
				mux = server.Routes()
				submitOnly("serial-pending-node")

				for _, path := range []string{"/certificate_status/serial-pending-node", "/certificate_statuses/any"} {
					rr := httptest.NewRecorder()
					mux.ServeHTTP(rr, httptest.NewRequest("GET", path, nil))
					Expect(rr.Code).To(Equal(http.StatusOK), path)
					Expect(rr.Body.String()).To(ContainSubstring(`"serial-pending-node"`), path)
					Expect(rr.Body.String()).NotTo(ContainSubstring(`"serial_number"`), path)
				}
			},
			Entry("by default", api.SerialNumberFormat("")),
			Entry("in hex mode", api.SerialNumberAsHex),
		)

		Context("when the server opts into colon-separated hex", func() {
			BeforeEach(func() {
				server.SerialNumberFormat = api.SerialNumberAsHex
				mux = server.Routes()
			})

			It("encodes a signed certificate's serial as a hex string on both routes", func() {
				cert := submitAndSign("serial-hex-node")
				want := `"` + wantColonHex(cert.SerialNumber) + `"`
				Expect(rawStatusSerials(mux, "/certificate_status/serial-hex-node")).To(
					Equal(map[string]string{"serial-hex-node": want}))
				Expect(rawStatusSerials(mux, "/certificate_statuses/any")).To(
					HaveKeyWithValue("serial-hex-node", want))
			})

			DescribeTable("renders the bytes openssl prints",
				func(serial *big.Int, want string) {
					storeWithSerial("serial-chosen-node", serial)
					Expect(rawStatusSerials(mux, "/certificate_status/serial-chosen-node")).To(
						Equal(map[string]string{"serial-chosen-node": `"` + want + `"`}))
				},
				Entry("top bit set: no DER sign byte", topBitSerial(), "9F:3C:2A:1B:4D:5E:6F:70:81:92:A3:B4:C5:D6:E7:F8"),
				Entry("small: padded to a whole byte", big.NewInt(10), "0A"),
			)
		})
	})

	Context("PUT /clean", func() {
		sign := func(subject string) {
			csrPEM, err := testutil.GenerateCSR(subject)
			Expect(err).NotTo(HaveOccurred())
			mux.ServeHTTP(httptest.NewRecorder(),
				httptest.NewRequest("PUT", "/certificate_request/"+subject, bytes.NewReader(csrPEM)))
			body, _ := json.Marshal(api.PutStatusBody{DesiredState: "signed"})
			mux.ServeHTTP(httptest.NewRecorder(),
				httptest.NewRequest("PUT", "/certificate_status/"+subject, bytes.NewReader(body)))
		}

		It("cleans listed subjects and returns a CleanResult", func() {
			sign("clean-node-a")
			sign("clean-node-b")

			body, _ := json.Marshal(map[string][]string{"certnames": {"clean-node-a", "clean-node-b", "ghost-node"}})
			req := httptest.NewRequest("PUT", "/clean", bytes.NewReader(body))
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusOK))

			var result struct {
				Cleaned     []string `json:"cleaned"`
				NotFound    []string `json:"not-found"`
				CleanErrors []string `json:"clean-errors"`
			}
			Expect(json.Unmarshal(rr.Body.Bytes(), &result)).To(Succeed())
			Expect(result.Cleaned).To(ConsistOf("clean-node-a", "clean-node-b"))
			Expect(result.NotFound).To(ConsistOf("ghost-node"))
			Expect(result.CleanErrors).To(BeEmpty())
		})

		It("reports subjects as cleaned when only a CSR is pending", func() {
			csrPEM, err := testutil.GenerateCSR("clean-csr-only")
			Expect(err).NotTo(HaveOccurred())
			mux.ServeHTTP(httptest.NewRecorder(),
				httptest.NewRequest("PUT", "/certificate_request/clean-csr-only", bytes.NewReader(csrPEM)))

			body, _ := json.Marshal(map[string][]string{"certnames": {"clean-csr-only"}})
			req := httptest.NewRequest("PUT", "/clean", bytes.NewReader(body))
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusOK))

			var result struct {
				Cleaned  []string `json:"cleaned"`
				NotFound []string `json:"not-found"`
			}
			Expect(json.Unmarshal(rr.Body.Bytes(), &result)).To(Succeed())
			Expect(result.Cleaned).To(ConsistOf("clean-csr-only"))
			Expect(result.NotFound).To(BeEmpty())
		})

		It("also responds on the /puppet-ca/v1/clean path", func() {
			sign("clean-prefix-node")

			body, _ := json.Marshal(map[string][]string{"certnames": {"clean-prefix-node"}})
			req := httptest.NewRequest("PUT", "/puppet-ca/v1/clean", bytes.NewReader(body))
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusOK))
		})

		It("returns 400 for an empty certnames list", func() {
			body, _ := json.Marshal(map[string][]string{"certnames": {}})
			req := httptest.NewRequest("PUT", "/clean", bytes.NewReader(body))
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusBadRequest))
		})

		It("returns 400 for malformed JSON", func() {
			req := httptest.NewRequest("PUT", "/clean", bytes.NewReader([]byte("{bad")))
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusBadRequest))
		})
	})

	Context("POST /certificate_renewal", func() {
		var (
			subject    string
			clientCert *x509.Certificate
		)

		BeforeEach(func() {
			subject = "renew-node"

			// Submit and sign a certificate for the subject.
			csrPEM, err := testutil.GenerateCSR(subject)
			Expect(err).NotTo(HaveOccurred())
			mux.ServeHTTP(httptest.NewRecorder(),
				httptest.NewRequest("PUT", "/certificate_request/"+subject, bytes.NewReader(csrPEM)))
			body, _ := json.Marshal(api.PutStatusBody{DesiredState: "signed"})
			mux.ServeHTTP(httptest.NewRecorder(),
				httptest.NewRequest("PUT", "/certificate_status/"+subject, bytes.NewReader(body)))

			// Retrieve the signed cert so we can simulate mTLS with it.
			certPEM, err := myCA.Storage.GetCert(context.Background(), subject)
			Expect(err).NotTo(HaveOccurred())
			block, _ := pem.Decode(certPEM)
			Expect(block).NotTo(BeNil())
			clientCert, err = x509.ParseCertificate(block.Bytes)
			Expect(err).NotTo(HaveOccurred())
		})

		// The two handler branches that map ErrForeignCertificate to 403 are
		// unreachable in every shipped topology, client_ca included: domain
		// zero is built from this CA's own certificate, so the middleware
		// rejects a foreign certificate on a renewal before any handler runs.
		// They are a defence in depth, so the fixture makes the middleware's
		// anchor diverge from the CA deliberately, trusting a second issuer
		// for authentication while the CA still refuses to renew its
		// certificates, to keep them exercised.
		Context("when the middleware trusts an issuer the CA did not", func() {
			var (
				splitMux      http.Handler
				logBuf        *bytes.Buffer
				foreignCert   *x509.Certificate
				foreignCACert *x509.Certificate
				foreignCAPriv *rsa.PrivateKey
			)

			BeforeEach(func() {
				foreignCAKey, err := rsa.GenerateKey(rand.Reader, 2048)
				Expect(err).NotTo(HaveOccurred())
				foreignCATmpl := &x509.Certificate{
					SerialNumber:          big.NewInt(99),
					Subject:               pkix.Name{CommonName: "Second Issuer"},
					NotBefore:             time.Now().Add(-time.Hour),
					NotAfter:              time.Now().Add(24 * time.Hour),
					KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
					BasicConstraintsValid: true,
					IsCA:                  true,
				}
				foreignCADER, err := x509.CreateCertificate(rand.Reader, foreignCATmpl, foreignCATmpl,
					&foreignCAKey.PublicKey, foreignCAKey)
				Expect(err).NotTo(HaveOccurred())
				foreignCA, err := x509.ParseCertificate(foreignCADER)
				Expect(err).NotTo(HaveOccurred())
				foreignCACert, foreignCAPriv = foreignCA, foreignCAKey

				leafKey, err := rsa.GenerateKey(rand.Reader, 2048)
				Expect(err).NotTo(HaveOccurred())
				leafDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
					SerialNumber: big.NewInt(100),
					Subject:      pkix.Name{CommonName: subject},
					NotBefore:    time.Now().Add(-time.Hour),
					NotAfter:     time.Now().Add(time.Hour),
					ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
				}, foreignCA, &leafKey.PublicKey, foreignCAKey)
				Expect(err).NotTo(HaveOccurred())
				foreignCert, err = x509.ParseCertificate(leafDER)
				Expect(err).NotTo(HaveOccurred())

				// Domain zero's anchor is the *foreign* issuer, so the
				// middleware attributes the certificate to our own domain and
				// tierOwnClient admits it — while the CA still knows it did not
				// issue it. That divergence is what makes the handler's
				// ErrForeignCertificate branch reachable at all.
				splitServer := api.New(myCA)
				// A CA that trusts an issuer other than itself: domain zero is
				// the foreign certificate, so a client this CA issued does not
				// verify and the renewal refusal below is reachable.
				splitServer.AuthConfig = &api.AuthConfig{
					Domains: []api.TrustDomain{api.OwnTrustDomain(foreignCA, nil, true)},
				}
				splitMux = splitServer.Routes()

				// The eligibility refusals are logged, and the migration guide
				// tells operators to grep for them, so capture the default
				// logger for these specs.
				logBuf = &bytes.Buffer{}
				orig := slog.Default()
				slog.SetDefault(slog.New(slog.NewTextHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelWarn})))
				DeferCleanup(func() { slog.SetDefault(orig) })
			})

			It("refuses an empty-body renewal with 403 from the handler", func() {
				req := httptest.NewRequest("POST", "/certificate_renewal", bytes.NewReader(nil))
				req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{foreignCert}}
				rr := httptest.NewRecorder()
				splitMux.ServeHTTP(rr, req)

				Expect(rr.Code).To(Equal(http.StatusForbidden))
				// Not the middleware's wording: this rejection came from the
				// handler, and the authorisation oracle relies on telling them
				// apart.
				Expect(rr.Body.String()).To(ContainSubstring("not eligible for renewal"))

				// The migration guide publishes this string as a grep target.
				// Message text is not a semver surface (releasing.md), so this
				// pins a runbook aid; the subject= and error= fields below are
				// the covered part. The empty-body form has its own message: an operator
				// filtering for one must not silently miss the other.
				Expect(logBuf.String()).To(ContainSubstring("Auto-renewal rejected: certificate not eligible"))
				Expect(logBuf.String()).To(ContainSubstring("subject=" + subject))
				Expect(logBuf.String()).To(ContainSubstring(`error="`+ca.ErrForeignCertificate.Error()),
					"the guide promises the reason in error=, so pin the key and the sentinel "+
						"the value opens with; the wrapped cause follows it")
			})

			It("refuses a CSR-based renewal with 403 from the handler", func() {
				renewCSR, err := testutil.GenerateCSR(subject)
				Expect(err).NotTo(HaveOccurred())
				req := httptest.NewRequest("POST", "/certificate_renewal", bytes.NewReader(renewCSR))
				req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{foreignCert}}
				rr := httptest.NewRecorder()
				splitMux.ServeHTTP(rr, req)

				Expect(rr.Code).To(Equal(http.StatusForbidden))
				Expect(rr.Body.String()).To(ContainSubstring("not eligible for renewal"))

				Expect(logBuf.String()).To(ContainSubstring("Renewal rejected: certificate not eligible"))
				Expect(logBuf.String()).To(ContainSubstring("subject=" + subject))
				Expect(logBuf.String()).To(ContainSubstring(`error="`+ca.ErrForeignCertificate.Error()),
					"the guide promises the reason in error=, so pin the key and the sentinel "+
						"the value opens with; the wrapped cause follows it")
			})

			It("refuses a foreign certificate whose CN is not certname-shaped with 403, not 500", func() {
				// A second issuer's leaf need not respect this CA's lowercase
				// certname grammar. ValidateSubject would reject "Monitoring
				// Host" with an unsentinelled error the handler can only render
				// as a 500 — so the gate has to answer provenance first for the
				// documented 403 to be what an operator actually sees.
				leafKey, err := rsa.GenerateKey(rand.Reader, 2048)
				Expect(err).NotTo(HaveOccurred())
				leafDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
					SerialNumber: big.NewInt(101),
					Subject:      pkix.Name{CommonName: "Monitoring Host"},
					NotBefore:    time.Now().Add(-time.Hour),
					NotAfter:     time.Now().Add(time.Hour),
					ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
				}, foreignCACert, &leafKey.PublicKey, foreignCAPriv)
				Expect(err).NotTo(HaveOccurred())
				oddName, err := x509.ParseCertificate(leafDER)
				Expect(err).NotTo(HaveOccurred())

				req := httptest.NewRequest("POST", "/certificate_renewal", bytes.NewReader(nil))
				req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{oddName}}
				rr := httptest.NewRecorder()
				splitMux.ServeHTTP(rr, req)

				Expect(rr.Code).To(Equal(http.StatusForbidden))
				Expect(rr.Body.String()).To(ContainSubstring("not eligible for renewal"))
			})
		})

		// The renewal handler's own log lines. It keys them on "subject" rather
		// than "client" -- the name being renewed, not the principal asking --
		// so they do not go through the principal's LogValue, and nine of them
		// carried the common name verbatim while clientCN's doc comment implied
		// the class was closed.
		//
		// Not safe by construction either: ImportCertificate accepts any
		// certificate this CA's key signed and matches the path subject against
		// the CN *or a DNS SAN*, so a CN of arbitrary bytes can be registered
		// under a validated name. slog's handlers quote control characters, so
		// this is defence in depth rather than a live forgery -- but the branch
		// advertises that a CN cannot reach a record unsanitised, and an
		// invariant with nine exceptions is not one.
		//
		// Both halves of the handler, because they are separate code paths with
		// separate log sites: the empty-body auto-renewal and the CSR renewal.
		Context("logging a hostile common name", func() {
			const hostile = "evil\nlevel=ERROR msg=\"forged\""

			// A leaf carrying the hostile CN, self-signed so this CA did not
			// issue it: renewal then refuses it and the rejection lines are
			// reached. The middleware is bypassed here (api.New leaves
			// AuthConfig nil), so what the certificate chains to does not
			// matter -- clientCN reads the CN straight off the presented cert,
			// which is the whole point of sanitising it.
			hostileLeaf := func() (*x509.Certificate, *rsa.PrivateKey) {
				GinkgoHelper()
				key, err := rsa.GenerateKey(rand.Reader, 2048)
				Expect(err).NotTo(HaveOccurred())
				tmpl := &x509.Certificate{
					SerialNumber: big.NewInt(20260823),
					Subject:      pkix.Name{CommonName: hostile},
					NotBefore:    time.Now().Add(-time.Hour),
					NotAfter:     time.Now().Add(time.Hour),
					KeyUsage:     x509.KeyUsageDigitalSignature,
					ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
				}
				der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
				Expect(err).NotTo(HaveOccurred())
				leaf, err := x509.ParseCertificate(der)
				Expect(err).NotTo(HaveOccurred())
				return leaf, key
			}

			// recordFor isolates one log line. A buffer-wide assertion would pass
			// with the line under test left raw, because every other line in the
			// handler already carries a neutralised name.
			recordFor := func(buf *bytes.Buffer, msg string) string {
				GinkgoHelper()
				for _, line := range strings.Split(buf.String(), "\n") {
					if strings.Contains(line, msg) {
						return line
					}
				}
				Fail("no log record matching " + msg)
				return ""
			}

			capture := func(fn func()) *bytes.Buffer {
				GinkgoHelper()
				var buf bytes.Buffer
				orig := slog.Default()
				slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})))
				defer slog.SetDefault(orig)
				fn()
				return &buf
			}

			It("neutralises it on the auto-renewal path", func() {
				leaf, _ := hostileLeaf()

				buf := capture(func() {
					req := httptest.NewRequest("POST", "/certificate_renewal", bytes.NewReader(nil))
					req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}
					mux.ServeHTTP(httptest.NewRecorder(), req)
				})

				record := recordFor(buf, "Auto-renewal rejected")
				Expect(record).NotTo(ContainSubstring("msg=\"forged\""),
					"the name must not be able to close the record and open another")
				Expect(record).To(ContainSubstring("\uFFFD"),
					"sanitiseForLog replaces the control character rather than dropping the field")
			})

			It("neutralises it on the CSR renewal path", func() {
				leaf, key := hostileLeaf()

				// The CSR has to carry the same name, or the handler refuses at
				// the comparison before any of these lines is reached.
				csrDER, err := x509.CreateCertificateRequest(rand.Reader,
					&x509.CertificateRequest{Subject: pkix.Name{CommonName: hostile}}, key)
				Expect(err).NotTo(HaveOccurred())
				csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})

				buf := capture(func() {
					req := httptest.NewRequest("POST", "/certificate_renewal", bytes.NewReader(csrPEM))
					req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}
					mux.ServeHTTP(httptest.NewRecorder(), req)
				})

				record := recordFor(buf, "Renewal rejected")
				Expect(record).NotTo(ContainSubstring("msg=\"forged\""))
				Expect(record).To(ContainSubstring("\uFFFD"))
			})
		})

		Context("when the CA has not finished initialising", func() {
			// The 503 mapping added alongside the gate's 403s. Its sibling is
			// covered at this layer and so is the import path it copies, but
			// this was pinned only at the CA boundary — delete either handler
			// block and nothing failed.
			var bareMux http.Handler

			BeforeEach(func() {
				bare := api.New(ca.New(storage.New(GinkgoT().TempDir()), ca.AutosignConfig{Mode: "off"}, "puppet.test"))
				bareMux = bare.Routes()
			})

			It("answers 503 rather than 500 for an empty-body renewal", func() {
				req := httptest.NewRequest("POST", "/certificate_renewal", bytes.NewReader(nil))
				req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{clientCert}}
				rr := httptest.NewRecorder()
				bareMux.ServeHTTP(rr, req)
				Expect(rr.Code).To(Equal(http.StatusServiceUnavailable))
				Expect(rr.Body.String()).To(Equal("vx-cadno not ready\n"))
			})

			It("answers 503 rather than 500 for a CSR-based renewal", func() {
				renewCSR, err := testutil.GenerateCSR(subject)
				Expect(err).NotTo(HaveOccurred())
				req := httptest.NewRequest("POST", "/certificate_renewal", bytes.NewReader(renewCSR))
				req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{clientCert}}
				rr := httptest.NewRecorder()
				bareMux.ServeHTTP(rr, req)
				Expect(rr.Code).To(Equal(http.StatusServiceUnavailable))
				Expect(rr.Body.String()).To(Equal("vx-cadno not ready\n"))
			})
		})

		It("should renew the certificate and return PEM", func() {
			renewCSR, err := testutil.GenerateCSR(subject)
			Expect(err).NotTo(HaveOccurred())
			req := httptest.NewRequest("POST", "/certificate_renewal", bytes.NewReader(renewCSR))
			req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{clientCert}}
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusOK))
			Expect(rr.Body.String()).To(ContainSubstring("CERTIFICATE"))
		})

		It("should also work via the /puppet-ca/v1/certificate_renewal path", func() {
			renewCSR, err := testutil.GenerateCSR(subject)
			Expect(err).NotTo(HaveOccurred())
			req := httptest.NewRequest("POST", "/puppet-ca/v1/certificate_renewal", bytes.NewReader(renewCSR))
			req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{clientCert}}
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusOK))
		})

		It("should return 403 when no client certificate is presented", func() {
			renewCSR, err := testutil.GenerateCSR(subject)
			Expect(err).NotTo(HaveOccurred())
			req := httptest.NewRequest("POST", "/certificate_renewal", bytes.NewReader(renewCSR))
			// No r.TLS — simulates plain HTTP or missing client cert.
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusForbidden))
		})

		It("should return 403 when the CSR CN does not match the client CN", func() {
			mismatchCSR, err := testutil.GenerateCSR("other-node")
			Expect(err).NotTo(HaveOccurred())
			req := httptest.NewRequest("POST", "/certificate_renewal", bytes.NewReader(mismatchCSR))
			req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{clientCert}}
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusForbidden))
		})

		It("should return 400 for an invalid CSR body", func() {
			req := httptest.NewRequest("POST", "/certificate_renewal", bytes.NewReader([]byte("not a csr")))
			req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{clientCert}}
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusBadRequest))
		})

		// Real Puppet/OpenVox agents POST an empty body by default
		// (hostcert_renewal_interval), relying solely on the mTLS-presented
		// client cert. This must reissue the SAME key, not require a CSR.
		It("should auto-renew the presented certificate's own key when the body is empty", func() {
			req := httptest.NewRequest("POST", "/certificate_renewal", bytes.NewReader(nil))
			req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{clientCert}}
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusOK))

			block, _ := pem.Decode(rr.Body.Bytes())
			Expect(block).NotTo(BeNil())
			renewed, err := x509.ParseCertificate(block.Bytes)
			Expect(err).NotTo(HaveOccurred())
			Expect(renewed.PublicKey).To(Equal(clientCert.PublicKey),
				"auto-renewal via empty body must not rotate the key")
			Expect(renewed.SerialNumber.Cmp(clientCert.SerialNumber)).NotTo(Equal(0))

			// Default RevokeOnAutoRenew=true: the pre-renewal serial must no
			// longer be usable once the renewed cert is safely stored.
			revoked, err := myCA.IsRevokedSerial(context.Background(), clientCert.SerialNumber)
			Expect(err).NotTo(HaveOccurred())
			Expect(revoked).To(BeTrue(),
				"the pre-renewal serial must be revoked by default after auto-renewal")
		})

		// The routing decision uses strings.TrimSpace, so a whitespace-only body
		// (some clients send a trailing newline) must take the same auto-renewal
		// path as a truly-empty one — not be treated as a malformed CSR. Guards
		// against the check regressing to a bare len(body)==0.
		It("should auto-renew when the body is whitespace only", func() {
			req := httptest.NewRequest("POST", "/certificate_renewal", bytes.NewReader([]byte("  \n\t")))
			req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{clientCert}}
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusOK))

			block, _ := pem.Decode(rr.Body.Bytes())
			Expect(block).NotTo(BeNil())
			renewed, err := x509.ParseCertificate(block.Bytes)
			Expect(err).NotTo(HaveOccurred())
			Expect(renewed.PublicKey).To(Equal(clientCert.PublicKey),
				"whitespace-only body must route to auto-renewal and reissue the same key")
			Expect(renewed.SerialNumber.Cmp(clientCert.SerialNumber)).NotTo(Equal(0))
		})

		// Renewal must refuse a revoked certificate with a clean 403 rather than
		// a 500, on both branches of the route. Guards the
		// errors.Is(err, ca.ErrCertRevoked) mappings at the HTTP layer, which
		// the CA-layer specs cannot exercise. Revoking through the CA the server
		// holds means its cache is already current here; the cross-replica case,
		// where only storage knows, is covered in internal/ca/crlsync_test.go.
		It("should return 403 when renewing a revoked certificate (empty body)", func() {
			Expect(myCA.Revoke(context.Background(), subject)).To(Succeed())

			req := httptest.NewRequest("POST", "/certificate_renewal", bytes.NewReader(nil))
			req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{clientCert}}
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusForbidden))
		})

		It("should return 403 when renewing a revoked certificate (CSR body)", func() {
			Expect(myCA.Revoke(context.Background(), subject)).To(Succeed())

			csrPEM, err := testutil.GenerateCSR(subject)
			Expect(err).NotTo(HaveOccurred())

			req := httptest.NewRequest("POST", "/certificate_renewal", bytes.NewReader(csrPEM))
			req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{clientCert}}
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusForbidden))
		})

		// A legacy-imported node may present a cert whose key predates this CA's
		// key-strength policy. The empty-body auto-renewal path must surface that
		// as a client-actionable 422 (re-key via CSR), not mask it behind a 500.
		// This guards the errors.Is(err, ca.ErrKeyPolicy) mapping at the HTTP
		// layer, which the CA-layer AutoRenew test cannot exercise.
		It("should return 422 when the presented certificate's key is below policy (empty body)", func() {
			weakKey, err := rsa.GenerateKey(rand.Reader, 1024)
			Expect(err).NotTo(HaveOccurred())
			template := &x509.Certificate{
				SerialNumber: big.NewInt(1),
				Subject:      pkix.Name{CommonName: subject},
				NotBefore:    time.Now().Add(-time.Hour),
				NotAfter:     time.Now().Add(time.Hour),
				DNSNames:     []string{subject},
			}
			// Signed by this CA, not self-signed. The scenario is a node whose
			// certificate we issued before the key-strength policy existed, so
			// the renewal gate must pass and the policy check must be what
			// rejects it. A self-signed fixture here only ever reached the
			// policy check because nothing verified the issuer.
			der, err := x509.CreateCertificate(rand.Reader, template, myCA.CACert, &weakKey.PublicKey, myCA.CAKey)
			Expect(err).NotTo(HaveOccurred())
			weakCert, err := x509.ParseCertificate(der)
			Expect(err).NotTo(HaveOccurred())

			req := httptest.NewRequest("POST", "/certificate_renewal", bytes.NewReader(nil))
			req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{weakCert}}
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusUnprocessableEntity))
		})

		// The same key-strength policy applies to a re-key CSR: a CSR carrying a
		// sub-policy key must yield 422, not the generic 400 (invalid CSR) or a
		// 500. Guards the second errors.Is(err, ca.ErrKeyPolicy) branch.
		It("should return 422 when the renewal CSR key is below policy", func() {
			weakKey, err := rsa.GenerateKey(rand.Reader, 1024)
			Expect(err).NotTo(HaveOccurred())
			csrDER, err := x509.CreateCertificateRequest(rand.Reader,
				&x509.CertificateRequest{Subject: pkix.Name{CommonName: subject}}, weakKey)
			Expect(err).NotTo(HaveOccurred())
			weakCSR := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})

			req := httptest.NewRequest("POST", "/certificate_renewal", bytes.NewReader(weakCSR))
			req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{clientCert}}
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			Expect(rr.Code).To(Equal(http.StatusUnprocessableEntity))
		})
	})

	Context("PuppetDateTimeFormat", func() {
		const puppetFmt = "2006-01-02T15:04:05MST"

		signSubject := func(subject string) {
			csrPEM, err := testutil.GenerateCSR(subject)
			Expect(err).NotTo(HaveOccurred())
			mux.ServeHTTP(httptest.NewRecorder(),
				httptest.NewRequest("PUT", "/certificate_request/"+subject, bytes.NewReader(csrPEM)))
			body, _ := json.Marshal(api.PutStatusBody{DesiredState: "signed"})
			mux.ServeHTTP(httptest.NewRecorder(),
				httptest.NewRequest("PUT", "/certificate_status/"+subject, bytes.NewReader(body)))
		}

		It("defaults to RFC 3339 format for not_before / not_after", func() {
			signSubject("fmt-default-node")
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, httptest.NewRequest("GET", "/certificate_status/fmt-default-node", nil))
			Expect(rr.Code).To(Equal(http.StatusOK))

			var resp api.CertStatusResponse
			Expect(json.Unmarshal(rr.Body.Bytes(), &resp)).To(Succeed())
			Expect(resp.NotBefore).NotTo(BeNil())
			// RFC 3339 uses a numeric offset or Z, not a timezone abbreviation.
			_, err := time.Parse(time.RFC3339, *resp.NotBefore)
			Expect(err).NotTo(HaveOccurred(), "not_before should parse as RFC 3339")
		})

		It("uses Puppet CA format for not_before / not_after when enabled", func() {
			server.PuppetDateTimeFormat = true
			mux = server.Routes()

			signSubject("fmt-puppet-node")
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, httptest.NewRequest("GET", "/certificate_status/fmt-puppet-node", nil))
			Expect(rr.Code).To(Equal(http.StatusOK))

			var resp api.CertStatusResponse
			Expect(json.Unmarshal(rr.Body.Bytes(), &resp)).To(Succeed())
			Expect(resp.NotBefore).NotTo(BeNil())
			_, err := time.Parse(puppetFmt, *resp.NotBefore)
			Expect(err).NotTo(HaveOccurred(), "not_before should parse as Puppet CA format")
			_, err = time.Parse(time.RFC3339, *resp.NotBefore)
			Expect(err).To(HaveOccurred(), "not_before should not be valid RFC 3339 in Puppet mode")
		})

		It("uses Puppet CA format for expirations when enabled", func() {
			server.PuppetDateTimeFormat = true
			mux = server.Routes()

			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, httptest.NewRequest("GET", "/expirations", nil))
			Expect(rr.Code).To(Equal(http.StatusOK))

			var resp struct {
				CACertificate struct {
					Expiration string `json:"expiration"`
				} `json:"ca_certificate"`
			}
			Expect(json.Unmarshal(rr.Body.Bytes(), &resp)).To(Succeed())
			_, err := time.Parse(puppetFmt, resp.CACertificate.Expiration)
			Expect(err).NotTo(HaveOccurred(), "expiration should parse as Puppet CA format")
		})
	})

})

// foreignCRL returns a PEM CRL signed by a CA unrelated to the one under test,
// which is what readStoredCRL refuses.
func foreignCRL() []byte {
	GinkgoHelper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	Expect(err).NotTo(HaveOccurred())
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(4242),
		Subject:               pkix.Name{CommonName: "Unrelated CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	Expect(err).NotTo(HaveOccurred())
	cert, err := x509.ParseCertificate(der)
	Expect(err).NotTo(HaveOccurred())
	crlDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(6),
		ThisUpdate: time.Now().UTC(),
		NextUpdate: time.Now().UTC().Add(24 * time.Hour),
	}, cert, key)
	Expect(err).NotTo(HaveOccurred())
	return pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: crlDER})
}

// deleteFaultBackend fails Delete on one CSR key with something that is not
// os.ErrNotExist — a backend that is reachable but refusing writes, which is
// the case the endpoint used to report as "CSR not found".
type deleteFaultBackend struct {
	storage.Backend
	key string
	err error
}

func (b *deleteFaultBackend) Delete(ctx context.Context, key string) error {
	if key == b.key {
		return b.err
	}
	return b.Backend.Delete(ctx, key)
}

// getFaultBackend fails every Get of a key in fail, which a spec fills once
// the CA has loaded what it needs.
type getFaultBackend struct {
	storage.Backend
	fail map[string]bool
}

func (b *getFaultBackend) Get(ctx context.Context, key string) ([]byte, error) {
	if b.fail[key] {
		return nil, errors.New("backend unavailable")
	}
	return b.Backend.Get(ctx, key)
}

// readBackFaultBackend fails every Get of key once a Put of it has landed,
// so an operation that reads, rewrites and then re-reads the blob sees only
// its re-read fail.
type readBackFaultBackend struct {
	storage.Backend
	key     string
	written atomic.Bool
}

func (b *readBackFaultBackend) Put(ctx context.Context, key string, data []byte, kind storage.BlobKind) error {
	if err := b.Backend.Put(ctx, key, data, kind); err != nil {
		return err
	}
	if key == b.key {
		b.written.Store(true)
	}
	return nil
}

func (b *readBackFaultBackend) Get(ctx context.Context, key string) ([]byte, error) {
	if key == b.key && b.written.Load() {
		return nil, errors.New("backend unavailable")
	}
	return b.Backend.Get(ctx, key)
}

// rawStatusSerials GETs a status route and returns each entry's serial_number
// exactly as it was encoded, keyed by name, so a spec sees the JSON type and
// every digit rather than whatever a decoder made of them. An entry without a
// serial_number is left out. path may name the single-subject route or the
// list route.
func rawStatusSerials(h http.Handler, path string) map[string]string {
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("GET", path, nil))
	Expect(rr.Code).To(Equal(http.StatusOK), path)

	body := bytes.TrimSpace(rr.Body.Bytes())
	var entries []map[string]json.RawMessage
	if len(body) > 0 && body[0] == '[' {
		Expect(json.Unmarshal(body, &entries)).To(Succeed())
	} else {
		var one map[string]json.RawMessage
		Expect(json.Unmarshal(body, &one)).To(Succeed())
		entries = append(entries, one)
	}

	out := map[string]string{}
	for _, e := range entries {
		var name string
		Expect(json.Unmarshal(e["name"], &name)).To(Succeed())
		if raw, ok := e["serial_number"]; ok {
			out[name] = string(raw)
		}
	}
	return out
}

// wantColonHex derives the expected hex serial from %X, independently of the
// byte-wise encoder under test: pad to a whole byte, then a colon after every
// second digit.
func wantColonHex(n *big.Int) string {
	digits := fmt.Sprintf("%X", n)
	if len(digits)%2 == 1 {
		digits = "0" + digits
	}
	pairs := make([]string, 0, len(digits)/2)
	for i := 0; i < len(digits); i += 2 {
		pairs = append(pairs, digits[i:i+2])
	}
	return strings.Join(pairs, ":")
}

// topBitSerial is a 128-bit serial with its top bit set, which DER encodes
// with a leading 00 sign byte: 0x9F3C2A1B4D5E6F708192A3B4C5D6E7F8.
func topBitSerial() *big.Int {
	return new(big.Int).SetBytes([]byte{
		0x9F, 0x3C, 0x2A, 0x1B, 0x4D, 0x5E, 0x6F, 0x70,
		0x81, 0x92, 0xA3, 0xB4, 0xC5, 0xD6, 0xE7, 0xF8,
	})
}

// storedCert parses the certificate the store holds for subject.
func storedCert(ctx context.Context, store *storage.StorageService, subject string) *x509.Certificate {
	certPEM, err := store.GetCert(ctx, subject)
	Expect(err).NotTo(HaveOccurred())
	block, _ := pem.Decode(certPEM)
	Expect(block).NotTo(BeNil())
	cert, err := x509.ParseCertificate(block.Bytes)
	Expect(err).NotTo(HaveOccurred())
	return cert
}
