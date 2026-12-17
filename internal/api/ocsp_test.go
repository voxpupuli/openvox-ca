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
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	xocsp "golang.org/x/crypto/ocsp"

	"github.com/voxpupuli/openvox-ca/internal/api"
	"github.com/voxpupuli/openvox-ca/internal/ca"
	"github.com/voxpupuli/openvox-ca/internal/storage"
	"github.com/voxpupuli/openvox-ca/internal/testutil"
)

// setupOCSPServer creates a CA + API server pair backed by dir, with the OCSP
// responder enabled.
func setupOCSPServer(dir string) (*ca.CA, http.Handler) {
	store := storage.New(dir)
	myCA := ca.New(store, ca.AutosignConfig{Mode: "off"}, "puppet.test")
	Expect(store.EnsureDirs(context.Background())).To(Succeed())
	Expect(store.SaveCAKey(context.Background(), cachedKeyPEM)).To(Succeed())
	Expect(store.SaveCACert(context.Background(), cachedCrtPEM)).To(Succeed())
	Expect(store.UpdateCRL(context.Background(), cachedCrlPEM)).To(Succeed())
	Expect(store.WriteSerial(context.Background(), "0001")).To(Succeed())
	Expect(store.TouchInventory(context.Background())).To(Succeed())
	Expect(myCA.Init(context.Background())).To(Succeed())
	srv := api.New(myCA)
	srv.OCSPEnabled = true
	return myCA, srv.Routes()
}

// brokenSigner stands in for a signer backend that has stopped answering — an
// unreachable OpenBao, or an isolated signer process that has gone away. It
// keeps the public key so nothing upstream of the signature notices.
type brokenSigner struct{ inner crypto.Signer }

func (b *brokenSigner) Public() crypto.PublicKey { return b.inner.Public() }

func (b *brokenSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("signer backend unavailable")
}

// signCert is a helper that submits a CSR and signs it, returning the leaf cert.
func signCert(myCA *ca.CA, subject string) *x509.Certificate {
	csrPEM, err := testutil.GenerateCSR(subject)
	Expect(err).NotTo(HaveOccurred())
	_, err = myCA.SaveRequest(context.Background(), subject, csrPEM)
	Expect(err).NotTo(HaveOccurred())
	certPEM, err := myCA.Sign(context.Background(), subject)
	Expect(err).NotTo(HaveOccurred())
	block, _ := pem.Decode(certPEM)
	Expect(block).NotTo(BeNil())
	cert, err := x509.ParseCertificate(block.Bytes)
	Expect(err).NotTo(HaveOccurred())
	return cert
}

// lockedBuffer is a bytes.Buffer safe to share between slog's writer and the
// spec reading it.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// ocspReqDER builds a basic OCSP request DER for cert issued by issuer.
func ocspReqDER(cert, issuer *x509.Certificate) []byte {
	der, err := testutil.BuildOCSPRequest(cert, issuer)
	Expect(err).NotTo(HaveOccurred())
	return der
}

var _ = Describe("OCSP HTTP Handler", func() {
	var (
		tmpDir string
		myCA   *ca.CA
		mux    http.Handler
	)

	BeforeEach(func() {
		var err error
		tmpDir, err = os.MkdirTemp("", "openvox-ca-ocsp-api-test")
		Expect(err).NotTo(HaveOccurred())
		myCA, mux = setupOCSPServer(tmpDir)
	})

	AfterEach(func() {
		os.RemoveAll(tmpDir)
	})

	// --- POST ---

	It("POST /ocsp → 200, application/ocsp-response, Good status", func() {
		cert := signCert(myCA, "post-ocsp-node")
		reqDER := ocspReqDER(cert, myCA.CACert)

		req := httptest.NewRequest(http.MethodPost, "/ocsp", bytes.NewReader(reqDER))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)

		Expect(rr.Code).To(Equal(http.StatusOK))
		Expect(rr.Header().Get("Content-Type")).To(Equal("application/ocsp-response"))

		resp, err := xocsp.ParseResponse(rr.Body.Bytes(), myCA.CACert)
		Expect(err).NotTo(HaveOccurred())
		Expect(resp.Status).To(Equal(xocsp.Good))
	})

	// --- GET ---

	It("GET /ocsp/{b64} → 200, same content as POST (percent-encoded StdEncoding)", func() {
		cert := signCert(myCA, "get-ocsp-node")
		reqDER := ocspReqDER(cert, myCA.CACert)
		// Percent-encode the standard base64 so that '/' and '+' don't confuse
		// the path-based mux routing (they would be treated as path separators
		// or query delimiters respectively).
		b64Escaped := url.PathEscape(base64.StdEncoding.EncodeToString(reqDER))

		req := httptest.NewRequest(http.MethodGet, "/ocsp/"+b64Escaped, nil)
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)

		Expect(rr.Code).To(Equal(http.StatusOK))
		Expect(rr.Header().Get("Content-Type")).To(Equal("application/ocsp-response"))

		resp, err := xocsp.ParseResponse(rr.Body.Bytes(), myCA.CACert)
		Expect(err).NotTo(HaveOccurred())
		Expect(resp.Status).To(Equal(xocsp.Good))
	})

	It("GET /ocsp/{b64} → 200 with unpadded URL-safe base64 (RFC 6960 §A.1 conformant)", func() {
		cert := signCert(myCA, "get-ocsp-rawurl-node")
		reqDER := ocspReqDER(cert, myCA.CACert)
		// RFC 6960 §A.1: GET path uses URL-safe base64 without padding.
		// The '-' and '_' characters are legal URL path characters and require
		// no percent-encoding.
		b64RawURL := base64.RawURLEncoding.EncodeToString(reqDER)

		req := httptest.NewRequest(http.MethodGet, "/ocsp/"+b64RawURL, nil)
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)

		Expect(rr.Code).To(Equal(http.StatusOK))
		Expect(rr.Header().Get("Content-Type")).To(Equal("application/ocsp-response"))

		resp, err := xocsp.ParseResponse(rr.Body.Bytes(), myCA.CACert)
		Expect(err).NotTo(HaveOccurred())
		Expect(resp.Status).To(Equal(xocsp.Good))
	})

	// --- Puppet-prefixed path ---

	It("POST /puppet-ca/v1/ocsp → 200", func() {
		cert := signCert(myCA, "prefix-ocsp-node")
		reqDER := ocspReqDER(cert, myCA.CACert)

		req := httptest.NewRequest(http.MethodPost, "/puppet-ca/v1/ocsp", bytes.NewReader(reqDER))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)

		Expect(rr.Code).To(Equal(http.StatusOK))
		resp, err := xocsp.ParseResponse(rr.Body.Bytes(), myCA.CACert)
		Expect(err).NotTo(HaveOccurred())
		Expect(resp.Status).To(Equal(xocsp.Good))
	})

	// --- Revoked ---

	It("returns Revoked after the cert is revoked", func() {
		cert := signCert(myCA, "revoke-ocsp-node")
		Expect(myCA.Revoke(context.Background(), "revoke-ocsp-node")).To(Succeed())

		reqDER := ocspReqDER(cert, myCA.CACert)
		req := httptest.NewRequest(http.MethodPost, "/ocsp", bytes.NewReader(reqDER))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)

		Expect(rr.Code).To(Equal(http.StatusOK))
		resp, err := xocsp.ParseResponse(rr.Body.Bytes(), myCA.CACert)
		Expect(err).NotTo(HaveOccurred())
		Expect(resp.Status).To(Equal(xocsp.Revoked))
	})

	// --- Unknown ---

	It("returns Unknown for an unknown serial", func() {
		_, ephCertPEM, _, err := testutil.GenerateTestCA()
		Expect(err).NotTo(HaveOccurred())
		block, _ := pem.Decode(ephCertPEM)
		ephCert, err := x509.ParseCertificate(block.Bytes)
		Expect(err).NotTo(HaveOccurred())

		reqDER := ocspReqDER(ephCert, myCA.CACert)
		req := httptest.NewRequest(http.MethodPost, "/ocsp", bytes.NewReader(reqDER))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)

		Expect(rr.Code).To(Equal(http.StatusOK))
		resp, err := xocsp.ParseResponse(rr.Body.Bytes(), myCA.CACert)
		Expect(err).NotTo(HaveOccurred())
		Expect(resp.Status).To(Equal(xocsp.Unknown))
	})

	// --- Another issuer ---

	// foreignIssuerRequest builds a request for a certificate this CA issued,
	// but naming a freshly generated CA as its issuer.
	foreignIssuerRequest := func(cert *x509.Certificate) []byte {
		GinkgoHelper()
		_, foreignCrtPEM, _, err := testutil.GenerateTestCAECDSA()
		Expect(err).NotTo(HaveOccurred())
		block, _ := pem.Decode(foreignCrtPEM)
		foreign, err := x509.ParseCertificate(block.Bytes)
		Expect(err).NotTo(HaveOccurred())
		return ocspReqDER(cert, foreign)
	}

	It("answers another issuer's request with 403 unauthorized", func() {
		cert := signCert(myCA, "foreign-issuer-ocsp-node")
		req := httptest.NewRequest(http.MethodPost, "/ocsp", bytes.NewReader(foreignIssuerRequest(cert)))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)

		Expect(rr.Code).To(Equal(http.StatusForbidden))
		Expect(rr.Header().Get("Content-Type")).To(Equal("application/ocsp-response"))
		Expect(rr.Body.Bytes()).To(Equal(xocsp.UnauthorizedErrorResponse))
	})

	// The caller decides how often this fires, so it stays below Warn, as the
	// shed does; but at Debug it names enough to find the misconfigured client.
	It("logs another issuer's request at Debug, naming the client and the serial", func() {
		cert := signCert(myCA, "foreign-issuer-log-node")
		reqDER := foreignIssuerRequest(cert)

		// slog's default is process-global, so a goroutine a previous spec
		// left running can log into this buffer while the spec reads it.
		buf := &lockedBuffer{}
		orig := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
		DeferCleanup(func() { slog.SetDefault(orig) })

		req := httptest.NewRequest(http.MethodPost, "/ocsp", bytes.NewReader(reqDER))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		Expect(rr.Code).To(Equal(http.StatusForbidden))

		out := buf.String()
		Expect(out).To(ContainSubstring(`level=DEBUG msg="OCSP request names an issuer openvox-ca does not answer for"`))
		// httptest.NewRequest's RemoteAddr is 192.0.2.1:1234.
		Expect(out).To(ContainSubstring("client_ip=192.0.2.1"))
		Expect(out).To(ContainSubstring(strings.ToUpper(cert.SerialNumber.Text(16))))
		// The specific line the default branch would write, rather than any
		// WARN, which an unrelated straggler could also produce.
		Expect(out).NotTo(ContainSubstring(`msg="OCSP request error"`))
	})

	// --- Bad request ---

	It("returns 400 for an unparseable POST body", func() {
		req := httptest.NewRequest(http.MethodPost, "/ocsp", strings.NewReader("not DER"))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)

		Expect(rr.Code).To(Equal(http.StatusBadRequest))
	})

	It("returns 400 for invalid base64 in the GET path", func() {
		req := httptest.NewRequest(http.MethodGet, "/ocsp/!!!notbase64!!!", nil)
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)

		Expect(rr.Code).To(Equal(http.StatusBadRequest))
	})

	// --- Public access (no client cert) ---

	It("is accessible without a client certificate (tierPublic)", func() {
		// No TLS config → auth middleware is nil → public access automatic.
		// Verify it still works (no 403).
		cert := signCert(myCA, "public-ocsp-node")
		reqDER := ocspReqDER(cert, myCA.CACert)

		req := httptest.NewRequest(http.MethodPost, "/ocsp", bytes.NewReader(reqDER))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)

		Expect(rr.Code).To(Equal(http.StatusOK))
	})

	// --- Cache-Control ---

	// The 500-vs-400 distinction is the externally observable half of the
	// signing-failure reclassification, and the half a verifier acts on: RFC 6960
	// internalError may be retried, malformedRequest says the request was at
	// fault and should not be. A signer outage is neither the client's doing nor
	// something it can fix by rephrasing.
	//
	// Pinned at the HTTP layer as well as in internal/ca because a regression
	// here is silent on our side — responses keep being produced, nothing errors
	// in CI, and the only symptom is verifiers declining to retry an outage,
	// which shows up in their logs rather than ours.
	It("answers a signer failure with 500 internalError, not 400 malformedRequest", func() {
		cert := signCert(myCA, "signer-failure-node")
		reqDER := ocspReqDER(cert, myCA.CACert)

		// Break the signer only after the certificate exists, so the failure
		// under test is the OCSP response signature and nothing earlier.
		myCA.CAKey = &brokenSigner{inner: myCA.CAKey}

		req := httptest.NewRequest(http.MethodPost, "/ocsp", bytes.NewReader(reqDER))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)

		Expect(rr.Code).To(Equal(http.StatusInternalServerError),
			"a signer outage is a server fault, not a malformed request")
		Expect(rr.Body.Bytes()).To(Equal(xocsp.InternalErrorErrorResponse))
		Expect(rr.Body.Bytes()).NotTo(Equal(xocsp.MalformedRequestErrorResponse))
	})

	It("GET response carries Cache-Control: max-age=..., public", func() {
		cert := signCert(myCA, "cc-ocsp-node")
		reqDER := ocspReqDER(cert, myCA.CACert)
		b64Escaped := url.PathEscape(base64.StdEncoding.EncodeToString(reqDER))

		req := httptest.NewRequest(http.MethodGet, "/ocsp/"+b64Escaped, nil)
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)

		Expect(rr.Code).To(Equal(http.StatusOK))
		cc := rr.Header().Get("Cache-Control")
		Expect(cc).To(ContainSubstring("public"))

		// Parse out the numeric max-age and assert it matches OCSPValidity
		// exactly. Doubles as a negative guard against the prior bare
		// int(float) cast that could yield a negative or wrapped value.
		// Format is "max-age=N, public".
		const prefix = "max-age="
		idx := strings.Index(cc, prefix)
		Expect(idx).To(BeNumerically(">=", 0), "Cache-Control missing max-age=")
		rest := cc[idx+len(prefix):]
		end := strings.IndexAny(rest, ", ")
		if end < 0 {
			end = len(rest)
		}
		maxAge, err := strconv.ParseInt(rest[:end], 10, 64)
		Expect(err).NotTo(HaveOccurred(), "max-age value %q must be a base-10 integer", rest[:end])
		Expect(maxAge).To(BeNumerically(">=", 0), "max-age must never be negative")
		Expect(maxAge).To(BeNumerically("<=", int64(math.MaxInt32)), "max-age must fit in int32 per RFC 7234 ceiling")
		Expect(maxAge).To(Equal(int64(ca.OCSPValidity.Seconds())))
	})

	// The header is the half of the staleness fix that reaches past this
	// process. An `unknown` means "this replica has not read that serial yet",
	// which its index sync corrects within minutes — so telling a shared proxy
	// to keep it for four hours would have it replayed to every client behind
	// that proxy long after the CA itself would answer differently.
	It("GET response for an unknown serial forbids storing it", func() {
		// A certificate from an unrelated CA: a serial this one never issued,
		// which is the same shape as one a peer replica issued and this process
		// has not yet indexed.
		_, foreignPEM, _, err := testutil.GenerateTestCA()
		Expect(err).NotTo(HaveOccurred())
		block, _ := pem.Decode(foreignPEM)
		Expect(block).NotTo(BeNil())
		foreign, err := x509.ParseCertificate(block.Bytes)
		Expect(err).NotTo(HaveOccurred())

		reqDER := ocspReqDER(foreign, myCA.CACert)
		b64Escaped := url.PathEscape(base64.StdEncoding.EncodeToString(reqDER))

		req := httptest.NewRequest(http.MethodGet, "/ocsp/"+b64Escaped, nil)
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)

		Expect(rr.Code).To(Equal(http.StatusOK))
		resp, err := xocsp.ParseResponse(rr.Body.Bytes(), myCA.CACert)
		Expect(err).NotTo(HaveOccurred())
		Expect(resp.Status).To(Equal(xocsp.Unknown), "precondition: this must be an unknown")

		Expect(rr.Header().Get("Cache-Control")).To(Equal("no-store"))
		Expect(rr.Header().Get("Cache-Control")).NotTo(ContainSubstring("max-age"),
			"an unknown must carry no reuse window at all")
	})

	// The nonce half of the no-store rule, at the boundary that emits the
	// header. The ca-level spec pins MaxAge=0 for a nonced answer; this pins
	// that the handler turns it into `no-store` rather than a max-age. RFC 8954
	// §3: a nonced response answers one request and no other, so a proxy that
	// stored it would serve it to somebody who never asked for it — the same
	// failure the unknown case above prevents, reached by a different status.
	It("GET response for a nonced request forbids storing it, even when good", func() {
		cert := signCert(myCA, "nonced-cc-node")
		nonce := make([]byte, 16)
		_, err := rand.Read(nonce)
		Expect(err).NotTo(HaveOccurred())
		reqDER, err := testutil.BuildOCSPRequestWithNonce(cert, myCA.CACert, nonce)
		Expect(err).NotTo(HaveOccurred())
		b64Escaped := url.PathEscape(base64.StdEncoding.EncodeToString(reqDER))

		req := httptest.NewRequest(http.MethodGet, "/ocsp/"+b64Escaped, nil)
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)

		Expect(rr.Code).To(Equal(http.StatusOK))
		resp, err := xocsp.ParseResponse(rr.Body.Bytes(), myCA.CACert)
		Expect(err).NotTo(HaveOccurred())
		Expect(resp.Status).To(Equal(xocsp.Good),
			"precondition: a nonced query about a signed certificate is still answered good")

		Expect(rr.Header().Get("Cache-Control")).To(Equal("no-store"))
		Expect(rr.Header().Get("Cache-Control")).NotTo(ContainSubstring("max-age"))
	})

	It("POST response does NOT carry a Cache-Control header", func() {
		cert := signCert(myCA, "no-cc-ocsp-node")
		reqDER := ocspReqDER(cert, myCA.CACert)

		req := httptest.NewRequest(http.MethodPost, "/ocsp", bytes.NewReader(reqDER))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)

		Expect(rr.Code).To(Equal(http.StatusOK))
		Expect(rr.Header().Get("Cache-Control")).To(BeEmpty())
	})

	// --- Nonce ---

	It("echoes the nonce from the request into the response", func() {
		cert := signCert(myCA, "nonce-ocsp-node")

		nonce := make([]byte, 16)
		_, err := rand.Read(nonce)
		Expect(err).NotTo(HaveOccurred())

		reqDER, err := testutil.BuildOCSPRequestWithNonce(cert, myCA.CACert, nonce)
		Expect(err).NotTo(HaveOccurred())

		req := httptest.NewRequest(http.MethodPost, "/ocsp", bytes.NewReader(reqDER))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)

		Expect(rr.Code).To(Equal(http.StatusOK))
		resp, err := xocsp.ParseResponse(rr.Body.Bytes(), myCA.CACert)
		Expect(err).NotTo(HaveOccurred())
		Expect(resp.Status).To(Equal(xocsp.Good))

		// The nonce OID must appear in the response's singleExtensions.
		oidNonce := []int{1, 3, 6, 1, 5, 5, 7, 48, 1, 2}
		found := false
		for _, ext := range resp.Extensions {
			if ext.Id.Equal(oidNonce) {
				found = true
				break
			}
		}
		Expect(found).To(BeTrue(), "expected nonce extension in OCSP response")
	})
})
