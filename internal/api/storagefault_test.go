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
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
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

// errStorageDown is what a storageFaultBackend answers. It names a path, as the
// filesystem backend's errors do, so that a spec can show it reaches the log
// and not the response.
var errStorageDown = errors.New("open /var/lib/vx-cadno/store: input/output error")

// storageFaultBackend fails chosen reads, writes, deletes and existence checks with
// something other than fs.ErrNotExist: a backend that cannot answer, as opposed
// to one answering that there is nothing there. A spec fills the maps once the
// CA has loaded what it needs.
type storageFaultBackend struct {
	storage.Backend
	get, put, exists, list, del map[string]error
	// getOnce lets this many reads of a key succeed before get applies to it.
	getOnce map[string]int
	// before, when set, runs ahead of every Put and Delete and fails the ones it
	// returns an error for: a fault that comes and goes within one request.
	before func(op, key string) error
}

func newStorageFaultBackend(b storage.Backend) *storageFaultBackend {
	return &storageFaultBackend{Backend: b, get: map[string]error{}, put: map[string]error{},
		exists: map[string]error{}, list: map[string]error{}, del: map[string]error{}, getOnce: map[string]int{}}
}

func (b *storageFaultBackend) Get(ctx context.Context, key string) ([]byte, error) {
	if b.getOnce[key] > 0 {
		b.getOnce[key]--
	} else if err := b.get[key]; err != nil {
		return nil, err
	}
	return b.Backend.Get(ctx, key)
}

func (b *storageFaultBackend) Put(ctx context.Context, key string, data []byte, kind storage.BlobKind) error {
	if b.before != nil {
		if err := b.before("put", key); err != nil {
			return err
		}
	}
	if err := b.put[key]; err != nil {
		return err
	}
	return b.Backend.Put(ctx, key, data, kind)
}

func (b *storageFaultBackend) Delete(ctx context.Context, key string) error {
	if b.before != nil {
		if err := b.before("delete", key); err != nil {
			return err
		}
	}
	if err := b.del[key]; err != nil {
		return err
	}
	return b.Backend.Delete(ctx, key)
}

func (b *storageFaultBackend) Exists(ctx context.Context, key string) (bool, error) {
	if err := b.exists[key]; err != nil {
		return false, err
	}
	return b.Backend.Exists(ctx, key)
}

func (b *storageFaultBackend) List(ctx context.Context, prefix string) ([]string, error) {
	if err := b.list[prefix]; err != nil {
		return nil, err
	}
	return b.Backend.List(ctx, prefix)
}

// indexedFaultBackend is storageFaultBackend over a backend with a certificate
// index, whose capabilities embedding the interface alone would hide.
type indexedFaultBackend struct {
	*storage.SQLBackend
	faults   *storageFaultBackend
	statuses error
}

func (b *indexedFaultBackend) Get(ctx context.Context, key string) ([]byte, error) {
	return b.faults.Get(ctx, key)
}

func (b *indexedFaultBackend) List(ctx context.Context, prefix string) ([]string, error) {
	return b.faults.List(ctx, prefix)
}

func (b *indexedFaultBackend) Statuses(ctx context.Context, state string) ([]storage.CertRecord, error) {
	if b.statuses != nil {
		return nil, b.statuses
	}
	return b.SQLBackend.Statuses(ctx, state)
}

// A storage failure must never read as "there is no such certificate" (#830):
// 404 is for an object storage says is absent, and 503 for one it could not
// read.
var _ = Describe("API answers when storage fails", func() {
	const (
		held    = "held-node"    // holds a certificate
		pending = "pending-node" // holds only a CSR
		ghost   = "ghost-node"   // holds nothing
	)

	var (
		ctx     context.Context
		backend *storageFaultBackend
		myCA    *ca.CA
		server  *api.Server
		handler http.Handler
		logs    *bytes.Buffer
	)

	do := func(method, path string, body []byte) *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, httptest.NewRequest(method, path, bytes.NewReader(body)))
		return rr
	}
	putStatus := func(subject, state string) *httptest.ResponseRecorder {
		return do("PUT", "/certificate_status/"+subject, []byte(`{"desired_state":"`+state+`"}`))
	}
	submit := func(subject string) {
		GinkgoHelper()
		csrPEM, err := testutil.GenerateCSR(subject)
		Expect(err).NotTo(HaveOccurred())
		Expect(do("PUT", "/certificate_request/"+subject, csrPEM).Code).To(Equal(http.StatusOK))
	}
	state := func(subject string) string {
		GinkgoHelper()
		rr := do("GET", "/certificate_status/"+subject, nil)
		Expect(rr.Code).To(Equal(http.StatusOK))
		var status api.CertStatusResponse
		Expect(json.Unmarshal(rr.Body.Bytes(), &status)).To(Succeed())
		return status.State
	}
	logged := func(parts ...string) int {
		n := 0
	lines:
		for _, line := range strings.Split(logs.String(), "\n") {
			for _, part := range parts {
				if !strings.Contains(line, part) {
					continue lines
				}
			}
			n++
		}
		return n
	}
	expectUnserviced := func(rr *httptest.ResponseRecorder) {
		GinkgoHelper()
		Expect(rr.Code).To(Equal(http.StatusServiceUnavailable))
		Expect(rr.Body.String()).To(ContainSubstring("see the vx-cadno log"))
		Expect(rr.Body.String()).NotTo(ContainSubstring("/var/lib"), "the cause can name storage paths")
		Expect(logs.String()).To(ContainSubstring(errStorageDown.Error()), "the body sends the reader to the log")
	}

	// start seeds and initialises a CA over b, which must delegate to backend.
	start := func(b storage.Backend, dir string) {
		GinkgoHelper()
		store := storage.NewWithBackend(b, filepath.Join(dir, "private"))
		Expect(store.EnsureDirs(ctx)).To(Succeed())
		Expect(store.SaveCAKey(ctx, cachedKeyPEM)).To(Succeed())
		Expect(store.SaveCACert(ctx, cachedCrtPEM)).To(Succeed())
		Expect(store.UpdateCRL(ctx, cachedCrlPEM)).To(Succeed())
		Expect(store.WriteSerial(ctx, "0001")).To(Succeed())
		Expect(store.TouchInventory(ctx)).To(Succeed())
		myCA = ca.New(store, ca.AutosignConfig{Mode: "off"}, "puppet.test")
		Expect(myCA.Init(ctx)).To(Succeed())
		server = api.New(myCA)
		handler = server.Routes()

		submit(held)
		Expect(putStatus(held, "signed").Code).To(Equal(http.StatusNoContent))
		submit(pending)

		logs = &bytes.Buffer{}
		orig := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
		DeferCleanup(func() { slog.SetDefault(orig) })
	}

	BeforeEach(func() {
		ctx = context.Background()
		dir := GinkgoT().TempDir()
		backend = newStorageFaultBackend(storage.NewFilesystemBackend(dir))
		start(backend, dir)
	})

	DescribeTable("a GET answers 503 for a read that failed",
		func(path, key, what string) {
			Expect(do("GET", path, nil).Code).To(Equal(http.StatusOK), "unfaulted, the object is served")

			backend.get[key] = errStorageDown
			rr := do("GET", path, nil)
			expectUnserviced(rr)
			Expect(rr.Body.String()).To(ContainSubstring("could not read "+what), "the body names the read that failed")
			Expect(logged("level=WARN", "could not read "+what, errStorageDown.Error())).To(Equal(1))
		},
		Entry("of a certificate", "/certificate/"+held, storage.CertKey(held), "the certificate"),
		Entry("of the CA certificate", "/certificate/ca", storage.KeyCACert, "the CA certificate"),
		Entry("of a signed subject's status", "/certificate_status/"+held, storage.CertKey(held), "the certificate"),
		Entry("of a requested subject's status", "/certificate_status/"+pending, storage.CSRKey(pending), "the certificate request"),
		Entry("of a certificate request", "/certificate_request/"+pending, storage.CSRKey(pending), "the certificate request"),
	)

	// The answer an agent waits on while its certificate is unsigned, so it
	// must stay a 404 and must not write a line at the default level per poll.
	DescribeTable("a GET answers 404 for an object that is not there",
		func(path, key, body string) {
			if key != "" {
				Expect(backend.Delete(ctx, key)).To(Succeed())
			}
			rr := do("GET", path, nil)
			Expect(rr.Code).To(Equal(http.StatusNotFound))
			Expect(rr.Body.String()).To(Equal(body + "\n"))
			Expect(logged("level=WARN")).To(BeZero())
		},
		Entry("a certificate", "/certificate/"+ghost, "", "certificate not found"),
		Entry("a certificate still waiting to be signed", "/certificate/"+pending, "", "certificate not found"),
		Entry("a certificate whose name no file could have", "/certificate/"+strings.Repeat("a", 300), "", "certificate not found"),
		Entry("the CA certificate", "/certificate/ca", storage.KeyCACert, "CA cert not found"),
		Entry("a status", "/certificate_status/"+ghost, "", "not found"),
		Entry("a certificate request", "/certificate_request/"+ghost, "", "CSR not found"),
	)

	It("does not call a subject \"requested\" when its certificate cannot be read", func() {
		// vx-cadno-ctl revoke reads "requested" as nothing to revoke, exit 24.
		submitted, err := testutil.GenerateCSR(held)
		Expect(err).NotTo(HaveOccurred())
		Expect(myCA.Storage.SaveCSR(ctx, held, submitted)).To(Succeed())
		Expect(state(held)).To(Equal("signed"))

		backend.get[storage.CertKey(held)] = errStorageDown
		expectUnserviced(do("GET", "/certificate_status/"+held, nil))
	})

	It("reports a revoked certificate as revoked from the read that served it", func() {
		Expect(putStatus(held, "revoked").Code).To(Equal(http.StatusNoContent))
		// Storage fails after one more read. A second one to look up the
		// revocation would fail, and used to be read as "not revoked".
		backend.getOnce[storage.CertKey(held)] = 1
		backend.get[storage.CertKey(held)] = errStorageDown
		Expect(state(held)).To(Equal("revoked"))
	})

	Describe("the log line for a failed read", func() {
		getHeld := func() { do("GET", "/certificate/"+held, nil) }

		It("is a warning at most once a minute on each route, and debug otherwise", func() {
			now := time.Now()
			api.SetReadFaultClockForTest(server, "GET certificate", func() time.Time { return now })
			backend.get[storage.CertKey(held)] = errStorageDown
			backend.get[storage.KeyCRL] = errStorageDown

			getHeld()
			getHeld()
			Expect(logged("level=WARN", "GET certificate: ")).To(Equal(1))
			Expect(logged("level=DEBUG", "GET certificate: ", errStorageDown.Error())).To(Equal(1),
				"the suppressed failure is still there at debug")

			do("GET", "/certificate_revocation_list/ca", nil)
			Expect(logged("level=WARN", "GET certificate_revocation_list/ca: ")).To(Equal(1),
				"another route's first failure is not hidden by this one's")

			now = now.Add(time.Minute)
			getHeld()
			Expect(logged("level=WARN", "GET certificate: ")).To(Equal(2), "still failing a minute later")
		})

		It("ignores a client that has gone away, without using up the minute's warning", func() {
			gone, cancel := context.WithCancel(ctx)
			cancel()
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, httptest.NewRequest("GET", "/certificate/"+held, nil).WithContext(gone))
			Expect(rr.Code).To(Equal(http.StatusServiceUnavailable), "the cancelled read is not a miss either")
			Expect(logged("level=WARN")).To(BeZero())

			backend.get[storage.CertKey(held)] = errStorageDown
			getHeld()
			Expect(logged("level=WARN", "GET certificate: ")).To(Equal(1))
		})
	})

	Describe("clean", func() {
		DescribeTable("answers 503 and touches nothing when it cannot clean the subject",
			func(faults func() map[string]error, key string) {
				faults()[key] = errStorageDown
				expectUnserviced(do("DELETE", "/certificate_status/"+held, nil))

				rr := do("PUT", "/clean", []byte(`{"certnames":["`+held+`","`+ghost+`"]}`))
				Expect(rr.Code).To(Equal(http.StatusOK))
				var result ca.CleanResult
				Expect(json.Unmarshal(rr.Body.Bytes(), &result)).To(Succeed())
				Expect(result.CleanErrors).To(ConsistOf(held), "a clean that failed is not a subject that is not there")
				Expect(result.NotFound).To(ConsistOf(ghost), "and one that is not there still is")
				Expect(result.Cleaned).To(BeEmpty())

				delete(faults(), key)
				Expect(state(held)).To(Equal("signed"), "neither revoked nor deleted")
				Expect(do("DELETE", "/certificate_status/"+held, nil).Code).To(Equal(http.StatusNoContent),
					"so the retry does the work")
			},
			Entry("because of its certificate", func() map[string]error { return backend.get }, storage.CertKey(held)),
			Entry("because of its request", func() map[string]error { return backend.exists }, storage.CSRKey(held)),
			// Nor when it can, but cannot revoke (#843).
			Entry("because the CRL cannot be read", func() map[string]error { return backend.get }, storage.KeyCRL),
			Entry("because the CRL cannot be written", func() map[string]error { return backend.put }, storage.KeyCRL),
			Entry("because the inventory cannot be read", func() map[string]error { return backend.get }, storage.KeyInventory),
		)

		It("answers 404 for a subject that holds nothing", func() {
			rr := do("DELETE", "/certificate_status/"+ghost, nil)
			Expect(rr.Code).To(Equal(http.StatusNotFound))
			Expect(rr.Body.String()).To(Equal("not found\n"))
		})
	})

	Describe("revoke", func() {
		// puppetserver-ca-cli reads every 409 here as "unsigned csr", and its
		// clean then goes on to delete the certificate.
		DescribeTable("answers 503, not 409, for a revocation that failed",
			func(faults func() map[string]error, key string) {
				faults()[key] = errStorageDown
				expectUnserviced(putStatus(held, "revoked"))
				delete(faults(), key)
				Expect(state(held)).To(Equal("signed"))
				Expect(putStatus(held, "revoked").Code).To(Equal(http.StatusNoContent), "so the retry does the work")
			},
			Entry("reading the inventory", func() map[string]error { return backend.get }, storage.KeyInventory),
			Entry("reading the CRL", func() map[string]error { return backend.get }, storage.KeyCRL),
			Entry("writing the CRL", func() map[string]error { return backend.put }, storage.KeyCRL),
		)
	})

	Describe("sign", func() {
		It("answers 503 when the certificate cannot be stored", func() {
			backend.put[storage.CertKey(pending)] = errStorageDown
			expectUnserviced(putStatus(pending, "signed"))
			delete(backend.put, storage.CertKey(pending))
			Expect(putStatus(pending, "signed").Code).To(Equal(http.StatusNoContent), "so the retry does the work")
		})

		It("answers 503 when vx-cadno is not initialised", func() {
			idle := ca.New(myCA.Storage, ca.AutosignConfig{Mode: "off"}, "puppet.test")
			handler = api.New(idle).Routes()
			rr := putStatus(pending, "signed")
			Expect(rr.Code).To(Equal(http.StatusServiceUnavailable))
			Expect(rr.Body.String()).To(Equal("vx-cadno not ready\n"))
		})

		DescribeTable("still answers 409 for a refusal that a retry will not change",
			func(arrange func(), reason string) {
				arrange()
				rr := putStatus(pending, "signed")
				Expect(rr.Code).To(Equal(http.StatusConflict))
				// The reason, whole: a bare "conflict" sends the operator to
				// the logs of whichever replica answered (#839).
				Expect(rr.Body.String()).To(Equal(reason + "\n"))
			},
			Entry("the stored CSR cannot be decoded", func() {
				Expect(myCA.Storage.SaveCSR(ctx, pending, []byte("not a CSR"))).To(Succeed())
			}, "failed to decode CSR PEM for "+pending),
			Entry("the key is below policy", func() {
				key, err := rsa.GenerateKey(rand.Reader, 1024)
				Expect(err).NotTo(HaveOccurred())
				der, err := x509.CreateCertificateRequest(rand.Reader,
					&x509.CertificateRequest{Subject: pkix.Name{CommonName: pending}}, key)
				Expect(err).NotTo(HaveOccurred())
				Expect(myCA.Storage.SaveCSR(ctx, pending,
					pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))).To(Succeed())
			}, "rejecting certificate for "+pending+": public key does not meet the CA key-strength policy: "+
				"RSA public key size 1024 is below the minimum of 2048 bits"),
			Entry("the CA certificate has expired", func() {
				expired := myCA.CACert.NotAfter.Add(time.Hour)
				myCA.IssueClock = func() time.Time { return expired }
			}, "ca certificate has expired"),
		)

		It("lists a request it could not look up under signing-errors, not no-csr", func() {
			backend.exists[storage.CSRKey(pending)] = errStorageDown
			rr := do("POST", "/sign", []byte(`{"certnames":["`+pending+`","`+ghost+`"]}`))
			Expect(rr.Code).To(Equal(http.StatusOK))
			var result ca.SignResult
			Expect(json.Unmarshal(rr.Body.Bytes(), &result)).To(Succeed())
			Expect(result.SigningErrors).To(ConsistOf(pending))
			Expect(result.NoCSR).To(ConsistOf(ghost))
			Expect(logged("level=WARN", "subject="+pending, errStorageDown.Error())).To(Equal(1))
		})

		It("lists a name nothing can be stored under as no-csr, with no warning", func() {
			// A mistyped name is not a storage failure.
			rr := do("POST", "/sign", []byte(`{"certnames":["a/b","../c",""]}`))
			Expect(rr.Code).To(Equal(http.StatusOK))
			var result ca.SignResult
			Expect(json.Unmarshal(rr.Body.Bytes(), &result)).To(Succeed())
			Expect(result.NoCSR).To(ConsistOf("a/b", "../c", ""))
			Expect(result.SigningErrors).To(BeEmpty())
			Expect(logged("level=WARN")).To(BeZero())
		})

		It("answers 503 when it cannot list the requests to sign", func() {
			backend.list["csr/"] = errStorageDown
			expectUnserviced(do("POST", "/sign/all", nil))
		})
	})

	Describe("the list of statuses", func() {
		// states maps each listed subject to the state it is listed in.
		states := func() map[string]string {
			GinkgoHelper()
			rr := do("GET", "/certificate_statuses/all", nil)
			Expect(rr.Code).To(Equal(http.StatusOK))
			var statuses []api.CertStatusResponse
			Expect(json.Unmarshal(rr.Body.Bytes(), &statuses)).To(Succeed())
			out := map[string]string{}
			for _, s := range statuses {
				Expect(out).NotTo(HaveKey(s.Name), "listed twice")
				out[s.Name] = s.State
			}
			return out
		}
		both := map[string]string{held: "signed", pending: "requested"}
		// The faults every backend shares, over whichever one the spec started.
		neverShort := func(faults func() map[string]error, key string) {
			GinkgoHelper()
			Expect(states()).To(Equal(both), "unfaulted, the list is whole")
			faults()[key] = errStorageDown
			expectUnserviced(do("GET", "/certificate_statuses/all", nil))
			Expect(logged("level=ERROR", errStorageDown.Error())).To(Equal(1))
		}
		reads := func() map[string]error { return backend.get }
		lists := func() map[string]error { return backend.list }
		sharedFaults := []TableEntry{
			Entry("reading a certificate", reads, storage.CertKey(held)),
			Entry("reading a request", reads, storage.CSRKey(pending)),
			Entry("listing the certificates", lists, "cert/"),
			Entry("listing the requests", lists, "csr/"),
		}
		// Storage fails after one more read of the certificate, so a second one
		// to look up the revocation would fail and be read as "not revoked".
		listsRevoked := func() {
			GinkgoHelper()
			backend.getOnce[storage.CertKey(held)] = 1
			backend.get[storage.CertKey(held)] = errStorageDown
			Expect(states()).To(HaveKeyWithValue(held, "revoked"))
		}

		DescribeTable("is refused rather than served short when a read fails", neverShort, sharedFaults)

		It("leaves out an entry deleted since it was listed", func() {
			backend.get[storage.CertKey(held)] = fs.ErrNotExist
			Expect(states()).To(Equal(map[string]string{pending: "requested"}))
			delete(backend.get, storage.CertKey(held))
			backend.get[storage.CSRKey(pending)] = fs.ErrNotExist
			Expect(states()).To(Equal(map[string]string{held: "signed"}))
		})

		It("reports a revoked certificate as revoked from the read that served it", func() {
			Expect(putStatus(held, "revoked").Code).To(Equal(http.StatusNoContent))
			listsRevoked()
		})

		It("does not log a client that has gone away as a storage failure", func() {
			gone, cancel := context.WithCancel(ctx)
			cancel()
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, httptest.NewRequest("GET", "/certificate_statuses/all", nil).WithContext(gone))
			Expect(rr.Code).To(Equal(http.StatusServiceUnavailable))
			Expect(logged("level=ERROR")).To(BeZero())
			Expect(logged("level=DEBUG", "list certs failed", context.Canceled.Error())).To(Equal(1))
		})

		Context("served from the certificate index", func() {
			var indexed *indexedFaultBackend

			BeforeEach(func() {
				dir := GinkgoT().TempDir()
				db, err := storage.NewSQLBackend(storage.SQLConfig{
					Dialect: storage.SQLitePure, DSN: "file:" + filepath.Join(dir, "ca.db")})
				Expect(err).NotTo(HaveOccurred())
				DeferCleanup(func() { _ = db.Close() })
				backend = newStorageFaultBackend(db)
				indexed = &indexedFaultBackend{SQLBackend: db, faults: backend}
				start(indexed, dir)
				// A digest the index rows lack sends every record to its stored
				// certificate, the one read the index does not save.
				server.StatusFingerprintAlgorithms = []ca.FingerprintAlgorithm{ca.FingerprintSHA512}
			})

			DescribeTable("is refused rather than served short when a read fails", neverShort, sharedFaults)

			It("is refused when the index cannot be read", func() {
				indexed.statuses = errStorageDown
				expectUnserviced(do("GET", "/certificate_statuses/all", nil))
			})

			It("leaves out a record whose certificate has gone", func() {
				backend.get[storage.CertKey(held)] = fs.ErrNotExist
				Expect(states()).To(Equal(map[string]string{pending: "requested"}))
			})

			Context("for a certificate that has no index row", func() {
				// The state a crash between storing a certificate and recording
				// it leaves. A loop of its own reads these.
				dropRows := func() {
					GinkgoHelper()
					_, err := myCA.Storage.PruneInventory(ctx, func(storage.InventoryEntry) bool { return false })
					Expect(err).NotTo(HaveOccurred())
				}

				It("is refused rather than served short when reading it fails", func() {
					dropRows()
					neverShort(reads, storage.CertKey(held))
				})

				It("leaves it out when it has gone since it was listed", func() {
					dropRows()
					backend.get[storage.CertKey(held)] = fs.ErrNotExist
					Expect(states()).To(Equal(map[string]string{pending: "requested"}))
				})

				It("is revoked by its own serial when cleaned", func() {
					dropRows()
					Expect(do("DELETE", "/certificate_status/"+held, nil).Code).To(Equal(http.StatusNoContent))
					Expect(states()).To(Equal(map[string]string{pending: "requested"}))
					rows, err := myCA.Storage.InventoryEntries(ctx)
					Expect(err).NotTo(HaveOccurred())
					Expect(rows).To(HaveLen(1), "the entry it was missing")
					Expect(myCA.CleanFailures()).To(HaveKeyWithValue(ca.CleanStepRevoke, uint64(0)))
				})

				It("reports it as revoked from the read that served it", func() {
					Expect(putStatus(held, "revoked").Code).To(Equal(http.StatusNoContent))
					dropRows()
					listsRevoked()
				})
			})
		})
	})
})
