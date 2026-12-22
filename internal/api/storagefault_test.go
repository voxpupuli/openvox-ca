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
	"encoding/json"
	"errors"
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

// storageFaultBackend fails chosen reads, writes and existence checks with
// something other than fs.ErrNotExist: a backend that cannot answer, as opposed
// to one answering that there is nothing there. A spec fills the maps once the
// CA has loaded what it needs.
type storageFaultBackend struct {
	storage.Backend
	get, put, exists, list map[string]error
	// getOnce lets this many reads of a key succeed before get applies to it.
	getOnce map[string]int
}

func newStorageFaultBackend(b storage.Backend) *storageFaultBackend {
	return &storageFaultBackend{Backend: b, get: map[string]error{}, put: map[string]error{},
		exists: map[string]error{}, list: map[string]error{}, getOnce: map[string]int{}}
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
	if err := b.put[key]; err != nil {
		return err
	}
	return b.Backend.Put(ctx, key, data, kind)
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
})
