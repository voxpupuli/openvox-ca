// Copyright (C) 2026 Chris Boot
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
	"context"
	"encoding/json"
	"math/big"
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

// The filesystem backend lists by reading every stored certificate, and SQL
// answers from its index, so the two reach the state by different code.
var _ = Describe("The status of a certificate crypto/x509 cannot parse", func() {
	const subject = "mapped-node"

	var (
		ctx    = context.Background()
		serial = big.NewInt(0xABC123)
		store  *storage.StorageService
		srv    *api.Server
	)

	appendInventory := func(serial string) {
		GinkgoHelper()
		Expect(store.AppendInventory(ctx, storage.FormatInventoryLine(serial,
			time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour), subject))).To(Succeed())
	}
	serve := func(method, path, body string) *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		srv.Routes().ServeHTTP(rr, httptest.NewRequest(method, path, strings.NewReader(body)))
		return rr
	}
	get := func(path string, into any) {
		GinkgoHelper()
		rr := serve("GET", path, "")
		Expect(rr.Code).To(Equal(http.StatusOK))
		Expect(json.Unmarshal(rr.Body.Bytes(), into)).To(Succeed())
	}
	list := func(state string) []api.CertStatusResponse {
		GinkgoHelper()
		var got []api.CertStatusResponse
		get("/certificate_statuses/all?state="+state, &got)
		return got
	}
	// expectState asserts that every route reports subject in state, and under
	// that state's filter alone.
	expectState := func(state, other string) {
		GinkgoHelper()
		var one api.CertStatusResponse
		get("/certificate_status/"+subject, &one)
		Expect(one.State).To(Equal(state))
		Expect(one.SerialNumber).NotTo(BeNil())
		Expect(one.SerialNumber.Cmp(serial)).To(BeZero())
		Expect(one.NotAfter).To(BeNil(), "the certificate must be one crypto/x509 refuses")

		Expect(list(state)).To(ConsistOf(one))
		Expect(list("")).To(ConsistOf(one))
		Expect(list(other)).To(BeEmpty())
	}

	for _, backend := range []string{"filesystem", "sqlite"} {
		Context("on "+backend, func() {
			BeforeEach(func() {
				dir := GinkgoT().TempDir()
				if backend == "sqlite" {
					sql, err := storage.NewSQLBackend(storage.SQLConfig{
						Dialect: storage.SQLitePure, DSN: "file:" + filepath.Join(dir, "ca.db"),
					})
					Expect(err).NotTo(HaveOccurred())
					DeferCleanup(sql.Close)
					store = storage.NewWithBackend(sql, dir)
				} else {
					store = storage.New(dir)
				}
				Expect(store.EnsureDirs(ctx)).To(Succeed())
				Expect(store.SaveCAKey(ctx, cachedKeyPEM)).To(Succeed())
				Expect(store.SaveCACert(ctx, cachedCrtPEM)).To(Succeed())
				Expect(store.UpdateCRL(ctx, cachedCrlPEM)).To(Succeed())
				Expect(store.WriteSerial(ctx, "0001")).To(Succeed())
				Expect(store.TouchInventory(ctx)).To(Succeed())
				myCA := ca.New(store, ca.AutosignConfig{Mode: "off"}, "puppet.test")
				Expect(myCA.Init(ctx)).To(Succeed())
				srv = api.New(myCA)

				certPEM, err := testutil.UnparseableCert(subject, serial, cachedCrtPEM, cachedKeyPEM)
				Expect(err).NotTo(HaveOccurred())
				Expect(store.SaveCert(ctx, subject, certPEM)).To(Succeed())
				appendInventory("ABC123")
			})

			revoke := func() {
				GinkgoHelper()
				Expect(serve("PUT", "/certificate_status/"+subject, `{"desired_state":"revoked"}`).Code).
					To(Equal(http.StatusNoContent))
			}

			It("says signed until it is revoked, and revoked afterwards", func() {
				expectState("signed", "revoked")
				revoke()
				expectState("revoked", "signed")
			})

			It("describes the stored certificate, not a newer inventory entry", func() {
				revoke()
				appendInventory("DEF456")
				expectState("revoked", "signed")
			})

			It("stays signed when only a newer inventory entry is revoked", func() {
				appendInventory("DEF456")
				revoke()
				expectState("signed", "revoked")
			})

			It("lists a file that is not a certificate as signed, with no serial", func() {
				Expect(store.SaveCert(ctx, subject, []byte("not a certificate"))).To(Succeed())
				got := list("")
				Expect(got).To(HaveLen(1))
				Expect(got[0].State).To(Equal("signed"))
				Expect(got[0].SerialNumber).To(BeNil())
			})

			It("sends the serial in the configured format", func() {
				srv.SerialNumberFormat = api.SerialNumberAsHex
				var got map[string]any
				get("/certificate_status/"+subject, &got)
				Expect(got["serial_number"]).To(Equal("AB:C1:23"))
			})
		})
	}
})
