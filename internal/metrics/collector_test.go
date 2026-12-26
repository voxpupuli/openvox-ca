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

package metrics_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	dto "github.com/prometheus/client_model/go"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/voxpupuli/vx-cadno/internal/ca"
	"github.com/voxpupuli/vx-cadno/internal/metrics"
	"github.com/voxpupuli/vx-cadno/internal/storage"
	"github.com/voxpupuli/vx-cadno/internal/testutil"
)

// gathered indexes a Prometheus gather result by metric family name.
type gathered map[string]*dto.MetricFamily

func gather(c prometheus.Collector) gathered {
	reg := prometheus.NewRegistry()
	ExpectWithOffset(1, reg.Register(c)).To(Succeed())
	mfs, err := reg.Gather()
	ExpectWithOffset(1, err).NotTo(HaveOccurred())
	out := make(gathered, len(mfs))
	for _, mf := range mfs {
		out[mf.GetName()] = mf
	}
	return out
}

// labelsOf flattens a metric's label pairs into a map for easy assertions.
func labelsOf(m *dto.Metric) map[string]string {
	out := make(map[string]string, len(m.GetLabel()))
	for _, lp := range m.GetLabel() {
		out[lp.GetName()] = lp.GetValue()
	}
	return out
}

// findByLabels returns the first metric in family whose labels match every
// key/value in want, or nil when none match.
func (g gathered) findByLabels(name string, want map[string]string) *dto.Metric {
	mf := g[name]
	if mf == nil {
		return nil
	}
	for _, m := range mf.GetMetric() {
		got := labelsOf(m)
		match := true
		for k, v := range want {
			if got[k] != v {
				match = false
				break
			}
		}
		if match {
			return m
		}
	}
	return nil
}

// findUnlabelled returns the single metric in family name, and fails unless it
// carries no labels at all.
//
// findByLabels(name, nil) cannot express this: an empty want map means the
// match loop never runs, so it returns the first series whatever its labels.
// That reads as coverage while asserting only the family name — and the one
// property this file most needs to hold is that
// vx_cadno_crl_next_update_timestamp_seconds stays a single unlabelled series,
// because adding an {issuer} label to it would multiply the two shipped expiry
// alerts across CRLs this CA cannot reissue.
func (g gathered) findUnlabelled(name string) *dto.Metric {
	GinkgoHelper()
	mf := g[name]
	Expect(mf).NotTo(BeNil(), "no metric family %q", name)
	Expect(mf.GetMetric()).To(HaveLen(1), "%q must be a single series", name)
	m := mf.GetMetric()[0]
	Expect(m.GetLabel()).To(BeEmpty(), "%q must carry no labels", name)
	return m
}

// upstreamCAWithKeyFixture builds a self-signed CA and returns it with its key,
// so a spec can issue more than one CRL from the same ancestor.
func upstreamCAWithKeyFixture(cn string) (*x509.Certificate, *ecdsa.PrivateKey) {
	GinkgoHelper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	Expect(err).NotTo(HaveOccurred())

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	Expect(err).NotTo(HaveOccurred())
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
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
	return cert, key
}

func numberedCRLFixture(cert *x509.Certificate, key *ecdsa.PrivateKey, number int64) []byte {
	GinkgoHelper()
	now := time.Now().UTC()
	crlDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(number),
		ThisUpdate: now,
		NextUpdate: now.Add(30 * 24 * time.Hour),
	}, cert, key)
	Expect(err).NotTo(HaveOccurred())
	return pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: crlDER})
}

func upstreamCRLFixture(cn string) (*x509.Certificate, []byte) {
	GinkgoHelper()
	cert, key := upstreamCAWithKeyFixture(cn)
	return cert, numberedCRLFixture(cert, key, 7)
}

// seriesOf renders a family as label set → value, so two gathers can be
// compared series for series without depending on emission order.
func seriesOf(g gathered, name string) map[string]float64 {
	GinkgoHelper()
	mf := g[name]
	Expect(mf).NotTo(BeNil(), "no metric family %q", name)
	out := make(map[string]float64, len(mf.GetMetric()))
	for _, m := range mf.GetMetric() {
		labels := labelsOf(m)
		keys := make([]string, 0, len(labels))
		for k := range labels {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var key strings.Builder
		for _, k := range keys {
			fmt.Fprintf(&key, "%s=%q,", k, labels[k])
		}
		out[key.String()] = gaugeValue(m)
	}
	return out
}

func gaugeValue(m *dto.Metric) float64 { return m.GetGauge().GetValue() }

func counterValue(m *dto.Metric) float64 { return m.GetCounter().GetValue() }

var _ = Describe("Collector", func() {
	var (
		ctx   context.Context
		myCA  *ca.CA
		store *storage.StorageService
	)

	BeforeEach(func() {
		ctx = context.Background()
		store = storage.New(GinkgoT().TempDir())
		myCA = ca.New(store, ca.AutosignConfig{Mode: "off"}, "puppet.test")
		Expect(myCA.Init(ctx)).To(Succeed())
	})

	signCert := func(subject string) {
		csrPEM, err := testutil.GenerateCSR(subject)
		Expect(err).NotTo(HaveOccurred())
		_, err = myCA.SaveRequest(ctx, subject, csrPEM)
		Expect(err).NotTo(HaveOccurred())
		_, err = myCA.Sign(ctx, subject)
		Expect(err).NotTo(HaveOccurred())
	}

	requestCert := func(subject string) {
		csrPEM, err := testutil.GenerateCSR(subject)
		Expect(err).NotTo(HaveOccurred())
		_, err = myCA.SaveRequest(ctx, subject, csrPEM)
		Expect(err).NotTo(HaveOccurred())
	}

	// With the responder off nothing answers from the index and no sync
	// refreshes it, so its series would describe nothing. Exactly those two go: the
	// signing-bound series stay, since issuance and CRL re-signing share them.
	It("omits the OCSP index series, and only those, under WithoutOCSPResponder", func() {
		with := gather(metrics.NewCollector(myCA))
		without := gather(metrics.NewCollector(myCA, metrics.WithoutOCSPResponder()))

		var removed []string
		for name := range with {
			if _, ok := without[name]; !ok {
				removed = append(removed, name)
			}
		}
		Expect(removed).To(ConsistOf(
			"vx_cadno_ocsp_index_serials",
			"vx_cadno_ocsp_index_sync_failures_total",
		))
		for name := range without {
			Expect(with).To(HaveKey(name), "the option must only remove series")
		}
	})

	// Two reasons, both always present: an alert on reason="tampered" must
	// see a zero rather than an absence on a healthy CA, and an unreachable
	// backend must not count as tampering.
	It("reports inventory verification failures by reason", func() {
		// counterValue reads 0 from a missing series, so presence is asserted
		// on its own: an absent tamper series would leave increase() nothing
		// to compare the first detection after a restart with.
		series := func(g gathered, reason string) *dto.Metric {
			GinkgoHelper()
			m := g.findByLabels("vx_cadno_inventory_verify_failures_total", map[string]string{"reason": reason})
			Expect(m).NotTo(BeNil(), "reason=%q must be exported even at zero", reason)
			return m
		}

		g := gather(metrics.NewCollector(myCA))
		Expect(counterValue(series(g, "tampered"))).To(Equal(0.0))
		Expect(counterValue(series(g, "read_error"))).To(Equal(0.0))

		Expect(os.Remove(myCA.Storage.InventoryPath())).To(Succeed())
		Expect(os.Mkdir(myCA.Storage.InventoryPath(), 0o700)).To(Succeed())
		Expect(myCA.VerifyInventory(ctx)).NotTo(Succeed())

		g = gather(metrics.NewCollector(myCA))
		Expect(counterValue(series(g, "read_error"))).To(Equal(1.0))
		Expect(counterValue(series(g, "tampered"))).To(Equal(0.0))
	})

	// The two counters #666 added so that no condition the docs tell
	// operators to watch for is left in the log alone. Every label value is
	// exported from the first scrape, for the same reason as the inventory
	// reasons above, and each is driven through the real path to a distinct
	// value so a transposition shows as well as a rename.
	It("reports clean failures by step and duplicate refusals by state", func() {
		series := func(g gathered, name, label, value string) float64 {
			GinkgoHelper()
			m := g.findByLabels(name, map[string]string{label: value})
			Expect(m).NotTo(BeNil(), "%s{%s=%q} must be exported even at zero", name, label, value)
			return counterValue(m)
		}
		steps := []string{"revoke", "delete_cert", "delete_csr"}
		states := []string{"requested", "signed", "revoked"}

		g := gather(metrics.NewCollector(myCA))
		for _, step := range steps {
			Expect(series(g, "vx_cadno_clean_failures_total", "step", step)).To(Equal(0.0))
		}
		for _, state := range states {
			Expect(series(g, "vx_cadno_csr_duplicate_refusals_total", "state", state)).To(Equal(0.0))
		}

		// Two refusals of a pending request, one of a signed certificate.
		requestCert("waiting")
		for range 2 {
			csrPEM, err := testutil.GenerateCSR("waiting")
			Expect(err).NotTo(HaveOccurred())
			_, err = myCA.SaveRequest(ctx, "waiting", csrPEM)
			Expect(err).To(HaveOccurred())
		}
		signCert("enrolled")
		csrPEM, err := testutil.GenerateCSR("enrolled")
		Expect(err).NotTo(HaveOccurred())
		_, err = myCA.SaveRequest(ctx, "enrolled", csrPEM)
		Expect(err).To(HaveOccurred())

		// A clean whose revocation fails: the inventory is lost, but not its
		// MAC, so the serial lookup fails verification.
		Expect(os.Remove(store.InventoryPath())).To(Succeed())
		Expect(myCA.Clean(ctx, "enrolled")).Error().To(MatchError(storage.ErrInventoryTampered))
		Expect(store.HasCert(ctx, "enrolled")).To(BeTrue(), "nothing is deleted unless it was revoked")

		g = gather(metrics.NewCollector(myCA))
		Expect(series(g, "vx_cadno_csr_duplicate_refusals_total", "state", "requested")).To(Equal(2.0))
		Expect(series(g, "vx_cadno_csr_duplicate_refusals_total", "state", "signed")).To(Equal(1.0))
		Expect(series(g, "vx_cadno_csr_duplicate_refusals_total", "state", "revoked")).To(Equal(0.0))
		Expect(series(g, "vx_cadno_clean_failures_total", "step", "revoke")).To(Equal(1.0))
		Expect(series(g, "vx_cadno_clean_failures_total", "step", "delete_cert")).To(Equal(0.0))
		Expect(series(g, "vx_cadno_clean_failures_total", "step", "delete_csr")).To(Equal(0.0))
	})

	// The label values the shipped mixin's alerts filter on are public API
	// (releasing/versioning.md, item 5), and an alert that filters on a value the
	// exporter has stopped emitting matches nothing and never fires, without
	// a word. So every label="value" or label!="value" on a vx_cadno_*
	// series in mixin/alerts.libsonnet must be a value this collector emits
	// for that series, against a CA holding every state. A rename on either
	// side fails here: one in the exporter needs a major release, one in the
	// mixin breaks the alert. Filters on another exporter's series, or on a
	// series this collector does not emit, fail too, and want their own spec:
	// elsewhere names the ones that have it.
	It("emits every label value the shipped alerts filter on", func() {
		raw, err := os.ReadFile(filepath.Join("..", "..", "mixin", "alerts.libsonnet"))
		Expect(err).NotTo(HaveOccurred())
		var code []string
		for _, line := range strings.Split(string(raw), "\n") {
			if !strings.HasPrefix(strings.TrimSpace(line), "//") {
				code = append(code, line)
			}
		}
		selectorRE := regexp.MustCompile(`(?s)(vx_cadno_[a-z_]+)\{([^}]*)\}`)
		filterRE := regexp.MustCompile(`([a-z_]+)!?="([^"]+)"`)

		type filter struct{ metric, label, value string }
		var filters []filter
		for _, sel := range selectorRE.FindAllStringSubmatch(strings.Join(code, "\n"), -1) {
			for _, f := range filterRE.FindAllStringSubmatch(sel[2], -1) {
				filters = append(filters, filter{sel[1], f[1], f[2]})
			}
		}
		// The floor: the mixin filters on inventory reasons and leaf states
		// today, so an extractor that finds nothing is broken, not satisfied.
		Expect(filters).To(ContainElements(
			filter{"vx_cadno_inventory_verify_failures_total", "reason", "tampered"},
			filter{"vx_cadno_leaf_certificate_info", "state", "requested"},
			filter{"vx_cadno_leaf_certificate_not_after_timestamp_seconds", "state", "revoked"},
		))

		signCert("signed-node")
		signCert("revoked-node")
		Expect(myCA.Revoke(ctx, "revoked-node")).Error().To(Succeed())
		requestCert("pending-node")
		g := gather(metrics.NewCollector(myCA))

		elsewhere := map[string]bool{
			// Registered by the server, which counts it per request. Its spec is
			// in cmd/vx-cadno/operatorsignals_test.go.
			"vx_cadno_destructive_operations_total": true,
		}
		for _, f := range filters {
			if elsewhere[f.metric] {
				continue
			}
			Expect(g.findByLabels(f.metric, map[string]string{f.label: f.value})).NotTo(BeNil(),
				"mixin/alerts.libsonnet filters %s on %s=%q, and the exporter emits no such series: "+
					"the alert can never match it", f.metric, f.label, f.value)
		}
	})

	It("reports CA certificate and CRL metrics", func() {
		g := gather(metrics.NewCollector(myCA))

		Expect(gaugeValue(g.findByLabels("vx_cadno_collector_scrape_success", nil))).To(Equal(1.0))
		Expect(gaugeValue(g.findByLabels("vx_cadno_ca_ready", nil))).To(Equal(1.0))

		caInfo := g.findByLabels("vx_cadno_ca_certificate_info", nil)
		Expect(caInfo).NotTo(BeNil())
		Expect(labelsOf(caInfo)).To(HaveKeyWithValue("common_name", ContainSubstring("Puppet CA")))
		Expect(gaugeValue(caInfo)).To(Equal(1.0))

		notAfter := g.findByLabels("vx_cadno_ca_certificate_not_after_timestamp_seconds", nil)
		Expect(notAfter).NotTo(BeNil())
		Expect(gaugeValue(notAfter)).To(BeNumerically(">", gaugeValue(
			g.findByLabels("vx_cadno_ca_certificate_not_before_timestamp_seconds", nil))))

		// A freshly bootstrapped CA has published an (empty) CRL.
		//
		// Asserted as unlabelled deliberately: this series means *this CA's
		// own* CRL, and the upstream entries get their own labelled series so
		// the shipped expiry alerts keep their meaning and cardinality.
		Expect(g.findUnlabelled("vx_cadno_crl_next_update_timestamp_seconds")).NotTo(BeNil())
		Expect(gaugeValue(g.findByLabels("vx_cadno_crl_revoked_certificates", nil))).To(Equal(0.0))

		// The CRL-update failure counter is always exported, starting at zero
		// on a CA that has performed no failed CRL amendments.
		crlUpdateFailures := g.findByLabels("vx_cadno_crl_update_failures_total", nil)
		Expect(crlUpdateFailures).NotTo(BeNil())
		Expect(counterValue(crlUpdateFailures)).To(Equal(0.0))

		// Likewise the CRL-sync failure counter, which is what tells an operator
		// this replica may be enforcing an out-of-date revocation list.
		crlSyncFailures := g.findByLabels("vx_cadno_crl_sync_failures_total", nil)
		Expect(crlSyncFailures).NotTo(BeNil())
		Expect(counterValue(crlSyncFailures)).To(Equal(0.0))

		// The OCSP index series are per-process in the same way, and are how an
		// operator spots a replica calling valid certificates unknown.
		ocspFailures := g.findByLabels("vx_cadno_ocsp_index_sync_failures_total", nil)
		Expect(ocspFailures).NotTo(BeNil())
		Expect(counterValue(ocspFailures)).To(Equal(0.0))
		Expect(gaugeValue(g.findByLabels("vx_cadno_ocsp_index_serials", nil))).To(Equal(0.0),
			"a freshly bootstrapped CA has issued nothing")

		// The cached CRL number is the copy this replica decides revocation
		// from; on a replica that is up to date it equals the stored one.
		cached := g.findByLabels("vx_cadno_crl_cached_number", nil)
		Expect(cached).NotTo(BeNil())
		Expect(gaugeValue(cached)).To(Equal(gaugeValue(g.findByLabels("vx_cadno_crl_number", nil))))
	})

	It("reports a cached CRL number behind the stored one on a replica that has not synced", func() {
		signCert("divergent-node")

		// A second CA over the same storage, with a CRL cache of its own.
		peer := ca.New(storage.New(store.CADir()), ca.AutosignConfig{Mode: "off"}, "puppet.test")
		Expect(peer.Init(ctx)).To(Succeed())

		Expect(myCA.Revoke(ctx, "divergent-node")).Error().To(Succeed())

		g := gather(metrics.NewCollector(peer))
		stored := gaugeValue(g.findByLabels("vx_cadno_crl_number", nil))
		cached := gaugeValue(g.findByLabels("vx_cadno_crl_cached_number", nil))
		Expect(cached).To(BeNumerically("<", stored),
			"the gap the alert fires on must be visible in the metrics")

		updated, err := peer.SyncCRLCache(ctx)
		Expect(err).NotTo(HaveOccurred())
		Expect(updated).To(BeTrue())

		g = gather(metrics.NewCollector(peer))
		Expect(gaugeValue(g.findByLabels("vx_cadno_crl_cached_number", nil))).To(Equal(stored))
	})

	It("reports an OCSP index behind the fleet, and the failure count when it cannot catch up", func() {
		signCert("ocsp-index-node")

		// A second CA over the same storage. Its index was built at Init from
		// the inventory as it then stood, so it holds the serial signed above
		// and not the one signed below — which is where the gap comes from.
		peer := ca.New(storage.New(store.CADir()), ca.AutosignConfig{Mode: "off"}, "puppet.test")
		Expect(peer.Init(ctx)).To(Succeed())
		signCert("signed-after-the-peer-started")

		g := gather(metrics.NewCollector(peer))
		behind := gaugeValue(g.findByLabels("vx_cadno_ocsp_index_serials", nil))
		Expect(gaugeValue(gather(metrics.NewCollector(myCA)).
			findByLabels("vx_cadno_ocsp_index_serials", nil))).
			To(BeNumerically(">", behind),
				"the gap the fleet-relative query fires on must be visible in the metrics")

		_, err := peer.SyncSerialIndex(ctx)
		Expect(err).NotTo(HaveOccurred())
		g = gather(metrics.NewCollector(peer))
		Expect(gaugeValue(g.findByLabels("vx_cadno_ocsp_index_serials", nil))).
			To(Equal(gaugeValue(gather(metrics.NewCollector(myCA)).
				findByLabels("vx_cadno_ocsp_index_serials", nil))),
				"after a sync the two replicas must agree")

		// Now make the read fail. Asserting the value rather than its presence
		// keeps this counter distinguishable from the two CRL ones, which stay
		// at zero throughout: a reload that failed is neither an amendment that
		// failed nor a CRL that could not be read.
		Expect(os.Remove(store.InventoryPath())).To(Succeed())
		_, err = peer.SyncSerialIndex(ctx)
		Expect(err).To(HaveOccurred())

		g = gather(metrics.NewCollector(peer))
		Expect(counterValue(g.findByLabels("vx_cadno_ocsp_index_sync_failures_total", nil))).
			To(Equal(float64(peer.SerialIndexSyncFailures())))
		Expect(counterValue(g.findByLabels("vx_cadno_ocsp_index_sync_failures_total", nil))).
			To(BeNumerically(">", 0))
		Expect(counterValue(g.findByLabels("vx_cadno_crl_sync_failures_total", nil))).
			To(Equal(0.0), "an unreadable inventory is not an unreadable CRL")
	})

	It("reports a nonzero sync-failure count once a replica has failed to reload", func() {
		peer := ca.New(storage.New(store.CADir()), ca.AutosignConfig{Mode: "off"}, "puppet.test")
		Expect(peer.Init(ctx)).To(Succeed())

		// Corrupt the stored CRL so the next sync refuses it.
		Expect(store.UpdateCRL(ctx, []byte("not a CRL"))).To(Succeed())
		_, err := peer.SyncCRLCache(ctx)
		Expect(err).To(HaveOccurred())

		// Asserting the value rather than just its presence is the point: both
		// failure counters start at zero and are otherwise only ever observed
		// there, so transposing their descriptors would go unnoticed.
		g := gather(metrics.NewCollector(peer))
		Expect(counterValue(g.findByLabels("vx_cadno_crl_sync_failures_total", nil))).
			To(Equal(float64(peer.CRLSyncFailures())))
		Expect(counterValue(g.findByLabels("vx_cadno_crl_sync_failures_total", nil))).
			To(BeNumerically(">", 0))
		Expect(counterValue(g.findByLabels("vx_cadno_crl_update_failures_total", nil))).
			To(Equal(0.0), "a failed reload is not a failed amendment")
	})

	// Both delayed-supersession series, asserted by value. Their descriptors are
	// declared adjacent to each other and to the CRL pair, and a counter and a
	// gauge transposed between them would still gather cleanly — while silently
	// breaking the mixin expression and the gauge the docs tell operators to
	// watch.
	It("reports the delayed-supersession series", func() {
		g := gather(metrics.NewCollector(myCA))
		// The failure counter is only ever observed at zero here, and the
		// getters behind counterValue read zero from a missing family and from a
		// gauge alike, so its presence and its type are what pin the series the
		// mixin alerts on.
		supersedeFailures := g.findByLabels("vx_cadno_supersede_failures_total", nil)
		Expect(supersedeFailures).NotTo(BeNil())
		Expect(supersedeFailures.GetCounter()).NotTo(BeNil(), "supersede_failures_total must be a counter")
		Expect(counterValue(supersedeFailures)).
			To(Equal(0.0), "a CA that has recorded nothing has lost nothing")
		Expect(gaugeValue(g.findByLabels("vx_cadno_supersede_pending", nil))).
			To(Equal(0.0), "an absent list is a genuine zero, and must be reported as one")

		// One certificate inside its overlap window is one credential this CA
		// still accepts after something newer replaced it, which is exactly what
		// the gauge is for.
		myCA.SupersedeAfter = time.Hour
		signCert("supersede-node")
		certPEM, err := store.GetCert(ctx, "supersede-node")
		Expect(err).NotTo(HaveOccurred())
		block, _ := pem.Decode(certPEM)
		Expect(block).NotTo(BeNil())
		leaf, err := x509.ParseCertificate(block.Bytes)
		Expect(err).NotTo(HaveOccurred())
		_, err = myCA.AutoRenew(ctx, leaf)
		Expect(err).NotTo(HaveOccurred())

		g = gather(metrics.NewCollector(myCA))
		Expect(gaugeValue(g.findByLabels("vx_cadno_supersede_pending", nil))).To(Equal(1.0))
		Expect(counterValue(g.findByLabels("vx_cadno_supersede_failures_total", nil))).
			To(Equal(0.0), "a recorded supersession is not a failure")
		Expect(counterValue(g.findByLabels("vx_cadno_crl_update_failures_total", nil))).
			To(Equal(0.0), "a deferred revocation is not a failed CRL amendment")
	})

	// Zero is what this gauge reports when the exposure it measures is gone, so
	// it must not also be what it reports when nobody could read the list —
	// that state is the one where the list may be full and the sweep stuck, and
	// publishing zero would make it look healthy. Omitted instead, the way
	// haveCRL omits the CRL series.
	It("omits the pending gauge when the list cannot be read", func() {
		failing := ca.New(
			storage.NewWithBackend(
				&supersededReadFailBackend{Backend: storage.NewFilesystemBackend(store.CADir())},
				store.CADir()),
			ca.AutosignConfig{Mode: "off"}, "puppet.test")
		Expect(failing.Init(ctx)).To(Succeed())

		g := gather(metrics.NewCollector(failing))
		Expect(g.findByLabels("vx_cadno_supersede_pending", nil)).To(BeNil(),
			"an unreadable list must omit the gauge rather than report a healthy zero")
		// The rest of the scrape is unaffected: this is one auxiliary series.
		Expect(gaugeValue(g.findByLabels("vx_cadno_collector_scrape_success", nil))).To(Equal(1.0))
	})

	// The whole reason these two are emitted ahead of the gather's error return
	// is that a storage outage is when an operator most needs them: it is what
	// makes a replica fall behind in the first place. Worth a spec, since the
	// ordering is a one-line accident away from being lost.
	It("keeps reporting the in-process CRL tallies when the storage gather fails", func() {
		signCert("gather-failure-node")

		before := gather(metrics.NewCollector(myCA))
		cachedBefore := gaugeValue(before.findByLabels("vx_cadno_crl_cached_number", nil))

		// Replace the directory ListCerts enumerates with a plain file, so the
		// listing returns a real error rather than an empty set.
		signedDir := filepath.Join(store.CADir(), "signed")
		Expect(os.RemoveAll(signedDir)).To(Succeed())
		Expect(os.WriteFile(signedDir, []byte("not a directory"), 0o600)).To(Succeed())

		g := gather(metrics.NewCollector(myCA))
		Expect(gaugeValue(g.findByLabels("vx_cadno_collector_scrape_success", nil))).To(Equal(0.0),
			"precondition: the gather must actually have failed")
		Expect(g.findByLabels("vx_cadno_crl_number", nil)).To(BeNil(),
			"precondition: the storage-derived series drop out")

		Expect(counterValue(g.findByLabels("vx_cadno_crl_sync_failures_total", nil))).
			To(Equal(float64(myCA.CRLSyncFailures())))
		cached := g.findByLabels("vx_cadno_crl_cached_number", nil)
		Expect(cached).NotTo(BeNil(), "the cached CRL number must survive a failed gather")
		Expect(gaugeValue(cached)).To(Equal(cachedBefore))
	})

	It("omits the cached CRL number rather than reporting zero when no CRL is loaded", func() {
		// The alert subtracts the cached number from the stored one, so a zero
		// here would read as "maximally behind" and page for every replica that
		// has not finished initialising. Absent is the only safe encoding.
		uninitialised := ca.New(storage.New(GinkgoT().TempDir()), ca.AutosignConfig{Mode: "off"}, "puppet.test")

		g := gather(metrics.NewCollector(uninitialised))
		Expect(g.findByLabels("vx_cadno_crl_cached_number", nil)).To(BeNil())
		Expect(gaugeValue(g.findByLabels("vx_cadno_ca_ready", nil))).To(Equal(0.0))
	})

	It("drops the CRL gauges and still reports a successful scrape when the CRL is unreadable", func() {
		// The degradation docs/metrics.md warns about: a CRL the exporter
		// cannot parse takes the four CRL gauges out of the output without
		// failing the scrape, so an expiry alert comparing
		// vx_cadno_crl_next_update_timestamp_seconds against time() matches
		// nothing rather than firing. That is why the note tells operators to
		// pair it with a presence check.
		Expect(store.UpdateCRL(ctx, []byte("not a valid CRL"))).To(Succeed())

		g := gather(metrics.NewCollector(myCA))

		Expect(gaugeValue(g.findByLabels("vx_cadno_collector_scrape_success", nil))).To(Equal(1.0))
		for _, name := range []string{
			"vx_cadno_crl_number",
			"vx_cadno_crl_this_update_timestamp_seconds",
			"vx_cadno_crl_next_update_timestamp_seconds",
			"vx_cadno_crl_revoked_certificates",
		} {
			Expect(g.findByLabels(name, nil)).To(BeNil(), "%s must be absent, not stale", name)
		}
		Expect(g.findByLabels("vx_cadno_crl_update_failures_total", nil)).NotTo(BeNil(),
			"the failure counter is exported regardless")
	})

	It("reports no upstream CRL series on a CA with no chain", func() {
		// The common case, and the reason the series is separate: a
		// self-signed root has no upstream, so nothing labelled appears and
		// the shipped expiry alerts see exactly the one series they always saw.
		g := gather(metrics.NewCollector(myCA))
		Expect(g["vx_cadno_crl_chain_next_update_timestamp_seconds"]).To(BeNil())
		Expect(g["vx_cadno_crl_chain_this_update_timestamp_seconds"]).To(BeNil())
	})

	// The four unlabelled chain counters must be exported on a CA that has
	// configured neither crl_chain.file nor crl_chain.urls, and must read 0
	// there. (The per-URL fetch series are absent there by design: they are
	// exported for every configured entry instead, which is what
	// VxCadnoUpstreamCRLNeverFetched keys on, and a spec below pins it.)
	//
	// Two of them were only ever gathered after the feature was switched on, so
	// a MustNewConstMetric line moved inside a `if c.CRLChainFile != ""` guard
	// -- which is how the *gauge* beside them is correctly written -- would have
	// left the suite green. That is not a cosmetic difference: an absent counter
	// makes `increase(...)` return nothing rather than 0, so the shipped alerts
	// would go from quiet-and-correct to quiet-and-blind on every CA in the
	// fleet that does not use the feature, and nothing distinguishes the two.
	// The mixin has the matching guard from the alert side ("a CA not publishing
	// an upstream chain is silent"); this is the exporter side of it.
	It("exports the four unlabelled chain counters at zero on a CA with no upstream chain configured", func() {
		Expect(myCA.CRLChainFile).To(BeEmpty(), "this spec must run unconfigured")
		Expect(myCA.UpstreamFetchStatuses()).To(BeEmpty(), "this spec must run unconfigured")

		g := gather(metrics.NewCollector(myCA))
		for _, name := range []string{
			"vx_cadno_crl_chain_refresh_failures_total",
			"vx_cadno_crl_chain_discarded_total",
			"vx_cadno_crl_chain_regressed_total",
			"vx_cadno_crl_chain_removed_total",
		} {
			Expect(g[name]).NotTo(BeNil(), "%s must be exported even when unconfigured", name)
			Expect(counterValue(g.findByLabels(name, nil))).To(Equal(0.0),
				"%s must read 0 on a CA that never enabled the feature", name)
		}
	})

	It("exports both chain counters by name, and at their value", func() {
		// Neither name appeared in any spec. Deleting either MustNewConstMetric
		// line, or renaming either series, left the suite green -- while
		// VxCadnoUpstreamCRLDiscarded and VxCadnoUpstreamCRLRefreshFailing
		// route on exactly those names, and docs/metrics.md calls the discard
		// counter "the only signal that the published chain is smaller than the
		// file says".
		g := gather(metrics.NewCollector(myCA))
		Expect(counterValue(g.findByLabels("vx_cadno_crl_chain_refresh_failures_total", nil))).
			To(Equal(0.0))
		Expect(counterValue(g.findByLabels("vx_cadno_crl_chain_discarded_total", nil))).
			To(Equal(0.0))

		// Driven through the real paths, and to distinct values so a
		// transposition between the two series is caught as well as a rename.
		// A CRL from a CA the bundle does not vouch for is discarded; a file
		// that decodes to nothing is a refresh failure.
		dir := GinkgoT().TempDir()
		_, strayCRL := upstreamCRLFixture("Stray CA")
		discardPath := filepath.Join(dir, "stray.pem")
		Expect(os.WriteFile(discardPath, strayCRL, 0o644)).To(Succeed())
		myCA.CRLChainFile = discardPath
		Expect(myCA.RefreshCRLChainFile(ctx)).Error().NotTo(HaveOccurred())

		badPath := filepath.Join(dir, "bad.pem")
		Expect(os.WriteFile(badPath, []byte("<html>502</html>\n"), 0o644)).To(Succeed())
		myCA.CRLChainFile = badPath
		for range 2 {
			Expect(myCA.RefreshCRLChainFile(ctx)).Error().To(HaveOccurred())
		}

		g = gather(metrics.NewCollector(myCA))
		Expect(counterValue(g.findByLabels("vx_cadno_crl_chain_discarded_total", nil))).
			To(Equal(1.0))
		Expect(counterValue(g.findByLabels("vx_cadno_crl_chain_refresh_failures_total", nil))).
			To(Equal(2.0))
	})

	It("reports when the chain file was last read, zero until it has been, "+
		"and nothing at all when the feature is off", func() {
		// An absent or mis-mounted path moves no counter, so every dashboard
		// read healthy while the ancestors aged.
		//
		// The three states have to be distinguishable in PromQL, which is why
		// the emission is gated on the file being *configured* rather than on it
		// having been read. Gating on first read collapsed "configured but never
		// opened" together with "feature not in use", and since no other series
		// tells those apart -- the counters are unconditional and read 0 in both
		// -- absent() could not be put in an alert without firing on every
		// instance in the fleet that never configured a chain file.
		g := gather(metrics.NewCollector(myCA))
		Expect(g["vx_cadno_crl_chain_last_read_timestamp_seconds"]).To(BeNil(),
			"no crl_chain.file: the series must not exist")

		// Configured, pointing at a path that never mounted. This is the state
		// the series exists for, and the one that had no coverage: the previous
		// absence assertion was taken while the feature was still unconfigured,
		// so moving the stamp to an *attempted* read left the suite green.
		myCA.CRLChainFile = filepath.Join(GinkgoT().TempDir(), "never-mounted.pem")
		Expect(myCA.RefreshCRLChainFile(ctx)).Error().NotTo(HaveOccurred())
		g = gather(metrics.NewCollector(myCA))
		Expect(gaugeValue(g.findUnlabelled("vx_cadno_crl_chain_last_read_timestamp_seconds"))).
			To(Equal(0.0), "configured but never opened must be reported, and as zero")

		path := filepath.Join(GinkgoT().TempDir(), "empty.pem")
		Expect(os.WriteFile(path, nil, 0o644)).To(Succeed())
		myCA.CRLChainFile = path
		Expect(myCA.RefreshCRLChainFile(ctx)).Error().NotTo(HaveOccurred())

		// Asserted at its value, not merely its sign: the series is documented
		// as seconds since the epoch, and a UnixMilli stamp would make every
		// staleness expression written against it silently never fire.
		g = gather(metrics.NewCollector(myCA))
		Expect(gaugeValue(g.findUnlabelled("vx_cadno_crl_chain_last_read_timestamp_seconds"))).
			To(BeNumerically("~", float64(time.Now().Unix()), 5),
				"an empty file is still a file we read")
	})

	It("reports each crl_chain.urls entry, at zero from startup, and only those configured", func() {
		g := gather(metrics.NewCollector(myCA))
		Expect(g["vx_cadno_crl_chain_fetch_last_success_timestamp_seconds"]).To(BeNil(),
			"no crl_chain.urls: the series must not exist")
		Expect(g["vx_cadno_crl_chain_fetch_failures_total"]).To(BeNil())

		const good, bad = "https://pki.test/root.crl", "https://pki.test/sub.crl"
		myCA.SetCRLChainURLs([]string{good, bad})
		g = gather(metrics.NewCollector(myCA))
		// Present, not merely zero: the value getters read 0 from a missing
		// series too, and an absent series is what would silence
		// VxCadnoUpstreamCRLNeverFetched for good.
		series := func(name, u string) *dto.Metric {
			GinkgoHelper()
			m := g.findByLabels(name, map[string]string{"url": u})
			Expect(m).NotTo(BeNil(), "%s{url=%q} must be exported", name, u)
			return m
		}
		for _, u := range []string{good, bad} {
			Expect(gaugeValue(series("vx_cadno_crl_chain_fetch_last_success_timestamp_seconds", u))).
				To(Equal(0.0), "never fetched must be reported, and as zero")
			Expect(counterValue(series("vx_cadno_crl_chain_fetch_failures_total", u))).To(Equal(0.0))
		}

		// One usable CRL and one failure.
		upstream, upsKey := upstreamCAWithKeyFixture("Fetched Root CA")
		ours, err := store.GetCACert(ctx)
		Expect(err).NotTo(HaveOccurred())
		Expect(store.SaveCACert(ctx, append(append([]byte{}, ours...),
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: upstream.Raw})...))).To(Succeed())
		block, _ := pem.Decode(numberedCRLFixture(upstream, upsKey, 3))
		crl, err := x509.ParseRevocationList(block.Bytes)
		Expect(err).NotTo(HaveOccurred())
		_, err = myCA.MergeFetchedUpstreamCRLs(ctx, []ca.UpstreamFetch{
			{URL: good, CRL: crl},
			{URL: bad, Err: errors.New("connection refused")},
		})
		Expect(err).NotTo(HaveOccurred())

		// At its value: seconds since the epoch, as documented.
		g = gather(metrics.NewCollector(myCA))
		Expect(gaugeValue(series("vx_cadno_crl_chain_fetch_last_success_timestamp_seconds", good))).
			To(BeNumerically("~", float64(time.Now().Unix()), 5))
		Expect(gaugeValue(series("vx_cadno_crl_chain_fetch_last_success_timestamp_seconds", bad))).
			To(Equal(0.0))
		Expect(counterValue(series("vx_cadno_crl_chain_fetch_failures_total", bad))).To(Equal(1.0))
		Expect(counterValue(series("vx_cadno_crl_chain_fetch_failures_total", good))).To(Equal(0.0))
	})

	It("still exports every other series when the chain cannot be decoded", func() {
		// gather()'s upstream branch is best-effort by design: a blob it cannot
		// decode must cost the per-issuer chain gauges and nothing else, because
		// the CA gauges beside it are what an operator pages on. Nothing drove
		// that arm, so a change that returned early -- or let the error escape
		// -- would take the whole scrape down with it, and the two shipped CRL
		// expiry alerts would go quiet rather than fire.
		// Publish a real ancestor first, so the gauges this failure costs are
		// present to begin with. Asserting their absence without that proves
		// nothing: they are absent on any CA with no chain at all.
		perIssuer := []string{
			"vx_cadno_crl_chain_next_update_timestamp_seconds",
			"vx_cadno_crl_chain_this_update_timestamp_seconds",
		}
		upstream, upsKey := upstreamCAWithKeyFixture("Undecodable Chain CA")
		ours, err := store.GetCACert(ctx)
		Expect(err).NotTo(HaveOccurred())
		Expect(store.SaveCACert(ctx, append(append([]byte{}, ours...),
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: upstream.Raw})...))).
			To(Succeed())
		path := filepath.Join(GinkgoT().TempDir(), "chain.pem")
		Expect(os.WriteFile(path, numberedCRLFixture(upstream, upsKey, 3), 0o644)).To(Succeed())
		myCA.CRLChainFile = path
		Expect(myCA.RefreshCRLChainFile(ctx)).Error().NotTo(HaveOccurred())

		healthy := gather(metrics.NewCollector(myCA))
		for _, name := range perIssuer {
			Expect(healthy).To(HaveKey(name),
				"precondition: each gauge this failure costs must exist first")
		}

		// Now a block that decodes as PEM and fails to parse as a CRL, appended
		// after our own so block 0 still parses: the shape a truncated append
		// leaves behind.
		stored, err := store.GetCRL(ctx)
		Expect(err).NotTo(HaveOccurred())
		Expect(store.UpdateCRL(ctx, append(append([]byte{}, stored...),
			pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: []byte("not a CRL")})...))).
			To(Succeed())

		g := gather(metrics.NewCollector(myCA))
		Expect(g.findByLabels("vx_cadno_crl_number", nil)).NotTo(BeNil(),
			"a chain it cannot read must not cost the CA's own CRL series")
		Expect(g.findByLabels("vx_cadno_ca_certificate_not_after_timestamp_seconds", nil)).NotTo(BeNil())
		for _, name := range perIssuer {
			Expect(g).NotTo(HaveKey(name),
				"the per-issuer gauges are the one thing the failure costs")
		}
	})

	It("exports the removal counter by name, and at its value", func() {
		// The only one of the four chain counters never gathered in a spec, and
		// the worst to leave uncovered: VxCadnoUpstreamCRLRemoved routes on this
		// name, and the condition behind it is invisible from every other angle
		// -- the ancestor's own expiry series simply stops being produced, and a
		// vanished series fires nothing.
		upstream, upsKey := upstreamCAWithKeyFixture("Departing Ancestor CA")
		ours, err := store.GetCACert(ctx)
		Expect(err).NotTo(HaveOccurred())
		Expect(store.SaveCACert(ctx, append(append([]byte{}, ours...),
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: upstream.Raw})...))).
			To(Succeed())

		path := filepath.Join(GinkgoT().TempDir(), "chain.pem")
		Expect(os.WriteFile(path, numberedCRLFixture(upstream, upsKey, 5), 0o644)).To(Succeed())
		myCA.CRLChainFile = path
		Expect(myCA.RefreshCRLChainFile(ctx)).Error().NotTo(HaveOccurred())

		g := gather(metrics.NewCollector(myCA))
		Expect(counterValue(g.findByLabels("vx_cadno_crl_chain_removed_total", nil))).
			To(Equal(0.0))

		// The file stops listing it. Honoured, unrecoverable, and counted.
		Expect(os.WriteFile(path, nil, 0o644)).To(Succeed())
		Expect(myCA.RefreshCRLChainFile(ctx)).Error().NotTo(HaveOccurred())

		g = gather(metrics.NewCollector(myCA))
		// One, for one ancestor, and asserting the value rather than a threshold
		// is what surfaced the bug this pins the fix for. The pass that performs
		// a removal reads the file twice -- once to decide a rewrite is needed,
		// once inside reissueCRLLocked to build what it publishes -- and the
		// ancestor is still in the published chain for both. Counting on both
		// made one lost ancestor read as 2, so only the publishing read counts;
		// see upstreamPass in internal/ca/crlchainfile.go. A `>= 1` assertion
		// here would have passed throughout and pinned nothing.
		Expect(counterValue(g.findByLabels("vx_cadno_crl_chain_removed_total", nil))).
			To(Equal(1.0),
				"once for one ancestor: only the publishing read counts")

		// And bounded: once the chain is published without it, the ancestor is
		// no longer in `published`, so nothing detects it again. Without this
		// the counter could climb on every pass for ever and the assertion above
		// would still hold on the first gather.
		Expect(myCA.RefreshCRLChainFile(ctx)).Error().NotTo(HaveOccurred())
		g = gather(metrics.NewCollector(myCA))
		Expect(counterValue(g.findByLabels("vx_cadno_crl_chain_removed_total", nil))).
			To(Equal(1.0), "a removal is counted while it happens, not on every pass after it")
		Expect(counterValue(g.findByLabels("vx_cadno_crl_chain_discarded_total", nil))).
			To(Equal(0.0), "an ancestor the file omits is not a CRL the bundle refused")
	})

	It("counts a stale upstream CRL separately from an unvouched-for one", func() {
		// The two share nothing but the word "dropped": a discard means the CA
		// bundle is incomplete, a regression means the file is stale. They had
		// one counter between them, so a rolled-back mirror fired
		// VxCadnoUpstreamCRLDiscarded, whose runbook says to check that the
		// bundle is complete -- which it is, since a signature-invalid CRL never
		// reaches the comparison.
		g := gather(metrics.NewCollector(myCA))
		Expect(counterValue(g.findByLabels("vx_cadno_crl_chain_regressed_total", nil))).
			To(Equal(0.0))

		upstream, upsKey := upstreamCAWithKeyFixture("Rollback CA")
		ours, err := store.GetCACert(ctx)
		Expect(err).NotTo(HaveOccurred())
		Expect(store.SaveCACert(ctx, append(append([]byte{}, ours...),
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: upstream.Raw})...))).
			To(Succeed())

		storedCRL, err := store.GetCRL(ctx)
		Expect(err).NotTo(HaveOccurred())
		Expect(store.UpdateCRL(ctx, append(append([]byte{}, storedCRL...),
			numberedCRLFixture(upstream, upsKey, 99)...))).To(Succeed())

		path := filepath.Join(GinkgoT().TempDir(), "rollback.pem")
		Expect(os.WriteFile(path, numberedCRLFixture(upstream, upsKey, 7), 0o644)).To(Succeed())
		myCA.CRLChainFile = path
		Expect(myCA.RefreshCRLChainFile(ctx)).Error().NotTo(HaveOccurred())

		g = gather(metrics.NewCollector(myCA))
		Expect(counterValue(g.findByLabels("vx_cadno_crl_chain_regressed_total", nil))).
			To(Equal(1.0))
		Expect(counterValue(g.findByLabels("vx_cadno_crl_chain_discarded_total", nil))).
			To(Equal(0.0), "a rollback must not move the counter whose runbook blames the bundle")
	})

	It("reports the labelled upstream CRL series for each ancestor in the published chain", func() {
		// The new series had no coverage at all: not its name, not its label,
		// not its value. A rename would have stopped the mixin's
		// VxCadnoUpstreamCRLExpired firing with the suite green.
		upstream, upsCRL := upstreamCRLFixture("Upstream Root CA")
		Expect(upstream).NotTo(BeNil())
		ours, err := store.GetCRL(ctx)
		Expect(err).NotTo(HaveOccurred())
		Expect(store.UpdateCRL(ctx, append(append([]byte{}, ours...), upsCRL...))).To(Succeed())

		g := gather(metrics.NewCollector(myCA))

		chain := g.findByLabels("vx_cadno_crl_chain_next_update_timestamp_seconds",
			map[string]string{"issuer": "CN=Upstream Root CA"})
		Expect(chain).NotTo(BeNil(), "no series for the upstream issuer")
		// The value, not merely its sign: both ThisUpdate and NextUpdate are
		// large positive timestamps, so "> 0" passes with the fields
		// transposed -- which would make VxCadnoUpstreamCRLExpired a
		// permanent, unclearable critical page.
		Expect(gaugeValue(chain)).To(BeNumerically("~", float64(upstreamCRLNextUpdate(upsCRL).Unix()), 1))

		// Its issue time beside it, under the same label, which with NextUpdate
		// gives the lifetime the relative expiry warning is measured against.
		// The fixture's ThisUpdate and NextUpdate are 30 days apart, so a
		// transposition fails here too.
		issued := g.findByLabels("vx_cadno_crl_chain_this_update_timestamp_seconds",
			map[string]string{"issuer": "CN=Upstream Root CA"})
		Expect(issued).NotTo(BeNil(), "no issue-time series for the upstream issuer")
		Expect(gaugeValue(issued)).To(BeNumerically("~", float64(upstreamCRLThisUpdate(upsCRL).Unix()), 1))

		// And our own series stays unlabelled and single, which is the whole
		// point of not relabelling it.
		Expect(g.findUnlabelled("vx_cadno_crl_next_update_timestamp_seconds")).NotTo(BeNil())
	})

	It("reports per-leaf metrics with issuance state", func() {
		signCert("signed-node")
		signCert("revoked-node")
		requestCert("pending-node")
		Expect(myCA.Revoke(ctx, "revoked-node")).Error().To(Succeed())

		g := gather(metrics.NewCollector(myCA))

		signed := g.findByLabels("vx_cadno_leaf_certificate_info", map[string]string{"subject": "signed-node"})
		Expect(signed).NotTo(BeNil())
		Expect(labelsOf(signed)).To(HaveKeyWithValue("state", "signed"))
		Expect(labelsOf(signed)["serial"]).NotTo(BeEmpty())

		revoked := g.findByLabels("vx_cadno_leaf_certificate_info", map[string]string{"subject": "revoked-node"})
		Expect(revoked).NotTo(BeNil())
		Expect(labelsOf(revoked)).To(HaveKeyWithValue("state", "revoked"))

		pending := g.findByLabels("vx_cadno_leaf_certificate_info", map[string]string{"subject": "pending-node"})
		Expect(pending).NotTo(BeNil())
		Expect(labelsOf(pending)).To(HaveKeyWithValue("state", "requested"))
		Expect(labelsOf(pending)["serial"]).To(BeEmpty())

		// Pending requests carry no issued certificate, so they have no expiry series.
		Expect(g.findByLabels("vx_cadno_leaf_certificate_not_after_timestamp_seconds",
			map[string]string{"subject": "pending-node"})).To(BeNil())
		// Signed certs do.
		Expect(g.findByLabels("vx_cadno_leaf_certificate_not_after_timestamp_seconds",
			map[string]string{"subject": "signed-node"})).NotTo(BeNil())

		// The CRL now lists exactly the one revoked serial.
		Expect(gaugeValue(g.findByLabels("vx_cadno_crl_revoked_certificates", nil))).To(Equal(1.0))

		// Aggregate per-state counts.
		Expect(gaugeValue(g.findByLabels("vx_cadno_leaf_certificates",
			map[string]string{"state": "signed"}))).To(Equal(1.0))
		Expect(gaugeValue(g.findByLabels("vx_cadno_leaf_certificates",
			map[string]string{"state": "revoked"}))).To(Equal(1.0))
		Expect(gaugeValue(g.findByLabels("vx_cadno_leaf_certificates",
			map[string]string{"state": "requested"}))).To(Equal(1.0))
	})

	// The series exists so that an entry which has never issued is a value
	// rather than an absence, which is the one managed-certificate outcome no
	// comparison over the leaf series can express.
	Describe("managed certificates", func() {
		It("publishes nothing when none is configured", func() {
			g := gather(metrics.NewCollector(myCA))

			Expect(g.findByLabels("vx_cadno_managed_certificate_configured", nil)).To(BeNil())
		})

		It("publishes one series per configured entry, whether or not it has issued", func() {
			myCA.ManagedCerts = []ca.ManagedCert{
				{Spec: ca.CertSpec{Subject: "issued.example.com"}},
				{Spec: ca.CertSpec{Subject: "never-issued.example.com"}},
			}
			signCert("issued.example.com")

			g := gather(metrics.NewCollector(myCA))

			Expect(g.findByLabels("vx_cadno_managed_certificate_configured",
				map[string]string{"subject": "issued.example.com"})).NotTo(BeNil())
			// The one that matters: configured, no certificate, still a series.
			never := g.findByLabels("vx_cadno_managed_certificate_configured",
				map[string]string{"subject": "never-issued.example.com"})
			Expect(never).NotTo(BeNil())
			Expect(gaugeValue(never)).To(Equal(1.0))

			// And the other half of what VxCadnoManagedCertificateNeverIssued
			// subtracts, so the alert's two sides are both pinned here: the
			// entry that issued has a leaf series and the one that did not has
			// none. Without this the rule could be satisfied by a leaf series
			// that never appears for anything.
			Expect(g.findByLabels("vx_cadno_leaf_certificate_not_after_timestamp_seconds",
				map[string]string{"subject": "issued.example.com"})).NotTo(BeNil())
			Expect(g.findByLabels("vx_cadno_leaf_certificate_not_after_timestamp_seconds",
				map[string]string{"subject": "never-issued.example.com"})).To(BeNil())
		})

		// Whether each entry's latest pass failed: the series
		// VxCadnoManagedCertificateReissueFailing reads (#679). Its
		// transitions are pinned in internal/ca; what this pins is that every
		// configured entry has a series, at 0 until a pass has failed.
		It("publishes whether each configured entry's latest pass failed", func() {
			unreadable := func(context.Context) ([]byte, []byte, error) {
				return nil, nil, errors.New("store unavailable")
			}
			refuse := func(context.Context, []byte, []byte) error { return errors.New("read-only") }
			myCA.ManagedCerts = []ca.ManagedCert{
				{
					Spec: ca.CertSpec{
						Subject:     "broken.example.com",
						DNSNames:    []string{"broken.example.com"},
						TTL:         90 * 24 * time.Hour,
						RenewBefore: 30 * 24 * time.Hour,
					},
					Load: unreadable, Save: refuse,
				},
				{Spec: ca.CertSpec{Subject: "untried.example.com"}, Load: unreadable, Save: refuse},
			}
			failing := func(g gathered, subject string) float64 {
				GinkgoHelper()
				m := g.findByLabels("vx_cadno_managed_certificate_reconcile_failing",
					map[string]string{"subject": subject})
				Expect(m).NotTo(BeNil(), "every configured entry must have a series")
				return gaugeValue(m)
			}

			g := gather(metrics.NewCollector(myCA))
			Expect(failing(g, "broken.example.com")).To(Equal(0.0), "0 before any pass")
			Expect(failing(g, "untried.example.com")).To(Equal(0.0))

			_, err := myCA.ReconcileManagedCert(ctx, myCA.ManagedCerts[0])
			Expect(err).To(MatchError(ContainSubstring("store unavailable")))

			g = gather(metrics.NewCollector(myCA))
			Expect(failing(g, "broken.example.com")).To(Equal(1.0),
				"an entry whose latest pass failed must read 1")
			Expect(failing(g, "untried.example.com")).To(Equal(0.0),
				"one entry's failure must not be reported against another")
		})

		// The placement, not merely the emission. The series is published from
		// configuration and reads no storage, so a failed gather must not take
		// it with it: absence has to keep meaning exactly one thing, that no
		// managed certificate is configured. Emitted below the error return it
		// would also reset VxCadnoManagedCertificateNeverIssued's `for` clock
		// on every storage blip, suppressing the alert during precisely the
		// outages that stop issuance.
		//
		// This is one line away from being lost, which is why it has a spec of
		// its own rather than being left to the ordering in the file.
		It("keeps publishing the configured series when the storage gather fails", func() {
			myCA.ManagedCerts = []ca.ManagedCert{
				{Spec: ca.CertSpec{Subject: "never-issued.example.com"}},
			}

			// Replace the directory ListCerts enumerates with a plain file, so
			// the listing returns a real error rather than an empty set.
			signedDir := filepath.Join(store.CADir(), "signed")
			Expect(os.RemoveAll(signedDir)).To(Succeed())
			Expect(os.WriteFile(signedDir, []byte("not a directory"), 0o600)).To(Succeed())

			g := gather(metrics.NewCollector(myCA))
			Expect(gaugeValue(g.findByLabels("vx_cadno_collector_scrape_success", nil))).To(Equal(0.0),
				"precondition: the gather must actually have failed")
			Expect(g.findByLabels("vx_cadno_leaf_certificate_not_after_timestamp_seconds", nil)).To(BeNil(),
				"precondition: the storage-derived series drop out")

			configured := g.findByLabels("vx_cadno_managed_certificate_configured",
				map[string]string{"subject": "never-issued.example.com"})
			Expect(configured).NotTo(BeNil(),
				"the configured series must survive a failed gather, or its absence means two things")
			Expect(gaugeValue(configured)).To(Equal(1.0))
			// So must the failing series: a storage outage is a likely cause of
			// the failures it reports.
			Expect(g.findByLabels("vx_cadno_managed_certificate_reconcile_failing",
				map[string]string{"subject": "never-issued.example.com"})).NotTo(BeNil(),
				"the reconcile-failing series must survive a failed gather")
		})
	})

	// Each crl_chain.urls entry's series are in-process state too, like the
	// managed-certificate series above, and must survive a failed gather for
	// the same kind of reason. A storage fault is what makes every merge fail
	// and stops last_success advancing, and VxCadnoUpstreamCRLFetchStale
	// is the alert for it: the series must not drop out during exactly that
	// outage. A fresh collector, so there is no earlier snapshot to
	// republish in their place.
	It("keeps publishing each crl_chain.urls entry's series when the storage gather fails", func() {
		const u = "https://pki.test/root.crl"
		myCA.SetCRLChainURLs([]string{u})
		_, err := myCA.MergeFetchedUpstreamCRLs(ctx, []ca.UpstreamFetch{{URL: u, Err: errors.New("connection refused")}})
		Expect(err).NotTo(HaveOccurred())

		signedDir := filepath.Join(store.CADir(), "signed")
		Expect(os.RemoveAll(signedDir)).To(Succeed())
		Expect(os.WriteFile(signedDir, []byte("not a directory"), 0o600)).To(Succeed())

		g := gather(metrics.NewCollector(myCA))
		Expect(gaugeValue(g.findByLabels("vx_cadno_collector_scrape_success", nil))).To(Equal(0.0),
			"precondition: the gather must actually have failed")

		last := g.findByLabels("vx_cadno_crl_chain_fetch_last_success_timestamp_seconds", map[string]string{"url": u})
		Expect(last).NotTo(BeNil(), "the entry's last-success series must survive a failed gather")
		Expect(gaugeValue(last)).To(Equal(0.0))
		failures := g.findByLabels("vx_cadno_crl_chain_fetch_failures_total", map[string]string{"url": u})
		Expect(failures).NotTo(BeNil(), "the entry's failure count must survive a failed gather")
		Expect(counterValue(failures)).To(Equal(1.0))
	})

	// The series a failed gather republishes. Every one of them is read from
	// storage; everything else the collector emits is in-process state and is
	// published live whatever the gather did. This is the list docs/metrics.md
	// gives under "When a gather fails"; the context below publishes an upstream
	// chain so that the chain series is among them.
	storageDerived := []string{
		"vx_cadno_crl_chain_next_update_timestamp_seconds",
		"vx_cadno_crl_chain_this_update_timestamp_seconds",
		"vx_cadno_crl_number",
		"vx_cadno_crl_this_update_timestamp_seconds",
		"vx_cadno_crl_next_update_timestamp_seconds",
		"vx_cadno_crl_revoked_certificates",
		"vx_cadno_supersede_pending",
		"vx_cadno_leaf_certificate_info",
		"vx_cadno_leaf_certificate_not_before_timestamp_seconds",
		"vx_cadno_leaf_certificate_not_after_timestamp_seconds",
		"vx_cadno_leaf_certificates",
	}

	// breakSignedListing replaces the directory ListCerts enumerates with a
	// plain file, so the listing returns a real error rather than an empty set.
	breakSignedListing := func() {
		signedDir := filepath.Join(store.CADir(), "signed")
		Expect(os.RemoveAll(signedDir)).To(Succeed())
		Expect(os.WriteFile(signedDir, []byte("not a directory"), 0o600)).To(Succeed())
	}

	Context("when a gather fails after one has succeeded", func() {
		var (
			col  *metrics.Collector
			t0   time.Time
			now  time.Time
			good gathered
		)

		BeforeEach(func() {
			signCert("stale-node")
			signCert("revoked-node")
			Expect(myCA.Revoke(ctx, "revoked-node")).Error().To(Succeed())
			requestCert("pending-node")

			// An upstream CRL after ours, so the chain series is in the snapshot.
			_, upsCRL := upstreamCRLFixture("Upstream Root CA")
			ours, err := store.GetCRL(ctx)
			Expect(err).NotTo(HaveOccurred())
			Expect(store.UpdateCRL(ctx, append(append([]byte{}, ours...), upsCRL...))).To(Succeed())

			t0 = time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC)
			now = t0
			col = metrics.NewCollector(myCA)
			col.SetClockForTest(func() time.Time { return now })

			good = gather(col)
			Expect(gaugeValue(good.findUnlabelled("vx_cadno_collector_scrape_success"))).To(Equal(1.0),
				"precondition: the first gather must succeed")
			Expect(gaugeValue(good.findUnlabelled("vx_cadno_collector_last_success_timestamp_seconds"))).
				To(Equal(float64(t0.Unix())))
			for _, name := range storageDerived {
				Expect(good).To(HaveKey(name), "precondition: %s must be in the successful gather", name)
			}

			breakSignedListing()
		})

		It("republishes the last successful gather, unchanged, and says when it was taken", func() {
			// The `for` clock behind an expiry alert restarts the moment its series
			// is missing from one evaluation. Thirty minutes is well inside the
			// mixin's hour, which is the case this exists for.
			now = t0.Add(30 * time.Minute)
			failed := gather(col)

			Expect(gaugeValue(failed.findUnlabelled("vx_cadno_collector_scrape_success"))).To(Equal(0.0),
				"a republished gather is still a failed one, so VxCadnoScrapeFailing still fires")
			Expect(gaugeValue(failed.findUnlabelled("vx_cadno_collector_last_success_timestamp_seconds"))).
				To(Equal(float64(t0.Unix())), "the age of what is republished must be readable")
			for _, name := range storageDerived {
				Expect(seriesOf(failed, name)).To(Equal(seriesOf(good, name)),
					"%s must be republished exactly as gathered", name)
			}
		})

		// The log line is the only place an operator reading logs learns that
		// the scrape served held data, and how old it is.
		It("logs that it is republishing, and when the republished gather was taken", func() {
			// Captured from here, after the fixture's own gathers, so a line the
			// setup logged cannot satisfy the assertion.
			var logged bytes.Buffer
			orig := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
			DeferCleanup(func() { slog.SetDefault(orig) })

			now = t0.Add(30 * time.Minute)
			gather(col)
			Expect(strings.Count(logged.String(), "republishing the last successful gather")).To(Equal(1),
				"log = %q", logged.String())
			Expect(logged.String()).To(ContainSubstring("level=WARN"))
			Expect(logged.String()).To(ContainSubstring("gathered_at=" + t0.Format(time.RFC3339)))
		})

		It("republishes up to the limit and drops the storage series past it", func() {
			now = t0.Add(metrics.StaleSnapshotLimit)
			Expect(gather(col)).To(HaveKey("vx_cadno_leaf_certificate_not_after_timestamp_seconds"),
				"a snapshot exactly at the limit is still republished")

			now = t0.Add(metrics.StaleSnapshotLimit + time.Second)
			failed := gather(col)
			for _, name := range storageDerived {
				Expect(failed).NotTo(HaveKey(name), "%s must be dropped past the limit", name)
			}
			Expect(gaugeValue(failed.findUnlabelled("vx_cadno_collector_last_success_timestamp_seconds"))).
				To(Equal(float64(t0.Unix())),
					"the time of the last success is a fact, not data that ages, so it outlives the snapshot")
			Expect(gaugeValue(failed.findUnlabelled("vx_cadno_collector_scrape_success"))).To(Equal(0.0))
		})

		It("publishes the fresh gather again once storage recovers", func() {
			now = t0.Add(10 * time.Minute)
			Expect(gaugeValue(gather(col).findUnlabelled("vx_cadno_collector_scrape_success"))).To(Equal(0.0))

			// An empty signed directory: the listing works again and finds nothing,
			// so anything still reported for stale-node would be the old snapshot.
			signedDir := filepath.Join(store.CADir(), "signed")
			Expect(os.Remove(signedDir)).To(Succeed())
			Expect(os.Mkdir(signedDir, 0o750)).To(Succeed())

			now = t0.Add(20 * time.Minute)
			recovered := gather(col)
			Expect(gaugeValue(recovered.findUnlabelled("vx_cadno_collector_scrape_success"))).To(Equal(1.0))
			Expect(gaugeValue(recovered.findUnlabelled("vx_cadno_collector_last_success_timestamp_seconds"))).
				To(Equal(float64(now.Unix())))
			Expect(recovered.findByLabels("vx_cadno_leaf_certificate_not_after_timestamp_seconds",
				map[string]string{"subject": "stale-node"})).To(BeNil(),
				"a successful gather replaces the republished one")
		})

		// A CA whose gather flaps must hold what it gathered last, and for an
		// hour from then. Holding the first success instead would republish a
		// snapshot older than the storage that has answered since, and drop the
		// series an hour after it -- restarting the expiry alerts' `for` clocks
		// on a CA whose storage keeps coming back.
		It("holds the newest successful gather when a later one fails", func() {
			now = t0.Add(10 * time.Minute)
			Expect(gaugeValue(gather(col).findUnlabelled("vx_cadno_collector_scrape_success"))).To(Equal(0.0))

			// Recover with different content: an empty signed directory, so the
			// newer snapshot no longer carries stale-node.
			signedDir := filepath.Join(store.CADir(), "signed")
			Expect(os.Remove(signedDir)).To(Succeed())
			Expect(os.Mkdir(signedDir, 0o750)).To(Succeed())
			recoveredAt := t0.Add(20 * time.Minute)
			now = recoveredAt
			recovered := gather(col)
			Expect(gaugeValue(recovered.findUnlabelled("vx_cadno_collector_scrape_success"))).To(Equal(1.0),
				"precondition: the second gather must succeed")

			breakSignedListing()
			now = t0.Add(30 * time.Minute)
			failed := gather(col)
			Expect(gaugeValue(failed.findUnlabelled("vx_cadno_collector_last_success_timestamp_seconds"))).
				To(Equal(float64(recoveredAt.Unix())))
			Expect(seriesOf(failed, "vx_cadno_leaf_certificate_info")).
				To(Equal(seriesOf(recovered, "vx_cadno_leaf_certificate_info")),
					"the republished snapshot must be the newer one")

			// Past an hour from the first success, inside an hour from the second.
			now = recoveredAt.Add(metrics.StaleSnapshotLimit)
			Expect(gather(col)).To(HaveKey("vx_cadno_leaf_certificate_info"),
				"the hold runs from the latest success, not the first")
		})
	})

	// Concurrent scrapes share the last snapshot: one may be replacing it
	// while another republishes it. So this needs scrapes that succeed and
	// scrapes that fail at once, which a store whose listing fails on every
	// other call provides. Only meaningful under -race, which the unit suite
	// runs.
	It("serves concurrent succeeding and failing scrapes without racing on the snapshot", func() {
		signCert("concurrent-node")
		flaky := &alternatingListBackend{Backend: storage.NewFilesystemBackend(store.CADir())}
		peer := ca.New(storage.NewWithBackend(flaky, store.CADir()), ca.AutosignConfig{Mode: "off"}, "puppet.test")
		Expect(peer.Init(ctx)).To(Succeed())
		flaky.calls.Store(0) // whatever Init listed, the first scrape's listing succeeds
		col := metrics.NewCollector(peer)
		// One success before the burst, so every failure in it has a snapshot to
		// republish -- and so reads one that the successes are replacing.
		Expect(gaugeValue(gather(col).findUnlabelled("vx_cadno_collector_scrape_success"))).To(Equal(1.0))

		const scrapes = 16
		done := make(chan gathered, scrapes)
		for range scrapes {
			go func() {
				defer GinkgoRecover()
				done <- gather(col)
			}()
		}
		var succeeded, republished int
		for range scrapes {
			var g gathered
			Eventually(done, 10*time.Second).Should(Receive(&g))
			if gaugeValue(g.findUnlabelled("vx_cadno_collector_scrape_success")) == 1 {
				succeeded++
			} else if g.findByLabels("vx_cadno_leaf_certificate_info",
				map[string]string{"subject": "concurrent-node"}) != nil {
				republished++
			}
		}
		Expect(succeeded).To(BeNumerically(">", 0), "precondition: some scrapes must write the snapshot")
		Expect(republished).To(BeNumerically(">", 0), "precondition: some scrapes must republish it")
		Expect(succeeded+republished).To(Equal(scrapes),
			"with a snapshot in place before the burst, every failed scrape republishes it")
	})

	// The documented guarantee -- held data cannot carry an expiry alert to
	// firing on its own -- holds only while the hold is no longer than the
	// mixin's expiryFor. The boundary specs above are written against the
	// constant, so they pass at any value; this reads the mixin's default and
	// fails if either side moves past the other. The hour is stated in prose in
	// many places -- HELP text, comments, docs/metrics.md, mixin/ and its tests
	// -- so moving it means grepping internal/metrics, docs/metrics.md and
	// mixin/ for "an hour" and "1h" first rather than trusting a list here.
	It("holds no longer than the mixin's expiryFor", func() {
		config, err := os.ReadFile(filepath.Join("..", "..", "mixin", "config.libsonnet"))
		Expect(err).NotTo(HaveOccurred())
		m := regexp.MustCompile(`(?m)^\s*expiryFor:\s*'([^']+)'`).FindSubmatch(config)
		Expect(m).NotTo(BeNil(), "expiryFor not found in mixin/config.libsonnet")
		expiryFor, err := time.ParseDuration(string(m[1]))
		Expect(err).NotTo(HaveOccurred())
		Expect(metrics.StaleSnapshotLimit).To(BeNumerically("<=", expiryFor),
			"the hold must not outlast the mixin's expiryFor")
	})

	It("publishes no storage series and no last-success time when no gather has succeeded", func() {
		breakSignedListing()

		g := gather(metrics.NewCollector(myCA))
		Expect(gaugeValue(g.findUnlabelled("vx_cadno_collector_scrape_success"))).To(Equal(0.0))
		Expect(g).NotTo(HaveKey("vx_cadno_collector_last_success_timestamp_seconds"),
			"a zero would claim the last success was in 1970")
		for _, name := range storageDerived {
			Expect(g).NotTo(HaveKey(name), "%s has nothing to republish", name)
		}
	})

	// The issue (#435) names the CA expiry series as vanishing with the rest.
	// They are read from memory, so a failed gather has nothing to do with them.
	It("keeps reporting readiness and the CA certificate when the storage gather fails", func() {
		breakSignedListing()

		g := gather(metrics.NewCollector(myCA))
		Expect(gaugeValue(g.findUnlabelled("vx_cadno_collector_scrape_success"))).To(Equal(0.0),
			"precondition: the gather must actually have failed")
		Expect(gaugeValue(g.findUnlabelled("vx_cadno_ca_ready"))).To(Equal(1.0))
		Expect(gaugeValue(g.findUnlabelled("vx_cadno_ca_certificate_not_after_timestamp_seconds"))).
			To(Equal(float64(myCA.CACert.NotAfter.Unix())))
		Expect(g.findByLabels("vx_cadno_ca_certificate_info",
			map[string]string{"serial": fmt.Sprintf("%X", myCA.CACert.SerialNumber)})).NotTo(BeNil())
	})

	It("excludes cleaned (deleted) certificates from the live set", func() {
		signCert("keep-node")
		signCert("clean-node")
		Expect(myCA.Clean(ctx, "clean-node")).Error().To(Succeed())

		g := gather(metrics.NewCollector(myCA))

		Expect(g.findByLabels("vx_cadno_leaf_certificate_info",
			map[string]string{"subject": "keep-node"})).NotTo(BeNil())
		Expect(g.findByLabels("vx_cadno_leaf_certificate_info",
			map[string]string{"subject": "clean-node"})).To(BeNil())
	})

	It("exposes Go and process collectors plus HTTP request metrics via the exporter", func() {
		exp := metrics.NewExporter(myCA, "frontend")
		mfs, err := exp.Registry().Gather()
		Expect(err).NotTo(HaveOccurred())

		names := map[string]bool{}
		for _, mf := range mfs {
			names[mf.GetName()] = true
		}
		Expect(names).To(HaveKey("go_goroutines"))
		Expect(names).To(HaveKey("vx_cadno_ca_certificate_info"))
		Expect(names).To(HaveKey("vx_cadno_http_requests_in_flight"))
	})
})

// supersededReadFailBackend fails only the pending-supersession key's read,
// which is what a store whose superseded blob alone is broken looks like from
// the collector.
type supersededReadFailBackend struct {
	storage.Backend
}

func (b *supersededReadFailBackend) Get(ctx context.Context, key string) ([]byte, error) {
	if key == storage.KeySuperseded {
		return nil, errors.New("simulated backend failure reading " + key)
	}
	return b.Backend.Get(ctx, key)
}

// alternatingListBackend fails every other listing of signed certificates,
// starting with the second, so concurrent scrapes over it both succeed and
// fail.
type alternatingListBackend struct {
	storage.Backend
	calls atomic.Int64
}

func (b *alternatingListBackend) List(ctx context.Context, prefix string) ([]string, error) {
	if prefix == storage.CertKey("") && b.calls.Add(1)%2 == 0 {
		return nil, errors.New("simulated failure listing " + prefix)
	}
	return b.Backend.List(ctx, prefix)
}

// upstreamCRLNextUpdate reads the NextUpdate out of a PEM-encoded CRL, so a
// spec can assert the gauge carries that field rather than merely a plausible
// timestamp.
func upstreamCRLNextUpdate(crlPEM []byte) time.Time {
	GinkgoHelper()
	block, _ := pem.Decode(crlPEM)
	Expect(block).NotTo(BeNil())
	crl, err := x509.ParseRevocationList(block.Bytes)
	Expect(err).NotTo(HaveOccurred())
	return crl.NextUpdate
}

func upstreamCRLThisUpdate(crlPEM []byte) time.Time {
	GinkgoHelper()
	block, _ := pem.Decode(crlPEM)
	Expect(block).NotTo(BeNil())
	crl, err := x509.ParseRevocationList(block.Bytes)
	Expect(err).NotTo(HaveOccurred())
	return crl.ThisUpdate
}
