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

package certstore_test

import (
	"context"
	"errors"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	accorev1 "k8s.io/client-go/applyconfigurations/core/v1"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/voxpupuli/openvox-ca/internal/certstore"
)

// stubCA is a CACertSource returning fixed bytes, or a fixed error.
type stubCA struct {
	pem []byte
	err error
}

func (s stubCA) GetCACert(context.Context) ([]byte, error) { return s.pem, s.err }

// The fake clientset used here is the field-managed one (fake.NewClientset),
// which implements server-side apply properly: it records managedFields per
// key, reports an unforced write over another manager's field as a conflict,
// and reassigns a field to whoever last forced it. Every claim these specs make
// about apply semantics is therefore exercised rather than asserted, which
// matters because none of it can be settled by reading this repository.
// managedCertFieldManagerName is the field manager these specs seed and assert
// against. Named once: a fixture that spelled it differently from production
// would test nothing, and would look exactly like a passing spec.
const managedCertFieldManagerName = "cadno-managed-certs"

// beta1ManagedCertFieldManagerName is the field manager v1.0.0-beta1 applied
// under (#738), which the store still accepts as its own.
const beta1ManagedCertFieldManagerName = "openvox-ca-managed-certs"

var _ = Describe("SecretStore", func() {
	const (
		ns   = "openvox"
		name = "puppetserver-tls"
	)

	var (
		ctx    context.Context
		client *fake.Clientset
		src    stubCA
	)

	BeforeEach(func() {
		ctx = context.Background()
		client = fake.NewClientset()
		src = stubCA{pem: []byte("CA-CHAIN-PEM")}
	})

	newStore := func(cfg certstore.SecretConfig) *certstore.SecretStore {
		cfg.Name = name
		return certstore.NewSecretStore(client, cfg, ns, src)
	}

	get := func() *corev1.Secret {
		GinkgoHelper()
		sec, err := client.CoreV1().Secrets(ns).Get(ctx, name, metav1.GetOptions{})
		Expect(err).NotTo(HaveOccurred())
		return sec
	}

	// applyManagers lists the managers holding an Apply entry on the Secret.
	applyManagers := func() []string {
		GinkgoHelper()
		var out []string
		for _, f := range get().ManagedFields {
			if f.Operation == metav1.ManagedFieldsOperationApply {
				out = append(out, f.Manager)
			}
		}
		return out
	}

	// writeVerbs lists the verbs of every recorded action that is not a read.
	writeVerbs := func() []string {
		var out []string
		for _, a := range client.Actions() {
			if v := a.GetVerb(); v != "get" && v != "list" && v != "watch" {
				out = append(out, v)
			}
		}
		return out
	}

	// applyAs writes data into the Secret under some other manager's name, the
	// way a co-tenant controller or an operator with `kubectl apply` would.
	applyAs := func(manager string, force bool, data map[string][]byte, labels map[string]string) error {
		ac := accorev1.Secret(name, ns)
		if data != nil {
			ac = ac.WithData(data)
		}
		if labels != nil {
			ac = ac.WithLabels(labels)
		}
		_, err := client.CoreV1().Secrets(ns).Apply(ctx, ac,
			metav1.ApplyOptions{FieldManager: manager, Force: force})
		return err
	}

	Describe("Load", func() {
		It("reports an absent Secret as absent material rather than an error", func() {
			certPEM, keyPEM, err := newStore(certstore.SecretConfig{}).Load(ctx)
			Expect(err).NotTo(HaveOccurred())
			Expect(certPEM).To(BeEmpty())
			Expect(keyPEM).To(BeEmpty())
		})

		It("reads back what Save wrote", func() {
			s := newStore(certstore.SecretConfig{})
			Expect(s.Save(ctx, []byte("CERT"), []byte("KEY"))).To(Succeed())

			certPEM, keyPEM, err := s.Load(ctx)
			Expect(err).NotTo(HaveOccurred())
			Expect(certPEM).To(Equal([]byte("CERT")))
			Expect(keyPEM).To(Equal([]byte("KEY")))
		})

		It("reports a Secret holding only half a pair, so the decision can replace it", func() {
			Expect(applyAs("someone-else", false,
				map[string][]byte{"tls.crt": []byte("CERT")}, nil)).To(Succeed())

			certPEM, keyPEM, err := newStore(certstore.SecretConfig{}).Load(ctx)
			Expect(err).NotTo(HaveOccurred())
			Expect(certPEM).To(Equal([]byte("CERT")))
			Expect(keyPEM).To(BeEmpty())
		})

		// A read failure is not absence. Reporting it as absence would make
		// every pass reissue for as long as the API server is unreachable,
		// each one superseding the last.
		It("fails when the Secret cannot be read at all", func() {
			client.PrependReactor("get", "secrets",
				func(ktesting.Action) (bool, runtime.Object, error) {
					return true, nil, errors.New("apiserver is having a moment")
				})

			_, _, err := newStore(certstore.SecretConfig{}).Load(ctx)
			Expect(err).To(MatchError(ContainSubstring("apiserver is having a moment")))
			Expect(err).To(MatchError(ContainSubstring(ns + "/" + name)))
		})
	})

	Describe("Save", func() {
		// Save's own existence check, which is a separate get from Load's and
		// had no failure path driven. It decides `force`, and force is what
		// separates drift from adoption -- so a Save that could not read the
		// Secret and applied anyway would be choosing between overwriting a
		// foreign object and refusing its own, on no information. It must
		// fail and write nothing.
		It("applies nothing when it cannot tell whether the Secret exists", func() {
			client.PrependReactor("get", "secrets",
				func(ktesting.Action) (bool, runtime.Object, error) {
					return true, nil, errors.New("apiserver is having a moment")
				})

			err := newStore(certstore.SecretConfig{}).Save(ctx, []byte("CERT"), []byte("KEY"))
			Expect(err).To(MatchError(ContainSubstring("apiserver is having a moment")))

			// Asserted on the actions rather than by reading the Secret back,
			// because the reactor above would fail that read too and a failed
			// read is not evidence of a missing write.
			for _, a := range client.Actions() {
				Expect(a.GetVerb()).NotTo(Equal("patch"),
					"no apply may be attempted when existence is unknown")
			}
		})

		It("writes the certificate, the key and the CA chain together, as a TLS Secret", func() {
			Expect(newStore(certstore.SecretConfig{}).Save(ctx, []byte("CERT"), []byte("KEY"))).To(Succeed())

			sec := get()
			Expect(sec.Data).To(HaveKeyWithValue("tls.crt", []byte("CERT")))
			Expect(sec.Data).To(HaveKeyWithValue("tls.key", []byte("KEY")))
			Expect(sec.Data).To(HaveKeyWithValue("ca.crt", []byte("CA-CHAIN-PEM")))
			Expect(sec.Type).To(Equal(corev1.SecretTypeTLS))
		})

		// The pin for managedCertFieldManagerName. These specs are an external
		// package, so that constant is a second spelling of production's and
		// cannot be compared with it directly -- but the name a Save actually
		// applies under can be, and this is the only spec that reads it from a
		// Secret nothing else seeded. Were the two to drift, every fixture
		// seeded under the spec constant would name a manager the store never
		// uses, and the ownership specs would go green while asserting nothing.
		It("applies under the field manager the specs seed fixtures for", func() {
			Expect(newStore(certstore.SecretConfig{}).Save(ctx, []byte("CERT"), []byte("KEY"))).To(Succeed())

			var managers []string
			for _, f := range get().ManagedFields {
				if f.Operation == metav1.ManagedFieldsOperationApply {
					managers = append(managers, f.Manager)
				}
			}
			Expect(managers).To(ConsistOf(managedCertFieldManagerName))
		})

		It("merges configured labels and annotations with the mandatory managed-by label", func() {
			Expect(newStore(certstore.SecretConfig{
				Labels:      map[string]string{"app": "puppetserver"},
				Annotations: map[string]string{"owner": "platform"},
			}).Save(ctx, []byte("CERT"), []byte("KEY"))).To(Succeed())

			sec := get()
			Expect(sec.Labels).To(HaveKeyWithValue("app", "puppetserver"))
			Expect(sec.Labels).To(HaveKeyWithValue("app.kubernetes.io/managed-by", "cadno"))
			Expect(sec.Annotations).To(HaveKeyWithValue("owner", "platform"))
		})

		It("does not let configuration mask ownership", func() {
			Expect(newStore(certstore.SecretConfig{
				Labels: map[string]string{"app.kubernetes.io/managed-by": "someone-else"},
			}).Save(ctx, []byte("CERT"), []byte("KEY"))).To(Succeed())

			Expect(get().Labels).To(HaveKeyWithValue("app.kubernetes.io/managed-by", "cadno"))
		})

		// The chain is read before anything is applied, so a chain that cannot
		// be read fails the write rather than producing a Secret whose ca.crt
		// has been removed because we stopped sending it.
		It("writes nothing when the CA chain cannot be read", func() {
			src = stubCA{err: errors.New("storage is down")}

			err := newStore(certstore.SecretConfig{}).Save(ctx, []byte("CERT"), []byte("KEY"))
			Expect(err).To(MatchError(ContainSubstring("storage is down")))

			_, getErr := client.CoreV1().Secrets(ns).Get(ctx, name, metav1.GetOptions{})
			Expect(apierrors.IsNotFound(getErr)).To(BeTrue(),
				"no Secret should have been created; got %v", getErr)
		})

		It("refuses to write an empty CA chain, and writes nothing at all", func() {
			src = stubCA{pem: nil}

			err := newStore(certstore.SecretConfig{}).Save(ctx, []byte("CERT"), []byte("KEY"))
			Expect(err).To(MatchError(ContainSubstring("empty CA certificate chain")))

			// The half this spec was missing, and the half that matters: its
			// sibling above proves the unreadable-chain arm leaves no Secret,
			// while this one asserted only the message. A refusal that had
			// already written the certificate and key would satisfy the
			// assertion above completely, and would leave a component holding
			// a pair with no trust anchor beside it -- the exact state the
			// refusal exists to avoid.
			_, getErr := client.CoreV1().Secrets(ns).Get(ctx, name, metav1.GetOptions{})
			Expect(apierrors.IsNotFound(getErr)).To(BeTrue(),
				"no Secret should have been created; got %v", getErr)
		})
	})

	Describe("adoption versus drift", func() {
		// Adoption: material the CA has never owned. Overwriting it is not the
		// CA's call, so the write fails and names both remedies.
		It("refuses a Secret the CA has never owned, and leaves it untouched", func() {
			Expect(applyAs("flux", false, map[string][]byte{
				"tls.crt": []byte("THEIRS-CERT"), "tls.key": []byte("THEIRS-KEY"),
			}, nil)).To(Succeed())

			err := newStore(certstore.SecretConfig{}).Save(ctx, []byte("OURS"), []byte("OURS-KEY"))
			Expect(err).To(HaveOccurred())
			Expect(err).To(MatchError(ContainSubstring("adopt_existing")))
			Expect(err).To(MatchError(ContainSubstring("delete the Secret")))

			Expect(get().Data).To(HaveKeyWithValue("tls.crt", []byte("THEIRS-CERT")))
		})

		// The other arm of the same branch, which nothing pinned. Only a
		// conflict means somebody else owns the material; every other apply
		// failure is reported as itself. Without this spec the IsConflict test
		// can be dropped and an RBAC refusal would reach the operator as
		// "already holds material this CA does not own", advising
		// adopt_existing -- a remedy that cannot work, because the CA is not
		// permitted to write the Secret at all.
		It("reports a refused apply as itself, not as an adoption problem", func() {
			client.PrependReactor("patch", "secrets",
				func(ktesting.Action) (bool, runtime.Object, error) {
					return true, nil, apierrors.NewForbidden(
						corev1.Resource("secrets"), name,
						errors.New(`secrets "`+name+`" is forbidden: User `+
							`"system:serviceaccount:openvox:openvox-ca" cannot patch `+
							`resource "secrets" in API group "" in the namespace "`+ns+`"`))
				})

			err := newStore(certstore.SecretConfig{}).Save(ctx, []byte("CERT"), []byte("KEY"))
			Expect(err).To(MatchError(ContainSubstring("is forbidden")))
			Expect(err).To(MatchError(ContainSubstring(ns + "/" + name)))
			Expect(err).NotTo(MatchError(ContainSubstring("adopt_existing")),
				"a permission failure must not be reported as somebody else's material")
		})

		It("takes it when adopt_existing is set", func() {
			Expect(applyAs("flux", false, map[string][]byte{
				"tls.crt": []byte("THEIRS-CERT"), "tls.key": []byte("THEIRS-KEY"),
			}, nil)).To(Succeed())

			Expect(newStore(certstore.SecretConfig{AdoptExisting: true}).
				Save(ctx, []byte("OURS"), []byte("OURS-KEY"))).To(Succeed())

			Expect(get().Data).To(HaveKeyWithValue("tls.crt", []byte("OURS")))
		})

		// Drift, and the trap the issue records: an external edit reassigns the
		// edited key to the editing manager, so the CA no longer owns tls.crt
		// even on a Secret it created. A test of "do we still own this key"
		// would read our own Secret as somebody else's and refuse for ever,
		// with adopt_existing left off as it should be. The check is whether
		// the CA has an apply entry at all, and this is the spec that separates
		// the two.
		It("reconciles its own Secret after an external edit, without adopt_existing", func() {
			s := newStore(certstore.SecretConfig{})
			Expect(s.Save(ctx, []byte("CERT"), []byte("KEY"))).To(Succeed())

			// kubectl patch, in effect: a different manager forcing our key.
			Expect(applyAs("kubectl", true,
				map[string][]byte{"tls.crt": []byte("HAND-EDITED")}, nil)).To(Succeed())
			Expect(get().Data).To(HaveKeyWithValue("tls.crt", []byte("HAND-EDITED")))

			// Proof the trap is real: an unforced apply from us now conflicts,
			// so a store that reasoned only from "did this write conflict"
			// would treat its own Secret as an adoption.
			Expect(applyAs(managedCertFieldManagerName, false,
				map[string][]byte{"tls.crt": []byte("CERT")}, nil)).To(HaveOccurred())

			Expect(s.Save(ctx, []byte("CERT-2"), []byte("KEY-2"))).To(Succeed())
			Expect(get().Data).To(HaveKeyWithValue("tls.crt", []byte("CERT-2")))
		})

		// The upgrade from v1.0.0-beta1, which applied under the field manager
		// name the project used before the rename (#738). A Secret beta1 wrote
		// carries only that entry, so without the legacy accept the store reads
		// it as foreign, applies unforced, and conflicts on every key beta1
		// owns, unless adopt_existing is set. The seeded entry is a real apply
		// under the old name, as beta1 made it, rather than a hand-built one.
		// The second half of the ownership test, which the specs above leave to
		// prose. A managedFields entry under one of our manager names but a
		// non-Apply operation is somebody running `kubectl --field-manager`,
		// not this CA writing -- so it must not count as ours. Without this the
		// Operation clause can be deleted and every other spec stays green,
		// because they discriminate on the manager name alone. Both names,
		// because the legacy one is a separate arm of the same test (#738).
		DescribeTable("does not treat a non-Apply entry under one of our manager names as ours",
			func(manager string) {
				Expect(applyAs("flux", false, map[string][]byte{
					"tls.crt": []byte("THEIRS"),
				}, nil)).To(Succeed())

				sec, err := client.CoreV1().Secrets(ns).Get(ctx, name, metav1.GetOptions{})
				Expect(err).NotTo(HaveOccurred())

				// APIVersion and FieldsType are load-bearing, not decoration:
				// the field-managed tracker refuses to decode an entry missing
				// either, and on a decode failure it discards the whole
				// incoming list and keeps the live one. An entry without them
				// evaporates silently, which is how the first version of this
				// spec passed without ever creating the state it names.
				sec.ManagedFields = append(sec.ManagedFields, metav1.ManagedFieldsEntry{
					Manager:    manager,
					Operation:  metav1.ManagedFieldsOperationUpdate,
					APIVersion: "v1",
					FieldsType: "FieldsV1",
					FieldsV1:   metav1.NewFieldsV1(`{"f:data":{"f:tls.key":{}}}`),
				})
				Expect(client.Tracker().Update(
					corev1.SchemeGroupVersion.WithResource("secrets"), sec, ns)).To(Succeed())

				// The precondition. Without it the fixture can evaporate again
				// and this spec goes back to passing for flux's sake rather
				// than ours.
				seeded, err := client.CoreV1().Secrets(ns).Get(ctx, name, metav1.GetOptions{})
				Expect(err).NotTo(HaveOccurred())
				var ours []metav1.ManagedFieldsEntry
				for _, f := range seeded.ManagedFields {
					if f.Manager == manager {
						ours = append(ours, f)
					}
				}
				Expect(ours).To(HaveLen(1), "precondition: the seeded entry must have survived")
				Expect(ours[0].Operation).To(Equal(metav1.ManagedFieldsOperationUpdate))

				err = newStore(certstore.SecretConfig{}).Save(ctx, []byte("OURS"), []byte("OURS-KEY"))
				Expect(err).To(MatchError(ContainSubstring("adopt_existing")),
					"an Update entry under our name is not this CA having written the Secret")
			},
			Entry("the current name", managedCertFieldManagerName),
			Entry("v1.0.0-beta1's name", beta1ManagedCertFieldManagerName),
		)

		It("reverts a hand-edited value rather than preserving it", func() {
			s := newStore(certstore.SecretConfig{})
			Expect(s.Save(ctx, []byte("CERT"), []byte("KEY"))).To(Succeed())
			Expect(applyAs("kubectl", true,
				map[string][]byte{"ca.crt": []byte("NOT-OUR-CHAIN")}, nil)).To(Succeed())

			Expect(s.Save(ctx, []byte("CERT"), []byte("KEY"))).To(Succeed())
			Expect(get().Data).To(HaveKeyWithValue("ca.crt", []byte("CA-CHAIN-PEM")))
		})
	})

	// v1.0.0-beta1 applied under another field manager name and label value
	// (#738). Each spec seeds exactly what beta1's Save applied -- the type,
	// the labels, the annotations and all three data keys -- because the
	// defect these guard against lives in the fields whose value does NOT
	// change at the upgrade: server-side apply shares those between the two
	// managers rather than moving them, so a seed holding only changed values
	// cannot see it.
	Describe("upgrading from v1.0.0-beta1", func() {
		beta1Labels := map[string]string{"app.kubernetes.io/managed-by": "openvox-ca", "app": "puppetserver", "tier": "control"}
		beta1Annotations := map[string]string{"team": "platform", "ticket": "OPS-1"}

		seedBeta1 := func(certPEM, keyPEM string) {
			GinkgoHelper()
			ac := accorev1.Secret(name, ns).
				WithType(corev1.SecretTypeTLS).
				WithLabels(beta1Labels).
				WithAnnotations(beta1Annotations).
				WithData(map[string][]byte{
					"tls.crt": []byte(certPEM),
					"tls.key": []byte(keyPEM),
					"ca.crt":  src.pem,
				})
			_, err := client.CoreV1().Secrets(ns).Apply(ctx, ac,
				metav1.ApplyOptions{FieldManager: beta1ManagedCertFieldManagerName})
			Expect(err).NotTo(HaveOccurred())
			Expect(applyManagers()).To(ConsistOf(beta1ManagedCertFieldManagerName),
				"precondition: only beta1's entry")
		}

		// The configuration beta1 was running with, carried over unchanged.
		beta1Config := func() certstore.SecretConfig {
			return certstore.SecretConfig{
				Labels:      map[string]string{"app": "puppetserver", "tier": "control"},
				Annotations: map[string]string{"team": "platform", "ticket": "OPS-1"},
			}
		}

		It("reconciles the Secret without adopt_existing", func() {
			seedBeta1("BETA1", "BETA1-KEY")
			Expect(newStore(beta1Config()).Save(ctx, []byte("CERT"), []byte("KEY"))).To(Succeed())
			Expect(get().Data).To(HaveKeyWithValue("tls.crt", []byte("CERT")))
			Expect(get().Labels).To(HaveKeyWithValue("app.kubernetes.io/managed-by", "cadno"))
		})

		It("releases beta1's field manager once it has written, including the fields it left unchanged", func() {
			seedBeta1("BETA1", "BETA1-KEY")
			Expect(newStore(beta1Config()).Save(ctx, []byte("CERT"), []byte("KEY"))).To(Succeed())
			Expect(applyManagers()).To(ConsistOf(managedCertFieldManagerName))
			// Released, not removed: what the current manager also sends stays.
			sec := get()
			Expect(sec.Data).To(HaveKeyWithValue("ca.crt", src.pem))
			Expect(sec.Type).To(Equal(corev1.SecretTypeTLS))
			Expect(sec.Labels).To(HaveKeyWithValue("tier", "control"))
			Expect(sec.Annotations).To(HaveKeyWithValue("ticket", "OPS-1"))
		})

		// The consequence that makes the release necessary. Without it the
		// label and annotation stay co-owned by beta1's entry, and server-side
		// apply never prunes a field another applier still owns.
		It("prunes a label and an annotation dropped from the configuration after the upgrade", func() {
			seedBeta1("BETA1", "BETA1-KEY")
			Expect(newStore(beta1Config()).Save(ctx, []byte("CERT"), []byte("KEY"))).To(Succeed())

			cfg := beta1Config()
			delete(cfg.Labels, "tier")
			delete(cfg.Annotations, "ticket")
			Expect(newStore(cfg).Save(ctx, []byte("CERT"), []byte("KEY"))).To(Succeed())

			sec := get()
			Expect(sec.Labels).NotTo(HaveKey("tier"))
			Expect(sec.Annotations).NotTo(HaveKey("ticket"))
			Expect(sec.Labels).To(HaveKeyWithValue("app", "puppetserver"))
			Expect(sec.Annotations).To(HaveKeyWithValue("team", "platform"))
		})

		// failApplyAs makes every apply under manager fail, while *on holds,
		// and lets every other call through to the tracker.
		failApplyAs := func(manager string, on *bool) {
			client.PrependReactor("patch", "secrets",
				func(a ktesting.Action) (bool, runtime.Object, error) {
					p, ok := a.(ktesting.PatchActionImpl)
					if !ok || !*on || p.GetPatchOptions().FieldManager != manager {
						return false, nil, nil
					}
					return true, nil, apierrors.NewServiceUnavailable("apply refused by the spec")
				})
		}

		// The release is safe only because the write under the current name
		// has already made every wanted field co-owned. After a failed write,
		// beta1's entry is the only owner of tls.key, and releasing it would
		// prune the one copy of the key.
		It("releases nothing when the write under the current name fails", func() {
			seedBeta1("BETA1", "BETA1-KEY")
			on := true
			failApplyAs(managedCertFieldManagerName, &on)

			Expect(newStore(beta1Config()).Save(ctx, []byte("CERT"), []byte("KEY"))).NotTo(Succeed())

			sec := get()
			Expect(sec.Data).To(HaveKeyWithValue("tls.crt", []byte("BETA1")))
			Expect(sec.Data).To(HaveKeyWithValue("tls.key", []byte("BETA1-KEY")))
			Expect(sec.Data).To(HaveKeyWithValue("ca.crt", src.pem))
			Expect(applyManagers()).To(ConsistOf(beta1ManagedCertFieldManagerName))
		})

		// A release that fails after the write is not a failed Save: the
		// reconcile revokes the serial of a certificate whose Save failed, and
		// this one is already in the store. The next pass retries the release.
		It("reports a failed release as a successful write, and retries it on the next pass", func() {
			seedBeta1("BETA1", "BETA1-KEY")
			on := true
			failApplyAs(beta1ManagedCertFieldManagerName, &on)

			s := newStore(beta1Config())
			Expect(s.Save(ctx, []byte("CERT"), []byte("KEY"))).To(Succeed())
			Expect(get().Data).To(HaveKeyWithValue("tls.crt", []byte("CERT")))
			Expect(applyManagers()).To(ContainElement(beta1ManagedCertFieldManagerName),
				"precondition: the release must actually have failed")

			on = false
			Expect(s.MigrateLegacyOwner(ctx)).To(Succeed())
			Expect(applyManagers()).To(ConsistOf(managedCertFieldManagerName))
		})

		Describe("MigrateLegacyOwner", func() {
			// The pass that issues nothing, which is most of them: a current
			// certificate is not rewritten by Save until its renew window.
			It("moves a current Secret to the current names without changing its material", func() {
				seedBeta1("BETA1", "BETA1-KEY")
				Expect(newStore(beta1Config()).MigrateLegacyOwner(ctx)).To(Succeed())

				sec := get()
				Expect(applyManagers()).To(ConsistOf(managedCertFieldManagerName))
				Expect(sec.Labels).To(HaveKeyWithValue("app.kubernetes.io/managed-by", "cadno"))
				Expect(sec.Data).To(HaveKeyWithValue("tls.crt", []byte("BETA1")))
				Expect(sec.Data).To(HaveKeyWithValue("tls.key", []byte("BETA1-KEY")))
			})

			// Counted in actions rather than read off the resourceVersion: an
			// apply that changes nothing leaves the resourceVersion alone, so
			// a needless rewrite of a current Secret would not show there.
			It("writes nothing to a Secret beta1 never wrote", func() {
				s := newStore(certstore.SecretConfig{})
				Expect(s.Save(ctx, []byte("CERT"), []byte("KEY"))).To(Succeed())
				client.ClearActions()

				Expect(s.MigrateLegacyOwner(ctx)).To(Succeed())
				Expect(writeVerbs()).To(BeEmpty())
			})

			It("creates nothing when there is no Secret", func() {
				Expect(newStore(certstore.SecretConfig{}).MigrateLegacyOwner(ctx)).To(Succeed())
				_, err := client.CoreV1().Secrets(ns).Get(ctx, name, metav1.GetOptions{})
				Expect(apierrors.IsNotFound(err)).To(BeTrue(), "got %v", err)
			})

			// Half a pair is reissued on the next pass, and Save migrates then.
			// Writing it back here would only restate material the decision is
			// about to replace.
			It("leaves a beta1 Secret holding half a pair to the reissue", func() {
				seedBeta1("BETA1", "")
				client.ClearActions()

				Expect(newStore(beta1Config()).MigrateLegacyOwner(ctx)).To(Succeed())
				Expect(writeVerbs()).To(BeEmpty())
				Expect(applyManagers()).To(ConsistOf(beta1ManagedCertFieldManagerName))
			})
		})
	})

	Describe("co-tenancy", func() {
		It("leaves another manager's labels alone", func() {
			Expect(applyAs("flux", false, nil,
				map[string]string{"kustomize.toolkit.fluxcd.io/name": "platform"})).To(Succeed())

			Expect(newStore(certstore.SecretConfig{Labels: map[string]string{"app": "puppetserver"}}).
				Save(ctx, []byte("CERT"), []byte("KEY"))).To(Succeed())

			sec := get()
			Expect(sec.Labels).To(HaveKeyWithValue("kustomize.toolkit.fluxcd.io/name", "platform"))
			Expect(sec.Labels).To(HaveKeyWithValue("app", "puppetserver"))
		})

		// Removing a label from the configuration removes it from the object,
		// and only it. One of the two quiet consequences of owning labels per
		// key; the other -- taking a label another manager owns, silently,
		// under force -- is the price of reconciling drift at all.
		It("removes only the label it stopped setting", func() {
			cfg := certstore.SecretConfig{Labels: map[string]string{
				"app": "puppetserver", "tier": "control",
			}}
			Expect(newStore(cfg).Save(ctx, []byte("CERT"), []byte("KEY"))).To(Succeed())
			Expect(get().Labels).To(HaveKeyWithValue("tier", "control"))

			cfg.Labels = map[string]string{"app": "puppetserver"}
			Expect(newStore(cfg).Save(ctx, []byte("CERT"), []byte("KEY"))).To(Succeed())

			sec := get()
			Expect(sec.Labels).NotTo(HaveKey("tier"))
			Expect(sec.Labels).To(HaveKeyWithValue("app", "puppetserver"))
			Expect(sec.Labels).To(HaveKeyWithValue("app.kubernetes.io/managed-by", "cadno"))
		})

		// The same guarantee for annotations, which had none -- and the reason
		// it needs stating rather than assuming.
		//
		// Labels and annotations are applied differently: labels always go
		// through s.labels(), which carries the mandatory managed-by entry and
		// so is never empty, while annotations are attached only when the
		// entry configures some. That asymmetry looks like it should break
		// removal, and it does not: omitting a field from an apply
		// configuration relinquishes ownership of it exactly as sending a
		// narrower map does, so both arms remove. Asserted here rather than
		// reasoned about, because the reasoning goes the other way as easily.
		It("removes only the annotation it stopped setting", func() {
			cfg := certstore.SecretConfig{Annotations: map[string]string{
				"owner": "platform", "ticket": "OPS-1",
			}}
			Expect(newStore(cfg).Save(ctx, []byte("CERT"), []byte("KEY"))).To(Succeed())
			Expect(get().Annotations).To(HaveKeyWithValue("ticket", "OPS-1"))

			cfg.Annotations = map[string]string{"owner": "platform"}
			Expect(newStore(cfg).Save(ctx, []byte("CERT"), []byte("KEY"))).To(Succeed())

			sec := get()
			Expect(sec.Annotations).NotTo(HaveKey("ticket"))
			Expect(sec.Annotations).To(HaveKeyWithValue("owner", "platform"))
		})

		// The arm the `len(...) > 0` guard makes different from the label path:
		// every annotation removed at once, so the field is not sent at all.
		// Nothing else exercises it, and it is the case where "omitted" and
		// "empty" could plausibly have parted company.
		It("removes every annotation when the entry stops configuring any", func() {
			cfg := certstore.SecretConfig{Annotations: map[string]string{"owner": "platform"}}
			Expect(newStore(cfg).Save(ctx, []byte("CERT"), []byte("KEY"))).To(Succeed())
			Expect(get().Annotations).To(HaveKeyWithValue("owner", "platform"))

			cfg.Annotations = nil
			Expect(newStore(cfg).Save(ctx, []byte("CERT"), []byte("KEY"))).To(Succeed())

			sec := get()
			Expect(sec.Annotations).To(BeEmpty())
			// The labels are untouched by an annotation change, including the
			// mandatory one -- a removal that reached across would be worse
			// than one that did not happen.
			Expect(sec.Labels).To(HaveKeyWithValue("app.kubernetes.io/managed-by", "cadno"))
		})
	})
})
