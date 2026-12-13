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
	"crypto/x509"
	"net"
	"os"
	"path/filepath"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/voxpupuli/openvox-ca/internal/ca"
	"github.com/voxpupuli/openvox-ca/internal/certstore"
	"github.com/voxpupuli/openvox-ca/internal/config"
)

// decode parses a `managed_certs:` document with the decoder the server's own
// config loader uses, config.DecodeStrict, so these specs exercise the YAML
// keys an operator writes rather than the Go fields behind them. A key that was
// renamed or mistyped fails here, as it would at startup, which a struct
// literal would not notice.
func decode(doc string) certstore.Config {
	GinkgoHelper()
	var wrapper struct {
		Certs certstore.Config `yaml:"managed_certs"`
	}
	Expect(config.DecodeStrict([]byte(doc), &wrapper, "openvox-ca")).To(Succeed())
	return wrapper.Certs
}

func decodeErr(doc string) error {
	var wrapper struct {
		Certs certstore.Config `yaml:"managed_certs"`
	}
	return config.DecodeStrict([]byte(doc), &wrapper, "openvox-ca")
}

// minimal is a small entry that validates, with an explicit renew window: a
// certname, one name, renew_before and a store. renew_before is optional
// (#733); see noWindow below for an entry without it.
const minimal = `
managed_certs:
  - certname: puppetserver.openvox.svc.cluster.local
    names: [puppetserver]
    renew_before: 720h
    store:
      secret:
        name: puppetserver-tls
        namespace: openvox
`

var _ = Describe("the managed_certs configuration", func() {
	// The specs below reach ca.CertSpec through Build, which is the only
	// consumer, so they assert what the mechanism is actually handed.
	build := func(cfg certstore.Config) []ca.ManagedCert {
		GinkgoHelper()
		Expect(cfg.Validate()).To(Succeed())
		managed, err := certstore.Build(cfg, certstore.Deps{
			CACerts: stubCA{pem: []byte("CA")},
			Client:  fake.NewClientset(),
		})
		Expect(err).NotTo(HaveOccurred())
		return managed
	}

	// The reconcile reaches a Secret store's move off v1.0.0-beta1's names
	// (#738) only through this field. A file store has nothing to move.
	It("hands a Secret store's beta1 migration to the reconcile, and none to a file store", func() {
		Expect(build(decode(minimal))[0].MigrateLegacy).NotTo(BeNil())
		Expect(build(decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    store: {files: {cert: /c.pem, key: /k.pem}}
`))[0].MigrateLegacy).To(BeNil())
	})

	Describe("durations", func() {
		It("reads Go duration syntax", func() {
			cfg := decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    ttl: 2160h
    renew_before: 720h
    store: {files: {cert: /c.pem, key: /k.pem}}
`)
			Expect(cfg[0].TTL.AsDuration()).To(Equal(2160 * time.Hour))
			Expect(cfg[0].RenewBefore.AsDuration()).To(Equal(720 * time.Hour))
		})

		// `ttl: 2160` could mean hours or seconds, and guessing either is worse
		// than refusing. time.ParseDuration names the mistake for us.
		It("refuses a bare number rather than guessing a unit", func() {
			err := decodeErr(`
managed_certs:
  - certname: a.example.com
    names: [a]
    ttl: 2160
    renew_before: 720h
    store: {files: {cert: /c.pem, key: /k.pem}}
`)
			Expect(err).To(MatchError(ContainSubstring("missing unit")))
			// The line number and the operator's own value, not the hint. The
			// format string's hint text contains "2160h", so asserting that
			// substring matched a constant: it passed whether or not the error
			// carried the offending value or the `line N:` prefix at all. Both
			// are the point of this arm -- a managed_certs block has several
			// durations in it, and nothing else in the message says which one
			// was refused. The scalar arm is pinned this way already.
			Expect(err).To(MatchError(MatchRegexp(`line \d+: "2160" is not a duration`)))
		})
	})

	// The headline requirement of this block. A CA whose default grants a
	// 24-hour overlap has to let one entry say "no overlap at all", and a key
	// that could not tell `0` from absent would lose it silently: both would
	// arrive as a zero Duration, and the mechanism reads an unset value as
	// "inherit the CA's".
	Describe("revoke_after, which distinguishes zero from unset", func() {
		It("leaves the CA's own window in force when the key is absent", func() {
			managed := build(decode(minimal))
			Expect(managed[0].Spec.SupersedeAfter).To(BeNil())
		})

		It("carries an explicit zero through as a value, not an absence", func() {
			managed := build(decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    revoke_after: 0
    store: {files: {cert: /c.pem, key: /k.pem}}
`))
			Expect(managed[0].Spec.SupersedeAfter).NotTo(BeNil())
			Expect(*managed[0].Spec.SupersedeAfter).To(BeZero())
		})

		It("carries a window through", func() {
			managed := build(decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    revoke_after: 6h
    store: {files: {cert: /c.pem, key: /k.pem}}
`))
			Expect(*managed[0].Spec.SupersedeAfter).To(Equal(6 * time.Hour))
		})

		It("refuses a negative window", func() {
			err := decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    revoke_after: -1h
    store: {files: {cert: /c.pem, key: /k.pem}}
`).Validate()
			Expect(err).To(MatchError(ContainSubstring("revoke_after")))
		})
	})

	// #733. Optional like ttl, but unlike ttl an explicit zero is refused
	// rather than read as the default, so the key has to tell the two apart
	// just as revoke_after does.
	Describe("renew_before, which distinguishes zero from unset", func() {
		noWindow := `
managed_certs:
  - certname: a.example.com
    names: [a]
    store: {files: {cert: /c.pem, key: /k.pem}}
`

		It("accepts an entry that leaves it out", func() {
			Expect(decode(noWindow).Validate()).To(Succeed())
		})

		It("hands the mechanism a zero window when it is absent, which it reads as the default", func() {
			cfg := decode(noWindow)
			Expect(cfg[0].RenewBefore).To(BeNil())
			managed := build(cfg)
			Expect(managed[0].Spec.RenewBefore).To(BeZero())
		})

		It("carries an explicit window through unchanged", func() {
			managed := build(decode(minimal))
			Expect(managed[0].Spec.RenewBefore).To(Equal(720 * time.Hour))
		})

		It("refuses an explicit zero rather than reading it as absent", func() {
			err := decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 0s
    store: {files: {cert: /c.pem, key: /k.pem}}
`).Validate()
			Expect(err).To(MatchError(ContainSubstring("renew_before must be positive")))
			Expect(err).To(MatchError(ContainSubstring("omit it for the default")))
		})
	})

	Describe("inheritance from the CA-wide settings", func() {
		// Unset means inherit, and the inheriting is the mechanism's job. This
		// package must hand it a zero value rather than a built-in, or there
		// would be two answers to what `leaf_validity_days` governs.
		It("leaves ttl and the key settings at zero when they are unset", func() {
			managed := build(decode(minimal))
			Expect(managed[0].Spec.TTL).To(BeZero())
			Expect(managed[0].Spec.KeyConfig).To(Equal(ca.KeyConfig{}))
		})

		It("carries a per-certificate key algorithm and size through", func() {
			managed := build(decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    key_algo: ecdsa
    key_size: 256
    store: {files: {cert: /c.pem, key: /k.pem}}
`))
			Expect(managed[0].Spec.KeyConfig).To(Equal(ca.KeyConfig{Algo: ca.KeyAlgoECDSA, Size: 256}))
		})

		// The normalisation on the way to ca.KeyConfig, which nothing drove.
		// ca.KeyAlgo's constants are lower-case, so a value that reached the
		// mechanism as written would not match one and the entry would be
		// refused -- an operator who capitalised the algorithm, or left a
		// trailing space from a copy-paste, getting told their key_algo is
		// invalid when the CA does accept it.
		DescribeTable("normalises key_algo before the mechanism sees it",
			func(written string) {
				managed := build(decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    key_algo: "` + written + `"
    key_size: 256
    store: {files: {cert: /c.pem, key: /k.pem}}
`))
				Expect(managed[0].Spec.KeyConfig.Algo).To(Equal(ca.KeyAlgoECDSA))
			},
			Entry("as written", "ecdsa"),
			Entry("upper case", "ECDSA"),
			Entry("mixed case", "EcDsA"),
			Entry("padded", "  ecdsa  "),
		)

		It("refuses a key configuration that could never be issued", func() {
			err := decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    key_algo: rsa
    key_size: 1024
    store: {files: {cert: /c.pem, key: /k.pem}}
`).Validate()
			Expect(err).To(MatchError(ContainSubstring("1024")))
		})
	})

	Describe("usages", func() {
		It("leaves the pair every other issuance path uses when unset", func() {
			managed := build(decode(minimal))
			Expect(managed[0].Spec.ExtKeyUsage).To(BeNil())
		})

		// The explicitly empty list, which the doc comment singles out: it means
		// the same as absent, so `usages: []` cannot ask for a certificate with
		// no extended key usage at all. That is a different object and not one
		// this block offers. Untested until now, so a change making the empty
		// list mean "no usages" -- the obvious reading, and a narrowing that
		// would silently strip clientAuth from every entry written that way --
		// would have passed.
		It("treats an explicitly empty list as inherit, not as none", func() {
			managed := build(decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    usages: []
    store: {files: {cert: /c.pem, key: /k.pem}}
`))
			Expect(managed[0].Spec.ExtKeyUsage).To(BeNil(),
				"an empty list inherits the serverAuth+clientAuth pair, as an absent "+
					"key does; a non-nil empty slice would mean no usages at all")
		})

		It("narrows to what the entry asks for", func() {
			managed := build(decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    usages: [serverAuth]
    store: {files: {cert: /c.pem, key: /k.pem}}
`))
			Expect(managed[0].Spec.ExtKeyUsage).To(Equal([]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}))
		})

		// crypto/x509 de-duplicates extended key usages neither on write nor on
		// parse, so a repeated usage would reach the certificate twice.
		It("de-duplicates a repeated usage", func() {
			managed := build(decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    usages: [clientAuth, ClientAuth]
    store: {files: {cert: /c.pem, key: /k.pem}}
`))
			Expect(managed[0].Spec.ExtKeyUsage).To(Equal([]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}))
		})

		It("refuses a usage this block does not offer", func() {
			err := decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    usages: [codeSigning]
    store: {files: {cert: /c.pem, key: /k.pem}}
`).Validate()
			Expect(err).To(MatchError(ContainSubstring("codeSigning")))
			Expect(err).To(MatchError(ContainSubstring("serverAuth")))
		})
	})

	Describe("what a spec must say", func() {
		DescribeTable("refuses an entry that could never issue",
			func(doc, wantMessage string) {
				err := decode(doc).Validate()
				Expect(err).To(MatchError(ContainSubstring(wantMessage)))
			},

			Entry("no certname", `
managed_certs:
  - names: [a]
    renew_before: 720h
    store: {files: {cert: /c.pem, key: /k.pem}}
`, "subject"),

			// With no promotion and no names the certificate would carry no
			// subjectAltName extension at all, and RFC 2818 clients ignore the
			// Common Name -- so it would be refused for every name including
			// its own, while looking perfectly well-formed.
			Entry("no names of any kind", `
managed_certs:
  - certname: a.example.com
    renew_before: 720h
    store: {files: {cert: /c.pem, key: /k.pem}}
`, "at least one subject alternative name"),

			// Zero is refused rather than read as the default an absent key
			// gets: written out, it far more likely means "do not renew
			// early", and a certificate replaced only once it has expired is
			// the outage the renewal loop exists to prevent.
			Entry("a renew window of zero", `
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 0s
    store: {files: {cert: /c.pem, key: /k.pem}}
`, "renew_before must be positive"),

			Entry("a negative renew window", `
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: -1h
    store: {files: {cert: /c.pem, key: /k.pem}}
`, "renew_before must be positive"),

			Entry("a certname the CA's grammar refuses", `
managed_certs:
  - certname: "../etc/passwd"
    names: [a]
    renew_before: 720h
    store: {files: {cert: /c.pem, key: /k.pem}}
`, "path traversal"),

			// OpenVox Server 8.19.0 and 9.3.0 will not issue for it, so neither
			// will a managed certificate: refused as configuration, at startup.
			Entry("a certname ending in '.'", `
managed_certs:
  - certname: a.example.com.
    names: [a]
    renew_before: 720h
    store: {files: {cert: /c.pem, key: /k.pem}}
`, "subject hostname format is invalid"),
		)

		It("refuses the certname \"ca\", naming the entry and the remedy", func() {
			// No key for "ca" is generated on any path, because the one
			// written to private/ would be taken for the CA's own (#495). A
			// managed certificate's key goes to its own store, but "ca" is
			// refused here too, at configuration load rather than on the
			// first pass.
			err := decode(`
managed_certs:
  - certname: ca
    names: [ca.example.com]
    renew_before: 720h
    store: {files: {cert: /c.pem, key: /k.pem}}
`).Validate()
			Expect(err).To(MatchError(ca.ErrReservedSubject))
			Expect(err).To(MatchError(HavePrefix("managed_certs[0] (ca): ")))
			Expect(err).To(MatchError(ContainSubstring("Choose another certname")))
		})

		// One inventory slot per subject: two entries for one certname
		// serialise on the same lock and each pass finds the other's
		// certificate failing its own spec, for ever.
		It("refuses two entries for one certname", func() {
			err := decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    store: {files: {cert: /c1.pem, key: /k1.pem}}
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    store: {files: {cert: /c2.pem, key: /k2.pem}}
`).Validate()
			Expect(err).To(MatchError(ContainSubstring("managed_certs[0]")))
			Expect(err).To(MatchError(ContainSubstring("inventory slot")))
		})
	})

	// A managed certificate may be named by DNS, IP, email or URI, and at least
	// one of some kind is required. A component reached at a fixed address has
	// nothing else to be named by, which is the case that makes it concrete.
	Describe("the other three kinds of name", func() {
		It("carries IP, email and URI names through alongside DNS", func() {
			managed := build(decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    ip_addresses: [10.0.0.5, "2001:db8::1"]
    email_addresses: [ca@example.com]
    uris: ["spiffe://example.com/ns/openvox/sa/a"]
    renew_before: 720h
    store: {files: {cert: /c.pem, key: /k.pem}}
`))
			spec := managed[0].Spec
			Expect(spec.DNSNames).To(Equal([]string{"a"}))
			Expect(spec.IPAddresses).To(HaveLen(2))
			// net.IP has a 4-byte and a 16-byte form for the same address and
			// x509 does not promise which it returns, so this compares by
			// value rather than bytewise.
			Expect(spec.IPAddresses[0].Equal(net.ParseIP("10.0.0.5"))).To(BeTrue())
			Expect(spec.IPAddresses[1].Equal(net.ParseIP("2001:db8::1"))).To(BeTrue())
			Expect(spec.EmailAddresses).To(Equal([]string{"ca@example.com"}))
			Expect(spec.URIs).To(HaveLen(1))
			Expect(spec.URIs[0].String()).To(Equal("spiffe://example.com/ns/openvox/sa/a"))
		})

		It("accepts an entry named only by IP address", func() {
			managed := build(decode(`
managed_certs:
  - certname: a.example.com
    ip_addresses: [10.0.0.5]
    renew_before: 720h
    store: {files: {cert: /c.pem, key: /k.pem}}
`))
			Expect(managed[0].Spec.DNSNames).To(BeEmpty())
			Expect(managed[0].Spec.IPAddresses).To(HaveLen(1))
		})

		// net.ParseIP returns nil for anything it cannot read, and a nil net.IP
		// marshals into an empty SAN entry rather than failing -- so a typo
		// would otherwise reach the certificate as a name matching nothing, on
		// a certificate that looks perfectly well-formed.
		It("refuses an address it cannot parse, naming the string", func() {
			err := decode(`
managed_certs:
  - certname: a.example.com
    ip_addresses: ["10.0.0.256"]
    renew_before: 720h
    store: {files: {cert: /c.pem, key: /k.pem}}
`).Validate()
			Expect(err).To(MatchError(ContainSubstring("10.0.0.256")))
			Expect(err).To(MatchError(ContainSubstring("not an IP address")))
		})

		// url.Parse accepts a bare word as a relative reference, and a
		// uniformResourceIdentifier SAN that is not absolute names nothing a
		// verifier can compare against.
		It("refuses a URI with no scheme, and guesses what was meant", func() {
			err := decode(`
managed_certs:
  - certname: a.example.com
    uris: [puppetserver]
    renew_before: 720h
    store: {files: {cert: /c.pem, key: /k.pem}}
`).Validate()
			Expect(err).To(MatchError(ContainSubstring("must be absolute")))
			Expect(err).To(MatchError(ContainSubstring("`names`")))
		})

		// The other arm of the same function: a value url.Parse rejects
		// outright, rather than one it accepts as a relative reference. An
		// unclosed IPv6 literal is how it happens in practice, since a SPIFFE
		// ID is the usual reason to set `uris` at all. Measured rather than
		// guessed: url.Parse("spiffe://[::1") returns "missing ']' in host".
		It("refuses a URI that cannot be parsed at all", func() {
			err := decode(`
managed_certs:
  - certname: a.example.com
    uris: ["spiffe://[::1"]
    renew_before: 720h
    store: {files: {cert: /c.pem, key: /k.pem}}
`).Validate()
			Expect(err).To(MatchError(ContainSubstring("is not a URI")))
			Expect(err).To(MatchError(ContainSubstring(`"spiffe://[::1"`)),
				"the refusal has to quote the value as written, since `uris` is a "+
					"list and nothing else identifies which element was refused")
		})

		// The arm of Duration.UnmarshalYAML that a malformed duration does not
		// reach: a node that is not a scalar at all. `renew_before: [720h]` is
		// what an operator writes by pasting a list where a value goes, and it
		// takes the Decode branch rather than the ParseDuration one -- which is
		// also the branch carrying the line number, since yaml.v3 does not
		// decorate an error returned from a custom unmarshaller.
		It("refuses a duration that is not a scalar, and says where", func() {
			err := decodeErr(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: [720h]
    store: {files: {cert: /c.pem, key: /k.pem}}
`)
			Expect(err).To(MatchError(ContainSubstring("must be a scalar")))
			Expect(err).To(MatchError(ContainSubstring("720h")))
			// The line of the offending node, which is the whole reason this
			// arm formats one: without it the operator is told a duration is
			// wrong somewhere in a list of entries.
			//
			// Anchored to the line number IMMEDIATELY BEFORE this arm's own
			// words. A bare `line \d+` passes without the formatting at all,
			// because the wrapped yaml.v3 error carries its own line -- proved
			// by mutation: dropping "line %d:" from the arm left that
			// assertion green.
			Expect(err).To(MatchError(MatchRegexp(`line \d+: a duration must be a scalar`)))
		})

		// The fourth name type, which was the only one passed through
		// verbatim: a stray space or a bare word reached the certificate and
		// the operator found out from whatever failed to verify it.
		//
		// An Entry each rather than a loop inside one It, per AGENTS.md: a loop
		// stops at the first failure and reports it under a spec name covering
		// all four, so three of these could regress while the output named one.
		DescribeTable("refuses an email address that is not one",
			func(bad string) {
				err := decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    email_addresses: ["` + bad + `"]
    renew_before: 720h
    store: {files: {cert: /c.pem, key: /k.pem}}
`).Validate()
				Expect(err).To(MatchError(ContainSubstring("not an email address")))
				Expect(err).To(MatchError(ContainSubstring(bad)),
					"the refusal names the value that was wrong")
			},
			Entry("no domain at all", "puppetserver"),
			Entry("no local part", "@example.com"),
			Entry("no domain after the @", "ca@"),
			Entry("a space inside", "ca@ example.com"),
		)

		It("trims an email address, as it does every other name type", func() {
			managed := build(decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    email_addresses: ["  ca@example.com  "]
    renew_before: 720h
    store: {files: {cert: /c.pem, key: /k.pem}}
`))
			Expect(managed[0].Spec.EmailAddresses).To(Equal([]string{"ca@example.com"}))
		})

		// A plus-addressed and a subdomained address, which the shallow check
		// must not refuse: the useful property is that an address was written,
		// not that a parser approves of its shape.
		It("accepts the addresses an operator actually writes", func() {
			managed := build(decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    email_addresses: [ca+openvox@sub.example.co.uk, "ops@example.com"]
    renew_before: 720h
    store: {files: {cert: /c.pem, key: /k.pem}}
`))
			Expect(managed[0].Spec.EmailAddresses).To(Equal(
				[]string{"ca+openvox@sub.example.co.uk", "ops@example.com"}))
		})
	})

	Describe("reuse_key", func() {
		It("generates a fresh key on every renewal by default", func() {
			Expect(build(decode(minimal))[0].Spec.ReuseKey).To(BeFalse())
		})

		It("pins the stored key when the entry asks for it", func() {
			managed := build(decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    reuse_key: true
    store: {files: {cert: /c.pem, key: /k.pem}}
`))
			Expect(managed[0].Spec.ReuseKey).To(BeTrue())
		})
	})

	Describe("the store, which is configuration and never inference", func() {
		It("refuses an entry that names no store", func() {
			err := decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
`).Validate()
			Expect(err).To(MatchError(ContainSubstring("store must name where the certificate lives")))
			Expect(err).To(MatchError(ContainSubstring("never inferred")))
		})

		It("refuses an entry that names both", func() {
			err := decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    store:
      secret: {name: s}
      files: {cert: /c.pem, key: /k.pem}
`).Validate()
			Expect(err).To(MatchError(ContainSubstring("exactly one place")))
		})

		It("refuses a Secret store with no name", func() {
			err := decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    store: {secret: {namespace: openvox}}
`).Validate()
			Expect(err).To(MatchError(ContainSubstring("store.secret.name is required")))
		})

		// Two certificates in one Secret would each remove the other's keys,
		// because a manager that stops sending a key it owns deletes it.
		It("refuses two entries storing into one Secret", func() {
			err := decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    store: {secret: {name: shared, namespace: openvox}}
  - certname: b.example.com
    names: [b]
    renew_before: 720h
    store: {secret: {name: shared, namespace: openvox}}
`).Validate()
			Expect(err).To(MatchError(ContainSubstring("openvox/shared")))
			Expect(err).To(MatchError(ContainSubstring("remove the other's keys")))
		})

		// The sibling of the export-overlap case, and the same class: an entry
		// omitting its namespace and one spelling out the pod's own are the
		// same Secret. There is no weaker fallback here -- both entries apply
		// under one shared field manager, so each reads the other's apply entry
		// as its own and no conflict is ever raised.
		It("refuses two entries in one Secret when only one names the namespace", func() {
			err := decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    store: {secret: {name: shared-tls, namespace: openvox}}
  - certname: b.example.com
    names: [b]
    renew_before: 720h
    store: {secret: {name: shared-tls}}
`).Validate()
			Expect(err).To(MatchError(ContainSubstring("shared-tls")))
			Expect(err).To(MatchError(ContainSubstring("resolves to")))
		})

		It("still allows the same Secret name in two namespaces both spelled out", func() {
			Expect(decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    store: {secret: {name: shared-tls, namespace: openvox}}
  - certname: b.example.com
    names: [b]
    renew_before: 720h
    store: {secret: {name: shared-tls, namespace: puppet}}
`).Validate()).To(Succeed())
		})

		// The within-entry message, which was unreachable until the check was
		// moved ahead of the shared-path map. Registered first, `cert` matched
		// `key` in that map and the refusal told an operator their entry
		// collided with itself, naming its own index.
		It("says the paths must differ when one entry points cert and key at one file", func() {
			err := decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    store: {files: {cert: /etc/a.pem, key: /etc/a.pem}}
`).Validate()
			Expect(err).To(MatchError(ContainSubstring("must differ from one another")))
			Expect(err).NotTo(MatchError(ContainSubstring("already used by managed_certs[0]")),
				"an entry must never be reported as colliding with itself")
		})

		It("says the same when the chain file is also the certificate", func() {
			Expect(decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    store: {files: {cert: /etc/a.pem, key: /etc/a-key.pem, ca: /etc/a.pem}}
`).Validate()).To(MatchError(ContainSubstring("must differ from one another")))
		})

		// The third arm of the same condition, and the one that costs most if
		// it is ever dropped: the chain is written over the PRIVATE KEY. Every
		// pass would destroy the key the component needs, and because a chain
		// is public material the file left behind looks like a perfectly
		// ordinary one. The other two arms are a certificate over a key and a
		// chain over a certificate; this is the only arm where the material
		// lost is the material that cannot be re-fetched from anywhere.
		It("says the same when the chain file is also the key", func() {
			Expect(decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    store: {files: {cert: /etc/a.pem, key: /etc/a-key.pem, ca: /etc/a-key.pem}}
`).Validate()).To(MatchError(ContainSubstring("must differ from one another")))
		})

		// `ca` through the absolute-path loop as well. The loop covers cert,
		// key and ca, but only `cert` was ever given a relative value, so the
		// ca arm of it was asserted by inspection rather than by running.
		It("refuses a relative chain path, as it does a relative certificate", func() {
			err := decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    store: {files: {cert: /etc/a.pem, key: /etc/a-key.pem, ca: ssl/ca.pem}}
`).Validate()
			Expect(err).To(MatchError(ContainSubstring("store.files.ca must be an absolute path")))
			Expect(err).To(MatchError(ContainSubstring(`"ssl/ca.pem"`)),
				"the refusal has to quote the offending value, or an operator "+
					"with three paths does not know which one it means")
		})

		// The ordinary way to lay several components out on one host. Every
		// entry writes the same CA chain from the same source, and no entry
		// reads it back to decide whether to reissue, so there is no loop to
		// prevent -- refusing this bought nothing and made the common case
		// awkward.
		It("allows two entries to share one CA chain file", func() {
			Expect(decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    store: {files: {cert: /etc/a.pem, key: /etc/a-key.pem, ca: /etc/openvox/ca.pem}}
  - certname: b.example.com
    names: [b]
    renew_before: 720h
    store: {files: {cert: /etc/b.pem, key: /etc/b-key.pem, ca: /etc/openvox/ca.pem}}
`).Validate()).To(Succeed())
		})

		// The collision that survives, in both directions: a chain written over
		// another entry's material is the loop the map exists for.
		It("refuses a chain file that is another entry's certificate", func() {
			Expect(decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    store: {files: {cert: /etc/a.pem, key: /etc/a-key.pem}}
  - certname: b.example.com
    names: [b]
    renew_before: 720h
    store: {files: {cert: /etc/b.pem, key: /etc/b-key.pem, ca: /etc/a.pem}}
`).Validate()).To(MatchError(ContainSubstring("is the certificate or key of managed_certs[0]")))
		})

		It("refuses a certificate that is an earlier entry's chain file", func() {
			Expect(decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    store: {files: {cert: /etc/a.pem, key: /etc/a-key.pem, ca: /etc/shared-ca.pem}}
  - certname: b.example.com
    names: [b]
    renew_before: 720h
    store: {files: {cert: /etc/shared-ca.pem, key: /etc/b-key.pem}}
`).Validate()).To(MatchError(ContainSubstring("is the CA chain file of managed_certs[0]")))
		})

		It("refuses a relative path, which resolves differently in each way of running the CA", func() {
			err := decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    store: {files: {cert: ssl/cert.pem, key: /k.pem}}
`).Validate()
			Expect(err).To(MatchError(ContainSubstring("absolute path")))
		})

		// Cleaned before comparison, so a second spelling of the same path is
		// the same path. Without that both entries validate and then replace
		// each other's certificate on every pass, for ever.
		It("refuses two entries writing one file under different spellings", func() {
			err := decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    store: {files: {cert: /etc/ssl/cert.pem, key: /k1.pem}}
  - certname: b.example.com
    names: [b]
    renew_before: 720h
    store: {files: {cert: /etc/ssl/../ssl//cert.pem, key: /k2.pem}}
`).Validate()
			Expect(err).To(MatchError(ContainSubstring("/etc/ssl/cert.pem")))
		})

		It("refuses two entries writing one file", func() {
			err := decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    store: {files: {cert: /shared.pem, key: /k1.pem}}
  - certname: b.example.com
    names: [b]
    renew_before: 720h
    store: {files: {cert: /shared.pem, key: /k2.pem}}
`).Validate()
			Expect(err).To(MatchError(ContainSubstring("/shared.pem")))
		})
	})

	Describe("what a caller has to provide", func() {
		It("needs no Kubernetes client for a file-only configuration", func() {
			cfg := decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    store: {files: {cert: /c.pem, key: /k.pem}}
`)
			Expect(cfg.NeedsKubernetes()).To(BeFalse())
			_, err := certstore.Build(cfg, certstore.Deps{CACerts: stubCA{pem: []byte("CA")}})
			Expect(err).NotTo(HaveOccurred())
		})

		It("says so when a Secret store has no client", func() {
			cfg := decode(minimal)
			Expect(cfg.NeedsKubernetes()).To(BeTrue())
			_, err := certstore.Build(cfg, certstore.Deps{CACerts: stubCA{pem: []byte("CA")}})
			Expect(err).To(MatchError(ContainSubstring("inside a pod")))
		})

		It("falls back to the CA pod's namespace only where an entry omits one", func() {
			cfg := decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    store: {secret: {name: a-tls}}
`)
			Expect(cfg.NeedsDefaultNamespace()).To(BeTrue())
			Expect(decode(minimal).NeedsDefaultNamespace()).To(BeFalse())

			_, err := certstore.Build(cfg, certstore.Deps{
				CACerts: stubCA{pem: []byte("CA")}, Client: fake.NewClientset(),
			})
			Expect(err).To(MatchError(ContainSubstring("could not be resolved")))
		})

		// The other half of that branch. The spec above pins the failure to
		// resolve a namespace; this pins the resolution itself, which decides
		// whose namespace a component's private key is written into. Asserted
		// by writing through the built store rather than by reading the config
		// back, so the namespace has to survive all the way to the apply.
		It("writes into the CA pod's namespace when an entry omits one", func() {
			cfg := decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    store: {secret: {name: a-tls}}
`)
			Expect(cfg.Validate()).To(Succeed())
			client := fake.NewClientset()
			managed, err := certstore.Build(cfg, certstore.Deps{
				CACerts:          stubCA{pem: []byte("CA")},
				Client:           client,
				DefaultNamespace: "ca-system",
			})
			Expect(err).NotTo(HaveOccurred())
			Expect(managed[0].Save(context.Background(), []byte("CERT"), []byte("KEY"))).To(Succeed())

			sec, err := client.CoreV1().Secrets("ca-system").
				Get(context.Background(), "a-tls", metav1.GetOptions{})
			Expect(err).NotTo(HaveOccurred())
			// Both halves of what Save wrote, not just the certificate. The
			// key is the material this whole mechanism exists to place, and a
			// build that wired the certificate to the right Secret and the key
			// to the wrong one -- or dropped it -- satisfies a tls.crt-only
			// assertion completely.
			Expect(sec.Data).To(HaveKeyWithValue("tls.crt", []byte("CERT")))
			Expect(sec.Data).To(HaveKeyWithValue("tls.key", []byte("KEY")))
		})

		// The two sources in competition, which neither spec above reaches:
		// one sets DefaultNamespace for an entry that omits a namespace, the
		// other sets no default at all. Build picks the entry's namespace when
		// it has one and the default otherwise, and a mutation that inverted
		// that precedence -- `if deps.DefaultNamespace != "" { ns = ... }` --
		// passes both of them, because in each the two sources agree.
		//
		// What it would cost is a component's private key written into the CA
		// pod's namespace instead of the component's own. The NotFound half is
		// as much of the assertion as the Get: a build that wrote the Secret
		// into BOTH namespaces satisfies the Get alone.
		// The trim, which is in place: SecretConfig.validate rewrites Name and
		// Namespace, and both the duplicate check and Build read the result.
		// Every other trim in this package has a spec driving it; this one had
		// none, so dropping it left a padded name free to slip past the
		// collision check and be sent to the API server verbatim.
		//
		// Two specs, for its two consumers. Validate is exercised by a pair
		// that collides only once trimmed; Build by a padded entry that has to
		// land at the trimmed name, which needs Validate first -- the order the
		// server itself uses.
		It("refuses a padded Secret that is the same one once trimmed", func() {
			err := decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    store: {secret: {name: a-tls, namespace: openvox}}
  - certname: b.example.com
    names: [b]
    renew_before: 720h
    store: {secret: {name: "  a-tls  ", namespace: " openvox "}}
`).Validate()
			// The refusal names the trimmed spelling, which shows it is the
			// spelling that was compared and not merely the one reported.
			Expect(err).To(MatchError(ContainSubstring("Secret openvox/a-tls is already the store for managed_certs[0]")))
		})

		It("writes a padded Secret at its trimmed name and namespace", func() {
			cfg := decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    store: {secret: {name: "  a-tls  ", namespace: " openvox "}}
`)
			Expect(cfg.Validate()).To(Succeed())
			client := fake.NewClientset()
			managed, err := certstore.Build(cfg, certstore.Deps{
				CACerts: stubCA{pem: []byte("CA")},
				Client:  client,
			})
			Expect(err).NotTo(HaveOccurred())
			Expect(managed[0].Save(context.Background(), []byte("CERT"), []byte("KEY"))).To(Succeed())

			sec, err := client.CoreV1().Secrets("openvox").
				Get(context.Background(), "a-tls", metav1.GetOptions{})
			Expect(err).NotTo(HaveOccurred(), "the key belongs at the trimmed name")
			Expect(sec.Data).To(HaveKeyWithValue("tls.key", []byte("KEY")))
		})

		It("prefers the namespace an entry names over the CA pod's", func() {
			cfg := decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    store: {secret: {name: a-tls, namespace: openvox}}
  - certname: b.example.com
    names: [b]
    renew_before: 720h
    store: {secret: {name: b-tls}}
`)
			Expect(cfg.Validate()).To(Succeed())
			client := fake.NewClientset()
			managed, err := certstore.Build(cfg, certstore.Deps{
				CACerts:          stubCA{pem: []byte("CA")},
				Client:           client,
				DefaultNamespace: "ca-system",
			})
			Expect(err).NotTo(HaveOccurred())
			Expect(managed).To(HaveLen(2))
			for _, m := range managed {
				Expect(m.Save(context.Background(), []byte("CERT"), []byte("KEY"))).To(Succeed())
			}

			secrets := client.CoreV1()
			byEntry, err := secrets.Secrets("openvox").
				Get(context.Background(), "a-tls", metav1.GetOptions{})
			Expect(err).NotTo(HaveOccurred(),
				"the entry names namespace openvox, so its key belongs there and "+
					"not in the CA's own namespace")
			Expect(byEntry.Data).To(HaveKeyWithValue("tls.key", []byte("KEY")))

			_, err = secrets.Secrets("ca-system").
				Get(context.Background(), "a-tls", metav1.GetOptions{})
			Expect(apierrors.IsNotFound(err)).To(BeTrue(),
				"DefaultNamespace must not reach an entry that names its own; got %v", err)

			byDefault, err := secrets.Secrets("ca-system").
				Get(context.Background(), "b-tls", metav1.GetOptions{})
			Expect(err).NotTo(HaveOccurred(),
				"the second entry omits a namespace, so the default still applies "+
					"to it -- the precedence is per entry, not per configuration")
			Expect(byDefault.Data).To(HaveKeyWithValue("tls.key", []byte("KEY")))
		})

		// The file store's half of the same wiring, at the same depth. The
		// Secret spec above builds, saves through the returned closure and
		// reads the object back; the file side was asserted only as "Load and
		// Save are not nil", which a closure over the wrong FilesConfig
		// satisfies just as well. Both stores are reached through one switch in
		// BuildIn, so an arm that built the right kind of store around the
		// wrong configuration would show up here and nowhere else.
		//
		// The key's mode is part of it: this store is the only copy of a
		// private key, and a build that wired the paths correctly but lost the
		// store's mode handling would pass every content assertion.
		It("writes through the file store the entry names", func() {
			dir := GinkgoT().TempDir()
			certPath := filepath.Join(dir, "a.pem")
			keyPath := filepath.Join(dir, "a-key.pem")
			cfg := decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    store: {files: {cert: ` + certPath + `, key: ` + keyPath + `}}
`)
			Expect(cfg.Validate()).To(Succeed())

			managed, err := certstore.Build(cfg, certstore.Deps{CACerts: stubCA{pem: []byte("CA")}})
			Expect(err).NotTo(HaveOccurred())
			Expect(managed[0].Save(context.Background(), []byte("CERT"), []byte("KEY"))).To(Succeed())

			Expect(os.ReadFile(certPath)).To(Equal([]byte("CERT")))
			Expect(os.ReadFile(keyPath)).To(Equal([]byte("KEY")))

			info, err := os.Stat(keyPath)
			Expect(err).NotTo(HaveOccurred())
			Expect(info.Mode().Perm()).To(Equal(os.FileMode(0o600)),
				"the private key must not be readable beyond its owner")
		})

		// The third of Build's entry guards. Its two siblings are covered
		// above; without this one the assertion depth across them is uneven,
		// and a file-only deployment is the case a caller is likeliest to
		// build a nil CACerts for.
		It("says so when no CA certificate source is supplied", func() {
			_, err := certstore.Build(decode(minimal), certstore.Deps{Client: fake.NewClientset()})
			Expect(err).To(MatchError(ContainSubstring("CA certificate chain")))
		})
	})

	// The second consumer's half of the seam. Every refusal this package makes
	// names the block the entry came from, and until openvox-ca#326 there was
	// only one block, so the name was written into eleven messages. A serving
	// certificate validated through the same grammar was therefore reported
	// under `managed_certs[0]` -- a block its configuration need not contain --
	// and a collision between the two blocks rendered both sides identically,
	// so the message could not say which of them to change.
	Describe("entries that came from another configuration block", func() {
		servingCert := certstore.Block{Name: "serving_cert", Single: true}

		single := func(body string) certstore.Config {
			return decode(`
managed_certs:
  - certname: ca.example.com
` + body)
		}

		It("names that block, with no index, in an entry's own refusal", func() {
			// Negative, so the refusal comes from the mechanism's Validate
			// rather than from Spec: the zero case below reaches the other wrap.
			err := single(`    names: [ca]
    renew_before: -1h
    store: {files: {cert: /c.pem, key: /k.pem}}
`).ValidateIn(servingCert)

			Expect(err).To(MatchError(ContainSubstring("serving_cert (ca.example.com)")))
			Expect(err).To(MatchError(ContainSubstring("renew_before must be positive")))
			// The whole point: an operator with no managed_certs block at all
			// must not be sent to look for one.
			Expect(err).NotTo(MatchError(ContainSubstring("managed_certs")))
		})

		It("names it in a store refusal too, which is a different message path", func() {
			err := single(`    names: [ca]
    renew_before: 720h
`).ValidateIn(servingCert)

			Expect(err).To(MatchError(ContainSubstring("serving_cert (ca.example.com)")))
			Expect(err).To(MatchError(ContainSubstring("store must name where")))
			Expect(err).NotTo(MatchError(ContainSubstring("managed_certs")))
		})

		It("names it in a reserved-path collision, on the side it owns", func() {
			err := single(`    names: [ca]
    renew_before: 720h
    store: {files: {cert: /var/lib/openvox-ca/ca.pem, key: /k.pem}}
`).CheckReservedPathsIn(servingCert, []certstore.ReservedPath{
				{Setting: "cadir", Path: "/var/lib/openvox-ca", Tree: true},
			})

			// Both sides are now distinguishable: the entry is the serving
			// certificate, the thing it collides with is cadir.
			Expect(err).To(MatchError(ContainSubstring("serving_cert (ca.example.com) stores its cert")))
			Expect(err).To(MatchError(ContainSubstring("is inside cadir")))
			Expect(err).NotTo(MatchError(ContainSubstring("managed_certs")))
			// The prose as well as the key. This assertion used to check only
			// the underscored block name, and the body of the same message said
			// "a managed certificate's file store is overwritten on every
			// issuance" -- the identical defect in a spelling the matcher could
			// not see. A second consumer was told its serving certificate was a
			// managed certificate, and the guard against exactly that passed.
			Expect(err).NotTo(MatchError(ContainSubstring("managed certificate")),
				"the message must not call a serving certificate a managed one")
		})

		// The other arm of the same function, which nothing drove: a reserved
		// path that is not absolute is refused rather than skipped, because a
		// relative one can never equal an absolute store path and skipping it
		// would leave a gap that looks like a passing check. Its message named
		// `managed_certs` outright.
		It("names the block when a reserved path cannot be compared", func() {
			err := single(`    names: [ca]
    renew_before: 720h
    store: {files: {cert: /var/lib/openvox-ca/ca.pem, key: /k.pem}}
`).CheckReservedPathsIn(servingCert, []certstore.ReservedPath{
				{Setting: "cadir", Path: "relative/cadir", Tree: true},
			})

			Expect(err).To(MatchError(ContainSubstring("not an absolute path")))
			Expect(err).To(MatchError(ContainSubstring("serving_cert file stores")))
			Expect(err).NotTo(MatchError(ContainSubstring("managed_certs")))
		})

		It("names it in an export overlap", func() {
			err := single(`    names: [ca]
    renew_before: 720h
    store: {secret: {name: ca-tls, namespace: openvox}}
`).CheckExportOverlapIn(servingCert, [][2]string{{"openvox", "ca-tls"}})

			Expect(err).To(MatchError(ContainSubstring("serving_cert (ca.example.com)")))
			Expect(err).NotTo(MatchError(ContainSubstring("managed_certs")))
		})

		It("names it in a build failure", func() {
			cfg := single(`    names: [ca]
    renew_before: 720h
    store: {secret: {name: ca-tls}}
`)
			_, err := certstore.BuildIn(cfg, servingCert, certstore.Deps{
				CACerts: stubCA{pem: []byte("CA")}, Client: fake.NewClientset(),
			})
			Expect(err).To(MatchError(ContainSubstring("serving_cert (ca.example.com)")))
			Expect(err).To(MatchError(ContainSubstring("no namespace for Secret")))
			Expect(err).NotTo(MatchError(ContainSubstring("managed_certs")))
		})

		// A multi-entry block keeps its index, and the cross-reference between
		// two entries is labelled too -- that one used to be a bare
		// `managed_certs[0]` inside a message whose subject was another block.
		It("keeps the index for a block that is a list, on both sides", func() {
			err := decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    store: {files: {cert: /shared.pem, key: /a-key.pem}}
  - certname: b.example.com
    names: [b]
    renew_before: 720h
    store: {files: {cert: /shared.pem, key: /b-key.pem}}
`).ValidateIn(certstore.Block{Name: "component_certs"})

			Expect(err).To(MatchError(ContainSubstring("component_certs[1] (b.example.com)")))
			Expect(err).To(MatchError(ContainSubstring("already used by component_certs[0]")))
			Expect(err).NotTo(MatchError(ContainSubstring("managed_certs")))
		})

		// The certname cross-reference, which is a different message from the
		// path one above and was the site a mutation found unpinned: two
		// entries sharing a certname, where the refusal has to name the other
		// entry as well as this one.
		It("names the block on both sides of a duplicate certname", func() {
			err := decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    store: {files: {cert: /a.pem, key: /a-key.pem}}
  - certname: a.example.com
    names: [a2]
    renew_before: 720h
    store: {files: {cert: /b.pem, key: /b-key.pem}}
`).ValidateIn(certstore.Block{Name: "component_certs"})

			Expect(err).To(MatchError(ContainSubstring("component_certs[1] (a.example.com)")))
			Expect(err).To(MatchError(ContainSubstring("already used by component_certs[0]")))
			Expect(err).NotTo(MatchError(ContainSubstring("managed_certs")))
		})

		// The two remaining cross-reference messages. The pair above cover the
		// "already used by" form; these are separate sentences in separate
		// branches, and both named the other entry with a bare index inside a
		// message whose subject was a different block.
		It("names the block when a chain file is another entry's material", func() {
			err := decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    store: {files: {cert: /a.pem, key: /a-key.pem}}
  - certname: b.example.com
    names: [b]
    renew_before: 720h
    store: {files: {cert: /b.pem, key: /b-key.pem, ca: /a.pem}}
`).ValidateIn(certstore.Block{Name: "component_certs"})

			Expect(err).To(MatchError(ContainSubstring("is the certificate or key of component_certs[0]")))
			Expect(err).NotTo(MatchError(ContainSubstring("managed_certs")),
				"the refusal names managed_certs for a block that is not managed_certs, "+
					"so an operator is sent to a configuration section they do not have")
		})

		It("names the block when two entries share a chain file", func() {
			// The mirror branch: this entry's cert or key landing on another
			// entry's CHAIN file, rather than the other way round. Separate
			// message, separate label.
			err := decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    store: {files: {cert: /a.pem, key: /a-key.pem, ca: /chain.pem}}
  - certname: b.example.com
    names: [b]
    renew_before: 720h
    store: {files: {cert: /chain.pem, key: /b-key.pem}}
`).ValidateIn(certstore.Block{Name: "component_certs"})

			Expect(err).To(MatchError(ContainSubstring("is the CA chain file of component_certs[0]")))
			Expect(err).NotTo(MatchError(ContainSubstring("managed_certs")))
		})

		// The Secret collision, the one cross-reference message that names the
		// other entry and had no spec under a non-default block at all. Two
		// branches: the omitted-namespace sentence is appended only when a
		// namespace really was omitted, so each case asserts it the other way.
		It("names the block when two entries share a Secret", func() {
			err := decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    store: {secret: {name: shared, namespace: openvox}}
  - certname: b.example.com
    names: [b]
    renew_before: 720h
    store: {secret: {name: shared, namespace: openvox}}
`).ValidateIn(certstore.Block{Name: "component_certs"})

			Expect(err).To(MatchError(ContainSubstring("component_certs[1] (b.example.com)")))
			Expect(err).To(MatchError(ContainSubstring("is already the store for component_certs[0]")))
			Expect(err).NotTo(MatchError(ContainSubstring("managed_certs")))
			Expect(err).NotTo(MatchError(ContainSubstring("An omitted namespace")),
				"both namespaces are spelled out, so the omitted-namespace remedy describes "+
					"a mistake this operator did not make")
		})

		It("names the block when one entry's Secret omits its namespace", func() {
			err := decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    store: {secret: {name: shared, namespace: openvox}}
  - certname: b.example.com
    names: [b]
    renew_before: 720h
    store: {secret: {name: shared}}
`).ValidateIn(certstore.Block{Name: "component_certs"})

			Expect(err).To(MatchError(ContainSubstring("is already the store for component_certs[0]")))
			Expect(err).To(MatchError(ContainSubstring("<the openvox-ca pod's namespace>/shared")))
			Expect(err).To(MatchError(ContainSubstring("An omitted namespace resolves to the openvox-ca pod's own")))
			Expect(err).NotTo(MatchError(ContainSubstring("managed_certs")))
		})

		// The zero Block is managed_certs, so a caller that passes nothing gets
		// exactly what Validate has always produced. Without this, the default
		// could drift to an empty prefix and every existing message would lose
		// its block name with nothing to say so.
		It("defaults to managed_certs, which is what Validate does", func() {
			body := `    names: [a]
    renew_before: 0s
    store: {files: {cert: /c.pem, key: /k.pem}}
`
			direct := single(body).Validate()
			viaZero := single(body).ValidateIn(certstore.Block{})

			Expect(direct).To(HaveOccurred())
			Expect(viaZero).To(HaveOccurred())
			Expect(viaZero.Error()).To(Equal(direct.Error()))
			Expect(direct.Error()).To(ContainSubstring("managed_certs[0] (ca.example.com)"))
		})
	})

	// Build re-derives each entry's spec and has its own refusal for a bad one.
	// Every existing spec reaches that code through Validate, which refuses
	// first -- so Build's branch is only ever exercised on entries Validate has
	// already approved, and the message it formats is unasserted. A caller that
	// skipped Validate (the two are independent exported calls) would get it.
	Describe("Build's own refusal, reached without Validate", func() {
		It("names the entry when a spec cannot be built", func() {
			// A usage Validate would have refused, handed straight to Build.
			cfg := decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    usages: [codeSigning]
    store: {files: {cert: /c.pem, key: /k.pem}}
`)
			_, err := certstore.Build(cfg, certstore.Deps{CACerts: stubCA{pem: []byte("CA")}})

			Expect(err).To(MatchError(ContainSubstring("managed_certs[0] (a.example.com)")))
			Expect(err).To(MatchError(ContainSubstring("codeSigning")))
		})

		// The store-less entry, which used to be a nil dereference rather than
		// a refusal: `files` was the switch's default, so an entry naming
		// neither flavour reached NewFileStore(*e.Store.Files, ...) and
		// panicked. Validate refuses that entry, and Build's doc comment says
		// to call Validate first -- but the failure mode for skipping it
		// should name the entry, not produce a stack inside this package. A
		// second consumer calling BuildIn is how such a precondition gets
		// missed in the first place.
		It("names the entry when the store names neither flavour", func() {
			cfg := decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    store: {}
`)

			var managed []ca.ManagedCert
			var err error
			Expect(func() {
				managed, err = certstore.Build(cfg, certstore.Deps{CACerts: stubCA{pem: []byte("CA")}})
			}).NotTo(Panic(), "a caller that skipped Validate gets an error, not a panic")

			Expect(err).To(MatchError(ContainSubstring("managed_certs[0] (a.example.com)")))
			Expect(err).To(MatchError(ContainSubstring("neither `secret` nor `files`")))
			Expect(managed).To(BeEmpty(), "a refused entry must not reach the reconcile loop")
		})
	})

	// The configuration almost every deployment has. The package doc promises
	// the feature is "entirely dormant when the list is empty -- no goroutine,
	// no storage key, no Kubernetes client", and all three entry points guard
	// on Enabled() before touching anything. Nothing drove those guards, so
	// each could have been deleted and only a deployment that configures no
	// managed certificates would have noticed -- which is to say, almost all of
	// them, and not in CI.
	Describe("when no managed certificate is configured", func() {
		var empty certstore.Config

		It("builds nothing, and needs nothing to do it", func() {
			// Deps deliberately zero: no CACerts, no Client. Build refuses a
			// nil CACerts for any real entry, so this also pins the ORDER of
			// the two guards -- dormancy is decided before the dependency
			// check, which is what lets a file-only or Kubernetes-free
			// deployment start without supplying either.
			managed, err := certstore.Build(empty, certstore.Deps{})

			Expect(err).NotTo(HaveOccurred())
			Expect(managed).To(BeEmpty())
		})

		It("claims no Secret and needs no namespace", func() {
			Expect(empty.Enabled()).To(BeFalse())
			Expect(empty.NeedsKubernetes()).To(BeFalse())
			Expect(empty.NeedsDefaultNamespace()).To(BeFalse())
		})

		It("collides with nothing", func() {
			Expect(empty.CheckExportOverlap([][2]string{{"openvox", "puppetserver-tls"}})).
				To(Succeed())
			Expect(empty.CheckReservedPaths([]certstore.ReservedPath{
				{Setting: "ca_key_file", Path: "/var/secrets/ca_key.pem"},
			})).To(Succeed())
		})

		// The empty slice and the nil slice reach these functions from
		// different places -- a `managed_certs:` key present but empty, and the
		// key absent entirely -- and len() treats them alike. Asserted so that
		// a guard rewritten as `c != nil` would be caught.
		It("treats a present-but-empty block as absent", func() {
			present := certstore.Config{}

			Expect(present.Enabled()).To(BeFalse())
			managed, err := certstore.Build(present, certstore.Deps{})
			Expect(err).NotTo(HaveOccurred())
			Expect(managed).To(BeEmpty())
		})
	})

	// Both features write ca.crt under different field managers, and the
	// exporter forces every apply. Sharing a Secret would churn the object for
	// ever without anything looking broken, which is the kind of fault found
	// months later.
	Describe("the overlap with kubernetes_export", func() {
		It("refuses a Secret that is also an export target", func() {
			err := decode(minimal).CheckExportOverlap([][2]string{{"openvox", "puppetserver-tls"}})
			Expect(err).To(MatchError(ContainSubstring("kubernetes_export target")))
			Expect(err).To(MatchError(ContainSubstring("openvox/puppetserver-tls")))
		})

		It("allows an export target that is a different Secret", func() {
			Expect(decode(minimal).CheckExportOverlap([][2]string{{"openvox", "ca-trust"}})).To(Succeed())
		})

		// The positive counterpart the refusals need, and the only one that
		// varies the namespace alone. The spec above varies the name, so a
		// check that compared names and ignored namespaces entirely would
		// satisfy it and every refusal below -- and would then refuse this
		// perfectly ordinary layout, one Secret name per namespace, which is
		// how the same component is laid out in two environments.
		It("allows the same Secret name in a different, spelled-out namespace", func() {
			Expect(decode(minimal).CheckExportOverlap([][2]string{{"puppet", "puppetserver-tls"}})).To(Succeed())
		})

		// The collision the check used to miss, and the ordinary shape rather
		// than an exotic one: the export's own documentation shows `namespace`
		// as optional, so one side spelling it out and the other omitting it is
		// what an operator actually writes. Both resolve to the pod's namespace
		// and both then apply ca.crt to the same object, for ever.
		It("refuses a collision where the managed entry omits the namespace", func() {
			cfg := decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    store: {secret: {name: shared-tls}}
`)
			err := cfg.CheckExportOverlap([][2]string{{"ca-system", "shared-tls"}})
			Expect(err).To(MatchError(ContainSubstring("shared-tls")))
			Expect(err).To(MatchError(ContainSubstring("omits its namespace")),
				"the remedy has to name the cause: the two sides are spelled "+
					"differently and collide only once resolved, which is not "+
					"apparent from the configuration an operator is looking at")
		})

		It("refuses it the other way round too, with the export target omitting one", func() {
			cfg := decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    store: {secret: {name: shared-tls, namespace: ca-system}}
`)
			err := cfg.CheckExportOverlap([][2]string{{"", "shared-tls"}})
			Expect(err).To(MatchError(ContainSubstring("shared-tls")))
			Expect(err).To(MatchError(ContainSubstring("omits its namespace")))
		})

		It("has nothing to say about a file store", func() {
			cfg := decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    store: {files: {cert: /c.pem, key: /k.pem}}
`)
			Expect(cfg.CheckExportOverlap([][2]string{{"openvox", "anything"}})).To(Succeed())
		})
	})

	// A file store rewrites its files on every issuance, so pointed at the CA's
	// own it destroys the key that signed every outstanding certificate. The
	// comparison is lexical on purpose: these paths need not exist yet.
	Describe("the overlap with the CA's own paths", func() {
		files := func(cert, key string) certstore.Config {
			return decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    store: {files: {cert: ` + cert + `, key: ` + key + `}}
`)
		}
		cadir := certstore.ReservedPath{Setting: "cadir", Path: "/var/lib/openvox-ca", Tree: true}

		It("refuses a path inside a reserved tree", func() {
			err := files("/var/lib/openvox-ca/ca/a.pem", "/etc/a-key.pem").
				CheckReservedPaths([]certstore.ReservedPath{cadir})
			Expect(err).To(MatchError(ContainSubstring("is inside cadir")))
			Expect(err).To(MatchError(ContainSubstring("/var/lib/openvox-ca/ca/a.pem")))
		})

		It("refuses the reserved directory itself", func() {
			err := files("/var/lib/openvox-ca", "/etc/a-key.pem").
				CheckReservedPaths([]certstore.ReservedPath{cadir})
			Expect(err).To(MatchError(ContainSubstring("cadir")))
		})

		// A directory boundary, not a string one. Without the separator in the
		// prefix test every sibling starting with the same characters would be
		// refused, and the spec above would pass for that reason instead.
		// An unset reserved setting is skipped rather than refused. The caller
		// passes optional settings such as autosign_config and crl_chain.file,
		// which are usually empty; without the skip an empty path reaches the
		// "not an absolute path" refusal and every deployment leaving one unset
		// fails to start.
		//
		// The empty entry goes FIRST, deliberately. The skip has to be a
		// continue: a return in its place would quietly stop checking every
		// reserved path after the empty one. With the empty entry last, cadir
		// would already have been checked before the return and the second
		// assertion would pass anyway -- so the order is what lets it see that
		// mistake.
		It("skips an unset reserved setting, and still checks the rest", func() {
			reserved := []certstore.ReservedPath{
				{Setting: "autosign_config", Path: ""},
				cadir,
			}
			Expect(files("/srv/a.pem", "/srv/a-key.pem").CheckReservedPaths(reserved)).
				To(Succeed(), "an unset setting must not refuse an unrelated store")
			Expect(files("/var/lib/openvox-ca/ca/a.pem", "/srv/a-key.pem").CheckReservedPaths(reserved)).
				To(MatchError(ContainSubstring("is inside cadir")),
					"an unset setting earlier in the list must not end the check")
		})

		It("allows a sibling whose name starts with the reserved tree's", func() {
			Expect(files("/var/lib/openvox-ca-components/a.pem", "/var/lib/openvox-ca-components/a-key.pem").
				CheckReservedPaths([]certstore.ReservedPath{cadir})).To(Succeed())
		})

		// The arm that exists because "/" + separator is "//", which prefixes
		// nothing a cleaned path can be. Nobody reserves the root in a sane
		// configuration, but the branch is there to be correct rather than to
		// be used -- and an untested branch that can never be reached by the
		// other specs is one a refactor can quietly invert.
		It("treats a reserved root as covering everything under it", func() {
			root := []certstore.ReservedPath{{Setting: "root", Path: "/", Tree: true}}
			err := files("/etc/a.pem", "/etc/a-key.pem").CheckReservedPaths(root)
			Expect(err).To(MatchError(ContainSubstring("is inside root")))
			Expect(err).To(MatchError(ContainSubstring("/etc/a.pem")))

			// And the root itself, which takes the equality arm rather than
			// the prefix one.
			Expect(files("/", "/etc/a-key.pem").CheckReservedPaths(root)).
				To(MatchError(ContainSubstring("is inside root")))
		})

		It("refuses a reserved file only on equality", func() {
			reserved := []certstore.ReservedPath{{Setting: "tls_key", Path: "/etc/ca/serving-key.pem"}}
			Expect(files("/etc/ca/a.pem", "/etc/ca/serving-key.pem").
				CheckReservedPaths(reserved)).To(MatchError(ContainSubstring("is tls_key")))
			// The same directory, which a file entry must not reserve.
			Expect(files("/etc/ca/a.pem", "/etc/ca/a-key.pem").
				CheckReservedPaths(reserved)).To(Succeed())
		})

		// Every spelling of one path is one path. The store writes the cleaned
		// form, so the check compares the cleaned form too.
		It("sees through a path spelled with .. and doubled separators", func() {
			err := files("/var/lib//openvox-ca/x/../ca/a.pem", "/etc/a-key.pem").
				CheckReservedPaths([]certstore.ReservedPath{cadir})
			Expect(err).To(MatchError(ContainSubstring("is inside cadir")))
		})

		It("checks the ca file as well as the pair", func() {
			cfg := decode(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 720h
    store: {files: {cert: /etc/a.pem, key: /etc/a-key.pem, ca: /var/lib/openvox-ca/ca/ca_crt.pem}}
`)
			Expect(cfg.CheckReservedPaths([]certstore.ReservedPath{cadir})).
				To(MatchError(ContainSubstring("its ca at")))
		})

		It("has nothing to say about a Secret store", func() {
			Expect(decode(minimal).CheckReservedPaths([]certstore.ReservedPath{cadir})).To(Succeed())
		})

		// Loudly rather than silently: a relative reserved path can never equal
		// an absolute store path, so skipping it would leave a gap that looks
		// exactly like a passing check.
		It("refuses to compare against a reserved path that is not absolute", func() {
			err := files("/etc/a.pem", "/etc/a-key.pem").
				CheckReservedPaths([]certstore.ReservedPath{{Setting: "logfile", Path: "var/log/ca.log"}})
			Expect(err).To(MatchError(ContainSubstring("not an absolute path")))
			Expect(err).To(MatchError(ContainSubstring("logfile")))
		})
	})

	Describe("the subject the mechanism is handed", func() {
		It("passes the certname and names through verbatim", func() {
			managed := build(decode(minimal))
			Expect(managed).To(HaveLen(1))
			Expect(managed[0].Spec.Subject).To(Equal("puppetserver.openvox.svc.cluster.local"))
			// Verbatim: the certname is not promoted into the SAN list, because
			// promote_cn_to_san governs what a submitted request may ask for
			// and there is no request here.
			Expect(managed[0].Spec.DNSNames).To(Equal([]string{"puppetserver"}))
		})

	})
})
