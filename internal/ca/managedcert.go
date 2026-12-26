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

package ca

import (
	"context"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/url"
	"slices"
	"sync"
	"time"
)

// A managed certificate is a named leaf this CA keeps alive: it issues it,
// renews it on a loop, and supersedes the predecessor with a delay. It is
// described by three things -- a spec (what the certificate must be), a store
// (where the certificate and its key live), and the lock that serialises
// replicas working on it.
//
// The private key never reaches the backing store, and never reaches the local
// cadir either. It is generated inside the subject lock, handed to the store,
// and dropped. That is the invariant this mechanism exists to preserve: the
// backing store holds exactly one private key, the CA's own, and only under
// ca_key_provider: file. POST /generate still writes leaf keys to
// <cadir>/private/ and is unchanged by any of this.

// CertSpec describes what a managed certificate must be. It is fixed by
// configuration and never derived from anything a client submits, which is what
// makes issueManagedUnderSubjectLock's place on the issuance seam defensible;
// see issuanceseam_test.go, which pins that caller set.
type CertSpec struct {
	// Subject is the certname. It becomes the certificate's Common Name, the
	// key it occupies in the inventory, and the subject recorded on the
	// pending-supersession list -- so it must be the same validated string
	// Revoke would be called with, or `revoke --certname` cannot find this
	// certificate's in-window predecessors.
	Subject string

	// DNSNames are the subjectAltName DNS entries the certificate must carry.
	// At least one is required, and the Subject is not added automatically.
	//
	// These are used exactly as configured. Two behaviours that apply to names
	// arriving on a submitted CSR deliberately do not apply here, and both are
	// properties this type promises rather than accidents of the call graph:
	//
	//   - PromoteCNToSAN does not add the Subject. A managed certificate's names
	//     are configuration, and an entry that wanted its certname as a SAN can
	//     say so; adding it silently is how a certificate comes to answer to a
	//     name nobody asked it to.
	//   - AllowSubjectAltNames does not gate them. That setting governs what a
	//     *request* may ask for, and there is no request here -- the names come
	//     from a file an administrator wrote. checkSubjectAltNames is reached
	//     only from signWithDuration, which issuanceseam_test.go pins.
	//
	// Requiring at least one name of some kind is what stops the first of those
	// becoming a trap. With no promotion and no names, the certificate carries
	// no SAN extension at all, and RFC 2818 clients ignore the Common Name --
	// so it would be refused for every name including its own, while looking
	// well-formed.
	DNSNames []string

	// IPAddresses, EmailAddresses and URIs are the other three subjectAltName
	// types, carried with the same semantics as DNSNames: used exactly as
	// configured, never promoted into, never gated.
	//
	// issueLeafLocked has supported all four since before managed certificates
	// existed, and AutoRenew carries all four forward. A managed certificate
	// that could only be named by DNS would be the odd one out -- and an IP SAN
	// is the case that makes it concrete, since a component reached at a fixed
	// address has nothing else to be named by.
	IPAddresses []net.IP

	// EmailAddresses are rfc822Name SAN entries.
	EmailAddresses []string

	// URIs are uniformResourceIdentifier SAN entries.
	URIs []*url.URL

	// ExtKeyUsage is what the certificate may be used for. Nil means the
	// serverAuth+clientAuth pair every other issuance path uses.
	//
	// SECURITY: clientAuth is what makes a certificate usable as a CA client,
	// and a certname listed in puppet_server is an administrator -- so the two
	// together are an admin credential. The listing is what grants the
	// authority; the usage is what lets it be presented. A deployment whose
	// certificate only ever answers handshakes can narrow this and lose
	// nothing, which is a decision for whoever configures the entry rather than
	// one this type should prejudge.
	// NIST 800-53: AC-6 (Least Privilege), CM-7 (Least Functionality)
	ExtKeyUsage []x509.ExtKeyUsage

	// TTL is the certificate lifetime. Zero means the CA's configured
	// LeafValidityDays, or the built-in default when that is unset. Whatever it
	// says, issueLeafLocked caps the result at the CA certificate's remaining
	// life -- which is the fact renewWindowFor exists to survive.
	TTL time.Duration

	// RenewBefore is how far ahead of expiry a replacement is issued. Zero
	// means the default, a third of the certificate's forward lifetime
	// (defaultRenewBeforeDivisor), measured on each certificate as it is
	// judged. Negative is refused.
	//
	// Zero is the default rather than a window of zero because nothing could
	// usefully ask for one: a certificate renewed only once it has already
	// expired is not a renewal loop. The configuration layer, which can tell
	// an explicit `renew_before: 0` from an absent key, refuses the former
	// before it reaches here.
	//
	// It is an upper bound on the window, not the window itself. See
	// renewWindowFor for what is actually applied and why the difference
	// matters.
	RenewBefore time.Duration

	// KeyConfig is the algorithm and size of the key generated for this
	// certificate. The zero value inherits the CA's LeafKeyConfig, which in
	// turn falls back to DefaultLeafKeyConfig.
	//
	// Per-entry because the things a managed certificate serves need not agree
	// with the fleet: a component whose clients are all modern can take an
	// ECDSA key where agent certificates stay on RSA for compatibility.
	KeyConfig KeyConfig

	// ReuseKey reissues against the private key already in the entry's store
	// rather than generating a fresh one. False (the zero value) re-keys on
	// every renewal, which is the better default: a key that is replaced
	// regularly is one a disclosure stops mattering about.
	//
	// True exists for the cases where the key is the identity rather than an
	// implementation detail — a TLSA record or an SPKI pin names the key, and
	// re-keying breaks it. That is uncommon but real, and it is a decision the
	// configuration makes rather than one this mechanism should foreclose.
	//
	// Two consequences worth knowing. This is the only path in the tree that
	// reads a leaf private key back: nothing else has any use for one, which is
	// what makes `SavePrivateKey` write-only. It stays true that no leaf key
	// reaches the backing store — the read is from the entry's own store, and
	// the key is dropped when the issuance returns.
	//
	// And KeyConfig describes what to *generate*. A reused key keeps whatever
	// algorithm and size it already has, so the two settings do not interact:
	// changing KeyConfig under ReuseKey takes effect only when there is no key
	// to reuse.
	ReuseKey bool

	// SupersedeAfter is how long this certificate's predecessor stays valid
	// after a replacement is issued. Nil inherits the CA's SupersedeAfter.
	//
	// A pointer because zero is a meaningful value rather than an absence: it
	// means revoke inside the reconcile pass, with no overlap at all. An entry
	// that wants that on a CA whose default grants a window has no other way to
	// say so.
	//
	// Per-entry because the overlap is a property of whatever depends on the
	// certificate — how long it takes to notice a replacement and pick it up —
	// and two managed certificates need not agree about that.
	SupersedeAfter *time.Duration
}

// keyConfigFor resolves the key algorithm and size for spec, preferring the
// entry's own setting and falling back to the CA's.
//
// The CA-level fallback is leafKeyConfig's, deliberately rather than a second
// reading of the same field. Both paths now resolve through leafKeyConfig,
// which tests Algo-or-Size; before that, generate.go tested Algo alone and the
// two disagreed about `leaf_key_size: 4096` with no `leaf_key_algo` -- a
// configuration an operator can write, which main.go and ValidateKeyConfig both
// accept. One CA, two paths, two key sizes. Resolving both here is what keeps
// them from drifting apart again.
func (c *CA) keyConfigFor(spec CertSpec) KeyConfig {
	if spec.KeyConfig.Algo != "" || spec.KeyConfig.Size != 0 {
		return spec.KeyConfig
	}
	return c.leafKeyConfig()
}

// supersedeAfterFor resolves the overlap window for spec, preferring the
// entry's own setting and falling back to the CA's.
func (c *CA) supersedeAfterFor(spec CertSpec) time.Duration {
	if spec.SupersedeAfter != nil {
		return *spec.SupersedeAfter
	}
	return c.SupersedeAfter
}

// Validate reports whether the spec can be issued from at all. Called for every
// entry before a reconcile pass touches storage, so a mistyped certname or an
// impossible window is refused as configuration rather than discovered as a
// certificate.
func (s CertSpec) Validate() error {
	if err := ValidateNewSubject(s.Subject); err != nil {
		return err
	}
	if err := CheckKeySubject(s.Subject); err != nil {
		return fmt.Errorf("managed certificate %s: %w", s.Subject, err)
	}
	if len(s.DNSNames)+len(s.IPAddresses)+len(s.EmailAddresses)+len(s.URIs) == 0 {
		return fmt.Errorf("managed certificate %s: at least one subject alternative name "+
			"is required -- DNS, IP, email or URI; a certificate with none is refused by "+
			"every RFC 2818 client, including for its own certname", s.Subject)
	}
	if err := validateDNSAltNames(s.DNSNames); err != nil {
		return err
	}
	for _, ip := range s.IPAddresses {
		// A nil or zero-length net.IP marshals into an empty SAN entry rather
		// than failing, so it would produce a certificate carrying a name that
		// matches nothing. Refused as configuration.
		if len(ip) == 0 {
			return fmt.Errorf("managed certificate %s: an IP address entry is empty; "+
				"an unparsed address reaches the certificate as a name matching nothing",
				s.Subject)
		}
	}
	for _, addr := range s.EmailAddresses {
		if addr == "" {
			return fmt.Errorf("managed certificate %s: an email address entry is empty; "+
				"it reaches the certificate as a name matching nothing", s.Subject)
		}
	}
	for _, u := range s.URIs {
		// Nil would panic in leafCarriesNames and in marshalling; a zero-value
		// URL stringifies to "" and reaches the certificate as an empty
		// uniformResourceIdentifier. Both satisfy the at-least-one-name check
		// above while naming nothing, which is what that check exists to stop.
		if u == nil {
			return fmt.Errorf("managed certificate %s: a URI entry is nil", s.Subject)
		}
		if u.String() == "" {
			return fmt.Errorf("managed certificate %s: a URI entry is empty; "+
				"it reaches the certificate as a name matching nothing", s.Subject)
		}
	}
	// Bounded like the DNS names, and for the same reason: the count is what
	// reaches the certificate, and nothing downstream caps it.
	if n := len(s.EmailAddresses) + len(s.URIs) + len(s.IPAddresses); n > maxDNSAltNames {
		return fmt.Errorf("managed certificate %s: too many non-DNS alternative names "+
			"(%d > %d)", s.Subject, n, maxDNSAltNames)
	}
	if s.TTL < 0 {
		return fmt.Errorf("managed certificate %s: ttl must not be negative", s.Subject)
	}
	if s.RenewBefore < 0 {
		return fmt.Errorf("managed certificate %s: %w", s.Subject, ErrRenewBeforeNotPositive)
	}
	// Refused here as well as at generation. issueLeafLocked enforces the
	// key-strength policy on the public key it is handed, which is the
	// structural guarantee -- but that fires after a pass has taken the subject
	// lock and generated a key, once per interval, for ever. A spec that can
	// never succeed should fail as configuration.
	if err := ValidateKeyConfig(s.KeyConfig); err != nil {
		return fmt.Errorf("managed certificate %s: %w", s.Subject, err)
	}
	if s.SupersedeAfter != nil && *s.SupersedeAfter < 0 {
		return fmt.Errorf("managed certificate %s: revoke_after must not be negative "+
			"(zero revokes the predecessor inside the reconcile pass)", s.Subject)
	}
	return nil
}

// ManagedCert is one entry of the reconcile loop: a spec, plus the store that
// holds the material it describes.
//
// The store is function fields rather than an interface -- Load and Save, and
// the optional MigrateLegacy hook -- and that is a decision rather than an
// omission. The stores this mechanism serves differ in
// failure semantics and not merely in mechanism -- a serving store must be
// readable before the listener starts and its absence is fatal, whereas a
// component store's absence is routine and self-heals on the next pass. An
// interface spanning both would have to express that difference in its
// contract, which is a worse place for it than in the two callers. Each caller
// loads and saves its own way and asks the same question.
type ManagedCert struct {
	Spec CertSpec

	// Load reads the current material. An empty store is not an error: absent
	// material is an input to the decision, and reporting it as a failure would
	// stop the very pass that repairs it. A real read failure IS an error and
	// stops this entry for this pass -- reconciling against material we could
	// not read would reissue on every pass for as long as the store is down.
	Load func(ctx context.Context) (certPEM, keyPEM []byte, err error)

	// Save writes the certificate and its key together. It must be atomic with
	// respect to readers: a store holding one issuance's certificate and
	// another's key is well-formed and fails every handshake made against it.
	//
	// This is called inside the subject lock, which is why #189's EmitKey hook
	// is not used here. EmitKey fires before the lock is taken -- correct for a
	// single operator at a terminal, a race for a replicated loop, where two
	// replicas can each generate a key and each emit it before either takes the
	// lock.
	Save func(ctx context.Context, certPEM, keyPEM []byte) error

	// MigrateLegacy, when set, moves a store v1.0.0-beta1 wrote over to the
	// names this release writes under (#738), on a pass that issues nothing.
	// A pass that issues needs no hook: Save does the same move as it writes.
	// It is called inside the subject lock, like Save, and only on the
	// current-material branch, so it never races an issuance. Optional: a
	// store with nothing to migrate leaves it nil.
	MigrateLegacy func(ctx context.Context) error
}

// issueReason says why a reconcile pass did or did not issue. Each value is a
// distinct diagnosis rather than a shade of the same one, because this is what
// an operator reads in the log when a certificate is being reissued more often
// than they expect.
type issueReason int

const (
	// reasonCurrent is the steady state: the stored material satisfies the
	// spec and is not yet inside its renew window.
	reasonCurrent issueReason = iota
	// reasonAbsent means the store holds no certificate. The first pass on a
	// fresh deployment, and the state after a store is deleted externally.
	reasonAbsent
	// reasonUnparseable means the store holds bytes that are not a certificate.
	reasonUnparseable
	// reasonKeyUnusable means the store holds a certificate but no key, or a
	// key that cannot be parsed. The "process died between signing and writing"
	// case lands here.
	reasonKeyUnusable
	// reasonKeyMismatch means the key parses but is not the certificate's.
	// Two replicas writing a pair non-atomically would produce this.
	reasonKeyMismatch
	// reasonNotOurs means the certificate was not issued by this CA. Reissuing
	// is right -- but note that nothing revokes the certificate being replaced
	// here, because its serial is not ours to put on our CRL.
	reasonNotOurs
	// reasonNamesMissing means the certificate does not carry every name the
	// spec requires, its Common Name included.
	reasonNamesMissing
	// reasonUsageMismatch means the certificate's extended key usages are not
	// the spec's.
	reasonUsageMismatch
	// reasonRevoked means the certificate is on the CRL.
	reasonRevoked
	// reasonRenewWindow means the certificate is inside its renew window --
	// which includes having expired outright.
	reasonRenewWindow
)

// String names the reason for a log line.
func (r issueReason) String() string {
	switch r {
	case reasonCurrent:
		return "current"
	case reasonAbsent:
		return "absent"
	case reasonUnparseable:
		return "unparseable"
	case reasonKeyUnusable:
		return "key-unusable"
	case reasonKeyMismatch:
		return "key-mismatch"
	case reasonNotOurs:
		return "not-issued-by-this-ca"
	case reasonNamesMissing:
		return "names-missing"
	case reasonUsageMismatch:
		return "usage-mismatch"
	case reasonRevoked:
		return "revoked"
	case reasonRenewWindow:
		return "renew-window"
	default:
		return fmt.Sprintf("issueReason(%d)", int(r))
	}
}

// defaultRenewBeforeDivisor sets the renew-before window of a managed
// certificate whose spec leaves it unset: a third of the certificate's forward
// lifetime, which is cert-manager's default. It is a covered default
// (docs/development/releasing/versioning.md), so changing it needs a major release.
//
// A fraction rather than a duration because the lifetime it applies to is
// itself a default that varies -- ttl, then leaf_validity_days, then the
// built-in, and then capped by the CA certificate's remaining life -- and a
// fixed window would be too wide for a short certificate and too narrow for a
// long one. Applied to the certificate in hand, it follows all four without
// restating any of them. A third is inside the half-life cap below, so the cap
// never binds on the default.
const defaultRenewBeforeDivisor = 3

// ErrRenewBeforeNotPositive refuses a renew window that is set but not
// positive. Exported so that the configuration layer, which refuses an
// explicit zero this type cannot see, gives the same words: the message names
// the default in prose, so it belongs beside defaultRenewBeforeDivisor and
// changes with it.
var ErrRenewBeforeNotPositive = errors.New("renew_before must be positive, or the " +
	"certificate is only replaced after it has already expired; omit it for the " +
	"default, a third of the certificate's lifetime")

// renewWindowFor returns the renew-before window actually in force for leaf,
// which is not always the one the spec asks for.
//
// A spec with no RenewBefore gets defaultRenewBeforeDivisor's share of the
// forward lifetime defined below.
//
// issueLeafLocked caps a leaf's validity at the CA certificate's *remaining*
// life. So a window that sits comfortably inside the configured lifetime grows
// larger than the certificate's real one as the CA certificate ages: with a
// 90-day ttl and a 30-day window, a CA certificate with 20 days left issues a
// 20-day leaf that is inside its window the moment it is signed. Every pass
// then reissues, for ever. That is the failure nine review rounds of the
// serving-certificate work closed, and it is why startup validation is not
// enough -- the configuration never changes, the CA certificate's remaining
// life does.
//
// The cap is half the certificate's own forward lifetime, derived from the
// certificate in hand rather than from configuration, so no setting can defeat
// it. It guarantees the loop makes progress: every issuance serves at least
// half the life it was actually granted before its successor is due. In an
// ordinary deployment it is invisible -- a 30-day window on a 90-day
// certificate is nowhere near the 45-day cap -- which is the property to
// want. It only binds when the alternative is a reissue loop.
//
// Forward lifetime, not NotAfter-NotBefore: issueLeafLocked backdates
// NotBefore so a verifier with a slow clock still accepts a certificate we
// have just signed, and counting that backdate as life the certificate has to
// serve would reintroduce the same loop at short ttls (with a 24-hour backdate
// a one-hour certificate has a 25-hour span, and half of that is longer than
// the certificate lasts).
//
// backdate is the CA's current setting, which is not necessarily the one in
// force when leaf was signed. Changing the setting therefore mis-measures
// certificates already issued, by exactly the difference between the two
// values -- bounded, one-way, and corrected at the next issuance. Nothing in
// the certificate records the backdate it was issued under, so the current
// setting is the only value available; the alternative, assuming a constant,
// was wrong for every deployment that changed it.
//
// This is only ever reached for certificates this CA issued: reasonNotOurs is
// decided first, so the backdate assumption never has to hold for a foreign
// certificate.
func renewWindowFor(leaf *x509.Certificate, want CertSpec, backdate time.Duration) time.Duration {
	forward := leaf.NotAfter.Sub(leaf.NotBefore) - backdate
	if forward <= 0 {
		// A certificate with no forward life at all. Nothing to hold back;
		// letting the caller renew it immediately is the only useful answer.
		return 0
	}
	if want.RenewBefore == 0 {
		return forward / defaultRenewBeforeDivisor
	}
	return min(want.RenewBefore, forward/2)
}

// issueDecision reports whether the material a store handed back satisfies
// want, and if not, why.
//
// Pure: no I/O, no locks, no clock of its own. Callers load their own material,
// establish revocation against whatever CRL they hold, and pass now in. That is
// the whole point of extracting it -- the alternative was a second copy of this
// reasoning for a second store, and the copies would diverge on exactly the
// kind of fix renewWindowFor is.
//
// certPEM and keyPEM are the raw bytes rather than parsed values so that
// "absent" and "unparseable" are decided here too. Splitting the parse out
// would put two of the reasons in the caller and the rest here, which is how a
// second caller comes to disagree about one of them.
//
// The parsed certificate is returned so the caller need not decode it again to
// reach the serial it must supersede. It is nil when there was nothing usable
// to parse.
func issueDecision(certPEM, keyPEM []byte, want CertSpec, issuer *x509.Certificate,
	backdate time.Duration, now time.Time, revoked bool) (issue bool, reason issueReason, current *x509.Certificate) {
	if len(certPEM) == 0 {
		return true, reasonAbsent, nil
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return true, reasonUnparseable, nil
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return true, reasonUnparseable, nil
	}

	// Ownership before anything that reasons about how this certificate was
	// built. Every check below -- the renew window's leafBackdate arithmetic
	// most of all -- assumes we issued it, and a foreign certificate is
	// replaced whatever else is true of it. Note what the caller must not do
	// with the returned certificate on this arm: its serial is not ours and
	// must never reach our CRL.
	if issuer == nil {
		// An uninitialised CA cannot judge ownership, and answering "ours"
		// would be the unsafe direction. reconcileManagedCert refuses before
		// reaching here; this is the guard for a caller that does not.
		return true, reasonNotOurs, leaf
	}
	if err := leaf.CheckSignatureFrom(issuer); err != nil {
		return true, reasonNotOurs, leaf
	}

	// The key, before the certificate's contents: a certificate whose key we do
	// not have is not a credential, however well it matches the spec.
	if len(keyPEM) == 0 {
		return true, reasonKeyUnusable, leaf
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return true, reasonKeyUnusable, leaf
	}
	key, err := parsePrivateKeyDER(keyBlock.Type, keyBlock.Bytes)
	if err != nil {
		return true, reasonKeyUnusable, leaf
	}
	if !publicKeysEqual(key.Public(), leaf.PublicKey) {
		return true, reasonKeyMismatch, leaf
	}

	if !leafCarriesNames(leaf, want) {
		return true, reasonNamesMissing, leaf
	}
	if !leafCarriesUsages(leaf, want) {
		return true, reasonUsageMismatch, leaf
	}

	// Revocation before the window: a revoked certificate is replaced now, not
	// when its window opens, and the caller wants to hear the more urgent of
	// the two reasons.
	if revoked {
		return true, reasonRevoked, leaf
	}

	if !now.Before(leaf.NotAfter.Add(-renewWindowFor(leaf, want, backdate))) {
		return true, reasonRenewWindow, leaf
	}
	return false, reasonCurrent, leaf
}

// parseStoredKey decodes a stored private key from an already-decoded PEM block.
// A nil block -- material that is not PEM at all -- is an error like any other,
// so a caller has one failure path rather than two.
func parseStoredKey(block *pem.Block) (crypto.Signer, error) {
	if block == nil {
		return nil, fmt.Errorf("the stored key is not PEM")
	}
	return parsePrivateKeyDER(block.Type, block.Bytes)
}

// storedKeyIsOursUnderSubjectLock reports whether key is the private half of a
// certificate THIS CA issued. Both halves, together: a certificate we signed,
// and a key that belongs to that certificate.
//
// Neither half is sufficient, and the reason is worth stating because checking
// only one looks like checking:
//
//   - Matching the key against `current` alone accepts a self-consistent
//     key-and-certificate pair an attacker minted themselves. `current` is
//     whatever the store held; issueDecision returns it on the not-ours arms
//     too, so non-nil does not mean ours.
//   - Verifying `current` alone says nothing about the key beside it, which is
//     the reasonKeyMismatch case exactly.
//
// Re-derived here rather than taken from the caller's issueReason. issueDecision
// establishes both facts -- CheckSignatureFrom then publicKeysEqual -- and a
// reason ordered after both therefore implies them, so reading the reason would
// work today. It would work by accident: the guarantee would live in the order
// of an unrelated enum, where nothing states it and any reordering silently
// removes it. Two cheap operations buy a local invariant instead, and this
// function is already outside c.mu on the CPU-bound path.
//
// Named for the lock the caller holds, not one taken here: issuer is read under
// c.mu by reconcileManagedCert and passed in, so this touches no shared state.
func (c *CA) storedKeyIsOursUnderSubjectLock(issuer, current *x509.Certificate, key crypto.Signer, subject string) bool {
	if key == nil {
		return false
	}
	if !currentIsThisSubjectsUnderSubjectLock(issuer, current, subject) {
		return false
	}
	return publicKeysEqual(key.Public(), current.PublicKey)
}

// currentIsThisSubjectsUnderSubjectLock reports whether current is a
// certificate THIS CA issued FOR THIS SUBJECT. Three arms depend on it, and
// each one was wrong without the second half.
//
// "Issued by this CA" is not a barrier to anybody. Every agent in the fleet
// holds a certificate this CA issued for its own certname, with the matching
// private key, and certificates are public so anyone can obtain another node's.
// A gate that asks only for our signature therefore admits the whole fleet's
// material, which is what made two separate attacks work against a store
// writer:
//
//   - A legitimate agent pair planted in the entry's store passed the key-reuse
//     gate, so issueLeafLocked signed the MANAGED subject's certificate over a
//     key the agent already held. For a subject in puppet_server that is an
//     admin credential.
//   - Any victim certificate planted with no usable key gave reasonKeyUnusable
//     with current set to the victim, and the supersede arm retired the
//     victim's serial. Denial of service against an identity by writing a
//     public document into a store.
//
// The subject is compared on the Common Name rather than through
// leafCarriesNames, deliberately. leafCarriesNames asks whether the stored
// certificate carries everything the spec currently wants, which goes false the
// moment an operator ADDS a name -- an ordinary renewal where keeping the pinned
// key is correct. The question here is identity, not currency.
//
// What this does NOT settle, and the limit is worth stating rather than
// implying: a certificate this CA issued for this very name that the entry did
// not issue -- an agent certificate for the managed certname -- passes. That is
// the displacement case, and warnIfDisplacingUnderSubjectLock governs it on its
// own terms: report it, revoke nothing, because the CA cannot prove whose it is.
// This predicate closes the cross-subject hole; it does not claim to decide
// same-name provenance.
//
// Not the inventory, though SubjectForSerial would be stronger proof. That
// function scans the whole inventory under the inventory lock, and its own doc
// comment reserves it for an operator-initiated single revocation "rather than
// a hot path". A reconcile loop running per entry every 15 minutes is the hot
// path it means.
func currentIsThisSubjectsUnderSubjectLock(issuer, current *x509.Certificate, subject string) bool {
	if issuer == nil || current == nil || subject == "" {
		return false
	}
	if err := current.CheckSignatureFrom(issuer); err != nil {
		return false
	}
	return current.Subject.CommonName == subject
}

// publicKeysEqual reports whether two public keys are the same key.
//
// Every public key type crypto/x509 parses implements Equal; a type that does
// not is one this CA cannot reason about, and answering "equal" for it would
// mean accepting a certificate whose key we have not established we hold.
func publicKeysEqual(a, b crypto.PublicKey) bool {
	eq, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && eq.Equal(b)
}

// leafCarriesNames reports whether leaf answers to every name want requires.
//
// Extra names are not a mismatch. A store's certificate may legitimately carry
// names an operator has since removed from the configuration, and reissuing to
// *narrow* a certificate on the next pass would drop names something may still
// be dialling, without the certificate having done anything wrong. Widening is
// what the spec asks for; narrowing waits for natural renewal.
// All four SAN types are checked, not just DNS. A type the decision ignored
// would be a setting an operator could change with no effect until natural
// expiry -- decorative configuration, which is the same defect as an extended
// key usage that never takes hold.
func leafCarriesNames(leaf *x509.Certificate, want CertSpec) bool {
	if leaf.Subject.CommonName != want.Subject {
		return false
	}
	for _, name := range want.DNSNames {
		if !slices.Contains(leaf.DNSNames, name) {
			return false
		}
	}
	for _, want := range want.IPAddresses {
		// Compared with net.IP.Equal rather than slices.Contains: the same
		// address has more than one representation (a 4-byte form and a
		// 16-byte IPv4-in-IPv6 form), and x509 parsing does not promise which
		// one comes back. Bytewise equality would report a mismatch on every
		// pass and reissue for ever.
		if !slices.ContainsFunc(leaf.IPAddresses, want.Equal) {
			return false
		}
	}
	for _, addr := range want.EmailAddresses {
		if !slices.Contains(leaf.EmailAddresses, addr) {
			return false
		}
	}
	for _, u := range want.URIs {
		target := u.String()
		if !slices.ContainsFunc(leaf.URIs, func(got *url.URL) bool {
			return got != nil && got.String() == target
		}) {
			return false
		}
	}
	return true
}

// leafCarriesUsages reports whether leaf's extended key usages are exactly the
// ones want asks for.
//
// Exactly, not "at least": what the spec says is what gets issued, in both
// directions. A subset test would leave an existing serverAuth+clientAuth
// certificate satisfying a serverAuth-only spec until it expired of its own
// accord -- and that is the one drift where waiting is the wrong answer, since
// the certificate still in the store is a usable admin credential for a name in
// puppet_server. Narrowing the usage has to take effect when the operator
// narrows it, or the setting is decorative.
//
// The issue this implements did not list a usage mismatch among its reasons;
// it is here because without it a change to the setting has no effect until
// natural expiry, and the setting's only purpose is security.
func leafCarriesUsages(leaf *x509.Certificate, want CertSpec) bool {
	wanted := want.ExtKeyUsage
	if len(wanted) == 0 {
		wanted = defaultLeafExtKeyUsage()
	}
	// Both sides are compacted, and that symmetry is the whole point. crypto/x509
	// de-duplicates extended key usages neither on write nor on parse, so a spec
	// naming the same usage twice yields a certificate carrying it twice --
	// which, compared against a compacted want, never matches. The certificate
	// would then fail the very spec that produced it, on every pass, for ever:
	// the unbounded reissue loop renewWindowFor exists to close, reached through
	// a door the clamp cannot see. Compacting one side only is how that happens.
	got := slices.Compact(slices.Sorted(slices.Values(leaf.ExtKeyUsage)))
	wanted = slices.Compact(slices.Sorted(slices.Values(wanted)))
	return slices.Equal(got, wanted)
}

// ReconcileManagedCert reconciles ONE entry: load, decide, and issue if the
// decision says so. It reports whether it issued.
//
// Exported because a caller can need one certificate and not the rest, and
// paying for the rest is not free. Each entry's work is bounded by its own
// LockTimeout, so a full ReconcileManaged over N entries can take up to N of
// those budgets — and a caller that needs a certificate before it can do
// something else, such as bind a listener, would spend that whole time waiting
// on entries irrelevant to it. This keeps that cost at exactly one budget
// however many certificates a deployment configures.
//
// One budget on every arm but one. When the entry's own store refuses the
// write, the rollback below runs inside the same subject-lock hold on two
// deadlines of its own, each LockTimeout/2 and each deliberately detached from
// this pass's -- a rollback sharing a budget the failed write already spent
// cannot run at all, which is the orphan it exists to prevent. So the worst
// case for the subject lock is 2x LockTimeout, not one, and it falls on
// precisely the condition most likely to hit every entry at once: a backend
// outage. An operator sizing sql_max_open_conns or a lock-table timeout should
// budget for the larger figure, because that is the one that applies when the
// store is failing.
//
// A caller doing that should not expect the background loop's own first pass to
// be free afterwards: it runs immediately at startup and will re-take the same
// lock and re-read the same store moments later, finding the certificate
// current and doing nothing. That is one redundant acquisition per entry, not a
// correctness problem, but it is the reason to reconcile the one entry that
// gates startup rather than to reach for the whole set.
//
// Same contract as a pass inside ReconcileManaged in every other respect: the
// entry's spec is validated, the work is serialised on that subject's cluster
// lock, and a replica that loses the race reads what the winner wrote and does
// nothing. The caller must NOT hold c.mu.
func (c *CA) ReconcileManagedCert(ctx context.Context, m ManagedCert) (bool, error) {
	return c.reconcileManagedCert(ctx, m, time.Now().UTC())
}

// ReconcileManaged runs one pass over c.ManagedCerts, issuing whatever is due.
// It reports how many certificates it issued.
//
// One pass, not a loop: the timer belongs to the caller, which is what lets the
// server run it as an ordinary background job alongside the CRL refresher and
// the superseded sweep. Renewal is time-driven, so it cannot hang off
// CRLUpdated() the way the Kubernetes exporter does -- that channel can be
// silent for days on a quiet CA, and a certificate does not stop expiring
// because nothing was revoked.
//
// Entries are independent. One that fails is logged, counted as a failure, and
// left for the next pass; the rest still run. A single unreachable store must
// not stop every other managed certificate from renewing.
//
// Safe on every replica: each entry's work is serialised on that subject's
// cluster lock, and a replica that loses the race reads the certificate the
// winner just wrote and does nothing.
func (c *CA) ReconcileManaged(ctx context.Context) (int, error) {
	if len(c.ManagedCerts) == 0 {
		return 0, nil
	}

	issued := 0
	var firstErr error
	for _, m := range c.ManagedCerts {
		did, err := c.ReconcileManagedCert(ctx, m)
		if err != nil {
			slog.Warn("Managed certificate not reconciled",
				"subject", m.Spec.Subject, "error", err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if did {
			issued++
		}
	}
	return issued, firstErr
}

// managedSaveBackoff holds, per subject, how a store that refuses writes is
// backed off. In memory and per instance, deliberately: it is a rate limiter on
// this process's own behaviour, not a cluster fact, and a replica that restarts
// is entitled to try once.
type managedSaveBackoff struct {
	mu       sync.Mutex
	failures map[string]managedSaveFailure
}

type managedSaveFailure struct {
	count int
	last  time.Time
}

// managedSaveBackoffBase is the first interval withheld after a failed store
// write, doubling per consecutive failure up to the cap.
//
// Base matches the shipped reconcile interval. One failure costs nothing, so a
// transient refusal is retried at once; the schedule starts at the second
// consecutive failure, which is the first evidence the store is not merely
// having a moment. A store that keeps refusing then pays 15m, 30m, 1h and so on
// to the cap.
const (
	managedSaveBackoffBase = 15 * time.Minute
	managedSaveBackoffCap  = 24 * time.Hour
)

// skipForSaveBackoff reports whether this pass should be withheld, and for how
// much longer, because the entry's store recently refused a write.
//
// # Why a failed write must not simply be retried every pass
//
// The rollback is correct and that is the problem. When Save fails, the pass
// revokes the certificate it just signed -- nothing ever saw the key, so there
// is no overlap window to grant -- which appends a CRL entry and re-signs the
// CRL. issueLeafLocked has already appended an inventory row. Both are
// permanent. The next pass does it again.
//
// Nothing in the loop stops that. Only a failed LOAD ends a pass early, so a
// store that is readable and not writable -- a read-only mount, an RBAC rule
// granting get but not update, a filled quota -- completes the full cycle every
// time. At the shipped 15-minute interval that is 96 revoked serials per entry
// per day, and a revoked serial stays on the CRL until its certificate's
// NotAfter, which for a spec with no TTL is certValidity: five years. A week of
// misconfiguration leaves roughly 670 entries that every agent downloads, for
// five years.
//
// So the backoff is not about load. It is about permanent state accumulating in
// a shared artefact at a rate nothing bounds, on a path whose individual steps
// are each correct.
//
// # Why backoff rather than the alternatives
//
// A pre-flight writability probe was considered and rejected: a probe that
// succeeds does not mean the real write will, it adds a write to every healthy
// pass, and it races. Capping the TTL of a retry issued after a recent failure
// was also rejected -- it shortens CRL residency but still adds an entry every
// pass, and it pays for a failure mode by altering the certificate an operator
// asked for, which is the wrong place to take the cost.
//
// Withholding the pass is the only option that stops the cycle rather than
// making each turn of it cheaper. The certificate is not renewed either way: a
// store that refuses writes cannot hold a renewal, so a pass that would fail
// buys nothing by running.
func (c *CA) skipForSaveBackoff(subject string, now time.Time) (time.Duration, bool) {
	c.saveBackoff.mu.Lock()
	defer c.saveBackoff.mu.Unlock()
	f, ok := c.saveBackoff.failures[subject]
	if !ok || f.count <= 1 {
		// One failure is free. A transient refusal should not withhold the next
		// pass, and ReconcileManagedCert is exported precisely so a caller can
		// get one certificate before it binds a listener -- making that caller
		// wait out an interval because of a single blip would be surprising.
		// Backoff begins at the second CONSECUTIVE failure, which is the first
		// evidence that the store is not merely having a moment.
		return 0, false
	}
	wait := managedSaveBackoffBase << (f.count - 2)
	if wait > managedSaveBackoffCap || wait <= 0 {
		wait = managedSaveBackoffCap
	}
	if remaining := wait - now.Sub(f.last); remaining > 0 {
		return remaining, true
	}
	return 0, false
}

// recordSaveOutcome advances or clears an entry's write-failure backoff.
func (c *CA) recordSaveOutcome(subject string, now time.Time, failed bool) {
	c.saveBackoff.mu.Lock()
	defer c.saveBackoff.mu.Unlock()
	if c.saveBackoff.failures == nil {
		c.saveBackoff.failures = make(map[string]managedSaveFailure)
	}
	if !failed {
		delete(c.saveBackoff.failures, subject)
		return
	}
	f := c.saveBackoff.failures[subject]
	f.count++
	f.last = now
	c.saveBackoff.failures[subject] = f
}

// managedReconcileState holds, per subject, whether this process's latest
// attempt to reconcile a managed certificate failed. Exposed as
// vx_cadno_managed_certificate_reconcile_failing.
//
// A gauge of the latest outcome rather than a count of failures, because the
// backoff above spaces a failing entry's attempts up to a day apart: a counter
// would rise once and then sit flat, and any increase() window short enough to
// be useful would resolve between attempts while the entry was still broken.
//
// In memory and per instance, like the backoff, and for the same reason: each
// replica runs its own passes, and a replica that loses the race for the
// subject lock reads what the winner wrote. That is a pass that found the
// certificate current, so it reports success, which is true of the entry.
type managedReconcileState struct {
	mu      sync.Mutex
	failing map[string]bool
}

// recordReconcileOutcome notes whether a pass over subject failed.
func (c *CA) recordReconcileOutcome(subject string, failed bool) {
	c.reconcileState.mu.Lock()
	defer c.reconcileState.mu.Unlock()
	if c.reconcileState.failing == nil {
		c.reconcileState.failing = make(map[string]bool)
	}
	c.reconcileState.failing[subject] = failed
}

// ManagedReconcileFailing reports, for every entry in ManagedCerts, whether
// this process's latest attempt to reconcile it failed: the store could not be
// read or written, the subject lock could not be taken, or the certificate
// could not be signed. An entry not yet attempted reads false, and so does one
// whose latest pass found its certificate current or issued and stored a new
// one. A pass the store-write backoff withholds leaves the value as it was,
// which after a refused write is true: the entry is still failing, it is only
// not being retried yet. The metrics exporter surfaces it as
// vx_cadno_managed_certificate_reconcile_failing.
func (c *CA) ManagedReconcileFailing() map[string]bool {
	c.reconcileState.mu.Lock()
	defer c.reconcileState.mu.Unlock()
	out := make(map[string]bool, len(c.ManagedCerts))
	for i := range c.ManagedCerts {
		subject := c.ManagedCerts[i].Spec.Subject
		out[subject] = c.reconcileState.failing[subject]
	}
	return out
}

// reconcileManagedCert runs one entry: load, decide, and issue if the decision
// says so, all inside that subject's cluster lock.
//
// Holding the lock across all three is what makes the mechanism converge. Two
// replicas reaching this at once do not both issue: the loser blocks, and its
// load then returns the certificate the winner just wrote, which the decision
// finds current. Splitting the lock so that only the issuance were inside it
// would leave both replicas deciding against the same stale material and both
// issuing -- one certificate wasted per replica per pass, each superseding the
// last.
//
// Lock ordering: subject-lock (distributed) -> c.mu for the issuance, and
// subject-lock -> crl -> c.mu for the supersession, both of which are the
// orders every other issuance path already takes. The lock is derived from the
// subject rather than configured: the serving certificate's dedicated lock on
// the closed #165 existed because replicas shared one blob and were allowed to
// disagree about their own hostname, and neither premise survives a managed
// certificate having a configured name and a store of its own.
//
// Every outcome but a withheld pass is recorded for
// ManagedReconcileFailing, including the refusals before the lock is taken: an
// entry that will not validate fails on every pass, and that is what the series
// exists to say.
//
// The caller must NOT hold c.mu.
func (c *CA) reconcileManagedCert(ctx context.Context, m ManagedCert, now time.Time) (issued bool, err error) {
	withheld := false
	defer func() {
		if !withheld {
			c.recordReconcileOutcome(m.Spec.Subject, err != nil)
		}
	}()

	if err := m.Spec.Validate(); err != nil {
		return false, err
	}
	if m.Load == nil || m.Save == nil {
		return false, fmt.Errorf("managed certificate %s: store is not configured", m.Spec.Subject)
	}

	c.mu.RLock()
	issuer, initialised := c.CACert, c.CACert != nil && c.CAKey != nil
	c.mu.RUnlock()
	if !initialised {
		return false, ErrNotInitialized
	}

	ctx, cancel := context.WithTimeout(ctx, LockTimeout)
	defer cancel()

	subject := m.Spec.Subject
	err = c.Storage.WithLock(ctx, subjectLockName(subject), func() error {
		certPEM, keyPEM, err := m.Load(ctx)
		if err != nil {
			return fmt.Errorf("reading the stored material for %s: %w", subject, err)
		}

		// Revocation is an input to the decision but needs a serial, and the
		// serial needs a parse the decision is about to do anyway. Parsing
		// twice is the cost of keeping issueDecision pure, and it is a parse of
		// bytes already in memory. A certificate that will not parse here is
		// one issueDecision reports as unparseable a moment later, so treating
		// the failure as "not revoked" decides nothing.
		revocation := c.storedMaterialRevoked(ctx, certPEM, subject)

		issue, reason, current := issueDecision(certPEM, keyPEM, m.Spec, issuer, c.leafBackdate(), now, revocation.Revoked)
		if !issue {
			slog.Debug("Managed certificate is current",
				"subject", subject, "not_after", current.NotAfter.Format(time.RFC3339))
			if m.MigrateLegacy != nil {
				// Not an error for this pass: the material is current and the
				// store still serves it under the old names. The next pass
				// retries.
				if err := m.MigrateLegacy(ctx); err != nil {
					slog.Warn("Could not move a managed certificate's store to the names this "+
						"release writes under; retrying on the next pass",
						"subject", subject, "error", err)
				}
			}
			return nil
		}
		// Withheld if this entry's store has been refusing writes. Checked
		// after the decision, so a store that starts accepting again is noticed
		// on the first pass that would have issued, and before any signing, so
		// a withheld pass leaves no CRL entry and no inventory row -- which is
		// the whole point. See skipForSaveBackoff.
		if remaining, skip := c.skipForSaveBackoff(subject, now); skip {
			slog.Warn("Not reissuing a managed certificate yet: its store refused the last "+
				"write, and each failed attempt leaves a revoked serial on the CRL for the "+
				"life of the certificate it signed. Fix the store; this retries on its own",
				"subject", subject, "reason", reason.String(),
				"retry_in", remaining.Round(time.Second).String())
			withheld = true
			return nil
		}

		// Report, before issuing, any certificate this CA holds for the name
		// that the entry does not account for. The issuance proceeds either
		// way -- refusing would stall the self-heal #242's failure table
		// requires -- but a credential that stops being reachable by certname
		// is not something to let pass silently.
		c.warnIfDisplacingUnderSubjectLock(ctx, subject, current)

		slog.Info("Issuing managed certificate", "subject", subject, "reason", reason.String())

		did, err := c.issueManagedUnderSubjectLock(ctx, m, reason, issuer, current, keyPEM, revocation)
		issued = did
		return err
	})
	if err != nil {
		return false, err
	}
	return issued, nil
}

// warnIfDisplacingUnderSubjectLock reports a certificate this CA holds for the subject
// that the managed entry is about to replace and does not account for.
//
// issueLeafLocked ends in an unconditional SaveCert, so whatever is at
// cert/<subject> is replaced. The predecessor the ordinary path retires is
// `current`, which came from the entry's own store -- and on the absent,
// unparseable and key-unusable arms that is either nothing or something older
// than the CA has on file. The replaced certificate then stays valid while the
// CA's record points at its successor, so `revoke --certname` reaches the new
// one and the old one is addressable only by serial.
//
// This says so, loudly, and then lets the issuance proceed. Two earlier designs
// were tried and a third was considered and refused; all three are recorded
// here because each is tempting:
//
//   - Refuse whenever the incumbent is not `current`. That is what the first
//     version did, and it refused exactly the cases #242's failure table
//     requires to self-heal -- a store emptied externally, a store whose
//     contents will not parse, a pass that died between signing and the write
//     -- because on all three the entry's store cannot account for anything.
//     The entry then stalled for ever and the real certificate expired.
//   - Retire the incumbent when it satisfies the entry's spec, on the reasoning
//     that such a certificate is indistinguishable from one the entry issued.
//     It is indistinguishable, and that is the problem: an ordinary agent
//     certificate for the same certname satisfies the obvious managed spec
//     exactly -- matching CN, the CN promoted to a DNS SAN, and the default
//     serverAuth+clientAuth pair -- so the loop would revoke a node's live
//     credential to take its name. A signature check does not separate them
//     either; this CA issued both.
//   - Mark managed issuances with an extension and adopt only what carries it.
//     That is the only exact test, and it needs an OID. The Puppet arc is
//     Puppet's, not this project's, so minting one there would be squatting on
//     a namespace we do not own.
//
// So the CA revokes nothing it cannot prove is its to revoke, and the operator
// gets the serial and the remedy instead. The certificate is not lost: it keeps
// its inventory row, and `vx-cadno-ctl revoke --serial` addresses it.
//
// The check is one-directional, and deliberately so. Renew and AutoRenew also
// end in issueLeafLocked's unconditional SaveCert, so the holder of a displaced
// certificate can renew and take cert/<subject> back -- leaving the *managed*
// certificate reachable only by serial, with no warning, because neither agent
// renewal path consults c.ManagedCerts. The operator's RenewStored does, and
// refuses a managed subject (#247): an operator asking is a deliberate act the
// CA can answer, where an agent renewing itself is not.
//
// #243 considered closing this and decided not to. That is a decision rather
// than an oversight, and it is recorded as one because this note previously
// read "#243 must not inherit the asymmetry as settled" -- an obligation on
// that PR, which #243 then rewrote into a description without anyone ruling on
// it. A deferral addressed to a PR that the PR reworded into prose is how debt
// gets accepted with nobody deciding to accept it.
//
// The reasoning, so it can be argued with rather than rediscovered: closing it
// means teaching both agent renewal paths about the managed set, which touches every
// issuance path, in service of a case an operator reaches only by giving a
// managed certificate a certname something else already renews. The
// displacement this function reports -- the managed direction -- already
// carries the serial and the remedy, and docs/configuration.md states plainly
// that the two displace each other rather than being prevented from doing so,
// that only this direction is logged, and that the reverse shows up as a second
// inventory row. An operator who hits the silent direction is told where to
// look, which is what makes leaving it open a cost rather than a trap.
//
// It is NOT filed as an issue. Whether it should be is a tracker decision.
//
// The caller must hold subject's lock and must NOT hold c.mu: IsRevokedSerial
// takes c.mu.RLock, which is not reentrant. Named for the lock it runs under
// rather than with this package's `...Locked` suffix, which everywhere else
// means "c.mu is held by the caller" -- the opposite of what is wanted here,
// and a reader who followed the usual reading would wedge the reconcile
// goroutine on a mutex that honours no deadline, while it holds the subject's
// cluster lock.
func (c *CA) warnIfDisplacingUnderSubjectLock(ctx context.Context, subject string, current *x509.Certificate) {
	storedPEM, err := c.Storage.GetCert(ctx, subject)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			// Not fatal: the issuance is going ahead either way, and this is a
			// diagnostic. Say that the check could not be made rather than
			// implying there was nothing to report.
			slog.Warn("Could not read the stored certificate for a managed subject; "+
				"cannot say whether this issuance displaces one",
				"subject", subject, "error", err)
		}
		return
	}
	block, _ := pem.Decode(storedPEM)
	if block == nil {
		return
	}
	stored, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return
	}
	if current != nil && stored.SerialNumber.Cmp(current.SerialNumber) == 0 {
		return
	}
	revoked, err := c.IsRevokedSerial(ctx, stored.SerialNumber)
	if err == nil && revoked {
		return
	}
	// SECURITY: a credential this CA issued stays valid while the record that
	// names it is replaced, so by-name revocation will no longer reach it. That
	// is an authorisation fact an operator has to be told, with the address they
	// need to act on it.
	// NIST 800-53: AU-2 (Event Logging), AC-6 (Least Privilege)
	slog.Warn("A managed certificate is replacing a different certificate stored for its name; "+
		"the replaced certificate stays valid and is no longer reachable by certname. "+
		"Retire it with 'vx-cadno-ctl revoke --serial <hex>' if it must go, or give the "+
		"managed certificate a name of its own",
		"subject", subject, "displaced_serial", serialHexStr(stored.SerialNumber),
		"displaced_not_after", stored.NotAfter.UTC().Format(time.RFC3339))
}

// storedMaterialRevoked reports whether the certificate in certPEM is on this
// CA's CRL.
//
// Fails toward "not revoked", which is the safe direction *here* and only here:
// the answer is used to decide whether to replace a certificate, and a false
// negative costs one deferred reissue that the renew window will make anyway,
// while a false positive would reissue on every pass for as long as the CRL is
// unreadable. This is not an authentication decision and must not be reused as
// one -- refuseIfRevoked, which is, fails closed.
func (c *CA) storedMaterialRevoked(ctx context.Context, certPEM []byte, subject string) revocationState {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return revocationState{}
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return revocationState{}
	}
	revoked, err := c.IsRevokedSerial(ctx, leaf.SerialNumber)
	if err != nil {
		slog.Warn("Could not check the stored managed certificate against the CRL; "+
			"treating it as not revoked for this pass",
			"subject", subject, "error", err)
		return revocationState{}
	}
	return revocationState{Revoked: revoked, Known: true}
}

// revocationState is what a pass could establish about the stored
// certificate's revocation, which is three states rather than two: revoked,
// not revoked, and could not tell.
//
// The third is why this is not a bool. The two readers want opposite defaults
// from it, and a bool can only serve one of them:
//
//   - The reissue decision fails OPEN. An unreadable CRL that stopped a pass
//     would stop renewal for as long as the CRL is unreadable, which is worse
//     than the deferred reissue a false negative costs.
//   - The key pin fails CLOSED. Reusing a key the CA cannot clear is how a
//     revoked key gets re-certified, and the cost of being wrong is a new key
//     nobody asked for -- against handing back material an operator revoked
//     for disclosure.
//
// Collapsing "could not tell" into "not revoked" for both, which is what the
// bool did, gave the second reader the first one's default.
type revocationState struct {
	// Revoked is what the CRL said, and is meaningful only when Known.
	Revoked bool
	// Known says the CRL could be read at all.
	Known bool
}

// issueManagedUnderSubjectLock generates a key, signs a certificate for m's spec, writes
// the pair to m's store, and retires the predecessor. The caller must hold
// subject's lock and must NOT hold c.mu.
//
// The key is generated here and dropped when this returns. It is written to m's
// store and to nowhere else: not to the backing store, and not to the local
// cadir either. That is why RetainPrivateKeyInStorage has no equivalent on this
// path -- there is nothing to opt out of.
func (c *CA) issueManagedUnderSubjectLock(ctx context.Context, m ManagedCert, reason issueReason,
	issuer, current *x509.Certificate, storedKeyPEM []byte, revocation revocationState) (bool, error) {
	subject := m.Spec.Subject

	// The predecessor's bytes, kept so the CA's record can be put back if the
	// store write fails after issueLeafLocked has already replaced it.
	var currentPEM []byte
	if current != nil {
		currentPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: current.Raw})
	}

	// CPU-bound and touching no shared state, so outside c.mu -- but inside the
	// subject lock, unlike GenerateWithOptions, because the key must not exist
	// before this replica has established that it is the one issuing.
	key, err := c.issuanceKeyFor(m, issuer, current, storedKeyPEM, revocation)
	if err != nil {
		return false, err
	}
	keyPEM, err := marshalPrivateKeyPEM(key)
	if err != nil {
		return false, fmt.Errorf("marshalling the key for %s: %w", subject, err)
	}

	certPEM, err := func() ([]byte, error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.issueLeafLocked(ctx, subject,
			pkix.Name{CommonName: subject}, key.Public(),
			subjectAltNames{
				DNSNames:       m.Spec.DNSNames,
				IPAddresses:    m.Spec.IPAddresses,
				EmailAddresses: m.Spec.EmailAddresses,
				URIs:           m.Spec.URIs,
			}, nil,
			m.Spec.ExtKeyUsage, m.Spec.TTL)
	}()
	if err != nil {
		return false, fmt.Errorf("signing a certificate for %s: %w", subject, err)
	}

	// The serial of what we just signed, for the rollback below. Read from the
	// PEM rather than plumbed out of issueLeafLocked so the rollback revokes
	// the bytes that were actually produced.
	newSerial, err := certSerialFromPEM(certPEM)
	if err != nil {
		// Unreachable for bytes issueLeafLocked just signed, and there is
		// nothing useful to do about it: the certificate exists either way.
		slog.Warn("Could not read the serial of a just-issued managed certificate; "+
			"a store write failure will not be able to revoke it",
			"subject", subject, "error", err)
	}

	saveErr := m.Save(ctx, certPEM, keyPEM)
	c.recordSaveOutcome(subject, time.Now().UTC(), saveErr != nil)
	if err := saveErr; err != nil {
		// Nothing ever saw this key: it was generated in this call, under this
		// lock, and the store refused it. So the certificate is revoked
		// immediately rather than superseded with a delay -- a window exists to
		// let relying parties pick up a replacement, and there are none. The
		// predecessor is left exactly as it was, still valid and still in the
		// store, and the next pass retries.
		if newSerial != "" {
			// Its own budget, detached from the pass's. The likeliest reason a
			// store write fails is that it hung, and by then the deadline this
			// pass started with is spent -- so a rollback sharing it would find
			// the context already done, fail to take the CRL lock, and leave
			// exactly the orphan it exists to prevent. It is detached before
			// the CRL lock is taken, never inside it, so it bounds this
			// revocation's wait rather than extending anyone's hold (#347).
			revokeCtx, cancelRevoke := context.WithTimeout(
				context.WithoutCancel(ctx), LockTimeout/2)
			defer cancelRevoke()
			// Deliberately not withCRLLockCounted: the CRL
			// counter takes the failures inside this closure, through
			// revokeSerialLocked and signCRLLocked, and docs/metrics.md names
			// this path as uncounted there on the lock arm. The whole of it is
			// counted below instead.
			if rerr := c.Storage.WithLock(revokeCtx, lockNameCRL, func() error {
				c.mu.Lock()
				defer c.mu.Unlock()
				_, err := c.revokeSerialLocked(revokeCtx, newSerial)
				return err
			}); rerr != nil {
				// Counted into supersedeFailures whatever stopped it, the lock
				// included, as supersedeReplacedAfter counts its immediate arm:
				// a certificate this CA signed is left valid and nothing will
				// retry it, so VxCadnoSupersedeFailing has to fire on one
				// (#679). Say plainly what is left behind: a live certificate
				// whose key is gone, which nothing else will retire before it
				// expires.
				c.supersedeFailures.Add(1)
				slog.Error("A managed certificate could not be stored and could not then be revoked; "+
					"it is live until it expires",
					"subject", subject, "serial", newSerial, "error", rerr)
			}
		}
		// Put the CA's own record back. issueLeafLocked overwrote cert/<subject>
		// before the store was asked, so it now names the revoked orphan while
		// the certificate actually in service is the predecessor still sitting
		// in the entry's store.
		//
		// What this restores, precisely: the blob every reader of
		// cert/<subject> consults -- certificate status, IsRevoked, and the
		// next pass's displacement check. What it does NOT restore is
		// `revoke --certname`, which resolves through the inventory
		// (LatestSerialForSubject), whose newest row still names the orphan
		// because issueLeafLocked appended it before the store was asked. So
		// the predecessor's serial is logged unconditionally below, alongside
		// the remedy that does reach it.
		//
		// Only when the predecessor is ours. On the not-ours arm `current` is a
		// certificate this CA did not issue, and installing that in the CA's own
		// certificate store would leave it serving material of unknown
		// provenance with no inventory row -- which evictRevokedLocked would
		// then read as ErrCertExists for ever, since a foreign serial can never
		// reach this CA's CRL.
		//
		// Its own deadline, for the reason the revocation above gives: the
		// likeliest cause of a failed store write is that it hung, and a repair
		// sharing the spent budget cannot run in the one case it exists for.
		if currentIsThisSubjectsUnderSubjectLock(issuer, current, subject) {
			restoreCtx, cancelRestore := context.WithTimeout(
				context.WithoutCancel(ctx), LockTimeout/2)
			defer cancelRestore()
			if serr := c.Storage.SaveCert(restoreCtx, subject, currentPEM); serr != nil {
				slog.Error("A managed certificate could not be stored, and vx-cadno's own record "+
					"could not be put back; it now names a revoked certificate while the "+
					"predecessor is still live",
					"subject", subject, "predecessor_serial", serialHexStr(current.SerialNumber),
					"error", serr)
			}
		}
		// Reported on every arm where a predecessor exists, including the one
		// where the restore succeeded: that is the arm with no other trace of
		// its serial, and it is the serial an operator needs, because by-name
		// revocation resolves to the orphan instead.
		//
		// The remedy differs by provenance. A predecessor this CA issued can be
		// retired by serial; one it did not has no inventory row, so
		// RevokeSerial answers ErrSerialUnknown, which force does not override.
		// Offering that command there would send the operator at a refusal.
		switch {
		case current != nil && reason == reasonNotOurs:
			slog.Warn("A managed certificate could not be stored; the predecessor remains in "+
				"service, and the CA certificate did not sign it, so it cannot be revoked here. "+
				"Retire it wherever it was issued, or remove it from the entry's store",
				"subject", subject, "predecessor_serial", serialHexStr(current.SerialNumber))
		case current != nil:
			slog.Warn("A managed certificate could not be stored; the predecessor remains in "+
				"service and by-name revocation will not reach it. Retire it with "+
				"'vx-cadno-ctl revoke --serial <hex>' if it must go",
				"subject", subject, "predecessor_serial", serialHexStr(current.SerialNumber))
		}
		return false, fmt.Errorf("writing the material for %s to its store: %w", subject, err)
	}

	// Retire the predecessor -- the certificate the entry's own store held --
	// now that its replacement is signed AND stored. This is the only
	// certificate this path retires; one the CA held that the entry could not
	// account for is reported by warnIfDisplacingUnderSubjectLock and left alone.
	//
	// Only when we have one that is ours and not already revoked. A foreign
	// certificate's serial must never reach our CRL -- it identifies a
	// different certificate under a different issuer -- and an already-revoked
	// one needs nothing further. Best effort in every case: the replacement is
	// written and a failure here must not undo it.
	if currentIsThisSubjectsUnderSubjectLock(issuer, current, subject) && !revocation.Revoked {
		oldSerial := serialHexStr(current.SerialNumber)
		// Its own budget too, and for the same reason: by this point the pass
		// has spent its deadline on a load, a key generation, a signature and a
		// store write, and a retirement that cannot be recorded is one nothing
		// retries -- the next pass finds the new certificate current.
		supersedeCtx, cancelSupersede := context.WithTimeout(
			context.WithoutCancel(ctx), LockTimeout/2)
		defer cancelSupersede()
		if err := c.supersedeReplacedAfter(supersedeCtx, subject, oldSerial,
			c.supersedeAfterFor(m.Spec)); err != nil {
			// Counted already, into supersedeFailures on either path.
			//
			// The wording is the documented one, deliberately: docs/metrics.md
			// tells an operator responding to VxCadnoSupersedeFailing to grep
			// for "failed to retire replaced certificate" and retire what it
			// names by serial. Renew, AutoRenew and RenewStored emit that
			// string; another caller phrasing it differently is a path the
			// runbook silently misses.
			slog.Warn("ReconcileManaged: failed to retire replaced certificate",
				"subject", subject, "serial", oldSerial, "error", err)
		}
	}
	return true, nil
}

// issuanceKeyFor returns the key this issuance signs against: the one already in
// the entry's store when ReuseKey asks for it, and a freshly generated one
// otherwise.
//
// Falling back to generating is right on exactly one arm — there is nothing to
// reuse. On a first issuance the store is empty by definition, so an entry with
// ReuseKey set still has to start somewhere, and that is not worth a warning.
//
// A key that is present but will not parse is a different matter and is said
// out loud: the operator asked for this certificate's key to be pinned, and it
// is about to stop being the key it was. Generating anyway is still the right
// action -- refusing would leave the certificate to expire over a key nobody
// can use -- but silently is not.
//
// A reused key that is below the CA's key-strength policy is refused, not
// quietly replaced. issueLeafLocked runs validatePublicKey over whatever public
// key it is handed, so the refusal needs no code here; the effect is that such
// an entry fails every pass until the operator fixes it. That is the right way
// round: silently re-keying would defeat the pin the setting exists to provide,
// and a pin the CA abandons without saying so is worse than one it refuses.
//
// # The key must be one we issued
//
// Before any of the revocation reasoning below means anything, the stored key
// has to be established as the private half of a certificate THIS CA issued for
// this subject. Until that holds, the CRL result describes a different
// certificate than the key, or no certificate of ours at all, so "not revoked"
// clears nothing.
//
// Two arms reached this function with that untrue and reused the key anyway:
//
//   - reasonKeyMismatch: the key parses but is not the key in the stored
//     certificate. The certificate being unrevoked says nothing about the key,
//     which may be an earlier one revoked for disclosure.
//   - reasonNotOurs: the certificate was issued by someone else, so its serial
//     can never appear on our CRL. The lookup returns Known=true, Revoked=false
//     by construction -- a clean bill of health that was never a test.
//
// The consequence made the mechanism a signing oracle for anyone who could
// write the store: plant a key, the mismatch triggers a reissue, and the pass it
// triggered signs the planted key into a CA certificate with a fresh serial and
// a full lifetime. Detection and use were disconnected -- issueDecision noticed
// the mismatch and issueManagedUnderSubjectLock then acted on the key as though
// it had not. Write access alone was enough; an attacker who can READ the store
// already holds the CA-issued key and gains nothing, which is why the split
// matters and why a write-only mount or an update-without-get RBAC rule is the
// shape to think about.
//
// # Revocation outranks the pin
//
// A revoked certificate is replaced with a NEW key, whatever ReuseKey says.
//
// The signal is the CRL result the pass computed, NOT the issueReason. That
// distinction is the whole of a defect this carried: issueDecision returns one
// winning reason chosen by priority, and it tests for missing names and for a
// usage mismatch BEFORE it tests revoked. So a revoked certificate that had
// drifted in any other way returned that other reason, this switch fell through
// to its default arm, and the disclosed key was re-certified with a fresh
// serial and a full lifetime -- the exact outcome the paragraph above forbids,
// reachable whenever a revocation and a spec change arrived together.
// Reissuing over the same key would hand back, with a fresh serial and a full
// lifetime, exactly the material an operator revoking for key disclosure was
// trying to retire -- and no CRL would list the replacement. That is the hazard
// refuseIfSuperseded closes on the renewal paths; this path reaches it by a
// different door and has to close it too. The pin loses, loudly: a revocation
// is a deliberate act and the operator needs telling that it broke the pin.
func (c *CA) issuanceKeyFor(m ManagedCert, issuer, current *x509.Certificate,
	storedKeyPEM []byte, revocation revocationState) (crypto.Signer, error) {
	subject := m.Spec.Subject
	switch {
	case !m.Spec.ReuseKey:
		// Nothing to say: re-keying every renewal is the default.
	case current == nil:
		// Nothing is pinned yet. A first issuance has an empty store by
		// definition, and a store holding material that will not parse has
		// nothing to reuse either -- in both cases there is no predecessor key
		// to break faith with, so neither is worth a warning.
		//
		// Tested FIRST, and that ordering is load-bearing. storedMaterialRevoked
		// reports Known=false whenever the stored certificate does not decode,
		// which includes an empty store -- so when this arm was below the CRL
		// arms, every ReuseKey first issuance logged "the CRL could not be read"
		// about a CRL that was never consulted. The outcome was right and the
		// security telemetry was false, which is worse than silence: it sends an
		// operator after an outage that does not exist, and teaches them to
		// discount the warning on the pass where the CRL really is unreadable.
	case len(storedKeyPEM) == 0:
		// A certificate with no key beside it -- a pass that died between
		// signing and the store write. Not a first issuance, so a pin really
		// is being broken.
		slog.Warn("Cannot reuse the stored private key for a managed certificate: the "+
			"store holds a certificate but no key. Generating a new one, which breaks "+
			"any pin on the old key",
			"subject", subject)
	default:
		block, _ := pem.Decode(storedKeyPEM)
		switch key, err := parseStoredKey(block); {
		case err != nil:
			slog.Warn("Cannot reuse the stored private key for a managed certificate. "+
				"Generating a new one, which breaks any pin on the old key",
				"subject", subject, "error", err)
		case !c.storedKeyIsOursUnderSubjectLock(issuer, current, key, subject):
			// SECURITY, and the arm that has to come before every CRL test
			// below: until this holds, `revocation` does not describe this key
			// at all. See "The key must be one we issued" above.
			slog.Warn("Not reusing the stored private key for a managed certificate: it is "+
				"not the key of a certificate issued under the CA certificate for the subject, so nothing "+
				"about it has been established. Generating a new one, which breaks any "+
				"pin on the old key",
				"subject", subject)
		case revocation.Revoked:
			slog.Warn("Not reusing the stored private key for a managed certificate: its "+
				"certificate was revoked, and reissuing over the same key would return the "+
				"material the revocation retired. Generating a new one, which breaks any "+
				"pin on the old key",
				"subject", subject)
		case !revocation.Known:
			// Fails closed, unlike the reissue decision -- see revocationState.
			// A key the CA cannot clear against the CRL is one it must not hand
			// back with a fresh lifetime.
			slog.Warn("Not reusing the stored private key for a managed certificate: the CRL "+
				"could not be read, so the certificate cannot be cleared as unrevoked. "+
				"Generating a new one, which breaks any pin on the old key",
				"subject", subject)
		default:
			slog.Debug("Reissuing a managed certificate against its existing key",
				"subject", subject)
			return key, nil
		}
	}

	key, err := generateKey(c.keyConfigFor(m.Spec))
	if err != nil {
		return nil, fmt.Errorf("generating a key for %s: %w", subject, err)
	}
	return key, nil
}

// certSerialFromPEM returns the canonical serial of the first certificate in
// certPEM, in the same form serialHexStr produces everywhere else -- which is
// what revokeSerialLocked and the pending-supersession list both compare
// against.
func certSerialFromPEM(certPEM []byte) (string, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return "", fmt.Errorf("no PEM block")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", err
	}
	return serialHexStr(cert.SerialNumber), nil
}
