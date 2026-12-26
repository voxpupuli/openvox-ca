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
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"math/big"
	"slices"
	"strings"
	"time"

	"github.com/voxpupuli/vx-cadno/internal/storage"
)

// ParseCABundle decodes every CERTIFICATE block in bundlePEM, in file order.
//
// Blocks that are neither certificates nor private keys are skipped rather than
// rejected: an operator pasting a bundle exported from another tool may
// legitimately carry comments or textual certificate dumps, and refusing the
// whole file over an ignorable block would be unhelpful.
//
// A private-key block is rejected outright. The tolerated shape here is exactly
// the one `bao write pki/intermediate/generate/exported ... format=pem_bundle`
// produces, and the CA certificate is stored world-readable and served
// unauthenticated at GET /certificate/ca — so a key that slipped through would
// be published. Callers also re-encode from the parsed certificates before
// storing (see EncodeCABundle), but that is defence in depth: an operator who
// hands this command their private key deserves to be told, not silently
// filtered.
func ParseCABundle(bundlePEM []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	rest := bundlePEM
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if strings.Contains(block.Type, "PRIVATE KEY") {
			return nil, fmt.Errorf("bundle contains a %q block: supply only certificates, "+
				"as this file is stored world-readable and served to every agent", block.Type)
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parsing certificate %d in bundle: %w", len(certs)+1, err)
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("bundle contains no CERTIFICATE blocks")
	}
	return certs, nil
}

// EncodeCABundle renders certs back to a PEM blob in order.
//
// Storing this rather than the operator's file makes what is served identical
// to what was validated. The DER is untouched — each block is the certificate's
// own Raw — so the only thing lost is PEM commentary.
func EncodeCABundle(certs []*x509.Certificate) []byte {
	var buf bytes.Buffer
	for _, cert := range certs {
		_ = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	}
	return buf.Bytes()
}

// AssertSignerMatchesCert proves that signer holds the private key cert binds.
//
// This is the single check that makes importing a CA certificate without its
// private key safe: without it the CA could be left holding a certificate it
// cannot sign under, so every issuance would fail and every certificate already
// issued under the previous key would stop verifying. It is deliberately
// algorithm-agnostic — marshalled SubjectPublicKeyInfo compared byte for byte —
// rather than type-switching per algorithm.
//
// NIST 800-53: SC-12 (Cryptographic Key Establishment and Management)
func AssertSignerMatchesCert(cert *x509.Certificate, signer crypto.Signer) error {
	certPubDER, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil {
		return fmt.Errorf("failed to marshal cert public key: %w", err)
	}
	keyPubDER, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil {
		return fmt.Errorf("failed to marshal signing key's public component: %w", err)
	}
	if !bytes.Equal(certPubDER, keyPubDER) {
		return fmt.Errorf("the CA key does not match the certificate's public key: refusing to import a "+
			"certificate vx-cadno could not sign under (certificate subject %q)", cert.Subject.CommonName)
	}
	return nil
}

// ValidateCABundleOrder checks that certs is a complete certificate chain
// ordered nearest-first: certs[0] is this CA's own signing certificate, each
// entry is issued by the next, and the last is a self-signed root.
//
// The ordering is not a stylistic preference. loadCA parses only the first PEM
// block of the stored bundle and pins the CA key to it, so a bundle in any
// other order fails at startup. GET /certificate/ca serves the blob verbatim,
// and that order is what a Puppet agent expects in its localcacert.
//
// A complete chain to a self-signed root is mandatory. Allowing a bundle to
// stop at an intermediate would leave the CRL chain unverifiable (nothing in
// the bundle could check the root's CRL, which is the one an agent most needs
// for full-chain revocation checking) and would make an export scope promising
// a trust anchor return an intermediate instead.
func ValidateCABundleOrder(certs []*x509.Certificate) error {
	if len(certs) == 0 {
		return fmt.Errorf("bundle contains no certificates")
	}

	if !certs[0].IsCA {
		return fmt.Errorf("first certificate in bundle (%q) is not a CA certificate (IsCA=false); "+
			"the bundle must start with the CA certificate itself",
			certs[0].Subject.CommonName)
	}

	// A parent that signs with the wrong profile produces a certificate that
	// installs cleanly and then cannot do the job: no keyCertSign means every
	// certificate this CA issues is rejected by a conforming verifier, and no
	// cRLSign means the same for every CRL it publishes. Both are worth failing
	// the import over, because the alternative is discovering it fleet-wide.
	//
	// A KeyUsage of zero means the extension is absent, which RFC 5280 leaves
	// unconstrained; only an extension that is present and omits the bit is a
	// refusal. pathlen:0 is deliberately not checked — it permits issuing
	// end-entity certificates and forbids issuing further CAs, which is exactly
	// what vx-cadno does, so it is the correct profile rather than a fault.
	// Validity is checked for the same reason the profile is, and the argument
	// is if anything stronger: a certificate outside its window installs
	// cleanly and is then rejected by every agent verifying the chain. Only
	// certs[0] is ever checked again afterwards (at issuance, by
	// signing.go), so an expired issuer or root further up the bundle would
	// never be noticed here at all — it would surface as chain-verification
	// failures across the fleet, after the bundle had been written and served.
	// Realistic causes are mundane: a stale root.pem copy, an offline root past
	// its window, a parent that silently truncated the requested ttl.
	now := time.Now()
	for i, cert := range certs {
		which := fmt.Sprintf("certificate %d in bundle (%q)", i+1, cert.Subject.CommonName)
		if i == 0 {
			which = fmt.Sprintf("first certificate in bundle (%q)", cert.Subject.CommonName)
		}
		if now.Before(cert.NotBefore) {
			return fmt.Errorf("%s is not valid until %s; check the clock on this host and the "+
				"validity the parent CA issued", which, cert.NotBefore.UTC().Format(time.RFC3339))
		}
		if now.After(cert.NotAfter) {
			return fmt.Errorf("%s expired at %s; every agent would reject the chain, so it is "+
				"refused here rather than fleet-wide", which, cert.NotAfter.UTC().Format(time.RFC3339))
		}
	}

	// The same argument for the key the certificate binds: one this CA cannot
	// sign with installs cleanly too. See checkCAKeyType. It is checked here
	// rather than at each import's write so that import-ca-cert --out, which
	// validates and writes nothing, refuses it as well.
	if err := checkCAKeyType(certs[0].PublicKey); err != nil {
		return fmt.Errorf("first certificate in bundle (%q): %w", certs[0].Subject.CommonName, err)
	}

	if ku := certs[0].KeyUsage; ku != 0 {
		if ku&x509.KeyUsageCertSign == 0 {
			return fmt.Errorf("first certificate in bundle (%q) has a KeyUsage extension without keyCertSign, "+
				"so it cannot issue certificates; ask the parent CA to re-issue it with a CA profile",
				certs[0].Subject.CommonName)
		}
		if ku&x509.KeyUsageCRLSign == 0 {
			return fmt.Errorf("first certificate in bundle (%q) has a KeyUsage extension without cRLSign, "+
				"so it cannot publish a revocation list; ask the parent CA to re-issue it with a CA profile",
				certs[0].Subject.CommonName)
		}
	}

	for i := 0; i < len(certs)-1; i++ {
		child, parent := certs[i], certs[i+1]
		if !parent.IsCA {
			return fmt.Errorf("certificate %d in bundle (%q) is not a CA certificate but is used as an issuer",
				i+2, parent.Subject.CommonName)
		}
		if err := child.CheckSignatureFrom(parent); err != nil {
			return fmt.Errorf("certificate %d in bundle (%q) is not signed by certificate %d (%q): %w; "+
				"the bundle must be ordered nearest-first, ending with the root",
				i+1, child.Subject.CommonName, i+2, parent.Subject.CommonName, err)
		}
	}

	root := certs[len(certs)-1]
	if err := root.CheckSignatureFrom(root); err != nil {
		return fmt.Errorf("the last certificate in the bundle (%q) is not self-signed, so the chain does not "+
			"reach a root; supply the complete chain including the root certificate", root.Subject.CommonName)
	}

	return nil
}

// ResignedChain is what ResignStoredCRL made of the stored CRL chain.
type ResignedChain struct {
	PEM []byte // the chain to import, or nil when storage holds no CRL yet
	// Dropped are the stored CRLs that neither the new bundle nor any identity of
	// ours signed.
	Dropped []*x509.RevocationList
	// Superseded counts the stored CRLs of ours left out altogether because the
	// store held a newer one from the same signer.
	Superseded int
}

// ResignStoredCRL prepares the stored CRL chain for the CA certificate that
// certs leads. It re-signs our own revocations under certs[0] and signer in a CRL
// with a higher number, and keeps the CRL of every CA that certs lists above
// ours. It drops the rest, which nothing in the new bundle can verify.
//
// Replacing a CA certificate invalidates our stored CRL: it was signed by the
// key being replaced and names the subject being replaced, so no agent can
// verify it against the certificate it now fetches. Nothing repairs that later.
// At the next start loadCRLCache only warns, and readStoredCRL refuses the CRL
// with ErrForeignStoredCRL when the key changed, which stops every revocation.
// So the re-sign has to happen here, at the import. The revocations the CRL
// records are still meaningful, because they name serials this CA issued, so
// they are carried across rather than discarded.
//
// Ours is found by signature, never by position. A store can hold a parent's
// CRL first, and re-signing that one published the parent's revocations as ours
// and lost our own (#882). When none is ours this fails with errNoOwnStoredCRL,
// because every other answer un-revokes certificates without saying so. For the
// same reason it fails with errDamagedStoredCRL when a stored CRL does not decode,
// or names one of our keys but has a signature that does not match, since the
// damaged one may be the one with our revocations.
//
// More than one signer can be ours. After a re-key whose new certificate the old
// one signed, the store holds a CRL from each, and rolling back makes both ours.
// CRL numbers order one signer's CRLs and mean nothing between two, so the newest
// from each signer counts, and their entries are merged: choosing between them
// would un-revoke whatever only the other one listed. A serial that both list
// keeps the date and reason from the certificate being imported.
//
// The caller must hold the crl lock from before this reads the stored CRL until
// the chain it returns is written, or a revocation made in between is lost
// (#881).
func ResignStoredCRL(ctx context.Context, store *storage.StorageService, certs []*x509.Certificate, signer crypto.Signer, validity time.Duration) (ResignedChain, error) {
	var result ResignedChain
	existing, err := store.GetCRL(ctx)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return result, nil
		}
		return result, fmt.Errorf("reading the existing CRL: %w", err)
	}
	stored, err := decodeCRLChain(existing)
	if err != nil {
		return result, fmt.Errorf("%w: parsing the existing CRL: %w", errDamagedStoredCRL, err)
	}
	// pem.Decode passes over a block it cannot decode without saying so.
	markers := max(bytes.Count(existing, []byte("-----BEGIN X509 CRL-----")),
		bytes.Count(existing, []byte("-----END X509 CRL-----")))
	if markers > len(stored) {
		return result, fmt.Errorf("%w (%d of %d)", errDamagedStoredCRL, markers-len(stored), markers)
	}
	if len(stored) == 0 {
		return result, fmt.Errorf("%w: it is not PEM-encoded", errDamagedStoredCRL)
	}

	identities, err := ownCRLSigners(ctx, store, certs[0])
	if err != nil {
		return result, err
	}
	newest := make(map[*x509.Certificate]*x509.RevocationList, len(identities))
	chain := []*x509.RevocationList{nil} // ours, once it is signed below
	for _, crl := range stored {
		// Tested for ours too: when the new certificate was signed by the one it
		// replaces, that one is now a CA above ours and still needs its CRL.
		kept := signedByAny(certs[1:], crl)
		if kept {
			chain = append(chain, crl)
		}
		identity := signerOf(identities, crl)
		if identity == nil {
			if kept {
				continue
			}
			if namesKeyOf(identities, crl) {
				return ResignedChain{}, fmt.Errorf("%w (1 of %d): it names the CA key, but its signature does not match",
					errDamagedStoredCRL, len(stored))
			}
			result.Dropped = append(result.Dropped, crl)
			continue
		}
		previous := newest[identity]
		if previous != nil && !kept {
			result.Superseded++
		}
		if previous == nil || newerCRL(crl, previous) {
			newest[identity] = crl
		}
	}
	if len(newest) == 0 {
		return ResignedChain{}, fmt.Errorf("%w (%d stored)", errNoOwnStoredCRL, len(stored))
	}

	// Above every number of ours, so it is also above the last one that agents
	// saw from the certificate being imported, when that is one of the signers.
	number := new(big.Int)
	var entries []x509.RevocationListEntry
	merged := make(map[string]bool)
	for _, identity := range identities {
		crl := newest[identity]
		if crl == nil {
			continue
		}
		if crl.Number != nil && crl.Number.Cmp(number) > 0 {
			number.Set(crl.Number)
		}
		for _, entry := range crl.RevokedCertificateEntries {
			if serial := entry.SerialNumber.String(); !merged[serial] {
				merged[serial] = true
				entries = append(entries, entry)
			}
		}
	}
	now := time.Now().UTC()
	template := &x509.RevocationList{
		Number:                    number.Add(number, big.NewInt(1)),
		RevokedCertificateEntries: entries,
		ThisUpdate:                now,
		NextUpdate:                now.Add(validity),
	}
	der, err := x509.CreateRevocationList(rand.Reader, template, certs[0], signer)
	if err != nil {
		return ResignedChain{}, fmt.Errorf("re-signing the CRL under the imported certificate: %w", err)
	}
	if chain[0], err = x509.ParseRevocationList(der); err != nil {
		return ResignedChain{}, fmt.Errorf("parsing the re-signed CRL: %w", err)
	}
	result.PEM = encodeCRLChain(chain)
	return result, nil
}

// errNoOwnStoredCRL reports stored CRLs of which none can be shown to be ours.
var errNoOwnStoredCRL = errors.New("no stored CRL was signed by the CA certificate being imported or by the " +
	"one it replaces, so this deployment's own revocations cannot be told from another CA's and nothing has " +
	"been changed: if an older CA key signed the CRL, restore that public key beside it; otherwise " + storedCRLRemedy)

// errDamagedStoredCRL reports a stored CRL that is not intact.
var errDamagedStoredCRL = errors.New("part of the stored CRL is damaged and may hold this deployment's " +
	"revocations, so nothing has been changed: " + storedCRLRemedy)

const storedCRLRemedy = "restore the CRL from a backup, or delete the stored CRL to start an empty one, " +
	"which accepts every revoked certificate again (docs/operator-cli.md says how on each backend)"

// namesKeyOf reports whether crl's authority key identifier is that of one of
// certs. For a CRL that none of them signed, that means damage: a changed byte in
// a serial or the signature still parses.
//
// It is only good for refusing a CRL. crlSignedBy says why a key identifier must
// never accept one. The extension is optional, and a signer known only by its
// public key has no identifier, so two absent ones are not a match.
//
// So a damaged CRL is missed when it names no key, or when only the stored public
// key could have identified its signer. The second needs a rollback that stopped
// part-way, then damage before the retry. The identifier cannot be worked out from
// the key instead, because whatever signed the certificate chose how to derive it.
func namesKeyOf(certs []*x509.Certificate, crl *x509.RevocationList) bool {
	return len(crl.AuthorityKeyId) > 0 && slices.ContainsFunc(certs, func(cert *x509.Certificate) bool {
		return bytes.Equal(cert.SubjectKeyId, crl.AuthorityKeyId)
	})
}

// ownCRLSigners returns what our stored CRL may have been signed by, for an
// import of cert: cert itself, when the key is unchanged; the stored CA
// certificate, when it is not; and the stored CA public key.
//
// The public key is for finishing an import that stopped after it wrote the CA
// certificate. The stored certificate is then already cert, and if the key
// changed too, only the public key still belongs to the CRL, because
// importCAMaterial writes it last.
//
// A stored certificate or public key that does not parse is passed over with a
// warning rather than refused, because this may be the import that repairs it.
func ownCRLSigners(ctx context.Context, store *storage.StorageService, cert *x509.Certificate) ([]*x509.Certificate, error) {
	signers := []*x509.Certificate{cert}

	bundle, err := store.GetCACert(ctx)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("reading the stored CA certificate to find our own CRL: %w", err)
	}
	if err == nil {
		if stored, err := ParseCABundle(bundle); err == nil {
			signers = append(signers, stored[0])
		} else {
			slog.Warn("The stored CA certificate cannot be read, so it cannot help to find the CA certificate's own CRL",
				"error", err)
		}
	}

	pubPEM, err := store.GetCAPubKey(ctx)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("reading the stored CA public key to find our own CRL: %w", err)
	}
	if err == nil {
		if holder, err := publicKeyHolder(pubPEM); err == nil {
			signers = append(signers, holder)
		} else {
			slog.Warn("The stored CA public key cannot be read, so it cannot help to find the CA certificate's own CRL",
				"error", err)
		}
	}
	return signers, nil
}

// publicKeyHolder wraps a PEM public key in the least certificate that a CRL
// signature can be checked against.
func publicKeyHolder(pubPEM []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(pubPEM)
	if block == nil {
		return nil, errors.New("not PEM-encoded")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	holder := &x509.Certificate{PublicKey: pub, BasicConstraintsValid: true, IsCA: true}
	switch pub.(type) {
	case *rsa.PublicKey:
		holder.PublicKeyAlgorithm = x509.RSA
	case *ecdsa.PublicKey:
		holder.PublicKeyAlgorithm = x509.ECDSA
	default:
		return nil, fmt.Errorf("unsupported key type %T", pub)
	}
	return holder, nil
}
