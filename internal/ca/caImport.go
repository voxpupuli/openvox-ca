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

package ca

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"time"

	"github.com/voxpupuli/vx-cadno/internal/storage"
)

// ImportCA imports an external CA cert/key into a storage directory. It is
// ImportCAWithOptions with no options set, so it never encrypts a plaintext
// key and refuses one over an encrypted key in storage; see there.
func ImportCA(ctx context.Context, store *storage.StorageService, certBundlePEM, keyPEM, crlPEM []byte) error {
	return ImportCAWithOptions(ctx, store, certBundlePEM, keyPEM, crlPEM, ImportCAOptions{})
}

// ImportCAOptions says how ImportCAWithOptions stores the CA key, and how long
// a CRL it signs is valid for.
type ImportCAOptions struct {
	// EncryptCAKey writes the key encrypted under the passphrase KeyPassphrase
	// resolves, through the encoder bootstrap uses, whatever form it was given
	// in.
	EncryptCAKey bool

	// KeyPassphrase is the passphrase source: for EncryptCAKey, and to decrypt
	// a key that is given encrypted.
	KeyPassphrase KeyPassphraseConfig

	// AllowPlaintextOverEncrypted lets a plaintext key replace an encrypted
	// one in storage. Without it that import is refused with
	// ErrPlaintextOverEncrypted.
	AllowPlaintextOverEncrypted bool

	// CRLValidity is how long the CRL the import signs, when none is given or
	// stored, stays valid: the server's crl_validity_days, which the import
	// cannot read for itself. Zero is the package default, CRLValidity.
	CRLValidity time.Duration
}

// ErrPlaintextOverEncrypted reports an import that would replace an encrypted
// CA key in storage with a plaintext one.
var ErrPlaintextOverEncrypted = errors.New("refusing to replace the encrypted CA key in storage with a plaintext one")

// ImportCAWithOptions imports an external CA cert/key into a storage
// directory. It validates the cert/key pair, writes the files, and initialises
// the serial and inventory files when they are absent.
//
// Supported key formats: RSA PKCS1 ("RSA PRIVATE KEY"), EC SEC1
// ("EC PRIVATE KEY"), PKCS8 ("PRIVATE KEY") for both RSA and ECDSA, and this
// CA's own encrypted form ("ENCRYPTED PRIVATE KEY"), which is decrypted under
// opts.KeyPassphrase so it can be checked against the certificate.
//
// The key is written encrypted when opts.EncryptCAKey is set or it was given
// encrypted: an encrypted key is never written back in plaintext. Otherwise it
// is written exactly as given. A plaintext key is refused over an encrypted one
// already in storage unless opts.AllowPlaintextOverEncrypted is set, because
// that import used to downgrade the at-rest key silently, and the only sign was
// the server's warning at its next start.
//
// crlPEM may be nil, meaning no --crl-chain was supplied. That leaves the stored
// CRL chain as it is, reordered so this CA's own block leads; a fresh empty CRL
// is generated only when storage holds none, and the import is refused when
// storage holds a chain with no CRL of ours to lead it. It used to overwrite
// with a generated CRL unconditionally, which destroyed both the ancestor blocks
// and every recorded revocation.
//
// The writes run under the bootstrap lock, which the stored-key check needs:
// the check that justifies writing a plaintext key has to see the key that
// write replaces. ImportCACertificate takes the same lock for the same span.
//
// This is a thin wrapper over ImportCAMaterial for the case where the CA's
// private key is a local PEM blob. When the key lives at a provider (an OpenBao
// Transit key, a PKCS#11 token) there is no blob to pass and callers use
// ImportCAMaterial directly with a crypto.Signer.
//
// This is an offline operation; no CA daemon is required.
func ImportCAWithOptions(ctx context.Context, store *storage.StorageService, certBundlePEM, keyPEM, crlPEM []byte, opts ImportCAOptions) error {
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return fmt.Errorf("private-key does not contain a valid PEM block")
	}

	// Encoded before anything is locked or written, so that a missing or
	// wrong passphrase refuses with storage untouched.
	var caKey crypto.Signer
	storedKeyPEM := keyPEM
	var err error
	if isEncryptedPEM(keyBlock) {
		caKey, err = decryptCAKey(keyBlock, opts.KeyPassphrase, store.CADir(), needImportedKeyEncrypted)
		if errors.Is(err, errNotOwnEnvelope) {
			return fmt.Errorf("failed to read CA private key: %w: decrypt it with `openssl pkey` "+
				"and import the plaintext key with --encrypt-ca-key", err)
		}
		if err != nil {
			return fmt.Errorf("failed to read CA private key: %w", err)
		}
		if storedKeyPEM, err = encodeCAKey(caKey, true, opts.KeyPassphrase, store.CADir(), needImportedKeyEncrypted); err != nil {
			return err
		}
	} else {
		caKey, err = parsePrivateKeyDER(keyBlock.Type, keyBlock.Bytes)
		if err != nil {
			return fmt.Errorf("failed to parse CA private key: %w", err)
		}
		if opts.EncryptCAKey {
			if storedKeyPEM, err = encodeCAKey(caKey, true, opts.KeyPassphrase, store.CADir(), needImportEncrypt); err != nil {
				return err
			}
		}
	}
	writingPlaintext := !opts.EncryptCAKey && !isEncryptedPEM(keyBlock)
	// The same zero-means-default rule as CRLValidityDuration, repeated
	// because an import has no CA instance to ask.
	crlValidity := opts.CRLValidity
	if crlValidity <= 0 {
		crlValidity = CRLValidity
	}

	lockCtx, cancel := context.WithTimeout(ctx, LockTimeout)
	defer cancel()
	return store.WithLock(lockCtx, lockNameBootstrap, func() error {
		if writingPlaintext && !opts.AllowPlaintextOverEncrypted {
			if err := refusePlaintextOverEncrypted(ctx, store, opts.KeyPassphrase); err != nil {
				return err
			}
		}
		if err := ImportCAMaterial(ctx, store, certBundlePEM, storedKeyPEM, crlPEM, caKey, crlValidity); err != nil {
			return err
		}
		if !writingPlaintext {
			logCAKeyStoredEncrypted()
		}
		return nil
	})
}

// refusePlaintextOverEncrypted returns ErrPlaintextOverEncrypted when storage
// holds an encrypted CA key. A stored key that cannot be read refuses too: the
// alternative is to guess it was not encrypted.
func refusePlaintextOverEncrypted(ctx context.Context, store *storage.StorageService, cfg KeyPassphraseConfig) error {
	stored, err := store.GetCAKey(ctx)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("reading the stored CA key before replacing it: %w", err)
	}
	if block, _ := pem.Decode(stored); !isEncryptedPEM(block) {
		return nil
	}
	return fmt.Errorf("%w: pass --encrypt-ca-key to keep it encrypted, with the passphrase in "+
		"--ca-key-passphrase-file or %s, or --allow-plaintext-ca-key if the key is meant to be "+
		"stored in plaintext from now on", ErrPlaintextOverEncrypted, cfg.EnvVar())
}

// ErrCACertExists reports that storage already holds a CA certificate and the
// caller did not ask to replace it.
var ErrCACertExists = errors.New("a CA certificate already exists")

// ErrCACertWrite wraps a failure to write the CA certificate blob, so callers
// can tell it apart from the validation and CRL failures that surround it.
// Guidance about read-only mounts is only ever right for this one.
var ErrCACertWrite = errors.New("writing the CA certificate")

// retryHint is how a caller finishes an import that failed after the CA
// certificate had already been written. It differs per entry point, and getting
// it wrong is worst precisely here: the operator reads it while storage is
// knowingly inconsistent, so a remedy their command rejects costs them a round
// trip at the least convenient moment.
type retryHint string

const (
	// retryWithForce suits ImportCACertificate, whose command has --force and
	// whose existing-certificate check would otherwise refuse the re-run.
	retryWithForce retryHint = "re-run this command with --force to finish the import"
	// retryPlain suits ImportCA: vx-cadno-ctl import has no --force flag, and
	// performs no existing-certificate check, so a plain re-run finishes the job.
	retryPlain retryHint = "re-run this command to finish the import"
)

// incompleteImportError annotates a failure that happened after the CA
// certificate was already written.
//
// What storage is left holding depends on where it stopped, in the order
// importCAMaterial writes: the CRL, the public key, the serial, the inventory.
// The worst case is a failed CRL write. The new certificate then stands beside
// the old CRL and the old public key, which is what lets a re-run recognise that
// CRL (see ownCRLSigners). Nothing refuses to start in that state: loadCA
// compares the key to the certificate, and loadCRLCache only warns about a CRL
// that is not ours. So a restarted replica comes up and serves a CRL no agent
// can verify against the CA certificate it just fetched. The operator has to
// know to act, which means the error has to say so.
//
// Re-running the import is the only remedy it offers, because it works wherever
// the import stopped. 'vx-cadno-ctl reissue-crl' does not: when the new
// certificate binds a different key and the CRL was not written, it refuses the
// stored CRL with ErrForeignStoredCRL.
func incompleteImportError(err error, retry retryHint) error {
	return fmt.Errorf("%w. The CA certificate has already been written, so storage is "+
		"now inconsistent: %s", err, retry)
}

// ImportCACertificate installs a CA certificate chain signed by an external
// parent, for a CA whose private key is held elsewhere — a Transit key, a
// PKCS#11 token, or a local blob this function never touches.
//
// signer proves the certificate binds this CA's key. When storage already holds
// a certificate the import is refused unless force is set, in which case the
// stored CRL is re-signed under the incoming certificate so it stays verifiable,
// and the stored CRLs of the CAs above it are kept (see ResignStoredCRL).
//
// The whole sequence runs under the bootstrap lock, which serialises it with
// another import, a migration and a starting replica. It does not hold off a
// revocation, which takes crl and never bootstrap. The re-sign therefore reads
// the stored CRL inside importCAMaterial's hold of crl, the one it is written
// back under: read any earlier, it lost whatever a running replica revoked in
// between (#881). Reporting whether a certificate was replaced lets the caller
// name the restart that must follow.
func ImportCACertificate(ctx context.Context, store *storage.StorageService, certBundlePEM []byte, signer crypto.Signer, crlValidity time.Duration, force bool) (replaced bool, err error) {
	certs, err := ParseCABundle(certBundlePEM)
	if err != nil {
		return false, fmt.Errorf("cert-bundle: %w", err)
	}
	if err := ValidateCABundleOrder(certs); err != nil {
		return false, fmt.Errorf("cert-bundle: %w", err)
	}
	if err := AssertSignerMatchesCert(certs[0], signer); err != nil {
		return false, err
	}

	lockCtx, cancel := context.WithTimeout(ctx, LockTimeout)
	defer cancel()
	err = store.WithLock(lockCtx, lockNameBootstrap, func() error {
		hasCert, err := store.HasCACert(ctx)
		if err != nil {
			return fmt.Errorf("checking for an existing CA certificate: %w", err)
		}
		if hasCert && !force {
			return fmt.Errorf("%w: refusing to replace it, because every certificate issued under the "+
				"current one stops verifying if the replacement does not chain to it. Pass --force if "+
				"that is intended", ErrCACertExists)
		}
		replaced = hasCert

		// The stored CRL was signed by the key being replaced and names the
		// subject being replaced; whether this import is a re-key, a re-subject
		// or both, nothing can verify it afterwards. Revocation entries are
		// carried across.
		incomingCRL := func() (ResignedChain, error) {
			if !hasCert {
				return ResignedChain{}, nil
			}
			return ResignStoredCRL(ctx, store, certs, signer, crlValidity)
		}
		return importCAMaterial(ctx, store, certBundlePEM, nil, incomingCRL, signer, crlValidity, retryWithForce)
	})
	if err != nil {
		return false, err
	}
	return replaced, nil
}

// ImportCAMaterial writes an externally-issued CA certificate bundle and its
// CRL into storage, after proving that signer holds the private key the leading
// certificate binds.
//
// signer is the proof, not the payload: it establishes that this CA will be
// able to sign under the certificate being imported. keyPEM is the payload and
// may be nil — when the key lives at a provider there is no blob to persist,
// and passing nil skips the key write entirely while leaving every other check
// in place. Callers holding a local key pass both; the two are redundant by
// construction in that case, and deliberately so, because the roles differ.
//
// crlPEM may be nil, in which case a fresh empty CRL is generated and signed
// with signer, valid for crlValidity.
func ImportCAMaterial(ctx context.Context, store *storage.StorageService, certBundlePEM, keyPEM, crlPEM []byte, signer crypto.Signer, crlValidity time.Duration) error {
	incomingCRL := func() (ResignedChain, error) { return ResignedChain{PEM: crlPEM}, nil }
	return importCAMaterial(ctx, store, certBundlePEM, keyPEM, incomingCRL, signer, crlValidity, retryPlain)
}

// importCAMaterial is ImportCAMaterial for a chain that may have to be made from
// the stored one. incomingCRL supplies the chain to import, if any, and what it
// left out of the stored one, for the log. It is called once, holding the crl
// lock the result is written under, so it may read the stored CRL and must not
// take that lock itself.
func importCAMaterial(ctx context.Context, store *storage.StorageService, certBundlePEM, keyPEM []byte, incomingCRL func() (ResignedChain, error), signer crypto.Signer, crlValidity time.Duration, retry retryHint) error {
	// --- Parse and validate the certificate bundle ---
	certs, err := ParseCABundle(certBundlePEM)
	if err != nil {
		return fmt.Errorf("cert-bundle: %w", err)
	}
	if err := ValidateCABundleOrder(certs); err != nil {
		return fmt.Errorf("cert-bundle: %w", err)
	}
	caCert := certs[0]

	// --- SECURITY: prove the signer holds the key this certificate binds ---
	if err := AssertSignerMatchesCert(caCert, signer); err != nil {
		return err
	}

	// --- Ensure directories exist ---
	if err := store.EnsureDirs(ctx); err != nil {
		return fmt.Errorf("failed to create CA directories: %w", err)
	}

	// --- Decide the CRL, then write everything, in one hold of the CRL lock ---
	//
	// The CRL is a read-modify-write, so a revocation landing between its read
	// and its write would be silently discarded, and the CRL number, which
	// metrics.md documents as monotonic, could repeat or regress. Re-import is
	// the documented way to refresh ancestor CRLs on a CA that has been issuing
	// for months, so that window is not hypothetical.
	//
	// The certificate and key writes sit between the two, inside the same hold,
	// because they cannot be undone: every way the CRL step can refuse (a chain
	// it will not accept, a signer that does not answer, the lock itself) has to
	// come before them, or it leaves a replaced certificate beside an untouched
	// old CRL. The cost is that a revocation on another replica waits for one CA
	// signature and at most four writes.
	//
	// The lock is cross-process on every backend since #187, so an import keeps
	// every revocation committed before it takes this lock, and one that arrives
	// later waits for it. The documentation still says to stop vx-cadno first.
	// GET /certificate/ca and the CRL GET read storage on every request and serve
	// the new material at once, but a running replica issues and answers OCSP from
	// the CA certificate, key and CRL it holds in memory, and nothing signals its
	// Kubernetes exporter when this rewrites the CRL (see writeCRLChain), so those
	// go on with what this replaces. Where the new certificate binds a different
	// key, such a replica also refuses every revocation until it restarts, with
	// ErrForeignStoredCRL.
	lockCtx, cancel := context.WithTimeout(ctx, LockTimeout)
	defer cancel()
	if err := store.WithLock(lockCtx, lockNameCRL, func() error {
		incoming, err := incomingCRL()
		if err != nil {
			return err
		}
		plan, superseded, changed, err := planCRLImport(ctx, store, incoming.PEM, caCert, signer, crlValidity)
		if err != nil {
			return err
		}

		// --- Write CA key, when there is one to write ---
		//
		// Nil when the key lives at a provider: import-ca-cert proves the
		// certificate binds the provider's key and never sees key material, so
		// there is no blob to store.
		if keyPEM != nil {
			if err := store.SaveCAKey(ctx, keyPEM); err != nil {
				return fmt.Errorf("failed to write CA key: %w", err)
			}
		}

		// --- Write CA cert (the whole bundle, root last) ---
		// Re-encoded from the parsed chain rather than passed through, so what is
		// stored and served is exactly what was validated. The DER is unchanged.
		//
		// This is the point of no return. Everything after it can still fail, and
		// a failure then leaves storage holding the new certificate beside
		// material signed under the old one — a state the next start only warns
		// about, because loadCA checks key-against-certificate and loadCRLCache
		// does not refuse a CRL that is not ours. So every later error is
		// annotated with what already landed and what fixes it; see
		// incompleteImportError.
		if err := store.SaveCACert(ctx, EncodeCABundle(certs)); err != nil {
			return fmt.Errorf("%w: %w", ErrCACertWrite, err)
		}

		// --- Write the CRL ---
		for _, crl := range incoming.Dropped {
			slog.Warn("Dropping a stored CRL that no certificate in the imported bundle signed",
				"issuer", crl.Issuer.String(), "crl_number", crl.Number)
		}
		if incoming.Superseded > 0 {
			slog.Warn("Discarding older stored copies of the CA certificate's own CRL",
				"discarded", incoming.Superseded)
		}
		if superseded > 0 {
			slog.Warn("Discarding superseded copies of the CA certificate's own CRL from the imported chain",
				"discarded", superseded, "kept_crl_number", plan[0].Number)
		}
		// Checked whether or not the chain changed, so every import shape gets it,
		// including the two that leave the stored CRL alone. These are pure reads
		// of the chain about to be published, and an import that changes nothing
		// still leaves a lapsed ancestor being served to every agent. This warning
		// is the detector at import time; once a server runs, the per-issuer
		// vx_cadno_crl_chain_next_update_timestamp_seconds series and its
		// VxCadnoUpstreamCRL* expiry alerts are the standing one.
		if len(plan) > 1 {
			warnAboutAncestors(plan[1:])
		}
		warnAboutMissingAncestors(certs[1:], plan)
		// Unchanged means the stored chain is already exactly what should be
		// there. Rewriting identical bytes would still bump the stored
		// modification time, and every agent would re-download a CRL that had not
		// changed.
		if changed {
			if err := writeCRLChain(ctx, store, plan); err != nil {
				return incompleteImportError(err, retry)
			}
		}

		// --- Write CA public key ---
		// Last, because until the CRL is written the old public key may be the
		// only thing left in storage that identifies it: see ownCRLSigners.
		//
		// savePubKeyPEM's marshalling half cannot fail here:
		// AssertSignerMatchesCert has already marshalled this same public
		// component to compare it with the certificate.
		if err := savePubKeyPEM(ctx, store, signer.Public()); err != nil {
			return incompleteImportError(fmt.Errorf("failed to write CA public key: %w", err), retry)
		}
		return nil
	}); err != nil {
		return err
	}

	// --- Initialise serial if absent ---
	hasSerial, err := store.HasSerial(ctx)
	if err != nil {
		return incompleteImportError(fmt.Errorf("checking serial: %w", err), retry)
	}
	if !hasSerial {
		if err := store.WriteSerial(ctx, "0001"); err != nil {
			return incompleteImportError(fmt.Errorf("failed to write serial: %w", err), retry)
		}
	}

	// --- Initialise inventory if absent ---
	if err := store.TouchInventory(ctx); err != nil {
		return incompleteImportError(fmt.Errorf("failed to create inventory: %w", err), retry)
	}

	return nil
}

// planCRLImport decides what the stored CRL chain should become, without
// writing anything, so a refusal cannot leave the cert and key already replaced.
// It returns the chain that will be published, how many superseded copies of our
// own CRL it discarded, and whether writing it would change anything: false means
// the stored chain is already correct and must be left alone. The chain is
// returned either way, because the caller's ancestor checks have to run on what is
// being served, not only on what is being written.
//
// The caller must hold the crl lock from before this reads the stored chain until
// the chain it returns is written.
//
// crlPEM may be nil, meaning the operator supplied no --crl-chain. That is not
// an instruction to discard the stored CRL: it used to generate a fresh empty
// one and overwrite, which on a CA that had been issuing for months destroyed
// every ancestor block this branch exists to preserve *and* every revocation
// recorded so far — silently, and looking entirely healthy afterwards, because
// block 0 was legitimately ours. Nothing supplied means nothing to change.
//
// A CRL of ours that has to be signed afresh, because neither crlPEM nor the
// store holds one, is valid for crlValidity: the setting the caller was handed.
// Both sites once passed the package default instead, so the configured
// validity reached only the re-signing path (#681).
func planCRLImport(ctx context.Context, store *storage.StorageService, crlPEM []byte,
	caCert *x509.Certificate, caKey crypto.Signer, crlValidity time.Duration,
) ([]*x509.RevocationList, int, bool, error) {
	stored, err := storedCRLChain(ctx, store)
	if err != nil {
		return nil, 0, false, err
	}

	if crlPEM == nil {
		if len(stored) > 0 {
			// Keep what is there. Reordering it is still worth doing, since a
			// foreign block 0 makes every reader answer revocation questions
			// from the wrong list.
			ordered, dropped, foundOurs := orderCRLChain(stored, caCert)
			if !foundOurs {
				return nil, 0, false, fmt.Errorf("the stored CRL chain contains no CRL signed by the CA certificate "+
					"being imported, and no --crl-chain was supplied to replace it: pass --crl-chain "+
					"with that CA certificate's own CRL, or remove the stored CRL to have a fresh empty one generated "+
					"(%d block(s) currently stored)", len(stored))
			}
			if sameCRLOrder(stored, ordered) {
				// Already exactly right: writing identical bytes would bump the
				// stored modification time and make every agent re-download.
				return ordered, dropped, false, nil
			}
			return ordered, dropped, true, nil
		}
		generated, err := newEmptyCRL(caCert, caKey, crlValidity)
		if err != nil {
			return nil, 0, false, err
		}
		return []*x509.RevocationList{generated}, 0, true, nil
	}

	// Every CRL block must parse. The blob is served verbatim to every agent,
	// and Puppet's default certificate_revocation = chain makes an agent parse
	// all of it, so an unparseable block further down would surface as a broken
	// CRL across the fleet rather than as an import error here.
	incoming, err := decodeCRLChain(crlPEM)
	if err != nil {
		return nil, 0, false, fmt.Errorf("crl-chain: %w", err)
	}
	if len(incoming) == 0 {
		return nil, 0, false, fmt.Errorf("crl-chain does not contain a valid X509 CRL PEM block")
	}

	// Every reader takes block 0 as this CA's own CRL, so put it there. An
	// operator assembling a chain by hand has no reason to know that, and
	// correcting it once at import is better than misreading it on every
	// subsequent load.
	ordered, superseded, foundOurs := orderCRLChain(incoming, caCert)
	if foundOurs {
		// A supplied chain is authoritative about *ancestors*, but not about which
		// copy of our own CRL is current. An operator assembling one bundle from a
		// backup directory can easily supply a stale export of ours alongside the
		// ancestors they meant to refresh, and writing it back regresses the CRL
		// number and un-publishes every revocation recorded since -- deleting the
		// only current copy, where the two adjacent cases (two copies in the
		// bundle, two in storage) merely choose between copies that both survive.
		//
		// So the same newest-wins rule applies across the two sources.
		if stale := ownCRLIn(stored, caCert); stale != nil && newerCRL(stale, ordered[0]) {
			slog.Warn("The supplied chain's copy of the CA certificate's CRL is older than the stored one; "+
				"keeping the stored copy",
				"supplied_crl_number", ordered[0].Number, "stored_crl_number", stale.Number)
			ordered[0] = stale
		}
	}
	if !foundOurs {
		// A chain of purely upstream CRLs is legitimate — an operator may
		// supply ancestors and expect this CA to issue its own. It is also how
		// someone refreshes ancestor CRLs with the tools available today, on a
		// CA that has been issuing for months.
		//
		// So prefer a CRL of ours already in storage over a fresh empty one.
		// Leading with an empty CRL would leave every reader taking block 0 and
		// concluding nothing is revoked, which looks entirely healthy and
		// silently un-revokes the fleet.
		ourCRL := ownCRLIn(stored, caCert)
		if ourCRL == nil {
			ourCRL, err = newEmptyCRL(caCert, caKey, crlValidity)
			if err != nil {
				return nil, 0, false, err
			}
		}
		ordered = append([]*x509.RevocationList{ourCRL}, ordered...)
	}
	// A supplied chain is authoritative, so it is always written -- even when it
	// happens to match, since the operator asked for it and the re-encode is
	// byte-identical anyway.
	return ordered, superseded, true, nil
}

// writeCRLChain persists a chain, re-encoded from the parsed blocks rather than
// passed through, so what is stored and served is exactly what was validated.
//
// Import-time write: it deliberately skips the crlNotify signal, which is not
// reachable from here (there is no CA instance). On a fresh import nothing is
// listening yet. On a live ancestor refresh that means consumers driven by the
// notification — the Kubernetes exporter above all — keep publishing the
// previous chain until the next re-sign or a restart, which the documentation
// says to follow the refresh with.
func writeCRLChain(ctx context.Context, store *storage.StorageService, chain []*x509.RevocationList) error {
	if err := store.UpdateCRL(ctx, encodeCRLChain(chain)); err != nil {
		return fmt.Errorf("failed to write CRL: %w", err)
	}
	return nil
}

// storedCRLChain returns the CRL blocks currently in storage.
//
// Absent is (nil, nil); anything else is an error. The distinction is the whole
// point: collapsing a failed read or an undecodable blob into "there is nothing
// stored" licenses the caller to overwrite with a fresh empty CRL, which
// discards every revocation recorded so far and leaves every reader concluding
// nothing is revoked. crlChainLocked draws the same line for the same reason,
// and the backend contract guarantees absence is reported as fs.ErrNotExist.
func storedCRLChain(ctx context.Context, store *storage.StorageService) ([]*x509.RevocationList, error) {
	existing, err := store.GetCRL(ctx)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("reading the stored CRL before replacing it: %w", err)
	}
	stored, err := decodeCRLChain(existing)
	if err != nil {
		return nil, fmt.Errorf("decoding the stored CRL before replacing it: %w", err)
	}
	return stored, nil
}

// sameCRLOrder reports whether two chains hold the same blocks in the same
// order. Pointer identity is enough: both slices come from one decode.
func sameCRLOrder(a, b []*x509.RevocationList) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// ownCRLIn returns the newest CRL in chain that cert signed, or nil when there is
// none.
//
// Newest, not first, and by the same newerCRL comparison orderCRLChain applies to
// an incoming bundle -- the two answer the same question about different inputs,
// and a stored blob can hold more than one block of ours. Builds of main before
// v1.0.0-alpha1 validated block 0 on import and then wrote the operator's bundle
// verbatim, so `--crl-chain stale.pem current.pem root.pem` is a stored shape
// this code has to read.
//
// Taking the first match there resolved to the stale copy, and an ancestors-only
// refresh -- the documented way to refresh ancestors -- then promoted it to block
// 0. The CRL number regresses and every revocation recorded after the stale
// export stops being published, silently: the import path emits no chain-length
// warning, and orderCRLChain's superseded warning only ever sees the incoming
// bundle, which holds none of ours on that path.
func ownCRLIn(chain []*x509.RevocationList, cert *x509.Certificate) *x509.RevocationList {
	var ours *x509.RevocationList
	for _, crl := range chain {
		if crlSignedBy(cert, crl) && (ours == nil || newerCRL(crl, ours)) {
			ours = crl
		}
	}
	return ours
}
