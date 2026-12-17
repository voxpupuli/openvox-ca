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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"

	"github.com/voxpupuli/openvox-ca/internal/storage"
)

// ErrKeyPolicy is wrapped by validatePublicKey when a presented or submitted
// public key fails the CA's key-strength policy. It lets callers distinguish a
// client-actionable rejection (re-key with a stronger key) from an internal
// fault, so the HTTP layer can answer 4xx rather than 5xx.
var ErrKeyPolicy = errors.New("public key does not meet the CA key-strength policy")

// KeyAlgo identifies the asymmetric key algorithm to use when generating a key.
type KeyAlgo string

const (
	KeyAlgoRSA   KeyAlgo = "rsa"
	KeyAlgoECDSA KeyAlgo = "ecdsa"
)

// KeyConfig describes the algorithm and size used when generating a key.
//
// For RSA, Size is the bit length: 2048, 3072, or 4096.
// For ECDSA, Size selects the NIST curve: 256 (P-256), 384 (P-384), or 521 (P-521).
// A zero Size takes the key role's default: resolveKeyConfig fills it for the
// CA key (RSA: 4096) and leaf keys (RSA: 2048), and an ECDSA key of either role
// gets DefaultECDSASize (P-384). generateKey falls back to RSA 4096 or P-384
// for a config that reaches it unresolved, as a managed certificate's
// `key_algo: ecdsa` with no `key_size` does. A zero Algo defaults to RSA.
type KeyConfig struct {
	Algo KeyAlgo
	Size int
}

// DefaultCAKeyConfig is the built-in key config for new CA certificates.
var DefaultCAKeyConfig = KeyConfig{Algo: KeyAlgoRSA, Size: 4096}

// DefaultLeafKeyConfig is the built-in key config for leaf certificates
// issued via server-side key generation (Generate).
var DefaultLeafKeyConfig = KeyConfig{Algo: KeyAlgoRSA, Size: 2048}

// DefaultECDSASize is the curve an ECDSA key gets when no size is set, in every
// role: the CA key, leaf keys and managed certificates alike.
//
// P-384 rather than P-256 since #768. NSA's December 2026 guidance reportedly
// flags elliptic curves other than P-384 and P-521, and Go 1.27.5 moved P-384
// and P-521 ahead of X25519 and P-256 in its default TLS groups. An explicit
// size of 256 still gives P-256, and no existing key changes: this decides only
// what a new key is generated with.
const DefaultECDSASize = 384

// ValidateKeyConfig returns an error if cfg contains an unsupported algorithm or
// key size. A zero Algo is treated as RSA; a zero Size is accepted (the
// algorithm-specific default is applied by generateKey).
func ValidateKeyConfig(cfg KeyConfig) error {
	algo := cfg.Algo
	if algo == "" {
		algo = KeyAlgoRSA
	}
	switch algo {
	case KeyAlgoRSA:
		if cfg.Size == 0 {
			return nil // default will be applied
		}
		if cfg.Size < 2048 {
			return fmt.Errorf("RSA key size %d is below the minimum of 2048 bits", cfg.Size)
		}
		if cfg.Size != 2048 && cfg.Size != 3072 && cfg.Size != 4096 {
			return fmt.Errorf("unsupported RSA key size %d (must be 2048, 3072, or 4096)", cfg.Size)
		}
	case KeyAlgoECDSA:
		if cfg.Size == 0 {
			return nil // DefaultECDSASize will be applied
		}
		if cfg.Size != 256 && cfg.Size != 384 && cfg.Size != 521 {
			return fmt.Errorf("unsupported ECDSA key size %d (must be 256, 384, or 521)", cfg.Size)
		}
	default:
		return fmt.Errorf("unsupported key algorithm %q (must be %q or %q)", cfg.Algo, KeyAlgoRSA, KeyAlgoECDSA)
	}
	return nil
}

// ErrCAKeyType is wrapped by checkCAKeyType when the CA's own key is of a type
// openvox-ca does not sign with.
var ErrCAKeyType = errors.New("unsupported CA key type")

// checkCAKeyType refuses a CA key that is neither RSA nor ECDSA.
//
// ca_key_algo can only create those two, but a PKCS#8 key placed in the cadir or
// imported alongside a certificate can be anything crypto/x509 parses, Ed25519
// included. Such a key signs with crypto.Hash(0), which the isolated signer
// refuses (see checkSignRequest in internal/signer), and x/crypto/ocsp signs
// with RSA and ECDSA alone. So a CA holding one would issue under
// --single-process and fail every signature in the default topology. loadCA,
// ValidateCABundleOrder and BuildCSR call this, which makes that a single error
// at startup, at import or before a parent is asked to sign, in every topology.
//
// Only the type is checked. Size and curve are left as they are: every RSA key
// signs with SHA-256 and every curve crypto/x509 accepts with SHA-256 or
// longer, all of which the signer allows.
func checkCAKeyType(pub crypto.PublicKey) error {
	switch pub.(type) {
	case *rsa.PublicKey, *ecdsa.PublicKey:
		return nil
	default:
		return fmt.Errorf("%w: the CA key is %T, and openvox-ca signs only with RSA or ECDSA keys", ErrCAKeyType, pub)
	}
}

// caKeyP256Advice is what an operator is told about a CA whose key is ECDSA
// P-256 (#768).
const caKeyP256Advice = "The CA key is ECDSA P-256. It works and nothing needs changing now, " +
	"but P-384 or P-521 is the stronger choice for a CA in long service. A CA key cannot be " +
	"changed in place: moving off P-256 means a new CA and re-enrolling every agent."

// CAKeyAdvice returns advice about pub, a CA certificate's public key, and the
// curve it concerns, or two empty strings when there is nothing to say. Today
// that is an ECDSA P-256 key, and only that: it is still accepted everywhere,
// and the advice is that the next CA should be stronger, not that this one is
// broken.
//
// Judged from the certificate's key rather than from ca_key_algo and
// ca_key_size, because those describe only a CA this process would bootstrap.
// A CA bootstrapped before the P-384 default, imported, mounted from outside or
// held at a key provider is P-256 whatever the configuration says now, and an
// explicit `ca_key_size: 256` is still a P-256 CA.
//
// The serving process logs it once per start (see LogCAKeyAdvice), and the two
// import commands print it when they install such a certificate.
func CAKeyAdvice(pub crypto.PublicKey) (advice, curve string) {
	if k, ok := pub.(*ecdsa.PublicKey); ok && k.Curve == elliptic.P256() {
		return caKeyP256Advice, k.Curve.Params().Name
	}
	return "", ""
}

// LogCAKeyAdvice logs CAKeyAdvice for the loaded CA certificate at WARN, with
// the curve as a field. It says nothing before Init has loaded a certificate.
//
// The caller decides where it runs. The server calls it in the serving process
// (the frontend, or the single process), after Init, so a default topology
// says it once rather than once more from the signer child, and the offline
// subcommands, which also call Init, stay quiet.
func (c *CA) LogCAKeyAdvice() {
	c.mu.RLock()
	cert := c.CACert
	c.mu.RUnlock()
	if cert == nil {
		return
	}
	if advice, curve := CAKeyAdvice(cert.PublicKey); advice != "" {
		slog.Warn(advice, "curve", curve)
	}
}

// validatePublicKey enforces the CA's key-strength policy on a client-submitted
// public key, mirroring ValidateKeyConfig (which governs server-side key
// generation): RSA keys must be at least 2048 bits, and ECDSA keys must use an
// approved NIST curve (P-256, P-384, or P-521). Any other key type or weaker
// parameter is rejected so the CA never issues a certificate over a weak key.
func validatePublicKey(pub crypto.PublicKey) error {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if bits := k.N.BitLen(); bits < 2048 {
			return fmt.Errorf("%w: RSA public key size %d is below the minimum of 2048 bits", ErrKeyPolicy, bits)
		}
		return nil
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256(), elliptic.P384(), elliptic.P521():
			return nil
		default:
			name := "unknown"
			if k.Curve != nil {
				name = k.Curve.Params().Name
			}
			return fmt.Errorf("%w: unsupported ECDSA curve %q (must be P-256, P-384, or P-521)", ErrKeyPolicy, name)
		}
	default:
		return fmt.Errorf("%w: unsupported public key type %T (must be RSA >= 2048 bits or ECDSA P-256/P-384/P-521)", ErrKeyPolicy, pub)
	}
}

// resolveKeyConfig completes cfg, one of the CA's own key settings, from def,
// that setting's built-in default. Each half falls back on its own: nothing
// set is def; a size alone is that size of RSA, the default algorithm; and an
// algorithm alone is that algorithm at def's size when it is def's algorithm,
// or at its own built-in (DefaultECDSASize) when it is not. An unknown
// algorithm is left as it is, for ValidateKeyConfig to refuse.
//
// It exists because the two halves were once resolved as a pair, which
// dropped whichever one was set alone (#681): `ca_key_size: 2048` bootstrapped
// an RSA-4096 CA, and `leaf_key_algo: rsa` generated RSA-4096 leaves rather
// than the documented 2048, because generateKey's own zero-size default is the
// CA's. A managed certificate's key_algo and key_size do not come through here:
// they inherit as a pair, and the half left unset takes the algorithm's own
// built-in, as docs/configuration.md documents.
func resolveKeyConfig(cfg, def KeyConfig) KeyConfig {
	if cfg.Algo == "" {
		if cfg.Size == 0 {
			return def
		}
		cfg.Algo = KeyAlgoRSA
	}
	if cfg.Size == 0 {
		switch cfg.Algo {
		case def.Algo:
			cfg.Size = def.Size
		case KeyAlgoECDSA:
			cfg.Size = DefaultECDSASize
		}
	}
	return cfg
}

// caKeyConfig resolves the algorithm and size this CA bootstraps its own key
// with, from CAKeyConfig and DefaultCAKeyConfig.
func (c *CA) caKeyConfig() KeyConfig {
	return resolveKeyConfig(c.CAKeyConfig, DefaultCAKeyConfig)
}

// leafKeyConfig resolves the algorithm and size this CA generates leaf keys
// with, from LeafKeyConfig and DefaultLeafKeyConfig.
//
// One definition, because there were briefly two. The managed path tested
// Algo-or-Size while this one tested Algo alone, and they disagreed about
// `leaf_key_size: 4096` with no `leaf_key_algo` -- accepted by the server's own
// config validation, and yielding RSA 2048 down one path and RSA 4096 down the
// other on a single CA. A defaulting rule with two copies is a rule that has
// already drifted.
func (c *CA) leafKeyConfig() KeyConfig {
	return resolveKeyConfig(c.LeafKeyConfig, DefaultLeafKeyConfig)
}

// generateKey creates a fresh private key according to cfg.
// RSA with Size 0 defaults to 4096 bits; ECDSA with Size 0 defaults to
// DefaultECDSASize (P-384).
func generateKey(cfg KeyConfig) (crypto.Signer, error) {
	if err := ValidateKeyConfig(cfg); err != nil {
		return nil, err
	}
	algo := cfg.Algo
	if algo == "" {
		algo = KeyAlgoRSA
	}
	switch algo {
	case KeyAlgoRSA:
		// One literal per size rather than passing cfg.Size through, so the
		// key size reaching rsa.GenerateKey is visibly one of the three this
		// CA allows. CodeQL's go/weak-crypto-key cannot see ValidateKeyConfig
		// as the bound, and once the resolver began writing 256 (the P-256
		// size) into Size it reported that as an RSA key size.
		switch cfg.Size {
		case 0, 4096:
			return rsa.GenerateKey(rand.Reader, 4096)
		case 3072:
			return rsa.GenerateKey(rand.Reader, 3072)
		case 2048:
			return rsa.GenerateKey(rand.Reader, 2048)
		default:
			// Already caught by ValidateKeyConfig; unreachable.
			return nil, fmt.Errorf("unsupported RSA key size %d", cfg.Size)
		}
	case KeyAlgoECDSA:
		var curve elliptic.Curve
		switch cfg.Size {
		case 256:
			curve = elliptic.P256()
		case 0, DefaultECDSASize:
			curve = elliptic.P384()
		case 521:
			curve = elliptic.P521()
		}
		return ecdsa.GenerateKey(curve, rand.Reader)
	default:
		// Already caught by ValidateKeyConfig; unreachable.
		return nil, fmt.Errorf("unsupported key algorithm %q", cfg.Algo)
	}
}

// NewKeyLike generates a private key of the same algorithm as pub, for a
// client re-keying a certificate (openvox-ca-ctl renew). An RSA key gets the
// smallest size this CA generates that is at least its own -- so one below the
// 2048-bit floor comes back at 2048, and one above 4096 at 4096; an ECDSA key
// keeps its curve. Any other key is refused with ErrKeyPolicy, as
// validatePublicKey would refuse it. The key is returned with its PEM encoding,
// in the form the CA writes its own.
func NewKeyLike(pub crypto.PublicKey) (crypto.Signer, []byte, error) {
	var cfg KeyConfig
	switch k := pub.(type) {
	case *rsa.PublicKey:
		size := 4096
		for _, s := range []int{2048, 3072} {
			if k.N.BitLen() <= s {
				size = s
				break
			}
		}
		cfg = KeyConfig{Algo: KeyAlgoRSA, Size: size}
	case *ecdsa.PublicKey:
		if err := validatePublicKey(k); err != nil {
			return nil, nil, err
		}
		cfg = KeyConfig{Algo: KeyAlgoECDSA, Size: k.Curve.Params().BitSize}
	default:
		return nil, nil, validatePublicKey(pub)
	}
	key, err := generateKey(cfg)
	if err != nil {
		return nil, nil, err
	}
	keyPEM, err := marshalPrivateKeyPEM(key)
	if err != nil {
		return nil, nil, err
	}
	return key, keyPEM, nil
}

// marshalPrivateKeyPEM returns the PEM encoding of a private key.
// RSA keys use PKCS1 format ("RSA PRIVATE KEY").
// ECDSA keys use SEC 1 format ("EC PRIVATE KEY").
// Any other key type falls back to PKCS8 ("PRIVATE KEY").
func marshalPrivateKeyPEM(key crypto.Signer) ([]byte, error) {
	switch k := key.(type) {
	case *rsa.PrivateKey:
		return pem.EncodeToMemory(&pem.Block{
			Type:  "RSA PRIVATE KEY",
			Bytes: x509.MarshalPKCS1PrivateKey(k),
		}), nil
	case *ecdsa.PrivateKey:
		der, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			return nil, fmt.Errorf("marshaling EC private key: %w", err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), nil
	default:
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return nil, fmt.Errorf("marshaling private key as PKCS8: %w", err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
	}
}

// subjectKeyIDFromPublicKey computes the 20-byte SubjectKeyIdentifier as the
// SHA-1 of the SubjectPublicKeyInfo DER encoding of pub (RFC 5280 §4.2.1.2).
// This method works for both RSA and ECDSA public keys.
func subjectKeyIDFromPublicKey(pub crypto.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("marshaling public key for SubjectKeyIdentifier: %w", err)
	}
	h := sha1.Sum(der)
	return h[:], nil
}

// parsePrivateKeyDER parses a PEM block's DER bytes into a crypto.Signer.
// Supports RSA PKCS1, EC SEC1, PKCS8, and falls back to trying PKCS1 then
// PKCS8 for unrecognized PEM types.
func parsePrivateKeyDER(blockType string, der []byte) (crypto.Signer, error) {
	switch blockType {
	case "RSA PRIVATE KEY":
		k, err := x509.ParsePKCS1PrivateKey(der)
		if err != nil {
			return nil, fmt.Errorf("failed to parse RSA PKCS1 private key: %w", err)
		}
		return k, nil
	case "EC PRIVATE KEY":
		k, err := x509.ParseECPrivateKey(der)
		if err != nil {
			return nil, fmt.Errorf("failed to parse EC private key: %w", err)
		}
		return k, nil
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(der)
		if err != nil {
			return nil, fmt.Errorf("failed to parse PKCS8 private key: %w", err)
		}
		signer, ok := k.(crypto.Signer)
		if !ok {
			return nil, fmt.Errorf("PKCS8 private key does not implement crypto.Signer")
		}
		return signer, nil
	default:
		// Try PKCS1 and PKCS8 regardless of header for maximum compatibility
		// with keys generated by external tools.
		if k1, err1 := x509.ParsePKCS1PrivateKey(der); err1 == nil {
			return k1, nil
		} else if k8, err8 := x509.ParsePKCS8PrivateKey(der); err8 == nil {
			signer, ok := k8.(crypto.Signer)
			if !ok {
				return nil, fmt.Errorf("PKCS8 private key does not implement crypto.Signer")
			}
			return signer, nil
		} else {
			return nil, fmt.Errorf("unrecognized PEM type %q (PKCS1: %v; PKCS8: %v)", blockType, err1, err8)
		}
	}
}

// savePubKeyPEM writes pub to storage as the CA public key blob, in the PEM
// encoding docs/development/storage-internals.md describes (`ca_pub.pem`, block
// type "PUBLIC KEY").
//
// One encoder for the three paths that write it — bootstrap, import, and the
// backfill in seedSupportingState — because the encoding is a stored-format
// contract the documentation makes promises about, and three copies would mean
// three places to change it and two chances to miss one. The public component
// itself differs per caller by design (a freshly generated key, the signer that
// proved custody at import, the established certificate's own key), so it is a
// parameter; so is the error context, which each caller wraps for itself.
//
// The marshalling half is defence in depth rather than a case any caller can
// reach: each one has already had this same public component marshalled, and
// the failure reported, before it gets here — by x509.CreateCertificate for
// bootstrapCA, by AssertSignerMatchesCert for the import, and by loadCA's own
// key-matching check for the backfill in seedSupportingState. loadCA skips that
// check under an ExternalSigner, which costs nothing here because
// finishLoadExisting returns before it can reach the backfill in that mode.
// Callers therefore report a failure as a write failure, which is the only half
// that can actually occur.
func savePubKeyPEM(ctx context.Context, store *storage.StorageService, pub crypto.PublicKey) error {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return fmt.Errorf("marshalling the public key: %w", err)
	}
	return store.SaveCAPubKey(ctx, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}
