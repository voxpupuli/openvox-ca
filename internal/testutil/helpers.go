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

package testutil

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"time"

	"golang.org/x/crypto/ocsp"
)

// GenerateTestCA generates a lighter-weight CA (2048-bit) for testing purposes.
// Returns PEM-encoded Key, Cert, and empty CRL.
func GenerateTestCA() ([]byte, []byte, []byte, error) {
	// 1. Generate Key (2048 instead of 4096 for speed)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, nil, err
	}

	// 2. Generate CA Cert
	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, _ := rand.Int(rand.Reader, serialNumberLimit)

	pubDER, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	subjectKeyID := sha1.Sum(pubDER)

	template := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName:   "Puppet CA: Test",
			Organization: []string{"Puppet Test"},
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(1 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          subjectKeyID[:],
	}

	certBytes, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, nil, err
	}

	// Parse back to get a usable certificate object for CRL signing
	cert, err := x509.ParseCertificate(certBytes)
	if err != nil {
		return nil, nil, nil, err
	}

	// 3. Generate Empty CRL using the non-deprecated API.
	crlTemplate := &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: time.Now(),
		NextUpdate: time.Now().Add(24 * time.Hour),
	}
	crlBytes, err := x509.CreateRevocationList(rand.Reader, crlTemplate, cert, key)
	if err != nil {
		return nil, nil, nil, err
	}

	// Encode
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certBytes})
	crlPEM := pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: crlBytes})

	return keyPEM, certPEM, crlPEM, nil
}

// GenerateTestCAECDSA generates a P-256 ECDSA CA for testing purposes.
// Returns PEM-encoded Key (EC PRIVATE KEY), Cert, and empty CRL.
func GenerateTestCAECDSA() ([]byte, []byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}

	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, _ := rand.Int(rand.Reader, serialNumberLimit)

	pubDER, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	subjectKeyID := sha1.Sum(pubDER)

	template := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName:   "Puppet CA: Test ECDSA",
			Organization: []string{"Puppet Test"},
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(1 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          subjectKeyID[:],
	}

	certBytes, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, nil, err
	}

	cert, err := x509.ParseCertificate(certBytes)
	if err != nil {
		return nil, nil, nil, err
	}

	crlTemplate := &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: time.Now(),
		NextUpdate: time.Now().Add(24 * time.Hour),
	}
	crlBytes, err := x509.CreateRevocationList(rand.Reader, crlTemplate, cert, key)
	if err != nil {
		return nil, nil, nil, err
	}

	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certBytes})
	crlPEM := pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: crlBytes})

	return keyPEM, certPEM, crlPEM, nil
}

// BuildOCSPRequest creates a DER-encoded OCSPRequest for cert signed by issuer.
// Uses SHA256 as the hash algorithm.
func BuildOCSPRequest(cert, issuer *x509.Certificate) ([]byte, error) {
	return ocsp.CreateRequest(cert, issuer, &ocsp.RequestOptions{Hash: crypto.SHA256})
}

// oidNonceTestutil is the OCSP nonce OID (RFC 8954 §2).
var oidNonceTestutil = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 2}

// BuildOCSPRequestWithNonce creates a DER-encoded OCSPRequest including a nonce
// extension in requestExtensions. The nonce value must be 1–32 bytes (RFC 8954).
func BuildOCSPRequestWithNonce(cert, issuer *x509.Certificate, nonce []byte) ([]byte, error) {
	// Compute IssuerNameHash = SHA1(issuer.RawSubject)
	issuerNameHash := sha1.Sum(issuer.RawSubject)

	// Extract SubjectPublicKey bit string from SubjectPublicKeyInfo.
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(issuer.RawSubjectPublicKeyInfo, &spki); err != nil {
		return nil, err
	}
	// IssuerKeyHash = SHA1(SubjectPublicKey bit string bytes)
	issuerKeyHash := sha1.Sum(spki.PublicKey.Bytes)

	// Build certID using id-sha1 (OID 1.3.14.3.2.26).
	hashAlgID := pkix.AlgorithmIdentifier{
		Algorithm:  asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26},
		Parameters: asn1.RawValue{Tag: 5}, // NULL
	}

	// Build the nonce extension value: extnValue contains DER(OCTET STRING(nonce)).
	nonceValueDER, err := asn1.Marshal(nonce)
	if err != nil {
		return nil, err
	}
	nonceExt := pkix.Extension{
		Id:    oidNonceTestutil,
		Value: nonceValueDER,
	}

	// Build the full OCSPRequest with requestExtensions.
	type certIDASN1 struct {
		HashAlgorithm pkix.AlgorithmIdentifier
		NameHash      []byte
		IssuerKeyHash []byte
		SerialNumber  *big.Int
	}
	type requestItemASN1 struct {
		Cert certIDASN1
	}
	type tbsRequestASN1 struct {
		RequestList []requestItemASN1
		Extensions  []pkix.Extension `asn1:"explicit,tag:2,optional"`
	}
	type ocspRequestASN1 struct {
		TBSRequest tbsRequestASN1
	}

	return asn1.Marshal(ocspRequestASN1{
		TBSRequest: tbsRequestASN1{
			RequestList: []requestItemASN1{{
				Cert: certIDASN1{
					HashAlgorithm: hashAlgID,
					NameHash:      issuerNameHash[:],
					IssuerKeyHash: issuerKeyHash[:],
					SerialNumber:  cert.SerialNumber,
				},
			}},
			Extensions: []pkix.Extension{nonceExt},
		},
	})
}

// GenerateCSR generates a standard CSR for testing.
func GenerateCSR(commonName string) ([]byte, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}

	template := &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName: commonName,
		},
		SignatureAlgorithm: x509.SHA256WithRSA,
	}

	csrBytes, err := x509.CreateCertificateRequest(rand.Reader, template, key)
	if err != nil {
		return nil, err
	}

	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrBytes}), nil
}

// TestChain is a two-level PKI for exercising intermediate-CA behaviour: a
// self-signed root, an intermediate it issued, and a leaf issued by that
// intermediate. Certificates are ECDSA P-256 for speed — these fixtures are
// built per-spec, and RSA key generation dominates the runtime otherwise.
//
// Bundle is the intermediate and root concatenated in the order vx-cadno
// stores them (nearest first, root last), which is what a valid CA bundle
// looks like on the way in.
type TestChain struct {
	RootCert    *x509.Certificate
	RootKey     crypto.Signer
	RootPEM     []byte
	InterPEM    []byte
	InterKeyPEM []byte
	LeafPEM     []byte
	Bundle      []byte
}

// GenerateTestChain builds a root -> intermediate -> leaf chain. leafCN names
// the leaf; the CA subjects are fixed so tests can assert against them.
func GenerateTestChain(leafCN string) (*TestChain, error) {
	root, rootKey, rootPEM, err := issueTestCert("Test Root CA", nil, nil, true)
	if err != nil {
		return nil, err
	}
	inter, interKey, interPEM, err := issueTestCert("Test Intermediate CA", root, rootKey, true)
	if err != nil {
		return nil, err
	}
	_, _, leafPEM, err := issueTestCert(leafCN, inter, interKey, false)
	if err != nil {
		return nil, err
	}

	interKeyDER, err := x509.MarshalPKCS8PrivateKey(interKey)
	if err != nil {
		return nil, err
	}

	return &TestChain{
		RootCert:    root,
		RootKey:     rootKey,
		RootPEM:     rootPEM,
		InterPEM:    interPEM,
		InterKeyPEM: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: interKeyDER}),
		LeafPEM:     leafPEM,
		Bundle:      append(append([]byte{}, interPEM...), rootPEM...),
	}, nil
}

// issueTestCert creates one certificate, self-signed when parent is nil.
func issueTestCert(cn string, parent *x509.Certificate, parentKey crypto.Signer, isCA bool) (*x509.Certificate, crypto.Signer, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, nil, nil, err
	}

	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, nil, nil, err
	}
	skid := sha1.Sum(pubDER)

	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		SubjectKeyId:          skid[:],
	}
	if isCA {
		template.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature
	} else {
		template.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
		template.DNSNames = []string{cn}
	}

	signerCert, signerKey := template, crypto.Signer(key)
	if parent != nil {
		signerCert, signerKey = parent, parentKey
	}

	der, err := x509.CreateCertificate(rand.Reader, template, signerCert, &key.PublicKey, signerKey)
	if err != nil {
		return nil, nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, err
	}
	return cert, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

// UnparseableCert returns a PEM certificate for cn, signed by the CA certificate
// and key given in PEM, that crypto/x509 refuses to parse: its SAN holds an
// IPv4-mapped IPv6 address, which OpenVox Server signs. Its serial is serial.
func UnparseableCert(cn string, serial *big.Int, caCertPEM, caKeyPEM []byte) ([]byte, error) {
	pair, err := tls.X509KeyPair(caCertPEM, caKeyPEM)
	if err != nil {
		return nil, err
	}
	caCert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, err
	}
	// Built by hand, because CreateCertificate would write the address as 4 bytes.
	san, err := asn1.Marshal([]asn1.RawValue{{
		Class: asn1.ClassContextSpecific, Tag: 7, Bytes: net.ParseIP("::ffff:192.0.2.1").To16(),
	}})
	if err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber:    serial,
		Subject:         pkix.Name{CommonName: cn},
		NotBefore:       time.Now().Add(-time.Hour),
		NotAfter:        time.Now().Add(24 * time.Hour),
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: san}},
	}, caCert, key.Public(), pair.PrivateKey)
	if err != nil {
		return nil, err
	}
	if _, err := x509.ParseCertificate(der); err == nil {
		return nil, errors.New("crypto/x509 now parses an IPv4-mapped IPv6 SAN; this fixture needs another defect")
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}
