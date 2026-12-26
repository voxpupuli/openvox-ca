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

package ca

import (
	"encoding/pem"
	"math/big"

	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/cryptobyte/asn1"
)

// SerialFromPEM returns the serial number of the certificate certPEM holds, or
// nil when it holds none.
//
// It reads the serial straight from the DER, because crypto/x509 refuses to
// parse some certificates that OpenVox Server signs, such as one whose SAN
// holds an IPv4-mapped IPv6 address. Those are still certificates, and the
// serial is what says whether one is revoked.
//
// It validates nothing beyond the shape of the fields it passes, so a serial
// from here says which certificate this is and never that it is acceptable.
func SerialFromPEM(certPEM []byte) *big.Int {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil
	}
	input := cryptobyte.String(block.Bytes)
	var cert, tbs cryptobyte.String
	serial := new(big.Int)
	if !input.ReadASN1(&cert, asn1.SEQUENCE) ||
		!cert.ReadASN1(&tbs, asn1.SEQUENCE) ||
		!tbs.SkipOptionalASN1(asn1.Tag(0).Constructed().ContextSpecific()) || // version
		!tbs.ReadASN1Integer(serial) ||
		// The signature algorithm, issuer and validity. A CSR and a CRL also
		// open with an INTEGER, their version, and differ from a certificate
		// in what follows it.
		!tbs.SkipASN1(asn1.SEQUENCE) ||
		!tbs.SkipASN1(asn1.SEQUENCE) ||
		!tbs.SkipASN1(asn1.SEQUENCE) {
		return nil
	}
	return serial
}
