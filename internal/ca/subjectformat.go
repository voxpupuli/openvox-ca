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
	"fmt"
	"log/slog"
	"slices"
)

// maxUnissuableSubjectsLogged bounds how many names of each kind the startup
// warning lists, so a large store cannot make it one enormous record. The
// counts are always complete.
const maxUnissuableSubjectsLogged = 10

// unissuableSubjects returns the certnames this CA holds a certificate for, and
// those it holds a pending request for, that ValidateSubject accepts but
// ValidateNewSubject refuses: names such as "node.example." that were issued
// or queued before the CA stopped issuing for them. Each list is sorted.
//
// Names that fail ValidateSubject as well are left out. They are not names any
// route can reach, and nothing here is about them.
//
// Read-only, and it takes no named lock: it lists storage keys and nothing
// acts on the answer.
func (c *CA) unissuableSubjects(ctx context.Context) (certs, requests []string, err error) {
	signed, err := c.Storage.ListCerts(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("listing certificates: %w", err)
	}
	pending, err := c.Storage.ListCSRs(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("listing certificate requests: %w", err)
	}
	return unissuable(signed), unissuable(pending), nil
}

func unissuable(subjects []string) []string {
	var out []string
	for _, s := range subjects {
		if ValidateSubject(s) == nil && ValidateNewSubject(s) != nil {
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return out
}

// WarnUnissuableSubjects logs one WARN when the store holds certificates or
// pending requests for names this CA no longer issues for (see
// unissuableSubjects), and nothing when it holds none. Nothing is revoked or
// removed: the operator decides, and the lookups that revoke and clean by name
// still accept these names.
//
// The names reach the record as slog attributes, never formatted into the
// message, so the handler escapes them like any other value (AGENTS.md,
// "Logging").
func (c *CA) WarnUnissuableSubjects(ctx context.Context) {
	certs, requests, err := c.unissuableSubjects(ctx)
	if err != nil {
		slog.Warn("Could not check stored certnames against the certname rules", "error", err)
		return
	}
	if len(certs) == 0 && len(requests) == 0 {
		return
	}
	slog.Warn("The store holds certnames ending in '.' or '-', which openvox-ca no longer issues "+
		"certificates for. Existing certificates still work and can still be revoked and cleaned "+
		"by name; a pending request for such a name cannot be signed and needs cleaning",
		"certificates", firstN(certs, maxUnissuableSubjectsLogged),
		"certificates_count", len(certs),
		"requests", firstN(requests, maxUnissuableSubjectsLogged),
		"requests_count", len(requests))
}

func firstN(s []string, n int) []string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
