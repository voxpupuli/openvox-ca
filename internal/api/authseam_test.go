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

package api_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/voxpupuli/vx-cadno/internal/ca"
	"github.com/voxpupuli/vx-cadno/internal/testutil"
)

// The gate below matches identifiers by name, which a rename would silently
// void: the strings would stop matching anything and the spec would stay green
// while the escalation became writable again. These bindings make that a
// compile error instead. If one of them stops compiling, the corresponding
// entry in `forbidden` needs the new name -- do not simply delete the binding.
//
// They live in a _test.go file, which the walk skips, so the gate cannot trip
// on them. This file is package api_test rather than package api: it reaches no
// unexported identifier of the package it guards, and AGENTS.md asks for
// black-box unless internals are genuinely needed. The walk reads the same
// directory either way.
var (
	_ = ca.PpCliAuth
	_ = ca.AuthGrant{}
	_ = ca.GenerateOptions{}
	_ = (*ca.CA).GenerateWithOptions
)

// caImportPath is the package whose identifiers the gate forbids. Matched by
// path so an aliased import cannot walk past the qualified rules.
const caImportPath = "github.com/voxpupuli/vx-cadno/internal/ca"

// guardedPackages are the directories the gate walks, relative to this one.
//
// The gate began as a rule about internal/api alone, and it is not one any
// more: what it enforces is that an admin credential is minted only by an
// operator at a terminal, and that claim is about a set of packages rather than
// about one. Each entry here is a package that imports internal/ca and offers a
// surface something other than an operator can reach.
//
//   - "." is internal/api itself, the HTTP surface. A handler that constructed
//     a grant would put the escalation back exactly where the CSR filter exists
//     to prevent it.
//   - "../certstore" is the component-certificate stores added by #243. It is a
//     new issuance surface importing internal/ca, and a managed certificate for
//     a certname listed in puppet_server is already an admin credential by that
//     listing -- which is the mechanism, and needs no extension. pp_cli_auth on
//     a managed certificate was considered and rejected, and this is what holds
//     that decision in place rather than leaving it to memory.
//   - "../certstore/certconfig" is the half of that package that turns a
//     `managed_certs` or `serving_cert` entry into a ca.CertSpec, moved out so
//     that decoding the server's configuration does not link client-go. It is
//     the same surface as "../certstore" and is guarded with it, not judged
//     afresh.
//
// Adding a directory is how this gate grows. It is deliberately a list and not
// a glob: a package arrives here because somebody decided it was reachable, and
// a glob would enrol packages nobody had thought about, which is the opposite
// of the property wanted.
//
// A list is also the failure mode this repository keeps paying for -- working
// from an enumeration misses sites -- so the list is not trusted on its own.
// The spec below sweeps every package that imports internal/ca and requires
// each to be either guarded or in exemptPackages, which turns "somebody
// remembered" into "somebody decided".
var guardedPackages = []string{".", "../certstore", "../certstore/certconfig"}

// exemptPackages are the other importers of internal/ca, each with the reason
// it is not guarded. Being here is a decision, not an oversight; the sweep
// below fails on an importer that is in neither list.
//
// Paths are relative to this directory, matching guardedPackages.
//
// Every reason here except mintingExemption's is a claim that the package
// reaches no forbidden identifier, and the exempt table below asserts exactly
// that -- so the claims are checked rather than merely recorded, and a new
// exemption is covered by being added. See mintingExemption for why that one is
// the only entry the assertion has to step around.
var exemptPackages = map[string]string{
	"../metrics": "exposes only a Prometheus collector, with no issuance surface. " +
		"If that changes it belongs in guardedPackages rather than here",
	"../signer/openbao": "signs with a CA key it holds; it issues nothing and serves nothing",
	// The two binaries, and they are exempt on opposite grounds -- one because
	// it DOES mint and that is the case the gate confines minting to, the other
	// because it reaches no grant constructor at all. An exemption is only as
	// good as the fact it rests on, so each states its own.
	mintingExemption: "the server binary, and the ONE caller that mints an admin " +
		"credential: `vx-cadno generate --pp-cli-auth` reaches ca.PpCliAuth() and " +
		"ca.GenerateOptions in cmd/vx-cadno/generate.go. That is exactly the " +
		"operator-at-a-terminal case the gate exists to confine minting to -- an " +
		"offline subcommand run by a person, not a path any request can reach -- so " +
		"it is exempt on that ground rather than on reaching nothing. It is also the " +
		"composition root, where a rule about the package would be a rule about the " +
		"whole binary",
	"../../cmd/vx-cadno-ctl": "the operator CLI, which reaches no grant constructor " +
		"at all: it imports internal/ca for its types and talks to a running CA over " +
		"HTTP. It is exempt because there is nothing here to confine",
}

// mintingExemption is the one exemptPackages key whose reason is NOT "it
// reaches nothing". It is exempt because it DOES mint, deliberately, and that
// case is what the gate confines minting to.
//
// It is a named constant rather than a literal because two places depend on
// which key it is: the map entry, and the exempt table, which asserts that
// every OTHER exempt package references nothing. Spelling it twice would let
// the table quietly stop stepping around the right one -- and the failure
// shape, a table that skips a package it should assert, is not visible in a
// green run.
const mintingExemption = "../../cmd/vx-cadno"

// caImporters returns every package directory in the module whose non-test
// source imports internal/ca, at any depth, relative to this directory.
//
// The whole module, not internal/ and cmd/: two earlier versions narrowed it and
// the comment in the body says what that cost. What counts as the module is
// testutil.GoSourceFiles' to say: files git ignores and other checkouts nested
// in this one are left out, which matters here because .claude holds this
// repository's sibling worktrees, and sweeping those would report other
// branches' source as though it were this one's.
//
// Measured rather than listed, which is the whole point: an enumeration is what
// misses a new importer, and a new importer of internal/ca is precisely the
// event this gate has to notice.
func caImporters() []string {
	GinkgoHelper()
	return caImportersIn("../..") // the module root
}

// caImportersIn is caImporters against a caller-supplied root, so that what it
// skips can be driven against a tree built for the purpose.
//
// A seam rather than a fixture inside the real tree: the directories it must
// not enter are `.claude` (sibling worktrees), `testdata`, `vendor` and
// `node_modules`, and planting a Go file that imports internal/ca inside any of
// them to prove the skip works would mean committing a decoy that every other
// tool in the repository also has to ignore.
//
// Worth stating why a test is needed at all, since a run in a worktree suggests
// otherwise: `.claude/worktrees` is EMPTY in a worktree checkout and holds every
// sibling branch's full source in the main checkout. So skipping it changes
// nothing here and is load-bearing there, which is the worst shape for a
// guard -- it would have gone on passing in the place it is usually run and
// started reporting other branches' packages in the place it is not.
func caImportersIn(root string) []string {
	GinkgoHelper()
	// The module root, to any depth. Two earlier versions narrowed this
	// and both were tuned to the tree as it stood: the first stopped one
	// directory below internal/ and cmd/, the second walked those two subtrees
	// in full but no others. A package importing internal/ca from anywhere
	// else -- a new top-level directory, a tools package, an example -- was
	// swept by neither, so it needed no recorded decision and the gate stayed
	// green while the surface grew. A sweep whose own reach is an enumeration
	// fails exactly the way the list it audits would.
	files, err := testutil.GoSourceFiles(root)
	// A root that cannot be walked is a sweep that did not run, not a tree
	// with no importers in it.
	Expect(err).NotTo(HaveOccurred(), root)

	seen := map[string]bool{}
	var found []string
	for _, file := range files {
		dir := filepath.Dir(file)
		if !seen[dir] && importsCA(file) {
			seen[dir] = true
			found = append(found, dir)
		}
	}
	return found
}

// importsCA reports whether the Go file at path imports internal/ca.
//
// It is given the files the sweep listed, rather than a directory to read for
// itself, which would bring back the ones the listing left out.
//
// Every failure here is fatal rather than absorbed. A file that cannot be read,
// or will not parse, would otherwise read as "does not import internal/ca" --
// which silently removes a package from the set this gate requires a decision
// for, and is the one outcome a guard must never produce quietly.
func importsCA(path string) bool {
	GinkgoHelper()
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
	Expect(err).NotTo(HaveOccurred(), path)
	for _, imp := range file.Imports {
		p, err := strconv.Unquote(imp.Path.Value)
		Expect(err).NotTo(HaveOccurred(), path)
		if p == caImportPath {
			return true
		}
	}
	return false
}

// SECURITY: the CSR signing path strips Puppet authorisation-arc OIDs from
// submitted requests, so no agent can ask for pp_cli_auth. ca.AuthGrant is the
// deliberate in-process exception, and ca.GenerateWithOptions is how it is
// reached. Neither may be named from this package: an HTTP handler that
// constructed a grant would put the escalation back exactly where the filter
// exists to prevent it, and one that reached the options form could turn
// POST /generate into a revoke-and-replace over the network.
//
// ca.Generate -- the narrow wrapper with no extension parameter -- is what this
// package is meant to call, and is not in the forbidden set.
//
// This is a real gate rather than a convention, because the type system cannot
// be one here: AuthGrant's fields are unexported and it has a single
// constructor, which stops a value arriving from JSON or a query parameter, but
// PpCliAuth and GenerateWithOptions are exported and this package already
// imports internal/ca. Three lines in a handler would be enough.
//
// Scoped to an enumerated list of packages on purpose -- see guardedPackages.
// Walking the transitive import graph would need golang.org/x/tools (an
// indirect dependency today) or a Go toolchain at test time. That scope is a
// judgement, not a proof, and the list is what makes the judgement reviewable:
// a new importer of internal/ca is covered when somebody adds it here, and not
// before.
//
// Every importer that is NOT guarded carries its reason in exemptPackages, and
// this comment deliberately does not restate any of them. It used to restate
// internal/metrics' -- a package that imports internal/ca, holds a *ca.CA and
// serves HTTP -- which put one judgement in two places that nothing keeps in
// step. The exemption is the record; the sweep below requires it to exist.
//
// NIST 800-53: AC-6 (Least Privilege), CM-7 (Least Functionality)
var _ = Describe("The authorisation-grant seam", func() {
	forbidden := map[string]string{
		"AuthGrant":           "constructing a grant here reintroduces the escalation the CSR filter prevents",
		"PpCliAuth":           "only an operator at a terminal may mint an admin credential, never a request",
		"GenerateOptions":     "the options form is the offline command's, not the API's",
		"GenerateWithOptions": "use ca.Generate, which has no extension parameter by design",
	}

	// GenerateWithOptions is matched on the selected name alone, whatever the
	// receiver, because it is a method on *CA: a handler would reach it as
	// s.CA.GenerateWithOptions(...), whose receiver is s.CA rather than the
	// package, so a package-qualified rule would never see it.
	//
	// The other three are package-level in internal/ca -- a type, a constructor
	// and a struct type -- so they cannot be named without naming the package or
	// dot-importing it. Matching those on the selected name alone would be
	// strictly broader than the escalation being prevented, and the breadth is
	// not free: internal/api may legitimately hold its own field called
	// PpCliAuth (a per-trust-domain policy flag is exactly that), and reading it
	// is not the same act as calling ca.PpCliAuth().
	//
	// The compile-time bindings at the top of this file already draw that line,
	// and are the quickest way to check it: `_ = ca.PpCliAuth` is a function
	// value, `_ = (*ca.CA).GenerateWithOptions` is a method expression. Only the
	// latter can sit behind a receiver that is not the package. Before moving a
	// name between these two sets, confirm against those bindings -- generalising
	// from GenerateWithOptions to PpCliAuth without checking they are the same
	// kind of thing is the specific mistake this split exists to prevent, and it
	// has been made more than once.
	matchAnyReceiver := map[string]bool{"GenerateWithOptions": true}

	// caQualifier reports the local name internal/ca is imported under, and
	// whether it is dot-imported.
	//
	// Resolved by import *path*, never by the literal identifier "ca": an
	// aliased import (pca "…/internal/ca") would otherwise walk straight through
	// the qualified rules below, which is the one way a gate keyed on a name
	// rather than a package can be dodged deliberately.
	caQualifier := func(file *ast.File) (name string, dotImported bool) {
		for _, imp := range file.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil || path != caImportPath {
				continue
			}
			switch {
			case imp.Name == nil:
				return "ca", false // no alias: the package name
			case imp.Name.Name == ".":
				return "", true
			case imp.Name.Name == "_":
				return "", false // blank: nothing can be named through it
			default:
				return imp.Name.Name, false
			}
		}
		return "", false
	}

	// forbiddenRefs reports every forbidden identifier referenced by file, as
	// "name@position". Extracted from the spec so the table below can drive the
	// same matcher over source known to contain a violation -- without that, a
	// matcher broken into never matching anything would leave this gate green
	// forever.
	forbiddenRefs := func(fset *token.FileSet, file *ast.File) []string {
		qualifier, dotImported := caQualifier(file)

		// Every SelectorExpr's Sel position. ast.Inspect visits the selected
		// identifier as a bare *ast.Ident too, so without this the Ident arm
		// below would re-match the half of a selector the SelectorExpr arm has
		// already judged -- and judge it by the wrong rule.
		selected := map[token.Pos]bool{}
		ast.Inspect(file, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok {
				selected[sel.Sel.Pos()] = true
			}
			return true
		})

		var found []string
		record := func(name string, pos token.Pos) {
			found = append(found, name+"@"+fset.Position(pos).String())
		}

		ast.Inspect(file, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.SelectorExpr:
				name := node.Sel.Name
				if _, isForbidden := forbidden[name]; !isForbidden {
					return true
				}
				if matchAnyReceiver[name] {
					record(name, node.Sel.Pos())
					return true
				}
				// Qualified only: the receiver must be the ca import itself.
				if x, ok := node.X.(*ast.Ident); ok && qualifier != "" && x.Name == qualifier {
					record(name, node.Sel.Pos())
				}
			case *ast.Ident:
				// A bare identifier can only name one of these under a
				// dot-import. That cannot arise today -- dot-importing
				// internal/ca into package api does not compile, because both
				// export New -- so it is unexercised against real source. It
				// costs three lines and closes the hole a future rename opens.
				if selected[node.Pos()] || !dotImported {
					return true
				}
				if _, isForbidden := forbidden[node.Name]; isForbidden {
					record(node.Name, node.Pos())
				}
			}
			return true
		})
		return found
	}

	// The negative controls, and the boundary between the two rules.
	// parser.ParseFile works on a string and never compiles it, so a synthetic
	// handler that would not build for real is still a valid subject -- which is
	// what makes this feasible at all.
	//
	// One Entry per shape rather than a loop: a loop stops at the first failed
	// Expect, and the whole point here is that some shapes must match and others
	// must not. A regression that made the matcher fire on everything, or on
	// nothing, has to be visible as a specific row.
	DescribeTable("distinguishes reaching the seam from merely sharing a name",
		func(src string, wantMatch bool, matched string) {
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, "synthetic.go", src, 0)
			Expect(err).NotTo(HaveOccurred())

			refs := forbiddenRefs(fset, file)
			if wantMatch {
				Expect(refs).To(ContainElement(ContainSubstring(matched)),
					"the matcher must actually match; otherwise the gate is green by accident")
				return
			}
			Expect(refs).To(BeEmpty(),
				"a false positive here forces unrelated code to rename around this gate")
		},

		Entry("the package-qualified constructor", `package api

import "github.com/voxpupuli/vx-cadno/internal/ca"

func handler(s *Server) { _ = ca.PpCliAuth() }
`, true, "PpCliAuth"),

		// The dodge a name-keyed gate is open to: same call, different qualifier.
		Entry("the constructor behind an import alias", `package api

import pca "github.com/voxpupuli/vx-cadno/internal/ca"

func handler(s *Server) { _ = pca.PpCliAuth() }
`, true, "PpCliAuth"),

		Entry("the options type, package-qualified", `package api

import "github.com/voxpupuli/vx-cadno/internal/ca"

func handler(s *Server) { _ = ca.GenerateOptions{} }
`, true, "GenerateOptions"),

		// AuthGrant is the identifier this gate exists for: the SECURITY note
		// above calls it the deliberate in-process exception, so a rule that
		// silently stopped matching it would be the one failure here that
		// mattered. Nothing else exercises it -- the compile-time binding at
		// the top of this file proves only that the identifier exists, and the
		// whole-package walk below passes vacuously while no handler names it.
		// A mistyped map key would leave both of those green.
		Entry("the grant type, package-qualified", `package api

import "github.com/voxpupuli/vx-cadno/internal/ca"

func handler(s *Server) { _ = ca.AuthGrant{} }
`, true, "AuthGrant"),

		// Same identifier behind an alias, because the map key is shared with
		// the qualified-receiver rule and a regression could be specific to
		// either path.
		Entry("the grant type behind an import alias", `package api

import pca "github.com/voxpupuli/vx-cadno/internal/ca"

func handler(s *Server) { _ = pca.AuthGrant{} }
`, true, "AuthGrant"),

		// Why GenerateWithOptions is matched on the name alone: the receiver is
		// s.CA, so no package-qualified rule would ever see it.
		Entry("the options form, reached through a receiver", `package api

func handler(s *Server) { _, _ = s.CA.GenerateWithOptions(nil, "n", nil) }
`, true, "GenerateWithOptions"),

		Entry("the constructor under a dot-import", `package api

import . "github.com/voxpupuli/vx-cadno/internal/ca"

func handler(s *Server) { _ = PpCliAuth() }
`, true, "PpCliAuth"),

		// The case this rule exists for. internal/api may hold its own field
		// called PpCliAuth -- a per-trust-domain flag for whether the extension
		// is honoured when presented. Reading it is a policy check, not an
		// issuance, and forbidding it would make unrelated work rename around a
		// gate that has no claim on the name.
		Entry("an api-local field that happens to share the name", `package api

func admin(domain TrustDomain, cn string) bool {
	return domain.IsAdminCN(cn) || domain.PpCliAuth
}
`, false, ""),

		// The known breadth of the name-only rule, pinned rather than left to
		// be discovered. GenerateWithOptions is matched whatever the receiver,
		// so an unrelated api-local type exposing that name is caught too. That
		// is deliberate and fail-safe -- it over-blocks, costing a rename
		// rather than reopening the seam -- but it is a real cost, and this
		// entry is where someone hitting it will find out it was a choice.
		Entry("an api-local method that happens to share the name", `package api

type exporter struct{}

func (e *exporter) GenerateWithOptions(o Options) error { return nil }

func run(e *exporter) { _ = e.GenerateWithOptions(Options{}) }
`, true, "GenerateWithOptions"),

		// Near-misses: neither is the forbidden identifier, and an exact map
		// lookup is what keeps them out.
		Entry("identifiers that merely contain the name", `package api

import "github.com/voxpupuli/vx-cadno/internal/ca"

func check(c *x509.Certificate) bool { return hasPpCliAuth(c) && ca.OIDPpCliAuth != nil }
`, false, ""),
	)

	// scanForbidden parses every non-test .go file in dir and reports the
	// forbidden identifiers they reference, with the number of files it
	// examined. Shared by the two tables below so they cannot drift into
	// looking differently: they differ in what they conclude from a reference,
	// not in how they find one.
	scanForbidden := func(dir string) (refs []string, checked int, readErr error) {
		fset := token.NewFileSet()
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil, 0, err
		}

		for _, entry := range entries {
			name := entry.Name()
			if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			checked++

			path := filepath.Join(dir, name)
			file, err := parser.ParseFile(fset, path, nil, 0)
			Expect(err).NotTo(HaveOccurred(), path)
			refs = append(refs, forbiddenRefs(fset, file)...)
		}
		return refs, checked, nil
	}

	// One spec per guarded package rather than one loop inside a single spec,
	// so that a package whose walk stops working is named in the failure. A
	// loop would report "the gate is not working" without saying for which
	// package, and the likeliest cause -- a directory renamed out from under
	// guardedPackages -- is precisely the one that needs naming.
	//
	// The entries are generated from guardedPackages rather than written out,
	// so adding a package to that list cannot be half-done: there is no second
	// place to remember to update.
	tableArgs := []any{
		func(dir string) {
			refs, checked, err := scanForbidden(dir)
			Expect(err).NotTo(HaveOccurred(),
				"guardedPackages names %s, which cannot be read. If that package moved or "+
					"was renamed, follow it -- do not delete the entry, or its issuance "+
					"surface stops being guarded silently", dir)

			for _, ref := range refs {
				refName := strings.SplitN(ref, "@", 2)[0]
				Fail(strings.Join([]string{
					strings.SplitN(ref, "@", 2)[1] + " references " + refName,
					"Reason it is forbidden: " + forbidden[refName] + ".",
					"If this is deliberate, the security argument in internal/ca/authgrant.go",
					"has to be revisited first -- not this test.",
				}, "\n"))
			}

			// Per package, not once for the walk as a whole. A single count
			// across every directory is satisfied by this package alone, so a
			// sibling that had been emptied, renamed, or spelled wrongly would
			// contribute nothing and the gate would still pass -- green because
			// it examined the one package that was never the question.
			Expect(checked).To(BeNumerically(">", 0),
				"no non-test source files were examined in %s; this package is not being guarded", dir)
		},
	}
	for _, dir := range guardedPackages {
		tableArgs = append(tableArgs, Entry(dir, dir))
	}
	DescribeTable("is not reachable from any of the guarded packages", tableArgs...)

	// The exempt half. Every exemption but mintingExemption's rests on a claim
	// of fact -- "no issuance surface", "issues nothing and serves nothing",
	// "reaches no grant constructor at all" -- and a reason nothing checks is
	// how a gate goes quietly green: internal/metrics holds a *ca.CA and
	// serves HTTP, so a call to ca.PpCliAuth() added there would keep every
	// other spec in this file passing. The claims are true today; this is what
	// makes them stay checked.
	//
	// Entries are derived by excluding mintingExemption rather than listed, so
	// a package added to exemptPackages is asserted by being added. If its
	// exemption genuinely rests on minting, this table fails and says so --
	// which is the right outcome, because a second minting caller is a change
	// to the security argument, not to a list.
	exemptArgs := []any{
		func(dir string) {
			refs, checked, err := scanForbidden(dir)
			Expect(err).NotTo(HaveOccurred(),
				"exemptPackages names %s, which cannot be read. If that package moved or "+
					"was renamed, follow it -- deleting the entry would make its reason "+
					"unverifiable while the sweep below still accepted it as known", dir)

			for _, ref := range refs {
				refName := strings.SplitN(ref, "@", 2)[0]
				Fail(strings.Join([]string{
					strings.SplitN(ref, "@", 2)[1] + " references " + refName,
					"",
					dir + " is exempt from the gate on this ground:",
					"  " + exemptPackages[dir],
					"",
					"That reason is now false. Either move " + dir + " into guardedPackages,",
					"or -- if the reference is deliberate -- revisit the security argument in",
					"internal/ca/authgrant.go first and then rewrite the exemption to rest on",
					"something true. Do not leave a reason that reads as settled while naming",
					refName + ".",
				}, "\n"))
			}

			// Same reason as the guarded table's count: an exemption whose
			// directory had been emptied or renamed would reference nothing and
			// pass, with its claim unexamined.
			Expect(checked).To(BeNumerically(">", 0),
				"no non-test source files were examined in %s, so its exemption reason "+
					"was not checked against anything", dir)
		},
	}
	for _, dir := range slices.Sorted(maps.Keys(exemptPackages)) {
		if dir == mintingExemption {
			continue
		}
		exemptArgs = append(exemptArgs, Entry(dir, dir))
	}
	DescribeTable("is absent from every exempt package that claims to reach nothing", exemptArgs...)

	// What makes guardedPackages authoritative rather than remembered.
	//
	// Without this, adding a package that imports internal/ca and forgetting
	// this file leaves the new package unguarded and every spec above green --
	// which is exactly how an enumeration fails, and this repository has a
	// recorded history of it. The sweep does not decide anything: it requires a
	// decision to have been recorded, in one list or the other.
	//
	// Both sides are reduced to one spelling before they are compared. The
	// lists are written relative to this package, because that is where a
	// contributor reads them; the sweep walks from the module root and yields
	// paths relative to that. Left alone, "." and "../../internal/api" are the
	// same package under two names, and the sweep would report this very
	// package as unguarded.
	//
	// No fallback when the translation fails. There was one, returning the
	// list's own spelling, and it could not run: filepath.Rel between two
	// relative paths does not error. Had it run, it would have produced a key
	// in the wrong spelling, and the sweep would then have reported a listed
	// package as unknown -- naming the wrong defect. Loud, like the rest of it.
	modulePath := func(dir string) string {
		GinkgoHelper()
		rel, err := filepath.Rel("../..", filepath.Join("../../internal/api", dir))
		Expect(err).NotTo(HaveOccurred(), dir)
		return filepath.Clean(rel)
	}
	It("has a recorded decision for every package that imports internal/ca", func() {
		known := map[string]bool{}
		for _, dir := range guardedPackages {
			known[modulePath(dir)] = true
		}
		for dir := range exemptPackages {
			known[modulePath(dir)] = true
		}

		// The translation must actually reach this package, whose own entry is
		// "." -- if it did not, every swept path would look unknown and the
		// failure below would name the wrong defect.
		Expect(known).To(HaveKey("internal/api"),
			"precondition: guardedPackages' own entry must normalise to internal/api")

		importers := caImporters()
		Expect(importers).NotTo(BeEmpty(),
			"no importer of internal/ca was found at all; the sweep is not working, "+
				"and a sweep that finds nothing agrees with every list")

		checkSweep(known, importers)
	})

	// The verdict, driven with sets built for each arm. Both arms were
	// verified once by reverting the tree, which is a verification the PR
	// description kept and the suite did not. InterceptGomegaFailures carries
	// on past the first failure, so asserting exactly one failure per case
	// also shows each fixture trips one arm and not the other.
	Describe("the sweep's verdict", func() {
		It("fails on an importer that is in neither list", func() {
			failures := InterceptGomegaFailures(func() {
				checkSweep(map[string]bool{"internal/api": true},
					[]string{"../../internal/api", "../../internal/unruled"})
			})
			Expect(failures).To(HaveLen(1))
			Expect(failures[0]).To(ContainSubstring("internal/unruled"))
			Expect(failures[0]).To(ContainSubstring("in neither guardedPackages nor exemptPackages"))
		})

		It("fails on a listed package the sweep no longer reports", func() {
			failures := InterceptGomegaFailures(func() {
				checkSweep(map[string]bool{"internal/api": true, "internal/vanished": true},
					[]string{"../../internal/api"})
			})
			Expect(failures).To(HaveLen(1))
			Expect(failures[0]).To(ContainSubstring("internal/vanished"))
			// One line of the message, not a phrase spanning its line breaks:
			// "no longer reports it" straddles one and never matches.
			Expect(failures[0]).To(ContainSubstring("is listed in guardedPackages or exemptPackages"))
		})

		// The twin both failing cases need. Without it, a checkSweep that
		// failed on everything would satisfy the two above.
		It("passes when every importer is listed and every listing is swept", func() {
			failures := InterceptGomegaFailures(func() {
				checkSweep(map[string]bool{"internal/api": true, "internal/certstore": true},
					[]string{"../../internal/api", "../../internal/certstore"})
			})
			Expect(failures).To(BeEmpty())
		})
	})

	// The skips, driven against a tree built for them. Each of these
	// directories holds a file that imports internal/ca, so a sweep that
	// descended would report it -- which is exactly what the branches prevent
	// and what nothing previously checked.
	//
	// These trees are not git checkouts, so what they drive is the fallback for
	// when git cannot answer, where every hidden directory is skipped. In a
	// checkout a hidden directory is swept if git tracks what is in it, and
	// `.claude` is skipped by name: testutil's own specs cover that, and the
	// spec after this table covers a checkout here.
	DescribeTable("does not sweep directories it skips as a class",
		func(dir string) {
			root := GinkgoT().TempDir()
			// A real importer outside the skipped directory, so the sweep is
			// known to be working in this fixture. Without it a broken walk
			// would report nothing and the assertion below would hold for the
			// wrong reason.
			writeImporter(filepath.Join(root, "real"))
			writeImporter(filepath.Join(root, dir))

			found := caImportersIn(root)

			Expect(found).To(ConsistOf(filepath.Join(root, "real")),
				"the sweep must find the ordinary package and nothing inside %q", dir)
		},
		Entry("a hidden directory", ".hidden"),
		Entry("testdata", "testdata"),
		Entry("vendor", "vendor"),
		Entry("node_modules", "node_modules"),
	)

	// The listing leaves out what git ignores, and the sweep has to judge the
	// files listed: reading each directory again would bring back an ignored
	// file that sits beside the project's own.
	It("does not report a package for a file git ignores", func() {
		// A user-level ignore file must not decide what the fixture ignores.
		home := GinkgoT().TempDir()
		GinkgoT().Setenv("HOME", home)
		GinkgoT().Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))

		root := GinkgoT().TempDir()
		cmd := exec.Command("git", "init", "-q")
		cmd.Dir = root
		cmd.Env = testutil.EnvWithoutGit()
		out, err := cmd.CombinedOutput()
		Expect(err).NotTo(HaveOccurred(), string(out))
		Expect(os.WriteFile(filepath.Join(root, ".gitignore"), []byte("mixed/p.go\n"), 0o600)).To(Succeed())

		writeImporter(filepath.Join(root, "real"))
		writeImporter(filepath.Join(root, "mixed"))
		Expect(os.WriteFile(filepath.Join(root, "mixed", "own.go"), []byte("package p\n"), 0o600)).To(Succeed())

		Expect(caImportersIn(root)).To(ConsistOf(filepath.Join(root, "real")))
	})

	// importsCA's documented contract is that every failure is fatal rather
	// than absorbed, because a file it cannot read or parse would otherwise
	// read as "does not import internal/ca" -- silently removing a package from
	// the set this gate requires a decision for. That is the one outcome the
	// doc comment says a guard must never produce quietly, and nothing
	// exercised it.
	//
	// InterceptGomegaFailures rather than a direct call: importsCA reports
	// through Expect, so its failure would fail THIS spec. Intercepting turns
	// "the helper fails loudly" into an assertable value.
	Describe("importsCA's fail-loud contract", func() {
		It("fails rather than reporting a file it cannot parse as a non-importer", func() {
			broken := filepath.Join(GinkgoT().TempDir(), "broken.go")
			// Broken INSIDE the import block, deliberately. importsCA parses
			// with parser.ImportsOnly, which stops after the imports -- so a
			// file with a valid package clause and rubbish after it parses
			// cleanly, and a fixture relying on trailing garbage proves
			// nothing. That was this spec's first fixture, and it failed here
			// rather than passing vacuously.
			Expect(os.WriteFile(broken,
				[]byte("package p\n\nimport (\n\t\"unterminated\n"), 0o600)).To(Succeed())

			failures := InterceptGomegaFailures(func() { importsCA(broken) })

			Expect(failures).NotTo(BeEmpty(),
				"an unparseable .go file must fail the sweep, not be read as "+
					"'this package does not import internal/ca'")
			Expect(strings.Join(failures, "\n")).To(ContainSubstring("broken.go"),
				"the failure must name the file, or an operator cannot find it")
		})

		It("fails rather than reporting a file it cannot read as a non-importer", func() {
			absent := filepath.Join(GinkgoT().TempDir(), "does-not-exist.go")

			// The singular form, which stops at the failure as a real run does:
			// the parser returns no file at all here to carry on with.
			failure := InterceptGomegaFailure(func() { importsCA(absent) })

			Expect(failure).To(HaveOccurred(),
				"an unreadable file must fail the sweep, not be read as a non-importer")
			Expect(failure.Error()).To(ContainSubstring("does-not-exist"),
				"the failure must name the file, or an operator cannot find it")
		})

		// The walk itself, one level up. caImportersIn has the same contract
		// for a root it cannot walk: a sweep that did not run, not a tree with
		// no importers in it. A broken walk would also starve the main sweep
		// spec, which would then fail on "no importer was found at all" --
		// true, but a step removed from the cause, and silent about which root.
		It("fails rather than reporting a root it cannot walk as empty", func() {
			absent := filepath.Join(GinkgoT().TempDir(), "no-such-root")

			failures := InterceptGomegaFailures(func() { caImportersIn(absent) })

			Expect(failures).NotTo(BeEmpty(),
				"a root that cannot be walked must fail the sweep, not read as a module "+
					"with no importers")
			Expect(strings.Join(failures, "\n")).To(ContainSubstring("no-such-root"),
				"the failure must name the root it was given")
		})
	})
})

// checkSweep is the sweep's verdict apart from the walk that feeds it. known
// holds the recorded decisions, already in module-relative spelling; importers
// is what a walk rooted at the module root ("../..") reports. Separated so that
// each arm can be driven with sets built for it.
//
// Both directions, because one of them is the gate and the other is the
// sweep. importers ⊆ known catches a NEW importer nobody has ruled on, which
// is what this gate is for. known ⊆ importers catches the other failure, the
// one that hides itself: a walk that silently stopped finding a real importer
// shrinks the set being audited, every remaining entry is still known, and the
// gate passes while covering less.
//
// Translation failures are fatal in both loops. The first used to skip a path
// it could not translate, which is the same silent-fallback shape modulePath
// had: an importer quietly dropped from swept would then surface as a listed
// package the sweep "no longer reports" -- the wrong defect, named confidently.
func checkSweep(known map[string]bool, importers []string) {
	GinkgoHelper()
	swept := map[string]bool{}
	for _, dir := range importers {
		rel, err := filepath.Rel("../..", dir)
		Expect(err).NotTo(HaveOccurred(), dir)
		swept[filepath.Clean(rel)] = true
	}

	// Every entry in both lists is there because it imports internal/ca, so one
	// that the sweep no longer reports means either the walk broke or the list
	// is stale. Both want a human, and the message says which to check first.
	for want := range known {
		Expect(swept).To(HaveKey(want), strings.Join([]string{
			want + " is listed in guardedPackages or exemptPackages, but the sweep no",
			"longer reports it as importing " + caImportPath + ".",
			"Either the walk has stopped reaching it -- in which case the set this gate",
			"audits has shrunk and every surviving entry still looks accounted for --",
			"or the package genuinely stopped importing internal/ca and its entry is",
			"stale. Check the walk first: a sweep that finds less agrees with more.",
		}, "\n"))
	}

	for _, dir := range importers {
		rel, err := filepath.Rel("../..", dir)
		Expect(err).NotTo(HaveOccurred(), dir)
		Expect(known).To(HaveKey(filepath.Clean(rel)), strings.Join([]string{
			dir + " imports " + caImportPath + " and is in neither guardedPackages nor exemptPackages.",
			"That is a decision nobody has recorded, not a test to silence.",
			"If the package offers a surface something other than an operator at a",
			"terminal can reach, add it to guardedPackages. If it does not, add it to",
			"exemptPackages with the reason -- which is what makes the next reader able",
			"to check the judgement rather than inherit it.",
		}, "\n"))
	}
}

// writeImporter creates dir and puts one non-test Go file in it that imports
// internal/ca, which is the only property caImportersIn tests for.
func writeImporter(dir string) {
	GinkgoHelper()
	Expect(os.MkdirAll(dir, 0o750)).To(Succeed())
	body := "package p\n\nimport _ \"" + caImportPath + "\"\n"
	Expect(os.WriteFile(filepath.Join(dir, "p.go"), []byte(body), 0o600)).To(Succeed())
}
