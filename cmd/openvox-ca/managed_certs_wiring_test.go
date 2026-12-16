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

// managed_certs_config_test.go covers buildManagedCerts in isolation, and
// managed_certs_test.go covers the reconcile pass against a CA whose
// ManagedCerts the spec sets by hand. Neither notices if the line that carries
// the built entries into the CA is dropped: ca.CA.ManagedCerts stays nil, the
// reconcile job is never registered, the configured gauge is never emitted,
// OpenVoxCAManagedCertificateNeverIssued has nothing to match, and CI stays
// green while no certificate is ever issued.
//
// The sibling of signing_concurrency_wiring_test.go, and the same class of gap.
package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/voxpupuli/openvox-ca/internal/ca"
	"github.com/voxpupuli/openvox-ca/internal/storage"
)

// jobNamesForCA is jobNames against a CA the caller supplies, which is what
// these specs need: the reconcile job is gated on that CA's ManagedCerts, so a
// helper that builds its own cannot observe the gate at all. jobNames, whose
// specs care only about configuration, delegates here.
func jobNamesForCA(cfg *serverConfig, myCA *ca.CA) []string {
	GinkgoHelper()
	names := make([]string, 0, 4)
	for _, job := range backgroundJobs(cfg, myCA) {
		Expect(job.run).NotTo(BeNil(), "job %q has no runner", job.name)
		names = append(names, job.name)
	}
	return names
}

var _ = Describe("managed_certs wiring", func() {
	newCA := func() *ca.CA {
		return ca.New(storage.New(GinkgoT().TempDir()), ca.AutosignConfig{Mode: "off"}, "puppet.test")
	}

	loadCfg := func(body string) *serverConfig {
		GinkgoHelper()
		// The file alone: an ambient malformed OPENVOX_CA_* variable would
		// otherwise refuse the load.
		clearServerEnv()
		path := filepath.Join(GinkgoT().TempDir(), "openvox-ca.yaml")
		Expect(os.WriteFile(path, []byte(body), 0o600)).To(Succeed())
		cfg, err := loadServerConfig(path)
		Expect(err).NotTo(HaveOccurred())
		return cfg
	}

	const twoEntries = `
managed_certs:
  - certname: puppetserver.openvox.svc.cluster.local
    names: [puppetserver]
    renew_before: 720h
    store: {files: {cert: /srv/components/ps.pem, key: /srv/components/ps-key.pem}}
  - certname: puppetdb.openvox.svc.cluster.local
    names: [puppetdb]
    renew_before: 720h
    store: {files: {cert: /srv/components/pdb.pem, key: /srv/components/pdb-key.pem}}
`

	It("reaches the CA", func() {
		myCA := newCA()
		Expect(attachManagedCerts(myCA, loadCfg(twoEntries), specCADir, specConfigPath, stubCACerts{})).To(Succeed())

		Expect(myCA.ManagedCerts).To(HaveLen(2))
		Expect(myCA.ManagedCerts[0].Spec.Subject).To(Equal("puppetserver.openvox.svc.cluster.local"))
		Expect(myCA.ManagedCerts[1].Spec.Subject).To(Equal("puppetdb.openvox.svc.cluster.local"))
		// The store closures, because entries that reached the CA without them
		// would be walked by the reconcile pass and could neither load nor save.
		Expect(myCA.ManagedCerts[0].Load).NotTo(BeNil())
		Expect(myCA.ManagedCerts[0].Save).NotTo(BeNil())
	})

	// What the assignment being present is worth: it is what decides whether the
	// reconcile job runs at all. Asserting the field alone would leave the job
	// gate free to stop reading it.
	It("is what registers the reconcile job", func() {
		cfg := loadCfg(twoEntries)
		myCA := newCA()
		Expect(myCA.ManagedCerts).To(BeEmpty(), "precondition: a bare CA manages nothing")
		Expect(jobNamesForCA(cfg, myCA)).NotTo(ContainElement(jobManagedCerts))

		Expect(attachManagedCerts(myCA, cfg, specCADir, specConfigPath, stubCACerts{})).To(Succeed())
		Expect(jobNamesForCA(cfg, myCA)).To(ContainElement(jobManagedCerts))
	})

	// The dormant case, which is what almost every deployment gets: no
	// managed_certs block must leave the CA managing nothing and the job
	// unregistered, rather than registering a loop with an empty list.
	It("leaves the CA alone when nothing is configured", func() {
		myCA := newCA()
		Expect(attachManagedCerts(myCA, loadCfg("hostname: ca.example.com\n"),
			specCADir, specConfigPath, stubCACerts{})).To(Succeed())

		Expect(myCA.ManagedCerts).To(BeEmpty())
		Expect(jobNamesForCA(loadCfg("hostname: ca.example.com\n"), myCA)).
			NotTo(ContainElement(jobManagedCerts))
	})

	// The call site, which the specs above do not reach.
	//
	// They drive attachManagedCerts directly, so all of them stay green if the
	// serve command simply stops calling it -- which was demonstrated by
	// mutation, not assumed: dropping the call from main.go left every spec in
	// this file passing. A behavioural spec would have to start the server,
	// bind its listeners and reach a running reconcile pass, which is what the
	// compose integration suite does and a unit spec should not.
	//
	// So this reads the source instead. It is a weaker guarantee than
	// behaviour -- it pins that the call is written, not that it runs -- but it
	// closes the hole the mutation found, and it fails for the one edit that
	// silently disables the whole feature. The same technique as
	// internal/api/authseam_test.go, which parses the tree to decide what
	// imports what.
	It("is called by the serve command", func() {
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, "main.go", nil, 0)
		Expect(err).NotTo(HaveOccurred())

		var called, checked, propagated bool
		ast.Inspect(file, func(n ast.Node) bool {
			// The shape that both calls it and acts on what it returns:
			//
			//	if err := attachManagedCerts(...); err != nil { ... }
			//
			// Checked rather than just counted, because the call being
			// present says nothing about the refusal being honoured. Dropping
			// the `if` -- writing `_ = attachManagedCerts(...)` -- leaves a CA
			// that starts happily with a configuration it has just decided can
			// never issue, which is the opposite of the fail-fast this
			// function's own doc comment promises.
			stmt, ok := n.(*ast.IfStmt)
			if !ok {
				return true
			}
			assign, ok := stmt.Init.(*ast.AssignStmt)
			if !ok || len(assign.Rhs) != 1 {
				return true
			}
			call, ok := assign.Rhs[0].(*ast.CallExpr)
			if !ok {
				return true
			}
			id, ok := call.Fun.(*ast.Ident)
			if !ok || id.Name != "attachManagedCerts" {
				return true
			}
			called = true

			// The condition compares the assigned name against nil. Anything
			// else -- a different variable, a comparison to something other
			// than nil -- is not this error being checked.
			bin, ok := stmt.Cond.(*ast.BinaryExpr)
			if !ok || bin.Op != token.NEQ {
				return true
			}
			lhs, lok := bin.X.(*ast.Ident)
			rhs, rok := bin.Y.(*ast.Ident)
			assigned, aok := assign.Lhs[len(assign.Lhs)-1].(*ast.Ident)
			if !lok || !rok || !aok || rhs.Name != "nil" || lhs.Name != assigned.Name {
				return true
			}
			checked = true

			// And the body must PROPAGATE it. Comparing the error to nil is
			// not the same as failing on it: an empty body, or one that only
			// logged, satisfied every assertion above while leaving a CA that
			// starts happily with a configuration it has just decided can
			// never issue -- which is the opposite of the fail-fast this
			// function's doc comment promises, and the exact outcome the
			// guard exists to prevent. The guard was written to catch a
			// dropped call and silently accepted a swallowed error.
			//
			// Any mention of the identifier in a return result counts, not
			// just the bare `return err`. `return fmt.Errorf("managed_certs:
			// %w", err)` propagates it just as well, and a guard that
			// insisted on the bare form would fail a correct change with a
			// message saying the error is dropped -- a false accusation about
			// the one call site this file guards, which is how a guard gets
			// loosened or deleted rather than read.
			for _, st := range stmt.Body.List {
				ret, ok := st.(*ast.ReturnStmt)
				if !ok {
					continue
				}
				for _, res := range ret.Results {
					ast.Inspect(res, func(n ast.Node) bool {
						if id, ok := n.(*ast.Ident); ok && id.Name == assigned.Name {
							propagated = true
						}
						return !propagated
					})
				}
			}
			return true
		})

		// No precondition on how much of the file was walked, deliberately.
		// There was one here, counting function literals, and it could not
		// fail: main.go is full of cobra closures, so it was satisfied by the
		// parse succeeding -- which the error check above already establishes.
		//
		// Nor would a better counter earn its place. The three assertions below
		// are each BeTrue on something the walk has to FIND, so a walk that
		// examined nothing, or stopped early, fails them rather than passing
		// vacuously. A precondition is worth having where the real assertions
		// could be satisfied by an empty search; these cannot be.
		Expect(called).To(BeTrue(),
			"main.go does not call attachManagedCerts, so no configured managed "+
				"certificate would ever be issued, and every other spec in this "+
				"file would still pass")
		Expect(propagated).To(BeTrue(),
			"main.go compares attachManagedCerts's error against nil but no return "+
				"in that branch mentions it, wrapped or otherwise, so a configuration "+
				"that can never issue would be noted and then started anyway")
		Expect(checked).To(BeTrue(),
			"main.go calls attachManagedCerts without checking the error it "+
				"returns, so a configuration that can never issue would start "+
				"the server instead of refusing it")

		// checked and propagated look alike and are not redundant. They agree
		// when the check is missing altogether -- both are false. They
		// disagree on the case that matters most: an error compared to nil and
		// then only logged leaves checked true and propagated false, so only
		// propagated catches a swallowed refusal, and only checked names the
		// shape when the comparison itself is gone.

		// Order, which main.go's own comment says the call depends on.
		// backgroundJobs reads the managed set to decide whether the reconcile
		// loop is registered at all, so an attach written after it leaves every
		// configured certificate unissued with nothing failing -- and passes
		// all three assertions above, which ask only that the call exists and
		// is honoured.
		//
		// What this pins is SOURCE order within one function body: some
		// function literal must contain both calls, attach first. It cannot see
		// execution order. An attach moved into a branch the serve path skips,
		// or into a deferred closure that runs at exit, keeps its source
		// position and passes. The compose integration suite, which starts the
		// server and waits for a reconcile pass, is the behavioural cover for
		// those; this is the one edit a unit spec can see.
		var ordered bool
		ast.Inspect(file, func(n ast.Node) bool {
			fn, ok := n.(*ast.FuncLit)
			if !ok {
				return true
			}
			var attachAt, jobsAt token.Pos
			ast.Inspect(fn.Body, func(m ast.Node) bool {
				call, ok := m.(*ast.CallExpr)
				if !ok {
					return true
				}
				id, ok := call.Fun.(*ast.Ident)
				if !ok {
					return true
				}
				switch {
				case id.Name == "attachManagedCerts" && !attachAt.IsValid():
					attachAt = call.Pos()
				case id.Name == "backgroundJobs" && !jobsAt.IsValid():
					jobsAt = call.Pos()
				}
				return true
			})
			if attachAt.IsValid() && jobsAt.IsValid() && attachAt < jobsAt {
				ordered = true
			}
			return true
		})
		Expect(ordered).To(BeTrue(),
			"main.go does not call attachManagedCerts before backgroundJobs in the "+
				"same function, so the reconcile loop can be decided before there is "+
				"anything for it to reconcile")
	})

	It("refuses to start when the configuration could never issue", func() {
		myCA := newCA()
		err := attachManagedCerts(myCA, loadCfg(`
managed_certs:
  - certname: a.example.com
    names: [a]
    renew_before: 0s
    store: {files: {cert: /srv/a.pem, key: /srv/a-key.pem}}
`), specCADir, specConfigPath, stubCACerts{})

		Expect(err).To(MatchError(ContainSubstring("renew_before must be positive")))
		Expect(myCA.ManagedCerts).To(BeEmpty(),
			"a refused configuration must not leave half a list on the CA")
	})
})
