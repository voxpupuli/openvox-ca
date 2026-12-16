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

package main

import (
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/voxpupuli/openvox-ca/internal/certstore"
	"github.com/voxpupuli/openvox-ca/internal/config"
)

// The sweep that makes caOwnedPaths authoritative.
//
// An enumeration nobody re-derives is how this guard goes quietly wrong: the
// first version of caOwnedPaths listed the path settings declared on
// serverConfig itself and so omitted ca_cert_file and ca_key_file, which are
// declared on the embedded StorageConfig and name the CA's own certificate and
// private key. The list looked complete, the documentation asserted it was, and
// the one path the whole check exists to protect was not on it.
//
// So this walks serverConfig by reflection, finds every field whose YAML key is
// path-shaped, and requires each to be either reserved by caOwnedPaths or
// listed below with a reason. The reason is the point: it is what lets the next
// reader check a judgement rather than inherit it.
//
// The same shape as internal/api/authseam_test.go's guardedPackages sweep, and
// for the same reason.
var _ = Describe("the CA's own paths, as the managed_certs check sees them", func() {
	// notReserved are the path-shaped settings deliberately absent from
	// caOwnedPaths. Each carries why, because a bare exemption list is
	// indistinguishable from an oversight.
	// Keys are the qualified names the sweep produces, so a setting inside the
	// `openbao:` block is `openbao.tls_cert_file` rather than a bare
	// `tls_cert_file` that could be mistaken for the serving pair.
	notReserved := map[string]string{
		// CLIENT TLS material for reaching a storage backend or a key provider:
		// the certificate and key this CA presents, not the anchor it verifies
		// with. Overwriting one breaks this CA's connection to its own backend,
		// which is loud and recoverable -- the file is re-copyable from wherever
		// it was provisioned. That is a different class from the CA key, which is
		// not reconstructible from anything. Reserving them is defensible and
		// may happen later; the decision today is that the check stays a
		// backstop over material that cannot be replaced.
		//
		// The four *_tls_ca_file settings used to be in this list, under this
		// same reason, and that was wrong: "loud and recoverable" does not
		// describe a trust anchor. Writing this CA's chain over one is silent
		// whenever the backend's serving certificate was issued by this CA, and
		// it leaves the backend link anchored here. They are now reserved by
		// caOwnedPaths, consistently with client_ca[].file, which was always
		// reserved for exactly that reason -- the two lists had been applying
		// opposite rules to the same kind of file.
		"etcd_tls_cert_file":                                   "backend client credential, replaceable",
		"etcd_tls_key_file":                                    "backend client credential, replaceable",
		"redis_tls_cert_file":                                  "backend client credential, replaceable",
		"redis_tls_key_file":                                   "backend client credential, replaceable",
		"sql_tls_cert_file":                                    "backend client credential, replaceable",
		"sql_tls_key_file":                                     "backend client credential, replaceable",
		"openbao.tls_cert_file":                                "key-provider client credential, replaceable",
		"crl_chain.http_config.tls_config.cert_file":           "upstream-fetch client credential, replaceable",
		"crl_chain.http_config.tls_config.key_file":            "upstream-fetch client credential, replaceable",
		"crl_chain.http_config.basic_auth.password_file":       "upstream-fetch credential, re-read per request, replaceable",
		"crl_chain.http_config.authorization.credentials_file": "upstream-fetch credential, re-read per request, replaceable",
		"openbao.tls_key_file":                                 "key-provider client credential, replaceable",
		"openbao.approle_role_id_file":                         "key-provider credential, replaceable",
		"openbao.approle_secret_id_file":                       "key-provider credential, replaceable",
		"openbao.token_file":                                   "key-provider credential, replaceable",
		"openbao.kubernetes_jwt_file":                          "projected by the kubelet, not ours to protect",

		// Data keys inside an exported Secret or ConfigMap -- `ca.crt`,
		// `crl.pem` -- rather than paths on any filesystem. They are swept
		// because the predicate matches "key" deliberately: the cost of a key
		// it should not match is this line, and the cost of a path it misses
		// is the defect the whole sweep exists to catch.
		"kubernetes_export.targets[].cert_key": "a data key inside the exported object",
		"kubernetes_export.targets[].crl_key":  "a data key inside the exported object",

		// The managed certificate's OWN store paths, which are the subject of
		// this check rather than members of the reserved set: CheckReservedPaths
		// compares these against everything above. Reserving one would refuse
		// every configuration that used it.
		//
		// They were invisible until the sweep learned to follow pointers --
		// store.files is the only pointer-to-struct field that carries paths --
		// so the guard read as exhaustive while the three settings the whole
		// check is about were outside it. An exemption is the right answer
		// rather than a traversal that skips them, because "not reserved,
		// deliberately" is a decision a reader should be able to find.
		"managed_certs[].store.files.cert": "the certificate's own store path, which is what the check compares against",
		"managed_certs[].store.files.key":  "the certificate's own store path, which is what the check compares against",
		"managed_certs[].store.files.ca":   "the certificate's own chain path, which is what the check compares against",
		// Deliberately not reserved, unlike the serving cert and key beside it.
		// Every entry writes the same CA chain from the same source and no
		// entry reads it back to decide anything, so a shared chain file is the
		// ordinary way to lay several components out on one host -- which
		// docs/configuration.md states, and which reserving this would refuse
		// on exactly the shared-host deployment serving_cert documents. The
		// cross pair it would otherwise leave open -- this chain written over a
		// component's material -- is refused by servingChainCollision, because
		// internal/certstore only refuses it within one block.
		"serving_cert.store.files.ca": "chain files are shareable by design; see the shared-chain rule",

		// A file export target is a writer, like a managed certificate's store,
		// and is checked the same way: checkFileExport compares each one against
		// everything caOwnedPaths returns plus every managed and serving store
		// path. That one check refuses a collision whichever block the operator
		// wrote second, so reserving the target here as well would only refuse
		// the same pair twice under the managed_certs name.
		"file_export.targets[].path": "the export's own target, which checkFileExport compares against",
	}

	// pathShaped decides which YAML keys name a filesystem location.
	//
	// The first version matched four suffixes -- file, dir, path, _config --
	// and that is how sql_dsn got through: it is the SQLite database holding
	// the inventory, the certificates and the CRL, it is spelled like none of
	// those, and so the sweep never yielded it and neither list had to account
	// for it. tls_cert and tls_key were invisible for the same reason while
	// being reserved, so the sweep was not even checking the entries that were
	// there.
	//
	// Deliberately broad now, and the asymmetry is the point: a key this
	// matches that is not a path costs one line in the map above, whereas a
	// path it misses is the defect this spec exists to catch. Everything that
	// could name a file, a directory or a connection string is swept, and the
	// exemptions carry the reasons.
	pathShaped := func(key string) bool {
		// A suffix test over the whole key, deliberately. Splitting the last
		// dotted segment off first cannot change the answer -- the key's
		// ending is its leaf's ending -- and a version of this that did so was
		// removed when a mutation proved no spec could tell the two apart.
		for _, suffix := range []string{
			"file", "dir", "path", "_config", "dsn", "cert", "key", "keyfile", "ca",
		} {
			if strings.HasSuffix(key, suffix) {
				return true
			}
		}
		return false
	}

	// sweep walks serverConfig the way the decoder reads it -- following inline
	// embeds transparently, descending into a named block under its own key,
	// and into the element type of a list block under `key[]` -- and yields
	// every string-typed setting as (qualified name, field). Both directions of
	// this spec use it, so neither can judge a set of keys the other never saw.
	//
	// The list case is here because client_ca is one: each entry carries `file`
	// and `crl_file`, which caOwnedPaths reserves per entry, and a walk that
	// stopped at struct fields could not see either. It yielded a sweep that
	// silently excluded a whole shape of configuration while the third spec
	// below claimed to check everything reserved.
	//
	// A list is walked through a fresh element rather than through the values
	// in the configuration: what is being audited is the *type* -- which path
	// settings an entry can have -- not how many entries someone configured.
	// Yielded fields therefore belong to that scratch element and are settable
	// without touching the caller's config, which is why the fixtures below set
	// list entries explicitly.
	var sweep func(sv reflect.Value, prefix string, yield func(string, reflect.Value))
	sweep = func(sv reflect.Value, prefix string, yield func(string, reflect.Value)) {
		t := sv.Type()
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			name, opts, _ := strings.Cut(f.Tag.Get("yaml"), ",")
			if f.Anonymous && strings.Contains(opts, "inline") {
				sweep(sv.Field(i), prefix, yield)
				continue
			}
			if name == "" || name == "-" {
				continue
			}
			switch f.Type.Kind() {
			case reflect.Struct:
				sweep(sv.Field(i), prefix+name+".", yield)
			case reflect.Pointer:
				if f.Type.Elem().Kind() != reflect.Struct {
					continue
				}
				// Through the real pointee when there is one, so a fixture that
				// sets the block gets its fields written and caOwnedPaths sees
				// the values; through a fresh one when it is nil, so the *type*
				// is audited whether or not any fixture configures it.
				//
				// A nil block whose fields are therefore unsettable behaves
				// exactly like a list element, and for the same reason: what is
				// audited is which path settings the shape can have, not how
				// many someone configured. serving_cert is the case that needs
				// the non-nil arm -- its file store is reserved by caOwnedPaths
				// only when it is configured, so a sweep that always used a
				// scratch value would report it as unreserved.
				target := sv.Field(i)
				if target.IsNil() {
					target = reflect.New(f.Type.Elem())
				}
				sweep(target.Elem(), prefix+name+".", yield)
			case reflect.Slice:
				if f.Type.Elem().Kind() == reflect.Struct {
					sweep(reflect.New(f.Type.Elem()).Elem(), prefix+name+"[].", yield)
				}
			case reflect.String:
				yield(prefix+name, sv.Field(i))
			}
		}
	}

	// pathKeys is every swept setting whose name is path-shaped, with its field.
	pathKeys := func(cfg *serverConfig) map[string]reflect.Value {
		out := map[string]reflect.Value{}
		sweep(reflect.ValueOf(cfg).Elem(), "", func(key string, fv reflect.Value) {
			if pathShaped(key) {
				out[key] = fv
			}
		})
		return out
	}

	// listKey maps a reserved setting's name back to the key the sweep yields:
	// `client_ca[2].crl_file (partner)` is the second entry's `crl_file`, and
	// the sweep knows that field as `client_ca[].crl_file`. The index and the
	// entry name are in the reserved name on purpose -- a refusal has to say
	// which entry -- so the translation belongs here rather than in the check.
	listKey := func(setting string) string {
		open := strings.IndexByte(setting, '[')
		closing := strings.IndexByte(setting, ']')
		if open < 0 || closing < open {
			return setting
		}
		name := setting[:open] + "[]" + setting[closing+1:]
		if i := strings.Index(name, " ("); i >= 0 {
			name = name[:i]
		}
		return name
	}

	It("reserves every path-shaped setting, or records why not", func() {
		// Every path-shaped setting given a value, so caOwnedPaths cannot skip
		// one as empty. The values are never read from disk: the check is
		// lexical, which is what lets it run against paths that do not exist.
		// SQLite, because that is the backend for which sql_dsn names a file:
		// the sweep yields the key either way, and this is the configuration
		// where it has to be reserved rather than explained.
		cfg := &serverConfig{}
		fields := pathKeys(cfg)
		for key, fv := range fields {
			fv.SetString("/spec/" + strings.ReplaceAll(key, ".", "/"))
		}
		cfg.StorageBackend = "sqlite"
		cfg.SQLDSN = "file:/spec/sql_dsn"
		// One foreign trust domain, because its anchors are reserved per entry
		// and the sweep yields them from the element type: with no entry
		// configured there is nothing for those keys to match.
		cfg.ClientCA = []config.ClientCA{{
			Name:    "spec",
			File:    "/spec/client_ca/file",
			CRLFile: "/spec/client_ca/crl_file",
		}}
		// The CA's own serving certificate, configured into a file store,
		// because caOwnedPaths reserves those three paths only when it is. Set
		// before the fields are filled in below, so the sweep descends into
		// this block rather than a scratch copy of it.
		cfg.ServingCert = &certstore.Entry{
			Store: certstore.StoreConfig{Files: &certstore.FilesConfig{}},
		}
		// The crl_chain fetch credentials' blocks, so the sweep reaches their
		// keys and the notReserved entries for them are checked. Both at once is
		// a configuration Validate refuses, but caOwnedPaths is judged here.
		cfg.CRLChain.HTTPConfig.BasicAuth = &config.BasicAuth{}
		cfg.CRLChain.HTTPConfig.Authorization = &config.Authorization{}
		for key, fv := range pathKeys(cfg) {
			if strings.HasPrefix(key, "serving_cert.") ||
				strings.HasPrefix(key, "crl_chain.http_config.basic_auth.") ||
				strings.HasPrefix(key, "crl_chain.http_config.authorization.") {
				fv.SetString("/spec/" + strings.ReplaceAll(key, ".", "/"))
			}
		}

		// The sweep must have found something to judge, and specifically the
		// setting whose omission this spec exists for. A reflection walk that
		// silently returns nothing agrees with every list.
		Expect(fields).NotTo(BeEmpty(), "the sweep found no path-shaped settings at all")
		Expect(fields).To(HaveKey("ca_key_file"),
			"precondition: the setting whose omission this spec exists for must be swept")
		Expect(fields).To(HaveKey("cadir"))
		Expect(fields).To(HaveKey("openbao.token_file"),
			"precondition: the sweep must descend into named blocks, or every "+
				"exemption naming one is unchecked")
		Expect(fields).To(HaveKey("client_ca[].file"),
			"precondition: the sweep must descend into list blocks, or a path "+
				"setting inside one needs no recorded decision")
		Expect(fields).To(HaveKey("managed_certs[].store.files.cert"),
			"precondition: the sweep must follow pointer-to-struct fields, or "+
				"the store paths this whole check is about are outside it")
		Expect(fields).To(HaveKey("serving_cert.store.files.cert"),
			"precondition: the sweep must descend into pointer blocks, or the "+
				"CA's own serving pair needs no recorded decision")

		reserved, err := caOwnedPaths(cfg, "/spec/cadir", "/spec/config.yaml")
		Expect(err).NotTo(HaveOccurred())

		got := map[string]bool{}
		for _, r := range reserved {
			got[r.Setting] = true
		}

		reservedKeys := map[string]bool{}
		for k := range got {
			reservedKeys[listKey(k)] = true
		}

		var missing []string
		for key := range fields {
			if reservedKeys[key] {
				continue
			}
			if _, exempt := notReserved[key]; exempt {
				continue
			}
			missing = append(missing, key)
		}
		sort.Strings(missing)
		Expect(missing).To(BeEmpty(),
			"path-shaped settings that are neither reserved by caOwnedPaths nor "+
				"listed in notReserved with a reason")
	})

	// crl_chain.urls is a list of strings, not a path-shaped key, so the sweep
	// above cannot see its file:/// entries: this pins them directly. Only file
	// entries, and the path the fetcher opens, not the URL text.
	It("reserves each file:/// crl_chain.urls entry by its path, and nothing for http(s) entries", func() {
		cfg := &serverConfig{}
		cfg.CRLChain.URLs = []string{"https://pki.test/a.crl", "file:///srv/crl/b.crl"}
		reserved, err := caOwnedPaths(cfg, "/spec/cadir", "")
		Expect(err).NotTo(HaveOccurred())
		var urls []certstore.ReservedPath
		for _, r := range reserved {
			if strings.HasPrefix(r.Setting, "crl_chain.urls") {
				urls = append(urls, r)
			}
		}
		Expect(urls).To(HaveLen(1))
		Expect(urls[0].Setting).To(Equal("crl_chain.urls[1]"))
		// Exact, not a suffix: reserving the URL text would resolve to
		// <cwd>/file:/srv/crl/b.crl, which ends the same way and protects nothing.
		want, err := filepath.Abs(filepath.FromSlash("/srv/crl/b.crl"))
		Expect(err).NotTo(HaveOccurred())
		Expect(urls[0].Path).To(Equal(want))
	})

	// The other direction. An exemption for a setting that no longer exists is a
	// reason nobody can check; one for a setting the sweep never reaches is
	// worse, because it reads as a decision about a key that was never in
	// question and hides the next omission behind a name that looks handled.
	It("exempts only settings that exist and are actually swept", func() {
		fields := pathKeys(&serverConfig{})
		for key := range notReserved {
			Expect(fields).To(HaveKey(key),
				"notReserved names %q, which the sweep does not yield as a "+
					"path-shaped setting", key)
		}
	})

	// The third direction, and the one whose absence let sql_dsn through
	// twice. The two specs above ask whether every swept setting is accounted
	// for and whether every exemption is swept -- neither asks whether the
	// things caOwnedPaths *reserves* are swept at all. tls_cert and tls_key
	// were reserved and invisible, so the sweep was silently checking a
	// smaller list than the one in force, and a setting could be added to
	// caOwnedPaths in a spelling the predicate misses without anything saying
	// so.
	//
	// Settings that are not configuration keys are exempt by construction:
	// cadir is a flag with its own resolution, and --config is the flag that
	// produces the file. Each is named here rather than pattern-matched, so a
	// new one has to be added deliberately.
	//
	// A client_ca entry is reserved under `client_ca[0].file (partner)`, which
	// names the entry and its position so a refusal says which one -- so it is
	// mapped back to the swept key `client_ca[].file` rather than skipped. It
	// used to be skipped, which meant the one shape of configuration the sweep
	// could not reach was also the one this spec agreed not to look at.
	It("sweeps every setting caOwnedPaths reserves", func() {
		notKeys := map[string]bool{"cadir": true, "--config": true}

		cfg := &serverConfig{}
		for key, fv := range pathKeys(cfg) {
			fv.SetString("/spec/" + strings.ReplaceAll(key, ".", "/"))
		}
		cfg.StorageBackend = "sqlite"
		cfg.SQLDSN = "file:/spec/sql_dsn"
		cfg.ClientCA = []config.ClientCA{{
			Name: "partner", File: "/spec/anchor.pem", CRLFile: "/spec/anchor-crl.pem",
		}}
		cfg.ServingCert = &certstore.Entry{
			Store: certstore.StoreConfig{Files: &certstore.FilesConfig{
				Cert: "/spec/serving/tls.crt",
				Key:  "/spec/serving/tls.key",
				CA:   "/spec/serving/ca.crt",
			}},
		}

		reserved, err := caOwnedPaths(cfg, "/spec/cadir", "/spec/config.yaml")
		Expect(err).NotTo(HaveOccurred())
		Expect(reserved).NotTo(BeEmpty())

		swept := pathKeys(cfg)
		for _, r := range reserved {
			if notKeys[r.Setting] {
				continue
			}
			Expect(swept).To(HaveKey(listKey(r.Setting)),
				"caOwnedPaths reserves %q, but the sweep does not yield it, so "+
					"nothing checks that it stays reserved", r.Setting)
		}

		// And the DSN specifically, because it is the one whose reserved path
		// is derived rather than copied: a parser change that stopped
		// extracting the file would leave the entry absent, not wrong.
		var settings []string
		for _, r := range reserved {
			settings = append(settings, r.Setting)
		}
		Expect(settings).To(ContainElement("sql_dsn"))
		Expect(settings).To(ContainElement("--config"))
	})

	// Every spelling ParseBackendKind accepts for SQLite, because the check
	// used to compare against the literal "sqlite" and so silently reserved
	// nothing for `sqlite3` -- an alias docs/storage-backends.md publishes. An
	// operator following the documentation got no reservation at all, and the
	// database holding the inventory, the signed certificates and the CRL was
	// then a legal target for a managed certificate's file store. A spelling
	// the list does not recognise is a gap that looks like a passing check.
	DescribeTable("reserves the SQLite database under every accepted spelling",
		func(backend string) {
			cfg := &serverConfig{StorageBackend: backend, SQLDSN: "file:/srv/openvox-ca/ca.db"}
			reserved, err := caOwnedPaths(cfg, "/var/lib/openvox-ca", "")
			Expect(err).NotTo(HaveOccurred())

			entry := certstore.Config{{
				Certname:    "a.example.com",
				Names:       []string{"a"},
				RenewBefore: new(certstore.Duration(720 * time.Hour)),
				Store: certstore.StoreConfig{Files: &certstore.FilesConfig{
					Cert: "/etc/a.pem", Key: "/srv/openvox-ca/ca.db",
				}},
			}}
			Expect(entry.CheckReservedPaths(reserved)).
				To(MatchError(ContainSubstring("is sql_dsn")))
		},
		Entry("sqlite", "sqlite"),
		Entry("the sqlite3 alias", "sqlite3"),
		Entry("mixed case", "SQLite"),
		Entry("padded", "  sqlite  "),
	)

	// A relative or padded setting, resolved against the working directory,
	// because that is what the same value means to the server reading the same
	// config. Every other spec in this file feeds absolute, unpadded paths, so
	// dropping the filepath.Abs or the TrimSpace leaves all of them green.
	//
	// What it costs is not a bypass but a total refusal to start: certstore's
	// own check rejects a reserved path that is not absolute, so every CA whose
	// config writes a relative tls_key or logfile and configures a file store
	// would fail at startup. Fail-closed, and so an availability fault rather
	// than a security one -- which is also why nothing else would notice.
	It("resolves a relative or padded reserved path against the working directory", func() {
		cwd, err := os.Getwd()
		Expect(err).NotTo(HaveOccurred())

		cfg := &serverConfig{TLSKey: "tls/key.pem", LogFile: "  logs/ca.log  "}
		reserved, err := caOwnedPaths(cfg, "/var/lib/openvox-ca", "")
		Expect(err).NotTo(HaveOccurred())

		bySetting := map[string]string{}
		for _, r := range reserved {
			bySetting[r.Setting] = r.Path
		}
		Expect(bySetting).To(HaveKeyWithValue("tls_key", filepath.Join(cwd, "tls", "key.pem")))
		Expect(bySetting).To(HaveKeyWithValue("logfile", filepath.Join(cwd, "logs", "ca.log")))

		// And that the resolved form is what the check then refuses, which is
		// the half that matters: an unresolved "tls/key.pem" has nothing an
		// entry's absolute path could ever match.
		entry := certstore.Config{{
			Certname:    "a.example.com",
			Names:       []string{"a"},
			RenewBefore: new(certstore.Duration(720 * time.Hour)),
			Store: certstore.StoreConfig{Files: &certstore.FilesConfig{
				Cert: "/etc/a.pem", Key: filepath.Join(cwd, "tls", "key.pem"),
			}},
		}}
		Expect(entry.CheckReservedPaths(reserved)).
			To(MatchError(ContainSubstring("is tls_key")))
	})

	It("reserves the SQLite database, and only when SQLite is the backend", func() {
		cfg := &serverConfig{StorageBackend: "sqlite", SQLDSN: "file:/srv/openvox-ca/ca.db"}
		reserved, err := caOwnedPaths(cfg, "/var/lib/openvox-ca", "")
		Expect(err).NotTo(HaveOccurred())

		entry := certstore.Config{{
			Certname:    "a.example.com",
			Names:       []string{"a"},
			RenewBefore: new(certstore.Duration(720 * time.Hour)),
			Store: certstore.StoreConfig{Files: &certstore.FilesConfig{
				Cert: "/etc/a.pem", Key: "/srv/openvox-ca/ca.db",
			}},
		}}
		Expect(entry.CheckReservedPaths(reserved)).
			To(MatchError(ContainSubstring("is sql_dsn")))

		// A server-backed dialect names no file, so there is nothing to
		// reserve and an entry writing to a path that happens to look like the
		// DSN is not this check's business.
		pg := &serverConfig{StorageBackend: "postgres", SQLDSN: "postgres://ca@db/ca"}
		pgReserved, err := caOwnedPaths(pg, "/var/lib/openvox-ca", "")
		Expect(err).NotTo(HaveOccurred())
		for _, r := range pgReserved {
			Expect(r.Setting).NotTo(Equal("sql_dsn"))
		}

		// An in-memory SQLite database is not a file either.
		mem := &serverConfig{StorageBackend: "sqlite", SQLDSN: ":memory:"}
		memReserved, err := caOwnedPaths(mem, "/var/lib/openvox-ca", "")
		Expect(err).NotTo(HaveOccurred())
		for _, r := range memReserved {
			Expect(r.Setting).NotTo(Equal("sql_dsn"))
		}
	})

	// One entry per file, because the name of this container promises both and
	// a reader scanning the suite for "is the ca_cert_file collision covered?"
	// gets its answer from that name. It used to configure both files and
	// collide with only the key, so `ca_cert_file` could have been dropped from
	// caOwnedPaths entirely with this test still green -- a label attached to
	// something it does not describe, which no tooling will ever contradict.
	DescribeTable("reserves the CA's own key and certificate wherever they are configured",
		func(collideWith, wantSetting string) {
			cfg := &serverConfig{}
			cfg.CAKeyFile = "/var/secrets/ca_key.pem"
			cfg.CACertFile = "/var/secrets/ca_crt.pem"

			reserved, err := caOwnedPaths(cfg, "/var/lib/openvox-ca", "")
			Expect(err).NotTo(HaveOccurred())

			cfgCerts := certstore.Config{{
				Certname:    "a.example.com",
				Names:       []string{"a"},
				RenewBefore: new(certstore.Duration(720 * time.Hour)),
				Store: certstore.StoreConfig{Files: &certstore.FilesConfig{
					Cert: "/var/secrets/a.pem", Key: collideWith,
				}},
			}}

			err = cfgCerts.CheckReservedPaths(reserved)
			Expect(err).To(MatchError(ContainSubstring("is " + wantSetting)))
			// Named as the setting it actually collided with. Reporting the
			// wrong one sends an operator to edit a line that is not the
			// problem, and both files are configured here, so a message built
			// from the wrong entry would still look plausible.
			Expect(err).To(MatchError(ContainSubstring(collideWith)))
		},
		Entry("the private key", "/var/secrets/ca_key.pem", "ca_key_file"),
		Entry("the certificate", "/var/secrets/ca_crt.pem", "ca_cert_file"),
	)

	It("reserves each configured client_ca anchor and CRL bundle", func() {
		cfg := &serverConfig{}
		cfg.ClientCA = []config.ClientCA{{
			Name: "partner", File: "/etc/anchors/partner.pem",
			CRLFile: "/etc/anchors/partner-crl.pem",
		}}

		reserved, err := caOwnedPaths(cfg, "/var/lib/openvox-ca", "")
		Expect(err).NotTo(HaveOccurred())

		store := func(key string) certstore.Config {
			return certstore.Config{{
				Certname:    "a.example.com",
				Names:       []string{"a"},
				RenewBefore: new(certstore.Duration(720 * time.Hour)),
				Store: certstore.StoreConfig{Files: &certstore.FilesConfig{
					Cert: "/etc/a.pem", Key: key,
				}},
			}}
		}
		Expect(store("/etc/anchors/partner.pem").CheckReservedPaths(reserved)).
			To(MatchError(ContainSubstring("partner")))
		Expect(store("/etc/anchors/partner-crl.pem").CheckReservedPaths(reserved)).
			To(MatchError(ContainSubstring("crl_file")))
	})

	// The backend and key-provider trust anchors, which belong with the
	// client_ca case above rather than with the client credentials they used to
	// be exempted alongside. The `ca` path is the one that matters: a managed
	// certificate's store writes this CA's own chain there, and if the backend's
	// serving certificate was issued by this CA the connection keeps verifying
	// -- so the overwrite is silent, and the backend link ends up anchored to
	// this CA for anything it later issues for that hostname. "Loud and
	// recoverable", the reason they were exempt under, describes the client
	// certificate and key, not the anchor.
	DescribeTable("reserves the trust anchor of every backend connection",
		func(apply func(*serverConfig), setting, path string) {
			cfg := &serverConfig{}
			apply(cfg)

			reserved, err := caOwnedPaths(cfg, "/var/lib/openvox-ca", "")
			Expect(err).NotTo(HaveOccurred())

			// Collided on `ca` rather than cert or key, because that is the
			// field whose contents are this CA's chain and so the field that
			// makes the overwrite silent rather than merely destructive.
			entry := certstore.Config{{
				Certname:    "a.example.com",
				Names:       []string{"a"},
				RenewBefore: new(certstore.Duration(720 * time.Hour)),
				Store: certstore.StoreConfig{Files: &certstore.FilesConfig{
					Cert: "/etc/a.pem", Key: "/etc/a-key.pem", CA: path,
				}},
			}}

			err = entry.CheckReservedPaths(reserved)
			Expect(err).To(MatchError(ContainSubstring("is " + setting)))
			Expect(err).To(MatchError(ContainSubstring(path)))
		},
		Entry("etcd", func(c *serverConfig) { c.EtcdTLSCAFile = "/etc/anchors/etcd-ca.pem" },
			"etcd_tls_ca_file", "/etc/anchors/etcd-ca.pem"),
		Entry("redis", func(c *serverConfig) { c.RedisTLSCAFile = "/etc/anchors/redis-ca.pem" },
			"redis_tls_ca_file", "/etc/anchors/redis-ca.pem"),
		Entry("sql", func(c *serverConfig) { c.SQLTLSCAFile = "/etc/anchors/sql-ca.pem" },
			"sql_tls_ca_file", "/etc/anchors/sql-ca.pem"),
		Entry("openbao", func(c *serverConfig) { c.OpenBao.TLSCAFile = "/etc/anchors/bao-ca.pem" },
			"openbao.tls_ca_file", "/etc/anchors/bao-ca.pem"),
	)
})
