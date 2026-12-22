//go:build mage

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
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// Specs for the directories under /etc/puppetlabs, which the packages need and
// must not own (vx-cadno#823, #837): the scripts that make them, keep and put
// back the symlinks an older package deletes, and refuse to create a second CA
// beside OpenVox Server's. What dpkg and rpm themselves do to a symlink cannot
// be driven from here; test/packages/install-verify.sh does that.

// etcTree is a scratch /etc/puppetlabs, laid out as the real one is so that the
// directories above ssl can be links as well.
type etcTree struct {
	root, puppet, ssl, ca, serverCA, state, saved, oldBinary, stubBin, log string

	// shell runs the scripts, as /bin/sh does unless a spec says otherwise.
	shell string
}

func newEtcTree() *etcTree {
	GinkgoHelper()
	// Resolved, because macOS's temporary directory is itself behind a link.
	base, err := filepath.EvalSymlinks(GinkgoT().TempDir())
	Expect(err).NotTo(HaveOccurred())
	t := &etcTree{
		root:      filepath.Join(base, "puppetlabs"),
		state:     filepath.Join(base, "state"),
		oldBinary: filepath.Join(base, "openvox-ca"),
		stubBin:   filepath.Join(base, "bin"),
		log:       filepath.Join(base, "calls.log"),
		shell:     "/bin/sh",
	}
	t.puppet = filepath.Join(t.root, "puppet")
	t.ssl = filepath.Join(t.puppet, "ssl")
	t.ca = filepath.Join(t.ssl, "ca")
	t.serverCA = filepath.Join(t.root, "puppetserver", "ca")
	t.saved = filepath.Join(t.state, "saved-links")
	Expect(os.Mkdir(t.stubBin, 0o755)).To(Succeed())
	// chown needs root, and the question is what it is asked to do. The rest
	// would act on the host, or answer for it: on a Debian runner the deb's own
	// tools are on PATH.
	for _, name := range []string{
		"chown", "chmod", "systemctl", "getent", "groupadd", "useradd", "restorecon", "systemd-sysusers",
		"deb-systemd-helper", "deb-systemd-invoke", "dpkg-query", "ucf", "ucfr",
	} {
		t.stub(name, "exit 0")
	}
	return t
}

// stub puts a command that logs its arguments first on the scripts' PATH.
func (t *etcTree) stub(name, body string) {
	GinkgoHelper()
	Expect(os.WriteFile(filepath.Join(t.stubBin, name), []byte(
		"#!/bin/sh\necho \""+name+" $*\" >>"+shellQuote(t.log)+"\n"+body+"\n"), 0o755)).To(Succeed())
}

func (t *etcTree) run(script string, args ...string) (output, calls string) {
	GinkgoHelper()
	return t.runEnv(nil, script, args...)
}

// runEnv runs one of the packaged scripts against the tree and returns what it
// said and what it called. None of them may ever fail an install, so every
// caller gets that assertion.
func (t *etcTree) runEnv(env []string, script string, args ...string) (output, calls string) {
	GinkgoHelper()
	output, calls, status := t.runStatus(env, script, args...)
	Expect(status).To(BeZero(), "%s failed: %s", script, output)
	return output, calls
}

func (t *etcTree) runStatus(env []string, script string, args ...string) (output, calls string, status int) {
	GinkgoHelper()
	cmd := exec.Command(t.shell, append([]string{filepath.Join("packaging", "scripts", script)}, args...)...)
	cmd.Env = append(append(os.Environ(), debHostPins()...),
		"PATH="+t.stubBin+":/usr/bin:/bin",
		"VX_CADNO_SSLDIR="+t.ssl,
		"VX_CADNO_SERVER_CADIR="+t.serverCA,
		"VX_CADNO_STATEDIR="+t.state,
		"VX_CADNO_OLD_BINARY="+t.oldBinary,
		"VX_CADNO_SSL_OWNER="+fmt.Sprint(os.Getuid()),
	)
	cmd.Env = append(cmd.Env, env...)
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if err != nil {
		Expect(errors.As(err, &exit)).To(BeTrue(), "%s did not run: %v", script, err)
		status = exit.ExitCode()
	}
	logged, err := os.ReadFile(t.log)
	if !errors.Is(err, os.ErrNotExist) {
		Expect(err).NotTo(HaveOccurred())
	}
	return string(out), string(logged), status
}

// lost runs ssl-dirs where a symlink is gone and cannot be put back. Status 3
// is what has the postinstall leave vx-cadno stopped.
func (t *etcTree) lost() string {
	GinkgoHelper()
	out, _, status := t.runStatus(nil, "ssl-dirs", "deb", "yes")
	Expect(status).To(Equal(3), out)
	return out
}

// openvoxCAOnDisk says whether the preinstall runs before openvox-ca has been
// removed, as with dpkg -i and rpm, or after, as with apt.
func (t *etcTree) openvoxCAOnDisk(yes bool) {
	GinkgoHelper()
	if yes {
		Expect(os.WriteFile(t.oldBinary, nil, 0o755)).To(Succeed())
	} else {
		Expect(os.Remove(t.oldBinary)).To(Succeed())
	}
}

// file writes a file somebody other than provisioning made.
func (t *etcTree) file(path string) {
	GinkgoHelper()
	Expect(os.MkdirAll(filepath.Dir(path), 0o755)).To(Succeed())
	Expect(os.WriteFile(path, []byte("SOMEBODY ELSE'S\n"), 0o644)).To(Succeed())
}

// serverHasCA gives OpenVox Server's CA directory a CA certificate and key.
func (t *etcTree) serverHasCA() {
	GinkgoHelper()
	Expect(os.MkdirAll(t.serverCA, 0o750)).To(Succeed())
	Expect(os.WriteFile(filepath.Join(t.serverCA, "ca_crt.pem"), []byte("SERVER-CA\n"), 0o644)).To(Succeed())
	Expect(os.WriteFile(filepath.Join(t.serverCA, "ca_key.pem"), []byte("SERVER-KEY\n"), 0o640)).To(Succeed())
}

func (t *etcTree) mkdir(path string, mode os.FileMode) {
	GinkgoHelper()
	Expect(os.MkdirAll(path, 0o755)).To(Succeed())
	Expect(os.Chmod(path, mode)).To(Succeed())
}

func (t *etcTree) link(target, path string) {
	GinkgoHelper()
	Expect(os.MkdirAll(filepath.Dir(path), 0o755)).To(Succeed())
	Expect(os.Symlink(target, path)).To(Succeed())
}

func expectNothingAt(path string) {
	GinkgoHelper()
	_, err := os.Lstat(path)
	Expect(errors.Is(err, os.ErrNotExist)).To(BeTrue(), "%s exists", path)
}

func expectRealDir(path string, mode os.FileMode) {
	GinkgoHelper()
	info, err := os.Lstat(path)
	Expect(err).NotTo(HaveOccurred())
	Expect(info.IsDir()).To(BeTrue(), "%s is %s, not a directory", path, info.Mode())
	Expect(info.Mode().Perm()).To(Equal(mode), "mode of %s", path)
}

// forgedTarget is a symlink's text with each way of starting a new line: a real
// newline, and the escape that dash's echo turns into one. `puppet` can make
// such a link, and root's package manager prints it.
const forgedTarget = "/x\nvx-cadno: FORGED\\nvx-cadno: FORGED\033[2K"

func expectNoForgedLine(out string) {
	GinkgoHelper()
	Expect(out).To(ContainSubstring(`/x?vx-cadno: FORGED\nvx-cadno: FORGED?[2K`))
	Expect(out).NotTo(MatchRegexp(`(?m)^vx-cadno: FORGED`))
}

var _ = Describe("ssl-dirs", func() {
	var t *etcTree

	BeforeEach(func() { t = newEtcTree() })

	It("makes both directories on a fresh host, at the modes the layout needs, for puppet", func() {
		// 0771 lets an agent's group traverse the ssl root without listing it;
		// 0770 keeps the CA directory to its owner and group.
		_, calls := t.run("ssl-dirs", "deb")
		expectRealDir(t.ssl, 0o771)
		expectRealDir(t.ca, 0o770)
		expectRealDir(t.puppet, 0o755)
		Expect(calls).To(ContainSubstring("chown --no-dereference puppet:puppet " + t.ssl + " " + t.ca + "\n"))
	})

	// /etc/puppetlabs/puppet at 0700 root would shut `puppet` out of the lot.
	It("makes them at those modes whatever umask the package manager has", func() {
		old := syscall.Umask(0o077)
		DeferCleanup(func() { syscall.Umask(old) })
		t.run("ssl-dirs", "deb")
		expectRealDir(t.puppet, 0o755)
		expectRealDir(t.ssl, 0o771)
		expectRealDir(t.ca, 0o770)
	})

	It("gives what it makes the SELinux label rpm used to", func() {
		_, calls := t.run("ssl-dirs", "rpm")
		Expect(calls).To(ContainSubstring("restorecon " + t.ssl + "\n"))
		Expect(calls).To(ContainSubstring("restorecon " + t.ca + "\n"))
	})

	// AGENTS.md: create narrow, never correct.
	It("never changes the mode of a directory it finds", func() {
		t.mkdir(t.ssl, 0o755)
		t.mkdir(t.ca, 0o700)
		_, calls := t.run("ssl-dirs", "deb")
		expectRealDir(t.ssl, 0o755)
		expectRealDir(t.ca, 0o700)
		Expect(calls).NotTo(ContainSubstring("chmod"))
	})

	Describe("a symlink somebody else made", func() {
		// #823's own case. Neither the link nor its target is touched: rpm
		// changed the target's mode (#837), and a chown of the target would be
		// the same mistake.
		DescribeTable("leaves ssl/ca and its target alone",
			func(target func() string) {
				t.serverHasCA()
				t.link(target(), t.ca)
				_, calls := t.run("ssl-dirs", "deb")
				Expect(os.Readlink(t.ca)).To(Equal(target()))
				expectRealDir(t.serverCA, 0o750)
				Expect(calls).To(ContainSubstring("chown --no-dereference puppet:puppet " + t.ssl + "\n"))
				Expect(calls).NotTo(ContainSubstring(t.ca))
				Expect(calls).NotTo(ContainSubstring(t.serverCA))
			},
			Entry("to OpenVox Server's CA directory", func() string { return t.serverCA }),
			Entry("to somewhere else", func() string { return filepath.Join(t.root, "elsewhere") }),
		)

		It("leaves a linked ssl root alone, and makes the CA directory inside it", func() {
			real := filepath.Join(filepath.Dir(t.root), "ssl-elsewhere")
			t.mkdir(real, 0o755)
			t.link(real, t.ssl)
			_, calls := t.run("ssl-dirs", "deb")
			Expect(os.Readlink(t.ssl)).To(Equal(real))
			expectRealDir(real, 0o755)
			expectRealDir(filepath.Join(real, "ca"), 0o770)
			Expect(calls).To(ContainSubstring("chown --no-dereference puppet:puppet "+t.ca+"\n"),
				"the linked ssl root was chowned, or the CA directory was not")
		})

		It("says so, and makes nothing, when the ssl root is a link to nothing", func() {
			t.link(filepath.Join(t.root, "gone"), t.ssl)
			out, _ := t.run("ssl-dirs", "deb")
			Expect(out).To(ContainSubstring(t.ssl + " is not a directory, or is a symlink to one that is missing"))
			expectNothingAt(filepath.Join(t.root, "gone"))
		})
	})

	// OpenVox Server creates a new CA certificate and key in an empty ssl/ca,
	// which is what beta1's removal left (measured with 9.3.0).
	Describe("beside OpenVox Server's CA", func() {
		BeforeEach(func() { t.serverHasCA() })

		DescribeTable("makes ssl/ca the symlink OpenVox Server makes it, and says so",
			func(setup func(), was string) {
				setup()
				out, calls := t.run("ssl-dirs", "deb")
				Expect(os.Readlink(t.ca)).To(Equal(t.serverCA))
				Expect(out).To(ContainSubstring(t.ca + " was " + was))
				Expect(calls).To(ContainSubstring("chown --no-dereference puppet:puppet " + t.ca + "\n"))
				expectRealDir(t.serverCA, 0o750)
			},
			Entry("when it is missing", func() { t.mkdir(t.ssl, 0o771) }, "missing"),
			Entry("when it is an empty directory", func() { t.mkdir(t.ca, 0o770) }, "an empty directory"),
		)

		// rmdir may have taken the empty directory by then. 3 is what has the
		// postinstall leave vx-cadno stopped.
		It("says so, and exits 3, when it cannot make the symlink", func() {
			t.mkdir(t.ca, 0o770)
			t.stub("ln", "exit 1")
			out := t.lost()
			Expect(out).To(ContainSubstring("could not make " + t.ca + " a symlink to " + t.serverCA))
		})

		// `puppet` may own the ssl root, and this runs as root.
		It("makes nothing through a symlink planted where the empty directory was", func() {
			t.mkdir(t.ca, 0o770)
			decoy := filepath.Join(t.root, "decoy")
			t.mkdir(decoy, 0o755)
			t.stub("rmdir", `/bin/rmdir "$@" || exit; [ "$2" != `+shellQuote(t.ca)+` ] || ln -s `+shellQuote(decoy)+` "$2"`)
			out := t.lost()
			Expect(os.Readlink(t.ca)).To(Equal(decoy), "nothing was planted, so this proves nothing")
			Expect(os.ReadDir(decoy)).To(BeEmpty())
			Expect(out).To(ContainSubstring("could not make " + t.ca + " a symlink to " + t.serverCA))
		})

		It("leaves a CA directory with anything in it", func() {
			t.mkdir(t.ca, 0o770)
			Expect(os.WriteFile(filepath.Join(t.ca, "serial"), []byte("0001\n"), 0o644)).To(Succeed())
			t.run("ssl-dirs", "deb")
			expectRealDir(t.ca, 0o770)
			Expect(filepath.Join(t.ca, "serial")).To(BeAnExistingFile())
		})
	})

	// The directory alone is not a CA: a compile server has one and no CA.
	It("makes a directory, not a link, when OpenVox Server's CA directory holds no CA certificate", func() {
		t.mkdir(t.serverCA, 0o750)
		t.run("ssl-dirs", "deb")
		expectRealDir(t.ca, 0o770)
	})

	DescribeTable("says which directory it could not make, and does not fail the install",
		func(setup func(), failed func() string) {
			setup()
			t.stub("mkdir", "exit 1")
			out, _ := t.run("ssl-dirs", "deb")
			Expect(out).To(ContainSubstring("could not create " + failed() + ". Provisioning and the service both need it."))
		},
		Entry("the ssl root", func() {}, func() string { return t.ssl }),
		Entry("the CA directory", func() { t.mkdir(t.ssl, 0o771) }, func() string { return t.ca }),
	)

	Describe("after an older package has deleted symlinks", func() {
		// The preinstall and ssl-dirs together, with what dpkg or rpm does in
		// between done by hand.
		DescribeTable("puts back every link the preinstall found",
			func(stage string, linked func() string) {
				path := linked()
				target := filepath.Join(filepath.Dir(t.root), "elsewhere")
				t.mkdir(target, 0o750)
				t.link(target, path)
				info, err := os.Lstat(path)
				Expect(err).NotTo(HaveOccurred())
				owner := info.Sys().(*syscall.Stat_t)
				t.openvoxCAOnDisk(true)
				t.run("preinstall", map[string]string{"deb": "install", "rpm-erased": "1"}[stage])

				// The link, and the directory it was in, which its removal
				// left empty.
				Expect(os.Remove(path)).To(Succeed())
				if path != t.root {
					Expect(os.Remove(filepath.Dir(path))).To(Succeed())
				}
				out, calls := t.run("ssl-dirs", stage, "yes")
				Expect(os.Readlink(path)).To(Equal(target))
				Expect(out).To(ContainSubstring("put back the symlink " + path))
				Expect(calls).To(ContainSubstring(fmt.Sprintf("chown --no-dereference %d:%d %s\n", owner.Uid, owner.Gid, path)))
				Expect(out).NotTo(ContainSubstring("WARNING"))
				expectRealDir(target, 0o750)
				expectNothingAt(t.saved)
			},
			Entry("ssl/ca, on the deb", "deb", func() string { return t.ca }),
			Entry("ssl/ca, on the rpm", "rpm-erased", func() string { return t.ca }),
			Entry("the ssl root, on the deb", "deb", func() string { return t.ssl }),
			Entry("the ssl root, on the rpm", "rpm-erased", func() string { return t.ssl }),
			Entry("the directory above it, on the deb", "deb", func() string { return t.puppet }),
			Entry("/etc/puppetlabs, on the deb", "deb", func() string { return t.root }),
		)

		// rpm erases the old package after %post, so a copy thrown away there
		// would not be there to put back.
		It("keeps the copies through the rpm's %post, for the posttrans", func() {
			target := filepath.Join(t.root, "elsewhere")
			t.link(target, t.ca)
			t.run("preinstall", "1")
			t.run("ssl-dirs", "rpm", "yes")
			Expect(os.Readlink(filepath.Join(t.saved, "ca"))).To(Equal(target))
			Expect(os.Remove(t.ca)).To(Succeed())
			t.run("ssl-dirs", "rpm-erased")
			Expect(os.Readlink(t.ca)).To(Equal(target))
		})

		// Put back in any other order, the ssl root would be made as a directory
		// to hold ssl/ca, and its own copy then thrown away.
		DescribeTable("puts back a link inside a linked directory",
			func(stage, arg string) {
				real, target := filepath.Join(filepath.Dir(t.root), "ssl-elsewhere"), filepath.Join(t.root, "elsewhere")
				t.link(target, filepath.Join(real, "ca"))
				t.link(real, t.ssl)
				t.run("preinstall", arg)
				Expect(os.Remove(t.ca)).To(Succeed())
				Expect(os.Remove(t.ssl)).To(Succeed())
				t.run("ssl-dirs", stage, "yes")
				Expect(os.Readlink(t.ssl)).To(Equal(real))
				Expect(os.Readlink(t.ca)).To(Equal(target))
				expectNothingAt(t.saved)
			},
			Entry("on the deb", "deb", "install"),
			Entry("on the rpm", "rpm-erased", "1"),
		)

		// `puppet` may own the ssl root, and this runs as root.
		It("makes nothing through a symlink planted where the link was", func() {
			t.link(filepath.Join(t.root, "elsewhere"), t.ca)
			t.run("preinstall", "install")
			Expect(os.Remove(t.ca)).To(Succeed())
			decoy := filepath.Join(t.root, "decoy")
			t.mkdir(decoy, 0o755)
			// The last thing run between looking and making.
			t.stub("mkdir", "ln -s "+shellQuote(decoy)+" "+shellQuote(t.ca)+"; exit 0")
			out := t.lost()
			Expect(os.Readlink(t.ca)).To(Equal(decoy), "nothing was planted, so this proves nothing")
			Expect(os.ReadDir(decoy)).To(BeEmpty())
			Expect(out).To(ContainSubstring("could not put back the symlink " + t.ca))
		})

		// dpkg -i again, after one that stopped before the postinst: openvox-ca
		// has gone by then, and so has the link.
		It("puts back a link after an install that did not finish and was run again", func() {
			target := filepath.Join(t.root, "elsewhere")
			t.link(target, t.ca)
			t.openvoxCAOnDisk(true)
			t.run("preinstall", "install")
			Expect(os.Remove(t.ca)).To(Succeed())
			t.openvoxCAOnDisk(false)
			t.run("preinstall", "upgrade", "1.0.0~beta2-1")
			t.run("ssl-dirs", "deb", "yes")
			Expect(os.Readlink(t.ca)).To(Equal(target))
			expectNothingAt(t.saved)
		})

		// The same, where there was no link to copy and the first run's note is
		// all that says so.
		It("still knows after such an install that the ssl root was a directory", func() {
			t.mkdir(t.ca, 0o770)
			t.openvoxCAOnDisk(true)
			t.run("preinstall", "install")
			Expect(os.RemoveAll(t.ssl)).To(Succeed())
			t.openvoxCAOnDisk(false)
			t.run("preinstall", "upgrade", "1.0.0~beta2-1")
			out, _ := t.run("ssl-dirs", "deb", "yes")
			Expect(out).To(BeEmpty())
			expectRealDir(t.ca, 0o770)
		})

		It("never replaces what is there with a copy", func() {
			t.link(filepath.Join(t.root, "old"), t.ca)
			t.run("preinstall", "install")
			Expect(os.Remove(t.ca)).To(Succeed())
			t.link(filepath.Join(t.root, "new"), t.ca)
			t.run("ssl-dirs", "deb", "yes")
			Expect(os.Readlink(t.ca)).To(Equal(filepath.Join(t.root, "new")))
			expectNothingAt(t.saved)
		})

		// A directory in its place would hide the loss, and keep a later
		// install from putting the link back.
		DescribeTable("says where the copy is, and makes nothing in its place, when it cannot be put back",
			func(name string, linked func() string) {
				path, target := linked(), filepath.Join(filepath.Dir(t.root), "elsewhere")
				t.link(target, path)
				t.run("preinstall", "install")
				Expect(os.Remove(path)).To(Succeed())
				t.stub("ln", "exit 1")
				out := t.lost()
				Expect(out).To(ContainSubstring("A copy of it is at " + filepath.Join(t.saved, name)))
				expectNothingAt(path)
				Expect(os.Readlink(filepath.Join(t.saved, name))).To(Equal(target))
			},
			Entry("ssl/ca", "ca", func() string { return t.ca }),
			Entry("the ssl root", "ssl", func() string { return t.ssl }),
			Entry("the directory above it", "puppet", func() string { return t.puppet }),
		)
	})

	// apt removes openvox-ca before this package's preinst, so there is no
	// copy, and only what openvox-ca left behind to go by.
	Describe("replacing openvox-ca with nothing saved", func() {
		It("makes no CA directory when certs/ca.pem shows ssl/ca was a symlink", func() {
			t.link("../ca/ca_crt.pem", filepath.Join(t.ssl, "certs", "ca.pem"))
			out := t.lost()
			expectNothingAt(t.ca)
			Expect(out).To(ContainSubstring("likely a symlink that removing openvox-ca deleted"))
		})

		// The agent on the host replaces certs/ca.pem with a file of its own,
		// and crl.pem at its first refresh.
		DescribeTable("nor where an agent has replaced",
			func(setup func()) {
				t.file(filepath.Join(t.ssl, "certs", "ca.pem"))
				setup()
				out := t.lost()
				expectNothingAt(t.ca)
				Expect(out).To(ContainSubstring("likely a symlink that removing openvox-ca deleted"))
			},
			Entry("certs/ca.pem", func() { t.link("ca/ca_crl.pem", filepath.Join(t.ssl, "crl.pem")) }),
			Entry("both links into ssl/ca", func() {
				t.file(filepath.Join(t.ssl, "crl.pem"))
				t.link("ca.example.com.pem", filepath.Join(t.ssl, "certs", "openvox-ca-server.pem"))
			}),
		)

		DescribeTable("makes it when openvox-ca kept its CA elsewhere",
			func(variable, content string) {
				t.link("ca.example.com.pem", filepath.Join(t.ssl, "certs", "openvox-ca-server.pem"))
				path := filepath.Join(GinkgoT().TempDir(), "file")
				Expect(os.WriteFile(path, []byte(content), 0o644)).To(Succeed())
				out, _ := t.runEnv([]string{variable + "=" + path}, "ssl-dirs", "deb", "yes")
				expectRealDir(t.ca, 0o770)
				Expect(out).NotTo(ContainSubstring("likely a symlink"))
			},
			Entry("by config.yaml", "VX_CADNO_CONFIG", "port: 8141\ncadir: \"/srv/ca\"  # moved\n"),
			Entry("by the environment file", "VX_CADNO_OLD_DEFAULT_FILE", "OPENVOX_CA_CADIR=/srv/ca\n"),
			// Where an earlier install carried it, when vx-cadno is installed
			// again beside an openvox-ca that was never purged.
			Entry("by the environment file it was carried to", "VX_CADNO_DEFAULT_FILE", "VX_CADNO_CADIR='/srv/ca'\n"),
		)

		// docs/upgrading.md has the operator move openvox-ca's drop-ins to
		// vx-cadno's before the upgrade.
		Describe("with drop-ins", func() {
			var root string

			BeforeEach(func() {
				root = GinkgoT().TempDir()
				t.link("ca.example.com.pem", filepath.Join(t.ssl, "certs", "openvox-ca-server.pem"))
			})
			dropIn := func(dir, content string) {
				GinkgoHelper()
				Expect(os.MkdirAll(filepath.Join(root, dir), 0o755)).To(Succeed())
				Expect(os.WriteFile(filepath.Join(root, dir, "ca.conf"), []byte("[Service]\n"+content), 0o644)).To(Succeed())
			}
			sslDirs := func(env ...string) int {
				GinkgoHelper()
				out, _, status := t.runStatus(append([]string{"VX_CADNO_DROPIN_ROOT=" + root}, env...), "ssl-dirs", "deb", "yes")
				if status == 0 {
					Expect(out).NotTo(ContainSubstring("likely a symlink"))
					expectRealDir(t.ca, 0o770)
				} else {
					Expect(out).To(ContainSubstring("likely a symlink"))
					expectNothingAt(t.ca)
				}
				return status
			}

			DescribeTable("makes it when one for provisioning moved the CA directory",
				func(dir, content string) {
					dropIn(dir, content)
					Expect(sslDirs()).To(BeZero())
				},
				Entry("moved already", "vx-cadno-first-boot.service.d", "Environment=VX_CADNO_CADIR=/srv/ca\n"),
				Entry("quoted, among others", "vx-cadno-first-boot.service.d", "Environment=\"A=b c\" \"VX_CADNO_CADIR=/srv/ca\" C=d\n"),
				Entry("in a prefix directory", "vx-.service.d", "Environment=VX_CADNO_CADIR=/srv/ca\n"),
				Entry("not moved yet", "openvox-ca-first-boot.service.d", "Environment=OPENVOX_CA_CADIR=/srv/ca\n"),
			)

			It("reads the runtime ones too", func() {
				dropIn("vx-cadno-first-boot.service.d", "Environment=VX_CADNO_CADIR=/srv/ca\n")
				Expect(sslDirs("VX_CADNO_DROPIN_ROOT="+GinkgoT().TempDir(), "VX_CADNO_SYSTEMD_RUNTIME="+root)).To(BeZero())
			})

			It("reads the configuration file one names, and not the usual one", func() {
				moved, usual := filepath.Join(root, "moved.yaml"), filepath.Join(root, "usual.yaml")
				Expect(os.WriteFile(moved, []byte("cadir: /srv/ca\n"), 0o644)).To(Succeed())
				Expect(os.WriteFile(usual, []byte("cadir: "+t.ca+"\n"), 0o644)).To(Succeed())
				dropIn("vx-cadno-first-boot.service.d", "Environment=VX_CADNO_CONFIG="+moved+"\n")
				Expect(sslDirs("VX_CADNO_CONFIG=" + usual)).To(BeZero())
			})

			It("does not fall back to the usual one when the one named has no cadir", func() {
				named, usual := filepath.Join(root, "named.yaml"), filepath.Join(root, "usual.yaml")
				Expect(os.WriteFile(named, []byte("port: 8141\n"), 0o644)).To(Succeed())
				Expect(os.WriteFile(usual, []byte("cadir: /srv/ca\n"), 0o644)).To(Succeed())
				dropIn("vx-cadno-first-boot.service.d", "Environment=VX_CADNO_CONFIG="+named+"\n")
				Expect(sslDirs("VX_CADNO_CONFIG=" + usual)).To(Equal(3))
			})

			// Both are there on a host that went back to openvox-ca and is being
			// upgraded again. carry_default_file puts an edited old one in place
			// of the new, so the new one's setting is about to go.
			DescribeTable("reads openvox-ca's environment file rather than vx-cadno's where both exist",
				func(old func() string, status int) {
					oldFile, newFile := filepath.Join(root, "old"), filepath.Join(root, "new")
					Expect(os.WriteFile(oldFile, []byte(old()), 0o644)).To(Succeed())
					Expect(os.WriteFile(newFile, []byte("VX_CADNO_CADIR=/srv/ca\n"), 0o644)).To(Succeed())
					Expect(sslDirs("VX_CADNO_OLD_DEFAULT_FILE="+oldFile, "VX_CADNO_DEFAULT_FILE="+newFile)).To(Equal(status))
				},
				Entry("and it names the default", func() string { return "OPENVOX_CA_CADIR=" + t.ca + "\n" }, 3),
				Entry("and it does not set cadir", func() string { return "OPENVOX_CA_CERTNAME=ca.example.com\n" }, 3),
				Entry("and it moved the CA too", func() string { return "OPENVOX_CA_CADIR=/srv/old\n" }, 0),
			)

			// In each of these provisioning would create a second CA in ssl/ca.
			DescribeTable("does not make it when provisioning would still use the default",
				func(dir, content string) {
					dropIn(dir, content)
					Expect(sslDirs()).To(Equal(3))
				},
				Entry("because the setting is commented out", "vx-cadno-first-boot.service.d", "#Environment=VX_CADNO_CADIR=/srv/ca\n"),
				Entry("because only the service has it", "vx-cadno.service.d", "Environment=VX_CADNO_CADIR=/srv/ca\n"),
			)

			It("lets the environment outrank the configuration file, as first-boot does", func() {
				dropIn("vx-cadno-first-boot.service.d", "Environment=VX_CADNO_CADIR="+t.ca+"\n")
				config := filepath.Join(root, "config.yaml")
				Expect(os.WriteFile(config, []byte("cadir: /srv/ca\n"), 0o644)).To(Succeed())
				Expect(sslDirs("VX_CADNO_CONFIG=" + config)).To(Equal(3))
			})

			It("lets an environment file outrank a drop-in, as systemd does", func() {
				dropIn("vx-cadno-first-boot.service.d", "Environment=VX_CADNO_CADIR=/srv/ca\n")
				file := filepath.Join(root, "default")
				Expect(os.WriteFile(file, []byte("VX_CADNO_CADIR="+t.ca+"\n"), 0o644)).To(Succeed())
				Expect(sslDirs("VX_CADNO_DEFAULT_FILE=" + file)).To(Equal(3))
			})
		})

		It("is not misled by config.yaml naming the default directory", func() {
			t.link("ca.example.com.pem", filepath.Join(t.ssl, "certs", "openvox-ca-server.pem"))
			path := filepath.Join(GinkgoT().TempDir(), "config.yaml")
			Expect(os.WriteFile(path, []byte("cadir: "+t.ca+"/\n"), 0o644)).To(Succeed())
			out, _, status := t.runStatus([]string{"VX_CADNO_CONFIG=" + path}, "ssl-dirs", "deb", "yes")
			Expect(status).To(Equal(3), out)
		})

		DescribeTable("makes it as usual otherwise",
			func(replacing string, setup func()) {
				setup()
				out, _ := t.run("ssl-dirs", "deb", replacing)
				expectRealDir(t.ca, 0o770)
				Expect(out).NotTo(ContainSubstring("likely a symlink"))
			},
			// An operator re-minting has deleted ssl/ca and left the alias.
			Entry("when nothing is being replaced", "no", func() {
				t.link("../ca/ca_crt.pem", filepath.Join(t.ssl, "certs", "ca.pem"))
			}),
			Entry("when there is no alias", "yes", func() { t.mkdir(t.ssl, 0o771) }),
			Entry("when the alias is an agent's own link", "yes", func() {
				t.link("/somewhere/ca.pem", filepath.Join(t.ssl, "certs", "ca.pem"))
			}),
		)

		It("warns when the ssl root itself has gone, because it may have been a symlink", func() {
			out := t.lost()
			Expect(out).To(ContainSubstring(t.ssl + " was gone once openvox-ca had been removed"))
			expectRealDir(t.ssl, 0o771)
		})

		// apt again: a link above the ssl root that another package also lists
		// outlives openvox-ca's removal, and is copied, and says nothing of the
		// ssl root that did not.
		It("still warns when some other link was there to be copied", func() {
			real := filepath.Join(filepath.Dir(t.root), "puppet-elsewhere")
			t.mkdir(real, 0o755)
			t.link(real, t.puppet)
			t.run("preinstall", "install")
			Expect(filepath.Join(t.saved, "puppet")).To(BeADirectory(), "nothing was copied, so this proves nothing")
			Expect(t.lost()).To(ContainSubstring(t.ssl + " was gone once openvox-ca had been removed"))
		})

		// dpkg -i: the preinstall ran first, and would have copied a link.
		It("does not warn when the preinstall saw that it was a directory", func() {
			t.mkdir(t.ca, 0o770)
			t.openvoxCAOnDisk(true)
			t.run("preinstall", "install")
			Expect(os.RemoveAll(t.ssl)).To(Succeed())
			out, _ := t.run("ssl-dirs", "deb", "yes")
			Expect(out).To(BeEmpty())
			expectRealDir(t.ca, 0o770)
			expectNothingAt(t.saved)
		})

		// The same for ssl/ca, where provisioning's links still say that a CA was
		// there: an operator has emptied it to have a new one made.
		It("makes the CA directory when the preinstall saw that it was one", func() {
			t.mkdir(t.ca, 0o770)
			t.link("../ca/ca_crt.pem", filepath.Join(t.ssl, "certs", "ca.pem"))
			t.openvoxCAOnDisk(true)
			t.run("preinstall", "install")
			Expect(os.Remove(t.ca)).To(Succeed())
			out, _ := t.run("ssl-dirs", "deb", "yes")
			Expect(out).To(BeEmpty())
			expectRealDir(t.ca, 0o770)
		})

		It("does not warn about it on an ordinary install", func() {
			out, _ := t.run("ssl-dirs", "deb", "no")
			Expect(out).To(BeEmpty())
		})
	})

	// Started without the symlink, vx-cadno would provision a new CA beside the
	// one it led to, which is what the harness first caught this doing.
	Describe("the postinstall, once ssl-dirs has reported a symlink lost", func() {
		install := func(env ...string) (string, string) {
			GinkgoHelper()
			t.stub("dpkg-query", `[ "$3" = openvox-ca ] && printf config-files; exit 0`)
			t.link("../ca/ca_crt.pem", filepath.Join(t.ssl, "certs", "ca.pem"))
			return t.runEnv(append([]string{"VX_CADNO_SYSTEMD_RUNTIME=" + GinkgoT().TempDir()}, env...),
				"postinstall", "configure")
		}
		const enable, start = "deb-systemd-helper enable vx-cadno.service", "deb-systemd-invoke start vx-cadno.service"

		It("neither enables nor starts vx-cadno, though openvox-ca was enabled", func() {
			out, calls := install()
			Expect(calls).NotTo(ContainSubstring(enable))
			Expect(calls).NotTo(ContainSubstring(start))
			Expect(out).To(ContainSubstring("neither enabled nor started, because a symlink"))
		})

		It("does both on another storage backend, which provisions nothing", func() {
			config := filepath.Join(GinkgoT().TempDir(), "config.yaml")
			Expect(os.WriteFile(config, []byte("storage_backend: postgres\n"), 0o640)).To(Succeed())
			_, calls := install("VX_CADNO_CONFIG=" + config)
			Expect(calls).To(ContainSubstring(enable))
			Expect(calls).To(ContainSubstring(start))
		})

		It("does both when nothing was lost", func() {
			t.mkdir(t.ca, 0o770)
			_, calls := install()
			Expect(calls).To(ContainSubstring(enable))
			Expect(calls).To(ContainSubstring(start))
		})
	})

	// `puppet` can rename what is in a directory it owns, whoever owns that.
	It("names entries in the ssl root that are not puppet's without letting a name reach the terminal raw", func() {
		t.mkdir(t.ca, 0o770)
		t.file(filepath.Join(t.ssl, "x\r\033[2Kvx-cadno: FORGED"))
		out, _ := t.runEnv([]string{"VX_CADNO_SSL_OWNER=nobody"}, "ssl-dirs", "deb")
		Expect(out).To(ContainSubstring(filepath.Join(t.ssl, "x??[2Kvx-cadno: FORGED") + ")"))
		Expect(out).NotTo(ContainSubstring("\r"))
	})

	It("does not fail the install when ssl-dirs cannot be run", func() {
		out, _ := t.runEnv([]string{"VX_CADNO_LIBEXECDIR=" + GinkgoT().TempDir()}, "postinstall", "configure")
		Expect(out).To(ContainSubstring("could not check " + t.ssl + " and " + t.ca + "."))
	})

	It("says and does nothing in the posttrans when the erase took nothing", func() {
		// A foreign entry, which every other run warns about.
		t.mkdir(filepath.Join(t.ssl, "certs"), 0o755)
		t.mkdir(t.ca, 0o770)
		out, calls := t.runEnv([]string{"VX_CADNO_SSL_OWNER=nobody"}, "ssl-dirs", "rpm-erased")
		Expect(out).To(BeEmpty())
		Expect(calls).To(BeEmpty())
	})
})

var _ = Describe("the preinstall's copies of symlinks", func() {
	var t *etcTree

	BeforeEach(func() {
		t = newEtcTree()
		t.link(filepath.Join(t.root, "elsewhere"), t.ca)
	})

	DescribeTable("are taken before an unpack, and at no other time",
		func(arg string, taken bool) {
			t.run("preinstall", arg)
			if taken {
				Expect(os.Readlink(filepath.Join(t.saved, "ca"))).To(Equal(filepath.Join(t.root, "elsewhere")))
			} else {
				expectNothingAt(t.saved)
			}
		},
		Entry("dpkg install", "install", true),
		Entry("dpkg upgrade", "upgrade", true),
		Entry("rpm install", "1", true),
		Entry("rpm upgrade", "2", true),
		Entry("dpkg putting an old version back", "abort-upgrade", false),
	)

	It("leave no directory behind on a host with no links", func() {
		Expect(os.Remove(t.ca)).To(Succeed())
		t.run("preinstall", "install")
		expectNothingAt(t.state)
	})

	It("leave no directory behind once the last one is out of date", func() {
		Expect(os.Remove(t.ca)).To(Succeed())
		t.mkdir(t.ca, 0o770)
		t.link(filepath.Join(t.root, "elsewhere"), filepath.Join(t.saved, "ca"))
		t.run("preinstall", "install")
		expectNothingAt(t.saved)
	})

	// Left by an install that did not finish. What is at the path now is newer.
	It("replace any an earlier install left, where something is at the path", func() {
		stale := filepath.Join(t.root, "stale")
		t.mkdir(stale, 0o755)
		t.link(stale, filepath.Join(t.saved, "ssl"))
		t.link(stale, filepath.Join(t.saved, "ca"))
		t.run("preinstall", "install")
		expectNothingAt(filepath.Join(t.saved, "ssl"))
		Expect(os.Readlink(filepath.Join(t.saved, "ca"))).To(Equal(filepath.Join(t.root, "elsewhere")))
		Expect(os.ReadDir(stale)).To(BeEmpty(), "the copy was made through the old one")
	})

	Describe("the note that they are every link there was", func() {
		note := func() string { return filepath.Join(t.saved, "complete") }

		It("is made only while openvox-ca is still on disk", func() {
			t.run("preinstall", "install")
			expectNothingAt(note())
			t.openvoxCAOnDisk(true)
			t.run("preinstall", "install")
			Expect(note()).To(BeAnExistingFile())
		})

		It("is not made when a copy could not be", func() {
			t.openvoxCAOnDisk(true)
			t.run("preinstall", "install")
			t.stub("cp", "exit 1")
			t.run("preinstall", "install")
			expectNothingAt(note())
		})

		// A preinst that exits non-zero aborts the install.
		It("does not fail the install when it cannot be written", func() {
			// dash, Debian's sh, exits on a redirection that fails on `:`, and
			// so does EL's. macOS's does not, and could not show it.
			if dash, err := exec.LookPath("dash"); err == nil {
				t.shell = dash
			}
			t.mkdir(note(), 0o755)
			t.openvoxCAOnDisk(true)
			t.run("preinstall", "install")
			_, calls := t.run("preinstall", "1")
			Expect(calls).To(ContainSubstring("getent"), "it stopped before the rpm's account")
		})

		// It would be wrong of an openvox-ca put back and removed again. The
		// copies are still the only record there is.
		It("goes when the package is removed, and the copies do not", func() {
			t.openvoxCAOnDisk(true)
			t.run("preinstall", "install")
			t.run("postremove", "remove")
			expectNothingAt(note())
			Expect(os.Readlink(filepath.Join(t.saved, "ca"))).To(Equal(filepath.Join(t.root, "elsewhere")))
		})
	})

	It("are only warned about when they cannot be made", func() {
		Expect(os.WriteFile(t.state, []byte("in the way\n"), 0o644)).To(Succeed())
		out, _ := t.run("preinstall", "install")
		Expect(out).To(And(ContainSubstring("could not keep a copy of the symlink "+t.ca),
			ContainSubstring("it points at "+filepath.Join(t.root, "elsewhere"))))
	})

	It("are warned about without letting the link's text forge a line", func() {
		Expect(os.Remove(t.ca)).To(Succeed())
		t.link(forgedTarget, t.ca)
		Expect(os.WriteFile(t.state, []byte("in the way\n"), 0o644)).To(Succeed())
		out, _ := t.run("preinstall", "install")
		expectNoForgedLine(out)
	})

	It("do not have the deb's preinst create the account, which its postinst does", func() {
		t.stub("getent", "exit 2")
		_, calls := t.run("preinstall", "install")
		Expect(calls).NotTo(ContainSubstring("add"))
		_, calls = t.run("preinstall", "1")
		Expect(calls).To(ContainSubstring("useradd"), "the stub cannot show a creation, so the line above proves nothing")
	})
})

var _ = Describe("the rpm's posttrans", func() {
	var (
		t       *etcTree
		systemd []string
	)
	const restart = "systemctl try-restart vx-cadno.service"

	BeforeEach(func() {
		t = newEtcTree()
		systemd = []string{"VX_CADNO_SYSTEMD_RUNTIME=" + GinkgoT().TempDir()}
	})

	// systemd granted the running service the directory rpm has just deleted;
	// the new one at the same path is read-only to it.
	It("restarts a running service when the erase took an empty CA directory", func() {
		t.mkdir(t.ssl, 0o771)
		_, calls := t.runEnv(systemd, "posttrans")
		expectRealDir(t.ca, 0o770)
		Expect(calls).To(ContainSubstring(restart))
	})

	It("does not restart it when the CA directory's symlink was put back", func() {
		t.serverHasCA()
		t.link(t.serverCA, t.ca)
		t.run("preinstall", "1")
		Expect(os.Remove(t.ca)).To(Succeed())
		_, calls := t.runEnv(systemd, "posttrans")
		Expect(os.Readlink(t.ca)).To(Equal(t.serverCA))
		Expect(calls).NotTo(ContainSubstring(restart))
	})

	It("does not restart it when the erase took nothing", func() {
		t.mkdir(t.ca, 0o770)
		_, calls := t.runEnv(systemd, "posttrans")
		Expect(calls).NotTo(ContainSubstring(restart))
	})

	It("does not reach for systemd where there is none running", func() {
		_, calls := t.run("posttrans")
		expectRealDir(t.ca, 0o770)
		Expect(calls).NotTo(ContainSubstring("systemctl"))
	})

	It("says what to run when the restart fails, without failing", func() {
		t.stub("systemctl", "exit 1")
		out, _ := t.runEnv(systemd, "posttrans")
		Expect(out).To(ContainSubstring("run 'systemctl restart vx-cadno'"))
	})
})

var _ = Describe("the postremove and the directories nobody used", func() {
	var t *etcTree

	BeforeEach(func() { t = newEtcTree() })

	// An empty ssl/ca left behind would have an OpenVox Server installed later
	// create its CA certificate and key in it.
	DescribeTable("removes them when empty, on a removal",
		func(arg string) {
			t.mkdir(t.ca, 0o770)
			t.run("postremove", arg)
			expectNothingAt(t.ssl)
			expectRealDir(t.puppet, 0o755)
		},
		Entry("dpkg", "remove"),
		Entry("rpm", "0"),
	)

	DescribeTable("keeps them on an upgrade",
		func(arg string) {
			t.mkdir(t.ca, 0o770)
			t.run("postremove", arg)
			expectRealDir(t.ca, 0o770)
		},
		Entry("dpkg", "upgrade"),
		Entry("rpm", "1"),
	)

	DescribeTable("keeps what is in use",
		func(setup func(), kept func() string) {
			setup()
			t.run("postremove", "remove")
			_, err := os.Lstat(kept())
			Expect(err).NotTo(HaveOccurred())
		},
		Entry("a CA", func() {
			t.mkdir(t.ca, 0o770)
			Expect(os.WriteFile(filepath.Join(t.ca, "ca_key.pem"), []byte("KEY\n"), 0o600)).To(Succeed())
		}, func() string { return filepath.Join(t.ca, "ca_key.pem") }),
		Entry("a symlink at ssl/ca, though what it points at is empty", func() {
			t.mkdir(t.serverCA, 0o750)
			t.link(t.serverCA, t.ca)
		}, func() string { return t.ca }),
		Entry("a symlink at the ssl root", func() {
			t.mkdir(filepath.Join(t.root, "elsewhere"), 0o755)
			t.link(filepath.Join(t.root, "elsewhere"), t.ssl)
		}, func() string { return t.ssl }),
		Entry("an agent's files in the ssl root", func() {
			t.mkdir(filepath.Join(t.ssl, "certs"), 0o755)
		}, func() string { return filepath.Join(t.ssl, "certs") }),
	)
})

var _ = Describe("purging the CA's data where ssl/ca is a symlink", func() {
	It("does not let the link's text forge a line of output", func() {
		t := newEtcTree()
		t.link(forgedTarget, t.ca)
		confmodule := filepath.Join(GinkgoT().TempDir(), "confmodule")
		Expect(os.WriteFile(confmodule, []byte(
			"db_input() { :; }\ndb_go() { :; }\ndb_purge() { :; }\ndb_get() { RET=true; }\n"), 0o644)).To(Succeed())
		out, _ := t.runEnv([]string{"VX_CADNO_CONFMODULE=" + confmodule}, "postremove", "purge")
		expectNoForgedLine(out)
		Expect(os.Readlink(t.ca)).To(Equal(forgedTarget))
	})
})

var _ = Describe("installing the rpm where there is already a CA", func() {
	// dnf used to end by suggesting `systemctl enable --now vx-cadno` beside a
	// working OpenVox Server (#837).
	var (
		t       *etcTree
		unitDir string
	)

	BeforeEach(func() {
		t = newEtcTree()
		t.stub("systemctl", `[ "$1" = is-active ] && exit 3; exit 0`)
		unitDir = GinkgoT().TempDir()
	})

	install := func() (string, string) {
		GinkgoHelper()
		return t.runEnv([]string{"VX_CADNO_LEGACY_UNIT_ROOT=" + unitDir}, "postinstall", "1")
	}

	DescribeTable("gives the deb's warning, and neither suggests starting nor applies a preset",
		func(setup func(), reason func() string) {
			setup()
			out, calls := install()
			Expect(out).To(And(
				ContainSubstring("neither enabled nor started: "+reason()),
				ContainSubstring("/usr/share/doc/vx-cadno/docs/migrating-from-puppet-server.md"),
			))
			Expect(out).NotTo(ContainSubstring("vx-cadno is installed but not running"))
			Expect(calls).NotTo(ContainSubstring("systemctl preset"))
			// The oneshot is still enabled: it is what the operator's own
			// enable --now will need, and runs at no other time.
			Expect(calls).To(ContainSubstring("systemctl enable vx-cadno-first-boot.service"))
		},
		// Named by its own path, not the symlink's, so the operator can see
		// whose it is.
		Entry("OpenVox Server's, through its symlink", func() {
			t.serverHasCA()
			t.link(t.serverCA, t.ca)
		}, func() string { return t.serverCA + " already holds a CA from before this install" }),
		Entry("in the default directory", func() {
			t.mkdir(t.ca, 0o770)
			Expect(os.WriteFile(filepath.Join(t.ca, "ca_crt.pem"), []byte("CA\n"), 0o644)).To(Succeed())
		}, func() string { return t.ca + " already holds a CA from before this install" }),
		Entry("not yet, but OpenVox Server is installed", func() {
			Expect(os.WriteFile(filepath.Join(unitDir, "puppetserver.service"), nil, 0o644)).To(Succeed())
		}, func() string { return "OpenVox Server (puppetserver.service) is installed" }),
	)

	It("still says how to start on a host with neither", func() {
		out, calls := install()
		Expect(out).To(ContainSubstring("vx-cadno is installed but not running"))
		Expect(out).NotTo(ContainSubstring("neither enabled nor started"))
		Expect(calls).To(ContainSubstring("systemctl preset vx-cadno.service"))
	})
})

var _ = Describe("provisioning beside OpenVox Server's CA", func() {
	var (
		t      *etcTree
		binDir string
	)

	BeforeEach(func() {
		t = newEtcTree()
		t.serverHasCA()
		t.mkdir(t.ca, 0o770)
		binDir = GinkgoT().TempDir()
		stubOpenvoxCA(binDir, true)
		// A CLI that would leave a CA behind, so "nothing was created" is a
		// claim about the refusal and not about the stub.
		Expect(os.WriteFile(filepath.Join(binDir, "vx-cadno-ctl"),
			[]byte("#!/bin/sh\necho MINTED >\"$3/ca_crt.pem\"\n"), 0o755)).To(Succeed())
	})

	eval := func(expr string, env ...string) firstBootResult {
		GinkgoHelper()
		r, err := runFirstBootIn(t.ssl, binDir, "NAME=ca.example.com; "+expr,
			append([]string{"VX_CADNO_SERVER_CADIR=" + t.serverCA}, env...)...)
		Expect(err).NotTo(HaveOccurred())
		return r
	}
	steps := func() []string {
		return []string{
			"mv " + t.ca + " " + t.ca + ".aside",
			"ln -s " + t.serverCA + " " + t.ca,
			"chown -h puppet:puppet " + t.ca,
			"systemctl restart vx-cadno-first-boot vx-cadno",
		}
	}

	DescribeTable("refuses to create a second CA in the default directory, and says how to put the symlink back",
		func(setup func()) {
			setup()
			r := eval("ensure_ca")
			Expect(r.ok).To(BeFalse(), r.output)
			Expect(filepath.Join(t.ca, "ca_crt.pem")).NotTo(BeAnExistingFile())
			// Not only the failure: with no directory to write in, the stub CLI
			// fails as well.
			Expect(r.output).To(ContainSubstring("Refusing to create"))
			for _, step := range steps() {
				Expect(r.output).To(ContainSubstring(step))
			}
			Expect(r.output).To(ContainSubstring("If OpenVox Server is running, stop it before the mv"))
		},
		Entry("when it is empty", func() {}),
		Entry("when it is missing", func() { Expect(os.Remove(t.ca)).To(Succeed()) }),
		Entry("when it is a symlink to nothing", func() {
			Expect(os.Remove(t.ca)).To(Succeed())
			t.link(filepath.Join(t.root, "gone"), t.ca)
		}),
	)

	// The same file set as the message's: a trailing slash is still the
	// default directory.
	It("refuses when cadir names the default with a trailing slash", func() {
		r := eval("ensure_ca", "VX_CADNO_CADIR="+t.ca+"/")
		Expect(r.ok).To(BeFalse(), r.output)
	})

	DescribeTable("goes ahead",
		func(setup func() []string, minted func() string) {
			env := setup()
			r := eval("ensure_ca", env...)
			Expect(r.ok).To(BeTrue(), r.output)
			Expect(os.ReadFile(minted())).To(Equal([]byte("MINTED\n")))
		},
		// Setting cadir is how an operator runs a second CA on purpose.
		Entry("in a directory the operator chose", func() []string {
			t.mkdir(filepath.Join(t.root, "mine"), 0o770)
			return []string{"VX_CADNO_CADIR=" + filepath.Join(t.root, "mine")}
		}, func() string { return filepath.Join(t.root, "mine", "ca_crt.pem") }),
		Entry("when OpenVox Server has no CA certificate", func() []string {
			Expect(os.Remove(filepath.Join(t.serverCA, "ca_crt.pem"))).To(Succeed())
			return nil
		}, func() string { return filepath.Join(t.ca, "ca_crt.pem") }),
	)

	It("adopts OpenVox Server's CA through the symlink", func() {
		Expect(os.Remove(t.ca)).To(Succeed())
		t.link(t.serverCA, t.ca)
		r := eval("ensure_ca")
		Expect(r.ok).To(BeTrue(), r.output)
		Expect(os.ReadFile(filepath.Join(t.serverCA, "ca_crt.pem"))).To(Equal([]byte("SERVER-CA\n")))
	})

	Describe("when an earlier version already created one", func() {
		BeforeEach(func() {
			Expect(os.WriteFile(filepath.Join(t.ca, "ca_crt.pem"), []byte("SECOND\n"), 0o644)).To(Succeed())
			for _, d := range []string{"certs", "private_keys"} {
				t.mkdir(filepath.Join(t.ssl, d), 0o755)
				Expect(os.WriteFile(filepath.Join(t.ssl, d, "ca.example.com.pem"), []byte("NODE\n"), 0o600)).To(Succeed())
			}
		})

		It("says which is the original, and does not offer the second", func() {
			r := eval("ensure_node_certificate")
			Expect(r.ok).To(BeFalse(), r.output)
			for _, step := range steps() {
				Expect(r.output).To(ContainSubstring(step))
			}
			Expect(r.output).To(ContainSubstring("OpenVox Server's is"))
			Expect(r.output).NotTo(ContainSubstring("Or use the separate CA in"))
		})

		// The advice is for that state only.
		It("offers both as before when ssl/ca is the symlink", func() {
			Expect(os.RemoveAll(t.ca)).To(Succeed())
			t.link(t.serverCA, t.ca)
			r := eval("ensure_node_certificate")
			Expect(r.ok).To(BeFalse(), r.output)
			Expect(r.output).To(ContainSubstring("Or use the separate CA in"))
			Expect(r.output).NotTo(ContainSubstring("ln -s " + t.serverCA))
		})
	})
})
