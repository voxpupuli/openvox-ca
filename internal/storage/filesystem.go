// Copyright (C) 2026 Chris Boot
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

package storage

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

// File permissions used by the filesystem backend. Exposed because callers
// that still reach directly into the filesystem (tests, migration helpers)
// need to match them.
const (
	FilePermPrivate = 0600
	FilePermPublic  = 0644
	DirPerm         = 0750
)

// fsLockDir is the cadir subdirectory holding same-host lock files. It sits
// beside signed/, requests/ and private/ rather than inside one of them: the
// files are neither CA material nor request material, and a name a migration or
// a backup script already knows to skip is easier to reason about than one
// hidden among keys. Nothing lists or copies it — List serves only the
// requests/ and signed/ prefixes, and a store migration moves logical keys.
const fsLockDir = "locks"

// fsLayout maps logical keys to paths relative to the backend's baseDir.
// Keys of the form "csr/<subject>" and "cert/<subject>" are handled
// explicitly in pathFor.
//
// KeyCAKey is ca_key.pem because that is where OpenVox Server keeps its CA key:
// a cadir handed back to OpenVox Server has to have the key where it looks.
var fsLayout = map[string]string{
	KeyCACert:        "ca_crt.pem",
	KeyCAKey:         "ca_key.pem",
	KeyCAPubKey:      "ca_pub.pem",
	KeyCRL:           "ca_crl.pem",
	KeySerial:        "serial",
	KeyInventory:     "inventory.txt",
	KeyInventoryHMAC: ".inventory.hmac",
	KeyHMACKey:       "private/.inventory_hmac_key",
	KeySuperseded:    "superseded.json",
}

// ErrCAKeyLinkBroken is returned for a CA key file that is a symlink leading
// nowhere. It deliberately does not wrap fs.ErrNotExist: callers read that as
// "no key here" (migrate skips the key, Init takes the no-key branches), and a
// link where the key belongs is a key that is meant to be there.
var ErrCAKeyLinkBroken = errors.New("the CA key file is a link that leads nowhere")

// FilesystemBackend stores blobs as files under a single base directory.
// It is the default Backend implementation. It keeps OpenVox Server's own CA
// directory layout and inventory line format, and reads a cadir that has
// canonical inventory lines in place without rearranging it.
type FilesystemBackend struct {
	baseDir  string
	appendMu sync.Mutex // serialises AppendLine across the backend
	locks    *fileLocks // same-host locks, as flock(2) holds under fsLockDir
}

// NewFilesystemBackend constructs a FilesystemBackend rooted at baseDir.
func NewFilesystemBackend(baseDir string) *FilesystemBackend {
	return &FilesystemBackend{
		baseDir: baseDir,
		locks:   newFileLocks(filepath.Join(baseDir, fsLockDir)),
	}
}

// AcquireSameHostLock takes the named lock as an exclusive flock(2) on a file
// under <baseDir>/locks, excluding another process on this host — a
// `vx-cadno-ctl` command, or a second server — from the same name.
//
// It deliberately promises nothing across hosts, and this backend still
// implements no Locker, so anything asking whether the store coordinates across
// *replicas* continues to be told no. That is the honest answer:
// docs/storage-backends.md scopes the filesystem backend to single-node
// installs, and flock(2) over NFS is not a basis for widening it.
func (b *FilesystemBackend) AcquireSameHostLock(ctx context.Context, name string) (Unlocker, error) {
	return b.locks.acquire(ctx, name)
}

// AcquireInstanceLock takes the store-wide lock permitting one running instance,
// as an exclusive flock(2) under <baseDir>/locks alongside the per-name locks.
//
// The cadir is the store, so locking within it is locking the store. It shares
// the lock directory rather than taking a lock of its own beside it so that a
// single chown fixes every lock a store has, which is the recovery the
// permission error in inaccessibleLockFile sends operators to.
func (b *FilesystemBackend) AcquireInstanceLock() (Unlocker, error) {
	return b.locks.acquireInstance()
}

// BaseDir returns the filesystem root.
func (b *FilesystemBackend) BaseDir() string { return b.baseDir }

// Path returns the filesystem path for key, or empty if key is unknown.
// Used for diagnostic messages and by StorageService's legacy *Path methods.
func (b *FilesystemBackend) Path(key string) string {
	p, err := b.pathFor(key)
	if err != nil {
		return ""
	}
	return p
}

// caKeyFiler is implemented by a backend that keeps the CA key in a local file
// outside the private-key directory CheckKeyPermissions scans.
type caKeyFiler interface {
	CAKeyFile() string
}

// CAKeyFile returns the path of the CA key file this backend would read, or ""
// when there is none.
//
// SECURITY: it decides from the file's existence alone and never reads it. It
// is reached by the network-facing frontend (its startup permission check),
// which by design never has the CA key in its address space
// (docs/ca-key-security.md).
// NIST 800-53: SC-3 (Security Function Isolation)
func (b *FilesystemBackend) CAKeyFile() string {
	p := filepath.Join(b.baseDir, fsLayout[KeyCAKey])
	if _, err := os.Stat(p); err != nil {
		return ""
	}
	return p
}

func (b *FilesystemBackend) pathFor(key string) (string, error) {
	if err := validateKey(key); err != nil {
		return "", err
	}
	if rel, ok := fsLayout[key]; ok {
		return filepath.Join(b.baseDir, rel), nil
	}
	switch {
	case strings.HasPrefix(key, csrPrefix):
		subj := strings.TrimPrefix(key, csrPrefix)
		return filepath.Join(b.baseDir, "requests", subj+".pem"), nil
	case strings.HasPrefix(key, certPrefix):
		subj := strings.TrimPrefix(key, certPrefix)
		return filepath.Join(b.baseDir, "signed", subj+".pem"), nil
	}
	return "", fmt.Errorf("unknown key %q", key)
}

// absentIfNameTooLong turns the failure to look up a file whose name is longer
// than the filesystem allows into fs.ErrNotExist, which is what the Backend
// contract owes for a key that is not stored: no such file can exist. The other
// backends answer a certname of any length that way, and anyone may ask
// GET /certificate/{subject} for one, so reporting it as a fault would let any
// caller make healthy storage look broken. For lookups only: a Put of such a
// name really has failed.
func absentIfNameTooLong(op, key string, err error) error {
	if errors.Is(err, syscall.ENAMETOOLONG) {
		return &fs.PathError{Op: op, Path: key, Err: fs.ErrNotExist}
	}
	return err
}

// The filesystem backend's syscalls cannot be interrupted mid-flight, so
// ctx is honoured only at the start of each operation. ctxErr returns the
// caller's cancellation error if ctx is already done; otherwise nil.
func ctxErr(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return nil
}

func (b *FilesystemBackend) EnsureReady(ctx context.Context) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	for _, d := range []string{
		b.baseDir,
		filepath.Join(b.baseDir, "signed"),
		filepath.Join(b.baseDir, "requests"),
		filepath.Join(b.baseDir, "private"),
	} {
		if err := os.MkdirAll(d, DirPerm); err != nil {
			return err
		}
	}
	// The lock directory is created here as well as lazily on first use, so
	// the server owns it from first boot. Left to the lazy path it would be
	// created by whichever process first needed a lock, quite possibly a `ctl`
	// command run under sudo — the root-owned directory AcquireSameHostLock
	// then has to refuse. Creating it at start also turns a permission problem
	// into a startup failure an operator is watching for, rather than one that
	// surfaces weeks later on whichever request first needs that lock.
	//
	// Through the lock set rather than in the loop above, so it gets the lock
	// directory's own mode and not DirPerm: the two paths creating it must
	// agree, or which one ran first would decide whether the group can lock.
	return b.locks.makeDir()
}

func (b *FilesystemBackend) Get(ctx context.Context, key string) ([]byte, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	p, err := b.pathFor(key)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(p)
	if key == KeyCAKey && errors.Is(err, fs.ErrNotExist) {
		if lerr := refuseBrokenCAKeyLink(p); lerr != nil {
			return nil, lerr
		}
	}
	return data, absentIfNameTooLong("get", key, err)
}

func (b *FilesystemBackend) Put(ctx context.Context, key string, data []byte, kind BlobKind) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	p, err := b.pathFor(key)
	if err != nil {
		return err
	}
	if key == KeyCAKey {
		if err := refuseBrokenCAKeyLink(p); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(filepath.Dir(p), DirPerm); err != nil {
		return err
	}
	return AtomicWriteFile(p, data, permFor(kind))
}

func (b *FilesystemBackend) Delete(ctx context.Context, key string) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	p, err := b.pathFor(key)
	if err != nil {
		return err
	}
	if key == KeyCAKey {
		if err := refuseBrokenCAKeyLink(p); err != nil {
			return err
		}
	}
	return absentIfNameTooLong("delete", key, os.Remove(p))
}

// refuseBrokenCAKeyLink returns ErrCAKeyLinkBroken when the CA key file at p
// is a symlink that leads nowhere. A link where the key belongs is a key that
// is meant to be there: reading it as absent would have migrate skip the key
// and Init take the no-key branches, and writing or removing it would replace
// the link with a new key or delete it outright.
func refuseBrokenCAKeyLink(p string) error {
	if _, err := os.Lstat(p); err == nil {
		if _, err := os.Stat(p); errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("%w: %s", ErrCAKeyLinkBroken, p)
		}
	}
	return nil
}

func (b *FilesystemBackend) Exists(ctx context.Context, key string) (bool, error) {
	if err := ctxErr(ctx); err != nil {
		return false, err
	}
	p, err := b.pathFor(key)
	if err != nil {
		return false, err
	}
	_, err = os.Stat(p)
	if err == nil {
		return true, nil
	}
	err = absentIfNameTooLong("stat", key, err)
	if errors.Is(err, fs.ErrNotExist) {
		if key == KeyCAKey {
			// Stat follows a link; a CA key link that leads nowhere is not
			// an absent key.
			if lerr := refuseBrokenCAKeyLink(p); lerr != nil {
				return false, lerr
			}
		}
		return false, nil
	}
	return false, err
}

func (b *FilesystemBackend) List(ctx context.Context, prefix string) ([]string, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	var dir, outPrefix string
	switch prefix {
	case csrPrefix:
		dir = filepath.Join(b.baseDir, "requests")
		outPrefix = csrPrefix
	case certPrefix:
		dir = filepath.Join(b.baseDir, "signed")
		outPrefix = certPrefix
	default:
		return nil, fmt.Errorf("unsupported list prefix %q", prefix)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return []string{}, nil
		}
		return nil, err
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".pem" {
			continue
		}
		out = append(out, outPrefix+strings.TrimSuffix(e.Name(), ".pem"))
	}
	return out, nil
}

func (b *FilesystemBackend) AppendLine(ctx context.Context, key string, data []byte, kind BlobKind) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	b.appendMu.Lock()
	defer b.appendMu.Unlock()
	p, err := b.pathFor(key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), DirPerm); err != nil {
		return err
	}
	// Created with O_EXCL first so that the mode can be set on a file we know we
	// just made. O_CREATE's mode argument is masked by the umask, so this path
	// took whatever the operator's umask left, while AtomicWriteFile next door
	// goes out of its way to defeat the umask. The two are the same operation on
	// the same blobs and now agree.
	//
	// No present caller is exposed by the difference: the only non-test caller,
	// AppendInventory, passes BlobPrivate, and no realistic umask widens or
	// narrows 0600. This is parity and defence in depth for the first BlobPublic
	// caller, not a fix for an exposure that happened.
	//
	// The chmod applies only on creation. Reasserting a mode on a file that was
	// already there would be changing something the operator owns, which is the
	// one thing this package does not do -- and where the uid differs from the
	// one that created the file, chmod(2) would fail EPERM anyway. A failure is
	// not fatal: the content is what matters, and the mode is already no wider
	// than the umask allowed.
	//
	// The fallback keeps O_CREATE because O_EXCL fails on a dangling symlink as
	// well as on a file. Without it, appending through a link planted for a path
	// that does not exist yet -- which the plain O_APPEND|O_CREATE this replaced
	// handled -- would fail ENOENT. It creates through the link at the umask, as
	// before; the mode is not ours to choose on a path the operator redirected.
	f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_EXCL|os.O_WRONLY, permFor(kind))
	switch {
	case err == nil:
		// Non-fatal, and deliberately unspecced: this is fchmod on a descriptor
		// this process created and therefore owns, so it cannot fail for the
		// reasons a path-based chmod can -- no ownership problem, no missing
		// search permission, no race with a rename. What is left is a read-only
		// filesystem, which would have failed the O_CREATE above first. A spec
		// would have to place the failure rather than drive it, which pins the
		// fixture rather than the code. If it ever does fail, the content is
		// what matters and the mode is already no wider than the umask allowed.
		if cerr := f.Chmod(permFor(kind)); cerr != nil {
			slog.Debug("Could not set the mode on a newly created blob",
				"path", p, "mode", permFor(kind).String(), "error", cerr)
		}
	case errors.Is(err, fs.ErrExist):
		f, err = os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, permFor(kind))
	}
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	// Flush the appended bytes to stable storage so a crash cannot lose a
	// just-written inventory or CRL line.
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func (b *FilesystemBackend) ModTime(ctx context.Context, key string) (time.Time, error) {
	if err := ctxErr(ctx); err != nil {
		return time.Time{}, err
	}
	p, err := b.pathFor(key)
	if err != nil {
		return time.Time{}, err
	}
	info, err := os.Stat(p)
	if err != nil {
		return time.Time{}, err
	}
	return info.ModTime(), nil
}

func (b *FilesystemBackend) Close() error { return nil }

func permFor(kind BlobKind) os.FileMode {
	if kind == BlobPrivate {
		return FilePermPrivate
	}
	return FilePermPublic
}

// AtomicWriteFile writes data to a temporary file in the same directory as
// target, sets perm on it, then renames it into place. This prevents partial
// writes from leaving a corrupt file on disk (e.g. during a crash or power
// loss).
//
// Exported because the offline subcommands write public PEM material to
// operator-supplied paths and must do it the same way: docs/storage-backends.md
// advertises the property for CA material, and a bundle an automation step is
// about to deploy fleet-wide should not be weaker than the copy in storage.
// One implementation rather than two so the two cannot drift.
//
// The mode is applied to the descriptor before the rename, so the file never
// exists at the target path under the caller's umask.
func AtomicWriteFile(target string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(target)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("creating a temporary file beside %s: %w", target, err)
	}
	tmpName := tmp.Name()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("writing %s: %w", target, err)
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("setting permissions on %s: %w", target, err)
	}
	// Flush the data to stable storage before the rename. Without this the
	// rename can be reordered ahead of the data on a crash, leaving a
	// zero-length or stale file in place of a CA key, cert, or CRL. It also
	// surfaces ENOSPC on filesystems that defer the error past close(2).
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("flushing %s: %w", target, err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("writing %s: %w", target, err)
	}
	if err := os.Rename(tmpName, target); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("writing %s: %w", target, err)
	}
	// fsync the parent directory so the rename itself survives a crash. The
	// data is already on disk and renamed, so a failure here is best-effort.
	if dirF, err := os.Open(dir); err != nil {
		slog.Warn("Failed to open parent directory for fsync after rename", "dir", dir, "error", err)
	} else {
		if err := dirF.Sync(); err != nil {
			slog.Warn("Failed to fsync parent directory after rename", "dir", dir, "error", err)
		}
		_ = dirF.Close()
	}
	return nil
}
