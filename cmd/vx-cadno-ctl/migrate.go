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
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"
	"github.com/voxpupuli/vx-cadno/internal/ca"
	"github.com/voxpupuli/vx-cadno/internal/config"
	"github.com/voxpupuli/vx-cadno/internal/storage"
)

// migrateFileConfig is what migration takes from a server config file, copied
// out of config.ServerConfig by loadMigrateConfig: the backend selection and
// its parameters (the shared config.StorageConfig), plus cadir. cadir is the
// backend root for the filesystem backend and, for remote backends, the local
// directory the spec validator requires (migration never touches the
// per-subject private keys kept there). It is not decoded into; see
// loadMigrateConfig for why.
//
// encrypt_ca_key and ca_key_passphrase_file say how the CA key is held at
// that end (#516): the source's passphrase decrypts an encrypted source key,
// and the destination's settings decide how the copy is written, so that the
// server started on the destination's file can load it.
type migrateFileConfig struct {
	CADir               string
	EncryptCAKey        bool
	CAKeyPassphraseFile string
	config.StorageConfig
}

// loadMigrateConfig reads and parses one backend config file.
//
// The file is decoded against the server's whole schema, config.ServerConfig,
// and not just the fields migrate uses: the docs promise these are ordinary
// server config files, so every server setting has to be accepted, and a key
// the server would refuse is refused here too. Decoding into the subset would
// either reject legitimate files or, decoded leniently, let a misspelt
// storage_backend send the copy to the filesystem backend in silence.
func loadMigrateConfig(path string) (migrateFileConfig, error) {
	var c migrateFileConfig
	data, err := os.ReadFile(path)
	if err != nil {
		return c, fmt.Errorf("reading %s: %w", path, err)
	}
	var full config.ServerConfig
	if err := config.DecodeStrict(data, &full, "vx-cadno-ctl migrate"); err != nil {
		return c, fmt.Errorf("parsing %s: %w", path, err)
	}
	// The storage settings only: they are what migrate uses, and the source
	// file may be the last thing an older release ran on.
	if err := config.CheckNotNegative(full.StorageConfig); err != nil {
		return c, fmt.Errorf("%s: %w", path, err)
	}
	c.CADir = full.CADir
	c.EncryptCAKey = full.EncryptCAKey
	c.CAKeyPassphraseFile = full.CAKeyPassphraseFile
	c.StorageConfig = full.StorageConfig
	return c, nil
}

// backendSpec turns the file config into a storage.BackendSpec, resolving
// cadir to an absolute path so logs and errors show canonical locations.
func (c migrateFileConfig) backendSpec() (storage.BackendSpec, error) {
	localDir := c.CADir
	if localDir != "" {
		abs, err := filepath.Abs(localDir)
		if err != nil {
			return storage.BackendSpec{}, fmt.Errorf("resolving cadir %q: %w", localDir, err)
		}
		localDir = abs
	}
	return c.StorageConfig.ToBackendSpec(localDir)
}

func newMigrateCmd() *cobra.Command {
	var sourceConfig, destConfig string
	var force, allowUnverified bool
	cmd := &cobra.Command{
		Use:   "migrate",
		Short: "Copy all CA data from one storage backend to another (offline)",
		Long: `Copy every stored CA asset from a source storage backend to a destination
backend: the CA certificate and key, public key, CRL, serial, inventory (with
its integrity HMAC), all pending CSRs and all signed certificates.

Both backends are described by ordinary vx-cadno config files (the same YAML
format vx-cadno reads): --source-config selects the backend to read from and
--dest-config the backend to write to. Any pair of backends may be combined, so
this can import a filesystem cadir into a database, move data between databases
(e.g. Valkey to PostgreSQL), or export a database back to a directory of files.

By default migrate refuses to write into a destination that already holds a CA
certificate; pass --force to overwrite it.

The CA key is written as --dest-config says it should be held. With
encrypt_ca_key set there, the key is encrypted under the destination's
passphrase (its ca_key_passphrase_file, or VX_CADNO_KEY_PASSPHRASE). An
encrypted source key is decrypted with the source's passphrase and always
written encrypted under the destination's, so a migration can change the
passphrase but never writes a decrypted copy. Without the passphrase each side
needs, migrate refuses before it writes anything.

The source inventory is verified against its stored integrity value before
anything is copied, because the destination's value is rebuilt over the copy
and would vouch for whatever it holds. A source that does not verify is
refused: 'vx-cadno rebuild-inventory-hmac', run against the source's
configuration, reports its state. Pass --allow-unverified-source to migrate it
as it stands. A source that never recorded an integrity value at all, such as a
cadir written by OpenVox Server, is migrated with a warning.

The server must not be running against either backend during migration.

Per-subject generated private keys are NOT migrated: they always live on the
local filesystem under cadir, never in a storage backend.`,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			srcCfg, err := loadMigrateConfig(sourceConfig)
			if err != nil {
				return fmt.Errorf("source config: %w", err)
			}
			dstCfg, err := loadMigrateConfig(destConfig)
			if err != nil {
				return fmt.Errorf("destination config: %w", err)
			}

			srcSpec, err := srcCfg.backendSpec()
			if err != nil {
				return fmt.Errorf("source backend: %w", err)
			}
			dstSpec, err := dstCfg.backendSpec()
			if err != nil {
				return fmt.Errorf("destination backend: %w", err)
			}

			// Both ends are locked, and the source is not the lenient one.
			// Migrating from a live store reads an inventory the server is still
			// appending to, so the copy can be internally inconsistent even
			// though nothing here writes to it. On a backend that supports one
			// running instance this says so at once and names the server,
			// instead of the indefinite wait for the bootstrap lock that migrate
			// used to sit in.
			//
			// Each store gets ONE deferred cleanup closing the backend and only
			// then releasing the lock, rather than a defer apiece. The order is
			// the point: the store-wide lock must outlive the backend handle it
			// protects, or between the two a second process could take the store
			// while this one still holds an open connection to it. Two defers
			// would run in exactly the wrong order, LIFO putting Unlock first.
			// cmd/vx-cadno/runtime.go's holdInstanceLock keeps the same
			// invariant by inserting its release at the front of a closer list
			// that runs in reverse.
			srcSvc, err := storage.NewServiceFromSpec(srcSpec)
			if err != nil {
				return fmt.Errorf("opening source backend: %w", err)
			}
			releaseSrc, err := lockStore(cmd.Context(), srcSvc)
			if err != nil {
				return fmt.Errorf("source backend: %w", err)
			}
			defer releaseSrc()

			dstSvc, err := storage.NewServiceFromSpec(dstSpec)
			if err != nil {
				return fmt.Errorf("opening destination backend: %w", err)
			}
			releaseDst, err := lockStore(cmd.Context(), dstSvc)
			if err != nil {
				return fmt.Errorf("destination backend: %w", err)
			}
			defer releaseDst()

			caKey := ca.MigrateCAKey{
				Source:      ca.KeyPassphraseConfig{PassphraseFile: srcCfg.CAKeyPassphraseFile},
				SourceCADir: srcCfg.CADir,
				Dest:        ca.KeyPassphraseConfig{PassphraseFile: dstCfg.CAKeyPassphraseFile},
				DestCADir:   dstCfg.CADir,
				DestEncrypt: dstCfg.EncryptCAKey,
			}
			var keyEncrypted bool
			report, err := storage.MigrateService(cmd.Context(), srcSvc, dstSvc, storage.MigrateOptions{
				Force:                 force,
				AllowUnverifiedSource: allowUnverified,
				CAKey: func(sourceKey []byte) ([]byte, error) {
					out, encrypted, err := caKey.Encode(sourceKey)
					keyEncrypted = encrypted
					return out, err
				},
				Logf: func(format string, a ...any) {
					if globalVerbose {
						fmt.Fprintf(os.Stderr, format+"\n", a...)
					}
				},
			})
			if err != nil {
				return err
			}

			// Unconditional, unlike the per-blob lines: whatever integrity value
			// the destination holds over this inventory will vouch for something
			// nothing verified, and this is the only place that is said. Worded
			// for both cases: the value is written now when the destination has
			// an HMAC key, and otherwise by the server's first start, which
			// mints the key (see MigrateReport.UnverifiedSource).
			if report.UnverifiedSource != "" {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Warning: the source inventory was not verified: %s. "+
					"The destination's integrity value, written now or at the server's first start, "+
					"will vouch for it as copied.\n", report.UnverifiedSource)
			}

			if keyEncrypted {
				fmt.Println("The CA key was written encrypted, under the destination's passphrase.")
			}
			fmt.Printf("Migration complete: %d CA/state blob(s), %d CSR(s), %d signed cert(s) copied (%d total)\n",
				report.Singletons, report.CSRs, report.Certs, report.Total())
			return nil
		},
	}
	cmd.Flags().StringVar(&sourceConfig, "source-config", "", "Path to vx-cadno config file describing the SOURCE backend")
	cmd.Flags().StringVar(&destConfig, "dest-config", "", "Path to vx-cadno config file describing the DESTINATION backend")
	cmd.Flags().BoolVar(&force, "force", false, "Overwrite existing CA data in the destination backend")
	cmd.Flags().BoolVar(&allowUnverified, storage.AllowUnverifiedSourceFlag, false,
		"Migrate a source whose inventory does not verify against its integrity value")
	_ = cmd.MarkFlagRequired("source-config")
	_ = cmd.MarkFlagRequired("dest-config")
	return cmd
}

// lockStore takes svc's store-wide instance lock and returns the cleanup that
// gives both the store and the lock back.
//
// A helper rather than two pairs of defers at the call site, because the order
// inside it is load-bearing and a defer pair gets it backwards: two defers run
// LIFO and would release the lock before closing the backend. Why that ordering
// matters, and why vx-cadno reaches it by a different route, is stated once on
// StorageService.AcquireInstanceLock. Both routes are covered by specs that
// assert the order rather than trusting it.
//
// On failure to acquire, the backend is closed here: the caller has nothing to
// release and would otherwise leak the handle.
func lockStore(ctx context.Context, svc *storage.StorageService) (func(), error) {
	ul, err := svc.AcquireInstanceLock(ctx)
	if err != nil {
		_ = svc.Backend().Close()
		return nil, err
	}
	return func() {
		_ = svc.Backend().Close()
		_ = ul.Unlock()
	}, nil
}
