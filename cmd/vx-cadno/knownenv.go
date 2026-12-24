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
	"log/slog"
	"os"
	"slices"

	"github.com/voxpupuli/vx-cadno/internal/ca"
	"github.com/voxpupuli/vx-cadno/internal/config"
)

// warnUnknownEnv logs a warning naming every VX_CADNO_* variable in the
// environment that nothing here reads, by name only: a value may be a
// credential. Said from the same two places as warnSQLDSNPasswordOnCommandLine,
// for the same reasons.
func warnUnknownEnv() {
	if names := unknownServerEnv(); len(names) > 0 {
		slog.Warn("The environment sets VX_CADNO_ variables that vx-cadno does not recognise, and ignores: "+
			"check their spelling against docs/configuration.md", "variables", names)
	}
}

// unknownServerEnv returns the VX_CADNO_* variables in this process's
// environment that nothing recognises. VX_CADNO_CTL_* is vx-cadno-ctl's.
func unknownServerEnv() []string {
	return config.UnknownEnv(os.Environ(), "VX_CADNO_", slices.Concat(
		serverEnvNames, serverEnvReadElsewhere, internalEnvKeys, packagingEnvNames), "VX_CADNO_CTL_")
}

// serverEnvReadElsewhere is what the server reads outside applyServerEnv that
// an operator sets, named by the constants the code reads so that a rename
// moves both. internalEnvKeys are read elsewhere too, but they are the
// launcher's own and no docs table should offer them to an operator, so they
// are kept apart.
var serverEnvReadElsewhere = []string{configEnvVar, ca.DefaultPassphraseEnvVar}

// packagingEnvNames is every VX_CADNO_* variable the packages' scripts and
// units use that the server does not. VX_CADNO_CERTNAME is in the environment
// file the units share, so the server sees it on every packaged host. The rest
// move the paths the scripts work on, and an operator who sets one for the
// first-boot unit may well set it for both. A spec holds this to exactly what
// packaging/ names.
var packagingEnvNames = []string{
	"VX_CADNO_BINDIR",
	"VX_CADNO_CERTNAME",
	"VX_CADNO_CONFMODULE",
	"VX_CADNO_DEFAULT_FILE",
	"VX_CADNO_DROPIN_ROOT",
	"VX_CADNO_ETCDIR",
	"VX_CADNO_LEGACY_UNIT_ROOT",
	"VX_CADNO_LIBEXECDIR",
	"VX_CADNO_OLD_BINARY",
	"VX_CADNO_OLD_DEFAULT_FILE",
	"VX_CADNO_OLD_ETCDIR",
	"VX_CADNO_OLD_STATEDIR",
	"VX_CADNO_OLD_SYSCONFIG_FILE",
	"VX_CADNO_PUPPET_CONF",
	"VX_CADNO_SERVER_CADIR",
	"VX_CADNO_SSLDIR",
	"VX_CADNO_SSL_OWNER",
	"VX_CADNO_STATEDIR",
	"VX_CADNO_SYSCONFIG_DIR",
	"VX_CADNO_SYSCONFIG_FILE",
	"VX_CADNO_SYSTEMD_RUNTIME",
	"VX_CADNO_VENDOR_UNIT_ROOT",
}

// serverEnvNames is every variable applyServerEnv reads, in the order it reads
// them. A copy, but not one that can drift: a spec holds it to exactly the
// names applyServerEnv reads.
var serverEnvNames = []string{
	"VX_CADNO_CADIR",
	"VX_CADNO_AUTOSIGN_CONFIG",
	"VX_CADNO_HOST",
	"VX_CADNO_PORT",
	"VX_CADNO_HOSTNAME",
	"VX_CADNO_VERBOSITY",
	"VX_CADNO_LOGFILE",
	"VX_CADNO_TLS_CERT",
	"VX_CADNO_TLS_KEY",
	"VX_CADNO_CRL_CHAIN_FILE",
	"VX_CADNO_CRL_CHAIN_REFRESH_INTERVAL_SEC",
	"VX_CADNO_CRL_CHAIN_URLS",
	"VX_CADNO_CRL_CHAIN_FETCH_TIMEOUT_SEC",
	"VX_CADNO_PUPPET_SERVER",
	"VX_CADNO_PUPPET_SERVER_FILE",
	"VX_CADNO_NO_PP_CLI_AUTH",
	"VX_CADNO_NO_TLS_REQUIRED",
	"VX_CADNO_CLIENT_REVOCATION_POLICY",
	"VX_CADNO_CLIENT_CRL_REFRESH_INTERVAL_SEC",
	"VX_CADNO_ALLOW_PUBLIC_STATUS",
	"VX_CADNO_OCSP_URL",
	"VX_CADNO_CRL_URL",
	"VX_CADNO_METRICS_LISTEN",
	"VX_CADNO_SHUTDOWN_TIMEOUT_SEC",
	"VX_CADNO_MEMORY_RESERVE_LAUNCHER",
	"VX_CADNO_MEMORY_RESERVE_SIGNER",
	"VX_CADNO_MEMORY_BUDGET_PERCENT",
	"VX_CADNO_CA_KEY_ALGO",
	"VX_CADNO_CA_KEY_SIZE",
	"VX_CADNO_LEAF_KEY_ALGO",
	"VX_CADNO_LEAF_KEY_SIZE",
	"VX_CADNO_CA_SUBJECT_ORG",
	"VX_CADNO_CA_SUBJECT_OU",
	"VX_CADNO_CA_SUBJECT_COUNTRY",
	"VX_CADNO_CA_SUBJECT_LOCALITY",
	"VX_CADNO_CA_SUBJECT_PROVINCE",
	"VX_CADNO_CA_PATH_LENGTH",
	"VX_CADNO_CA_VALIDITY_DAYS",
	"VX_CADNO_LEAF_VALIDITY_DAYS",
	"VX_CADNO_CRL_VALIDITY_DAYS",
	"VX_CADNO_DISABLE_CRL_REFRESH",
	"VX_CADNO_CRL_REFRESH_INTERVAL_SEC",
	"VX_CADNO_CRL_REFRESH_BEFORE_SEC",
	"VX_CADNO_CRL_SYNC_INTERVAL_SEC",
	"VX_CADNO_OCSP_INDEX_SYNC_INTERVAL_SEC",
	"VX_CADNO_ENABLE_OCSP",
	"VX_CADNO_INVENTORY_VERIFY_INTERVAL_SEC",
	"VX_CADNO_OCSP_RATE_LIMIT",
	"VX_CADNO_RATE_LIMIT_IPV6_PREFIX_LENGTH",
	"VX_CADNO_ENABLE_EXPIRED_CERT_CLEANUP",
	"VX_CADNO_EXPIRED_CERT_RETENTION_SEC",
	"VX_CADNO_EXPIRED_CERT_CLEANUP_INTERVAL_SEC",
	"VX_CADNO_CSR_RATE_LIMIT",
	"VX_CADNO_SIGNING_CONCURRENCY",
	"VX_CADNO_ENCRYPT_CA_KEY",
	"VX_CADNO_INSECURE_ALLOW_WORLD_READABLE_KEYS",
	"VX_CADNO_INSECURE_ALLOW_UNSAFE_AUTOSIGN_PATH",
	"VX_CADNO_INSECURE_ALLOW_PLAIN_HTTP_GENERATE",
	"VX_CADNO_PROMOTE_CN_TO_SAN",
	"VX_CADNO_ALLOW_SUBJECT_ALT_NAMES",
	"VX_CADNO_ALLOW_DUPLICATE_CERTS",
	"VX_CADNO_PUPPET_DATETIME_FORMAT",
	"VX_CADNO_SERIAL_NUMBER_FORMAT",
	"VX_CADNO_STATUS_FINGERPRINT_ALGORITHMS",
	"VX_CADNO_REVOKE_ON_AUTO_RENEW",
	"VX_CADNO_SUPERSEDED_CERT_REVOKE_AFTER_SEC",
	"VX_CADNO_SUPERSEDED_CERT_SWEEP_INTERVAL_SEC",
	"VX_CADNO_LEAF_BACKDATE_SEC",
	"VX_CADNO_MANAGED_CERT_INTERVAL_SEC",
	"VX_CADNO_KEY_PASSPHRASE_FILE",
	"VX_CADNO_STORAGE_BACKEND",
	"VX_CADNO_ETCD_ENDPOINTS",
	"VX_CADNO_ETCD_KEY_PREFIX",
	"VX_CADNO_ETCD_USERNAME",
	"VX_CADNO_ETCD_PASSWORD",
	"VX_CADNO_ETCD_DIAL_TIMEOUT_SEC",
	"VX_CADNO_ETCD_REQUEST_TIMEOUT_SEC",
	"VX_CADNO_ETCD_TLS_CA_FILE",
	"VX_CADNO_ETCD_TLS_CERT_FILE",
	"VX_CADNO_ETCD_TLS_KEY_FILE",
	"VX_CADNO_REDIS_ADDRS",
	"VX_CADNO_REDIS_SENTINEL_MASTER_NAME",
	"VX_CADNO_REDIS_SENTINEL_ADDRS",
	"VX_CADNO_REDIS_SENTINEL_USERNAME",
	"VX_CADNO_REDIS_SENTINEL_PASSWORD",
	"VX_CADNO_REDIS_DB",
	"VX_CADNO_REDIS_USERNAME",
	"VX_CADNO_REDIS_PASSWORD",
	"VX_CADNO_REDIS_KEY_PREFIX",
	"VX_CADNO_REDIS_DIAL_TIMEOUT_SEC",
	"VX_CADNO_REDIS_REQUEST_TIMEOUT_SEC",
	"VX_CADNO_REDIS_LOCK_TTL_SEC",
	"VX_CADNO_REDIS_TLS_CA_FILE",
	"VX_CADNO_REDIS_TLS_CERT_FILE",
	"VX_CADNO_REDIS_TLS_KEY_FILE",
	"VX_CADNO_SQL_DSN",
	"VX_CADNO_SQL_DSN_FILE",
	"VX_CADNO_SQL_REQUEST_TIMEOUT_SEC",
	"VX_CADNO_SQL_MIGRATION_TIMEOUT_SEC",
	"VX_CADNO_SQL_MAX_OPEN_CONNS",
	"VX_CADNO_SQL_MAX_IDLE_CONNS",
	"VX_CADNO_SQL_TLS_CA_FILE",
	"VX_CADNO_SQL_TLS_CERT_FILE",
	"VX_CADNO_SQL_TLS_KEY_FILE",
	"VX_CADNO_CA_CERT_FILE",
	"VX_CADNO_CA_KEY_FILE",
	"VX_CADNO_CA_KEY_PROVIDER",
	"VX_CADNO_OPENBAO_ADDR",
	"VX_CADNO_OPENBAO_TRANSIT_MOUNT",
	"VX_CADNO_OPENBAO_KEY_NAME",
	"VX_CADNO_OPENBAO_TLS_CA_FILE",
	"VX_CADNO_OPENBAO_TLS_CERT_FILE",
	"VX_CADNO_OPENBAO_TLS_KEY_FILE",
	"VX_CADNO_OPENBAO_AUTH_METHOD",
	"VX_CADNO_OPENBAO_APPROLE_MOUNT",
	"VX_CADNO_OPENBAO_APPROLE_ROLE_ID",
	"VX_CADNO_OPENBAO_APPROLE_ROLE_ID_FILE",
	"VX_CADNO_OPENBAO_APPROLE_SECRET_ID_FILE",
	"VX_CADNO_OPENBAO_TOKEN_FILE",
	"VX_CADNO_OPENBAO_KUBERNETES_MOUNT",
	"VX_CADNO_OPENBAO_KUBERNETES_ROLE",
	"VX_CADNO_OPENBAO_KUBERNETES_JWT_FILE",
}
