# CA cert/key as local files

For operators keeping the CA certificate or key outside the storage backend. Back to [Storage backends](../storage-backends.md).

Sometimes you want the benefits of a shared backend (agents, CSRs, signed
certs, CRL) without exposing the CA cert or private key in that backend.
Common scenarios:

- **Secret volume / HSM-adjacent.** The key is mounted from a Kubernetes
  secret, an encrypted tmpfs, or a path an HSM driver populates.
- **Operator-supplied cert.** The CA cert came from an offline ceremony and
  should never be rewritten by the server.

Set either or both of these options and the named asset is read from and
written to the given local path instead of the selected backend. Everything
else (CSRs, signed certs, CRL, inventory, serial) still flows through the
configured backend.

## Configuration

```yaml
storage_backend: etcd
cadir: /etc/puppetlabs/puppet/ssl/ca
etcd_endpoints: [https://etcd:2379]

# Keep the CA cert and key out of etcd; mount them from the host.
ca_cert_file: /etc/vx-cadno/secrets/ca_crt.pem
ca_key_file:  /etc/vx-cadno/secrets/ca_key.pem
```

## CLI flags

```text
--ca-cert-file /etc/vx-cadno/secrets/ca_crt.pem
--ca-key-file  /etc/vx-cadno/secrets/ca_key.pem
```

## Environment variables

| Config key | Env var |
| --- | --- |
| `ca_cert_file` | `VX_CADNO_CA_CERT_FILE` |
| `ca_key_file` | `VX_CADNO_CA_KEY_FILE` |

## Behaviour

- On **first start** with no existing CA, `vx-cadno` bootstraps a new CA
  and writes the certificate and key to the configured local paths (not the
  backend).
- A populated `ca_key_file` with **no** CA certificate is refused rather than
  bootstrapped over.
  - That state is what `vx-cadno csr --create-key` leaves behind while a parent
    signs the request, and also what a partial restore or an interrupted
    bootstrap looks like.
  - Overwriting the key would orphan every certificate issued under it, and
    would destroy the key an outstanding signing request is bound to.
  - The startup error names the three ways out: install the signed chain with
    `vx-cadno import-ca-cert`, restore the certificate, or remove the orphaned
    key.

  See
  [offline subcommands on the server binary](../operator-cli.md#offline-subcommands-on-the-server-binary),
  and [removing an orphaned CA key](#removing-an-orphaned-ca-key) below for how
  to do the last of those on each backend.
- On subsequent starts, the cert and key are loaded from the local paths.
- `vx-cadno` writes the cert at mode `0644` and the key at mode `0600`
  atomically (temp-file + rename). If you supply pre-existing files, they are
  read as-is, and overwritten only when you replace the CA certificate or key
  through this configuration: `vx-cadno import-ca-cert --force` (the
  certificate only) or a `vx-cadno-ctl migrate` into it.
  `vx-cadno-ctl import` writes into its own `--cadir` and never reaches these
  paths.
- A supplied `ca_key_file` is checked at startup on **every** backend, like any
  other file holding key material: world access refuses startup, group access is
  reported at `Info`. Where the path is a read-only mount — a Kubernetes Secret
  volume — `chmod` will not work and the fix belongs in the volume, as
  `defaultMode: 0600`.
- Existing protections still apply: `encrypt_ca_key` encrypts the key PEM
  before writing, and `ca_key_passphrase_file` is where its passphrase comes
  from. There is no default source. With neither `ca_key_passphrase_file` nor
  `VX_CADNO_KEY_PASSPHRASE` configured, vx-cadno refuses to start if the stored
  key is encrypted, or if `encrypt_ca_key` is set and there is no key yet. A
  stored key that is already plaintext needs no passphrase: with
  `encrypt_ca_key` set, vx-cadno starts and warns that the key is unencrypted.

This override also works with the filesystem backend, e.g. to pull the CA
key out of the cadir tree and onto a separately-mounted volume.

---

## Removing an orphaned CA key

A CA key with no CA certificate makes the server refuse to start, deliberately —
see [Behaviour](#behaviour) above. If the key really is orphaned (no signing
request is outstanding and no certificate is coming), removing it lets
vx-cadno bootstrap a new CA. **This retires the CA:** every certificate
already issued stops verifying, and every agent must be re-enrolled. There is no
`vx-cadno-ctl` command for it precisely because it is not an operation to
perform casually. Stop vx-cadno and back up the store first.

Where the key lives depends on the backend. Note the physical names differ from
the logical key `ca_key`:

| Backend | Where the key is | How to remove it |
| --- | --- | --- |
| `filesystem` (default) | `ca_key.pem` under the cadir | `rm` the file |
| `ca_key_file` overlay | the configured path | `rm` the file |
| `sqlite`, `postgres`, `mysql` | table `puppet_ca_blobs`, column `blob_key`, value `ca_key` | `DELETE FROM puppet_ca_blobs WHERE blob_key = 'ca_key';` |
| `etcd` | `<prefix>/ca/key` | `etcdctl del <prefix>/ca/key` |
| `redis` / `valkey` | `<prefix>:ca:key` | `redis-cli DEL <prefix>:ca:key` |

The column is `blob_key` rather than `key` because `KEY` is reserved in
MySQL and MariaDB. The etcd and Redis paths are `ca/key` and `ca:key`, not `ca_key` —
and both `etcdctl del` and `redis-cli DEL` exit successfully having deleted
nothing when the name is wrong, so check the reported count. A zero means you
have the wrong name, not that the problem is solved. Do not reach for
`del --prefix` to compensate: that removes the whole store.

### With the CA key at a provider

`ca_key_provider: openbao` puts the key in a Transit engine rather than a
storage backend, and vx-cadno asks the provider directly whether the key exists
— so a populated
Transit slot counts as present however empty the backend is. Three routes exist
for abandoning a half-finished sub-CA, and only the first two are cheap:

1. **Finish the round trip.** Have the parent sign the outstanding request and
   install it with `vx-cadno import-ca-cert`. This is the intended path and
   costs nothing.
2. **Have any CA you control sign the outstanding request.**
   - `vx-cadno csr` emits a PKCS#10 request bound to the Transit key; a
     throwaway root made with `openssl` or `bao pki` can sign it, and
     `import-ca-cert` accepts the result (a lone self-signed CA is a valid
     bundle). This satisfies the startup check without touching the key.
   - *Self*-signing a certificate for a non-exportable Transit key is not one of
     the options: it would mean signing a TBSCertificate with the Transit key
     and assembling the DER by hand, and neither `vx-cadno` nor `vx-cadno-ctl`
     will do that.
3. **Delete the Transit key**, which requires `deletion_allowed` on it, and let
   vx-cadno bootstrap a new CA. Irreversible, and it retires the CA as above.

Deleting the *CA certificate* and keeping the key is **not** a route: that is
exactly the state the startup refusal exists for, so the server will not
bootstrap over it. It leaves you with less to recover from and no closer to a
working CA certificate.
