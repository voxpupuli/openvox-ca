# Running under an external root CA

For operators whose OpenBao-held CA key needs a certificate from a parent CA. Back to [OpenBao Transit-engine CA key](../openbao-transit.md).

By default vx-cadno generates a self-signed root CA certificate and issues
everything from it. Its CA certificate can instead be an *intermediate*, signed
by an external root (an OpenBao PKI mount, an offline root, or any other CA),
while its private key stays in Transit and is never exportable.

Two subcommands on the `vx-cadno` binary do this. They read the config file
(`/etc/vx-cadno/config.yaml` unless `--config` says otherwise) and the
`VX_CADNO_*` environment variables, but not vx-cadno's storage or
key-provider flags. If the running vx-cadno is configured by flags, put the same
settings in the file or the environment first, or the commands can reach a
different key or storage backend. Each command prints the storage backend, key
provider and cadir it resolved, before it acts.

## 1. Create the key and request a certificate

```console
$ vx-cadno csr --hostname puppet.example.com --create-key --out ca-request.pem
Using config file: /etc/vx-cadno/config.yaml
Storage backend: postgres; CA key provider: openbao; cadir: /etc/puppetlabs/puppet/ssl/ca
The CA key has no certificate, so vx-cadno will refuse to start until
'vx-cadno import-ca-cert' installs the chain the parent signs.
Certificate signing request written to ca-request.pem
```

`--create-key` creates `transit/keys/<openbao.key_name>` when it does not exist.
It never replaces a key that already exists. Omit it if you provisioned the key
out of band, which is the recommended path (see
[Provisioning the Transit key](../openbao-transit.md#provisioning-the-transit-key)).

The request carries the same subject vx-cadno would otherwise self-sign, built
from `hostname` and any `ca_subject_*` settings. If a CA certificate already
exists its encoded subject is reused byte for byte instead, so re-issuance
reproduces the established name exactly.

## 2. Sign it with the parent

Whatever your root is. With an OpenBao PKI mount:

```console
$ bao write -format=json pki-root/root/sign-intermediate \
    csr=@ca-request.pem \
    format=pem_bundle \
    ttl=43800h | jq -r '.data.certificate' > signed.pem
$ bao read -format=json pki-root/cert/ca | jq -r '.data.certificate' > root.pem
$ cat signed.pem root.pem > signed-chain.pem
```

The bundle must be **nearest first**: the CA certificate itself, then each
issuer, ending with the self-signed root. A partial chain is rejected. Without
the root nothing can verify the root's CRL, which is what agents need for
full-chain revocation checking.

## 3. Install the chain

```console
$ vx-cadno import-ca-cert --cert-bundle signed-chain.pem
Imported CA certificate "Puppet CA: puppet.example.com" (2 certificates in chain)
```

It also warns that no CRL is stored for the root, because the command takes no
CRLs. Set [`crl_chain`](../configuration.md#publishing-an-upstream-crl-chain) to
supply the root's CRL before you start vx-cadno. Agents on Puppet's default
`certificate_revocation = chain` reject the chain without it.

The key material never leaves Transit. Instead the command proves the
certificate binds the key Transit holds, refusing the import otherwise. A
certificate vx-cadno could not sign under would leave every issuance failing.

The bundle must contain only certificates. One carrying a private key is
rejected outright: the CA certificate is stored world-readable and served
unauthenticated at `GET /certificate/ca`, so a key stored with it would be
published. Only the `CERTIFICATE` blocks are stored; other blocks and PEM
commentary are dropped.
`bao write pki/intermediate/generate/exported ... format=pem_bundle` produces
a bundle that carries a private key.

### Transit will not hold the CA certificate alongside its key

`transit/keys/<openbao.key_name>/set-certificate` refuses a CA certificate, so
OpenBao cannot record which certificate belongs to the key it holds. The error
is:

```text
certificate in the first element is not a valid leaf certificate
```

No parameter relaxes it ([why](../development/design-notes.md#transit-and-the-ca-certificate)).
Keep `signed-chain.pem` somewhere durable and off the cluster. `import-ca-cert`
will reinstall it, and proves the binding when it does, but only if you still
have the file.

## The server will not start between steps 1 and 3

This is by design. After `csr --create-key` the key
exists but storage has no CA certificate, and `Init` refuses to bootstrap over
that state. Doing so would replace the key your parent CA is in the middle of
signing, and the chain that came back could then never be imported. The
Deployment will crash-loop with

```
a CA key already exists at the configured key provider but the CA certificate is missing
```

until `import-ca-cert` completes. Run the two steps together, or scale the
Deployment to zero while you do.

This applies to every `ca_key_provider`, not only Transit. With the default
`file` provider the message names storage instead.

**Running the two commands in Kubernetes.** Scaling the Deployment to zero
removes the very thing the commands authenticate with. Under
`auth_method: kubernetes` the credential is the pod's own projected
ServiceAccount token, and the configuration comes from the pod's mounts. Run
them from a one-shot Job carrying the same ServiceAccount, image and mounts as
the Deployment. In order:

1. Record the version the Deployment is running, then scale it to zero.
2. Make the `cadir` volume writable by uid 65532.
3. Run `csr` as a Job (manifest below).
4. Extract the request from `kubectl logs` and have the parent sign it.
5. Run `import-ca-cert` as a second Job, with the signed chain mounted.
6. Scale the Deployment back up.

Three details are easy to get wrong. The config must land where the command
looks for it: `/etc/vx-cadno/config.yaml`, unless you pass `--config` or set
`VX_CADNO_CONFIG`. Setting `args:` replaces the image's `CMD`, so any `--cadir`
it supplied is gone and the config file (or a flag) has to provide it. And the
request has to outlive the pod, so write it somewhere that survives: a
PersistentVolumeClaim, or stdout, which `kubectl logs` can retrieve after the
Job completes.

Pin the Job to the version the Deployment was actually running rather than to
its tag. Find it before you scale the Deployment down, because it is much harder
to recover afterwards. See [reading the version back off a floating
tag](../operator-cli.md#reading-the-version-back-off-a-floating-tag).

```yaml
apiVersion: batch/v1
kind: Job
metadata:
  name: vx-cadno-csr
spec:
  template:
    spec:
      restartPolicy: Never
      serviceAccountName: vx-cadno          # the same one the Deployment uses
      containers:
        - name: csr
          image: ghcr.io/voxpupuli/vx-cadno:1.2.3   # the version it was running, not its tag
          # No --out: the request goes to stdout, so it survives the pod. Logs
          # go to stderr and kubectl merges the two streams, so extract the
          # block rather than redirecting wholesale:
          #   kubectl logs job/vx-cadno-csr \
          #     | sed -n '/BEGIN CERTIFICATE REQUEST/,/END CERTIFICATE REQUEST/p'
          # logfile does not apply here: these subcommands write their progress
          # messages to stderr unconditionally, so extract the block rather than
          # relying on a quiet stream.
          # No --create-key: this assumes the Transit key was provisioned out
          # of band, the recommended path, and the Job runs under the
          # Deployment's own ServiceAccount, whose policy deliberately leaves
          # out update on transit/keys, which is what creating a key needs. Add
          # the flag only if you must create the key here, and grant update for
          # the duration of the Job alone --
          # leaving it on the steady-state policy widens the credential the
          # running vx-cadno holds to key creation for good.
          args: ["csr"]
          volumeMounts:
            - { name: config, mountPath: /etc/vx-cadno }
            # Only needed on the filesystem backend, which keeps the CA
            # certificate in the cadir: csr reads it from there to reproduce an
            # established subject. It must be the same volume the Deployment
            # uses, or the Job reads an empty ephemeral layer, not the store.
            # The key is not in play here -- under ca_key_provider: openbao it
            # lives in Transit, and only the default file provider would put it
            # in the cadir.
            - { name: cadir, mountPath: /etc/puppetlabs/puppet/ssl/ca }
      volumes:
        - { name: config, configMap: { name: vx-cadno } }   # key: config.yaml
        - { name: cadir, persistentVolumeClaim: { claimName: vx-cadno } }
```

The images run with uid and gid 65532. The `cadir` PVC has to be writable by that
uid for the `import-ca-cert` step below, which a freshly provisioned PVC is not:
most CSI drivers hand it over owned by `root:root`. Set
`securityContext.fsGroup: 65532` on this Job's pod spec, and on the Deployment
that shares the claim. See [the runtime
user](../container-images/runtime.md#runtime-user) for the full contract.

The second step is the same Job with the signed chain mounted in and
`args: ["import-ca-cert", "--cert-bundle", "/in/signed-chain.pem"]`, the chain
supplied as a Secret or ConfigMap mounted read-only at `/in`.

Anywhere with equivalent OpenBao credentials and the same configuration works
just as well; the Job is only the most direct way to get them.

## Re-issuing the CA certificate later

The procedure below re-issues the CA certificate, for example under a new
parent or with a longer validity. The new certificate is **bound to the same
key**. The procedure does not rotate the key. Neither `csr` nor `csr --create-key` can: both return the existing key
untouched, and the Transit provider refuses to generate over a populated key
slot. Rotating the CA key means provisioning a new key out of band and treating
the result as a new CA, with every issued certificate reissued under it.

If the Transit key has already been rotated in place, follow [After the Transit
key was rotated in place](#after-the-transit-key-was-rotated-in-place) instead.
vx-cadno does not start with a key that does not match its CA certificate, so
the steps here that need it running cannot be followed.

Re-issuance needs an ordered procedure, because `--force` re-signs the stored
CRL and every replica caches the CA certificate for its process lifetime.

> **Stop vx-cadno after step 1 and before step 2, on any backend.** A running
> replica keeps the CA certificate it started with. Until it restarts, it goes on
> issuing certificates and answering OCSP under the one you are replacing.
>
> On `filesystem` and `sqlite` you have no choice. Those backends support one
> running instance, so the command is refused while vx-cadno holds the store,
> naming the process that holds it. On the other backends the command can run
> beside live replicas. It keeps the revocations they make in the meantime, but
> it cannot give them the new certificate. See [running a second process against
> a live store](../storage-backends.md#running-a-second-process-against-a-live-store).

1. While vx-cadno is still running, keep a copy of the bundle you are about to
   replace and of the CRLs published with it. Check that the bundle is the current
   CA certificate before going on:

   ```console
   $ curl -fsS --cacert /etc/puppetlabs/puppet/ssl/certs/ca.pem \
       -o ca-bundle.backup.pem \
       https://vx-cadno.example.com:8140/puppet-ca/v1/certificate/ca
   $ curl -fsS --cacert /etc/puppetlabs/puppet/ssl/certs/ca.pem \
       -o ca-crls.backup.pem \
       https://vx-cadno.example.com:8140/puppet-ca/v1/certificate_revocation_list/ca
   $ openssl x509 -in ca-bundle.backup.pem -noout -subject -enddate
   ```

   The port is 8141 on a `.deb` or `.rpm` install. `--cacert` takes any copy of
   the current CA certificate, such as the one every agent keeps at that path.

   `--force` overwrites the bundle in storage and vx-cadno retains no copy, so
   this is the only rollback you will have. A bundle that passes every check can
   still be the wrong one (wrong parent, wrong validity), and rolling back is then
   `import-ca-cert --cert-bundle ca-bundle.backup.pem --force` plus a restart.
   That keeps your revocations, including those made since the change. If the
   parent changed, it cannot bring back the old parent's CRL, which step 3 drops.
   Before the restart, put `crl_chain` back as it was. If it was not set, copy
   `ca-crls.backup.pem` to a path that vx-cadno's user can read, such as
   `/etc/vx-cadno/ca-crls.pem`, and set `crl_chain.file` to that path. The packaged
   service cannot read files in `/root`, `/home` or `/tmp`. The copy also holds the
   CA certificate's own CRL, so vx-cadno warns each time it reads the file that it
   is ignoring that one. That is expected. The copy works only
   until the old parent's CRL in it expires, so replace it with a fresh one, or set
   `crl_chain.urls`, before then.
2. `vx-cadno csr --out ca-request.pem`, and have the parent sign it.
3. `vx-cadno import-ca-cert --cert-bundle signed-chain.pem --force`. This keeps
   the stored CRLs of the CAs in the new bundle and drops the rest. Under a new
   parent, set [`crl_chain`](../configuration.md#publishing-an-upstream-crl-chain)
   to supply that parent's CRL before step 4. If `crl_chain` already names the old
   parent's CRL, change it. With `crl_chain.urls`, check after step 4 that
   `vx_cadno_crl_chain_fetch_last_success_timestamp_seconds` is non-zero for the
   new URL. vx-cadno reports ready without waiting for that CRL when another
   parent's is already stored.
4. Restart every replica. The CA certificate is read once at startup, so an
   unrestarted replica will keep using the old one.

When [`ca_cert_file`](../storage-backends/ca-files.md#ca-certkey-as-local-files) mounts the
certificate read-only (a Kubernetes Secret, for example), storage cannot be
written directly. Follow steps 1 and 2, then do this instead of steps 3 and 4.
Under a new parent, first change `crl_chain` as step 3 describes: nothing here
drops the old parent's CRL or warns that the new one is missing.

1. Validate the bundle and write it to a file:
   `vx-cadno import-ca-cert --cert-bundle signed-chain.pem --out validated-chain.pem`.
2. Load that file into the Secret.
3. Restart every replica.
4. Run `vx-cadno-ctl reissue-crl` to bring the CRL under the new certificate.

`--out` and `--force` are mutually exclusive for that reason: `--out` writes no
CRL, and moving the CRL to a certificate that is not yet installed would leave
vx-cadno serving a CRL that does not match its CA certificate.

### After the Transit key was rotated in place

vx-cadno signs with the latest version of the Transit key, and refuses to start
when that version does not match the CA certificate. These steps bind a new CA
certificate to the latest version, with the same subject and the stored
revocations carried over.

**Every certificate issued under the previous version stops verifying** against
the new CA certificate and must be reissued. There is no rollback to the old CA
certificate either, because vx-cadno no longer signs with the key it binds.

1. Stop every replica, including any still running from before the rotation.
2. Run `vx-cadno csr --out ca-request.pem`, and have the parent sign it.
3. Install the signed chain:
   - **If vx-cadno can write its CA certificate,** run
     `vx-cadno import-ca-cert --cert-bundle signed-chain.pem --force`.
   - **If `ca_cert_file` is mounted read-only,** do not use `--out` followed by
     `vx-cadno-ctl reissue-crl`. That works only while the key is unchanged:
     here the stored CRL was signed by the previous version, so `reissue-crl`
     refuses it, and so does every revocation. Import onto a writable copy
     instead, which re-signs the stored CRL as well:

     1. Copy the current `ca_cert_file` to a writable path.
     2. Copy the configuration file, and set `ca_cert_file` in the copy to that
        path. Change nothing else, so that the command reaches the same store
        and the same Transit key.
     3. Run `vx-cadno import-ca-cert --config <the copied configuration>
        --cert-bundle signed-chain.pem --force`.
     4. Load the certificate copy, which now holds the new chain, into the
        Secret.
4. Start every replica.
5. Reissue the certificates, starting with an administrator's: see [the first
   credential on a new CA](../operator-cli.md#the-first-credential-on-a-new-ca).
