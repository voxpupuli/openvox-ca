# Server-side key generation and the uid

For operators whose vx-cadno generates private keys. Back to [Storage backends](../storage-backends.md).

Server-side key generation keeps the key it generates in `<cadir>/private/`,
whatever the backend. [`POST /generate/{subject}`](../api.md#server-side-key-generation)
always does; the offline
[`vx-cadno generate`](../operator-cli.md#generate-minting-a-certificate-offline)
does unless `--key-out` names another file. `vx-cadno` creates that directory
`0750` and writes each key `0600`, and the umask cannot widen either, so only
the uid that created `private/` can add a key to it.

**Server-side key generation needs a stable uid.** This matters on a platform
that chooses the uid vx-cadno runs as and may choose a different one from one
run to the next. It applies where the new uid shares only the store's group with
the one before. OpenShift is one example. There the security context constraint
a pod runs under decides both its uid and its `fsGroup`, so check what yours assigns
against the `fsGroup` paragraph below.

The first run creates `private/`. Once a later run is another uid, every
`/generate`, and every offline `generate` without `--key-out`, fails on the key
write. The offline command reports the permission error. `/generate` answers
`500 Internal Server Error`, and vx-cadno logs `Generate failed` with an error
beginning `failed to save private key for <subject>`.

That failure comes after the certificate is signed: the certificate is deleted
again, but each failed attempt has used a serial and left an inventory entry.
Signing never writes to `private/`, so it is not affected by this.
Whether a later uid can reach the rest of the store depends on the backend. For
SQLite, see [the SQLite backend](sql.md#sqlite-backend).
Managed certificates do not use `private/` either: each writes its key to its
own store, a Kubernetes Secret or files you name (see [managed
certificates](../configuration.md#managed-certificates)).

Reading a key back has the same limit, since each key is `0600`: a later uid
cannot read one an earlier uid wrote. `vx-cadno` reads none back of its own
accord. The exception is a `tls_key` that names a key in `private/`, which is
where [the serving-certificate
bootstrap](../configuration.md#serving-certificate) leaves vx-cadno's own.
vx-cadno reads that key at every start, and a later uid cannot.

Pin the uid, or give that key group read and never world access, in one of two
ways:

- in place, by the uid that owns it or by root, which keeps it under the startup
  check on `private/`;
- as a copy outside `private/`, where nothing checks its mode.

Either has to be redone after every reissue, which writes the key `0600` again.
Group read lets every member of the group present vx-cadno's TLS identity, so
do it only where the group is vx-cadno's own.

This only bites where nothing restores group access to the volume. Under a
Kubernetes `fsGroup` with the default `fsGroupChangePolicy: Always`, the kubelet
gives the volume to that group and ORs group access in at every mount. It adds
read and write on files, and read, write, search and the setgid bit on
directories, so `private/` is group-writable again before the next uid starts.

The Helm chart pins the uid (`runAsUser: 65532`) and sets an `fsGroup` by
default, so a chart install is affected only where the uid has been unpinned and
group access is not restored. It is not restored:

- with no `fsGroup`;
- with `fsGroupChangePolicy: OnRootMismatch` (which leaves the volume alone once
  its root matches, so a `private/` created after the first mount keeps `0750`);
- on a volume whose driver does not apply `fsGroup` at all, whatever the chart's
  own values say.

Where it does bite, you have three options:

1. **Pin the uid.** Nothing else is needed. On a store that is already
   failing, pin it to the uid that owns `private/` (`stat -c %u
   <cadir>/private` on Linux). If that uid is root, do not run vx-cadno as root:
   have root give `private/` to vx-cadno's uid, or use option 2.
2. **Create `private/` yourself before the first start**, with the mode your
   platform needs and no world access: `2770`, owned by the store's group, for
   instance.

   - `vx-cadno` never changes the mode of a directory that already exists, so
     it keeps that mode, but it does not check it either. A world-writable
     `private/` starts without a word and lets every local account add, replace
     or remove the files in it.
   - A store that is already failing can be given that mode with a one-off
     `chmod`, run by the uid that owns `private/` or by root. In a pod, use a
     one-off pod or Job running as that uid. The running uid cannot, since
     `chmod` needs ownership.

   In a pod vx-cadno creates `private/` on its first start, so do it from an
   init container:

   - With the Helm chart, use one in `initContainers` that mounts the chart's
     `data` volume at `persistence.mountPath`.
   - The chart's cadir is that mount point unless `config.cadir` narrows it to
     a directory below. The directory to create is `<cadir>/private` for
     whichever applies, with the cadir itself created first if it does not
     exist yet.
   - The init container runs on every start, as whatever uid that run is given.
     It must therefore create directories only when they are absent and never
     `chmod` one that exists. An init container that changes the mode fails with
     `EPERM` once the uid changes, and the pod does not start at all.

   What this does and does not do:

   - Each key is still written `0600`, so this lets a later uid add keys, not
     read earlier ones (see above).
   - It also lets every member of the group add, replace or remove the files in
     `private/`, though not read them, so do this only where the group is
     vx-cadno's own.
   - It is no help on a backend whose other files a later uid cannot reach
     anyway, such as the filesystem backend. For SQLite, see [the SQLite
     backend](sql.md#sqlite-backend).
   - On the filesystem backend `private/` also holds the inventory's integrity
     key, which group write would let the group replace or remove.
3. **For the offline command only, use `--key-out`.** It writes the key to the
   file you name and writes none into `private/`. `/generate` has no
   equivalent: it always keeps a copy.
