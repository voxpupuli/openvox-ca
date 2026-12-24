# Getting started

For anyone trying vx-cadno out for the first time. Back to [vx-cadno](../README.md).

## Quick start

These commands keep everything they write, private keys included, under `tmp/`
in the current directory, which the repository's `.gitignore` already excludes,
so they run as an ordinary user. On a host with vx-cadno's package installed they
do not: vx-cadno reads `/etc/vx-cadno/config.yaml` by default, which only
root and the `puppet` group can read. A real deployment's CA directory is
usually OpenVox Server's, `/etc/puppetlabs/puppet/ssl/ca`, which an ordinary
user cannot write: see [running under systemd](systemd.md) and the
[migration guide](migrating-from-puppet-server.md).

The commands run `./bin/vx-cadno` and `./bin/vx-cadno-ctl` from the root of a
source checkout, after [building from source](installing.md#building-from-source). With a
release tarball, run `./vx-cadno` and `./vx-cadno-ctl` from where you unpacked
it instead.

### Local demo: plain HTTP on loopback, auto-bootstrap CA

```bash
./bin/vx-cadno --cadir "$PWD/tmp/ca-demo" --host 127.0.0.1 --hostname puppet.example.com
```

On first run vx-cadno bootstraps a new CA under `--cadir` and begins serving
plain HTTP on port 8140. vx-cadno refuses plain HTTP on a non-loopback
address unless `--no-tls-required` is set. Only do that behind a trusted
TLS-terminating proxy or in test environments. For anything reachable from the
network, serve HTTPS as below.

Without TLS the admin API is unauthenticated, even on loopback: any local
process can sign, revoke and clean certificates, and the server logs a warning
saying so at every start.

### Submitting, listing and signing a request

An agent submits its own certificate request on its first run, or with `puppet
ssl bootstrap`. Without one to hand, OpenSSL and `curl` can stand in for it.
With the local demo above still running, from another terminal:

#### Submit a request

```bash
openssl req -new -newkey rsa:2048 -nodes -subj /CN=agent.example.com \
  -keyout tmp/agent.example.com_key.pem -out tmp/agent.example.com_csr.pem
curl -fsS -X PUT -H 'Content-Type: text/plain' --data-binary @tmp/agent.example.com_csr.pem \
  http://127.0.0.1:8140/puppet-ca/v1/certificate_request/agent.example.com
```

#### List and sign it

```bash
./bin/vx-cadno-ctl list --server-url http://127.0.0.1:8140
./bin/vx-cadno-ctl sign --server-url http://127.0.0.1:8140 --certname agent.example.com
./bin/vx-cadno-ctl list --server-url http://127.0.0.1:8140 --all
```

Every `vx-cadno-ctl` command here needs `--server-url`, because it defaults to
`https://localhost:8140` and the demo speaks plain HTTP. `list` prints each
name, quoted, beside its state: `"agent.example.com"  requested` before the
`sign` and `"agent.example.com"  signed` after it.

### HTTPS with mTLS

#### 1. Issue a serving certificate

The local demo above created the CA certificate and key on its first start.
Stop it with Ctrl-C, then run:

```bash
./bin/vx-cadno generate --cadir "$PWD/tmp/ca-demo" \
  --certname puppet.example.com --dns puppet.example.com --ttl 8760h
```

This prints the certificate, and saves it and its key under `tmp/ca-demo`. It
warns that no server may be running on the same directory, which is why you
stopped the demo.

Do not serve `ca_crt.pem` itself: agents reject it. For other storage backends,
or to do this under systemd, see
[serving certificate](configuration.md#serving-certificate). vx-cadno can also
[issue and renew its own](configuration.md#vx-cadnos-own-serving-certificate).

#### 2. Restart with TLS

```bash
./bin/vx-cadno \
  --cadir "$PWD/tmp/ca-demo" \
  --tls-cert "$PWD/tmp/ca-demo/signed/puppet.example.com.pem" \
  --tls-key  "$PWD/tmp/ca-demo/private/puppet.example.com_key.pem" \
  --puppet-server puppet.example.com
```

`--puppet-server` names the certificates that may administer vx-cadno. Here it
is the serving certificate itself.

When TLS is configured (`--tls-cert` and `--tls-key`, their environment
equivalents, or `serving_cert`), vx-cadno:

1. Presents those certs to connecting clients
2. Requests (but does not require) a client certificate from every connection,
   and does not verify it at the TLS layer
3. Enforces endpoint-level authorization, which is where a presented
   certificate is verified against the CA certificate and checked against the
   CRL (see [Authorization tiers](api.md#authorization-tiers))

The flag, environment-variable, and config-file reference is in
[configuring the server](configuration.md). OpenBao settings are in
[OpenBao Transit-engine CA key](openbao-transit.md#configuration), and
storage-backend settings in [storage backends](storage-backends.md).

#### Against the HTTPS server

Against the HTTPS server, `vx-cadno-ctl` has to verify the server against the
CA certificate and present an admin certificate. The serving certificate issued
above is one, because that server names it in `--puppet-server`. The name in the
URL has to be one the serving certificate carries, so `puppet.example.com` must
resolve to this machine: on a test machine, add the line
`127.0.0.1 puppet.example.com` to `/etc/hosts`. Then, from another terminal:

```bash
./bin/vx-cadno-ctl list \
  --server-url  https://puppet.example.com:8140 \
  --ca-cert     "$PWD/tmp/ca-demo/ca_crt.pem" \
  --client-cert "$PWD/tmp/ca-demo/signed/puppet.example.com.pem" \
  --client-key  "$PWD/tmp/ca-demo/private/puppet.example.com_key.pem"
```

`sign` takes the same four flags. Submitting a request needs no client
certificate: add `--cacert "$PWD/tmp/ca-demo/ca_crt.pem"` to the
`curl` command and change its URL. To stop repeating the flags, export
`VX_CADNO_CTL_SERVER_URL`, `VX_CADNO_CTL_CA_CERT`, `VX_CADNO_CTL_CLIENT_CERT`
and `VX_CADNO_CTL_CLIENT_KEY`; a deployment sets them in
`/etc/vx-cadno/ctl.yaml` (see [configuration](operator-cli.md#configuration)).
For the other subcommands, see the [operator CLI reference](operator-cli.md).

## Connect an agent

These steps connect an agent that has no certificate yet. If your agents already
have certificates from OpenVox Server or Puppet Server, follow the
[migration guide](migrating-from-puppet-server.md) instead.

1. On the agent, set these in `/etc/puppetlabs/puppet/puppet.conf`:

   ```ini
   [main]
   ca_server = vx-cadno.example.com
   ca_port = 8140
   ```

   `ca_server` must be a name on vx-cadno's serving certificate, and the agent
   must be able to resolve it. A container's certificate is for `puppet` and
   `localhost` until you [configure another](container-images.md#configuring-the-container).
   A `.deb` or `.rpm` install listens on 8141, so use `ca_port = 8141` there.

2. Submit the agent's request:

   ```bash
   sudo puppet ssl bootstrap --waitforcert 0
   ```

   Unless [autosigning](configuration.md#autosigning) is on, this exits with an
   error saying the certificate has not been signed yet.

3. Sign it from where you administer vx-cadno. On a package install, that is the
   vx-cadno host:

   ```bash
   sudo vx-cadno-ctl list
   sudo vx-cadno-ctl sign --certname agent.example.com
   ```

   Anywhere else you need an administrator certificate first:

   - in a container, [create an administrator](container-images.md#create-your-first-administrator);
   - from a release tarball or a source build, mint [the first
     credential](operator-cli.md#the-first-credential-on-a-new-ca);
   - with Helm, name the administrators as [admin
     access](helm-chart/certificates.md#admin-access) describes.

4. Run the command from step 2 again. It ends with `Completed SSL
   initialization`.

OpenVox Server must stop using its built-in CA as well: see
[step 6 of the migration guide](migrating-from-puppet-server.md#step-6-disable-the-built-in-ca).
