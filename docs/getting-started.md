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
address unless `--no-tls-required` is set — only do that behind a trusted
TLS-terminating proxy or in test environments. For anything reachable from the
network, serve HTTPS as below.

Without TLS the admin API is unauthenticated, even on loopback: any local
process can sign, revoke and clean certificates, and the server logs a warning
saying so at every start.

### HTTPS with mTLS

Serving HTTPS needs a serving certificate signed by the CA certificate and issued
to this host. The CA certificate, `ca_crt.pem`, is not one — its `keyUsage` is
`certSign, cRLSign` and it carries no `subjectAltName`, so a server presenting
it completes the handshake and is then rejected by every agent, and vx-cadno
says so at startup. Issue one by starting vx-cadno on loopback with TLS off
and asking it for a certificate, then restart it with TLS.

#### 1. Issue a serving certificate

Stop the local demo above, then run:

```bash
# Stop anything already listening on 8140 first, or this one cannot bind.
./bin/vx-cadno --tls-cert= --tls-key= --insecure-allow-plain-http-generate \
  --cadir "$PWD/tmp/ca-demo" --host 127.0.0.1 --hostname puppet.example.com &
PCA_PID=$!

# Wait for it to serve: a cold cadir generates an RSA-4096 key first. Stop
# waiting if it exits instead, or is still not serving after five minutes.
wait_for_ca() {
  for _ in $(seq 1 300); do
    curl -sf http://127.0.0.1:8140/puppet-ca/v1/certificate/ca >/dev/null && return 0
    kill -0 "$PCA_PID" 2>/dev/null || { echo "vx-cadno has exited; see its output above" >&2; return 1; }
    sleep 1
  done
  echo "vx-cadno is still not serving after 300 seconds" >&2
  return 1
}

wait_for_ca && ./bin/vx-cadno-ctl generate \
  --server-url http://127.0.0.1:8140 \
  --certname   puppet.example.com \
  --dns        puppet.example.com \
  --out-dir    "$PWD/tmp/ca-demo/private"

kill $PCA_PID; wait $PCA_PID 2>/dev/null
```

**While that server is up its whole admin API is unauthenticated**:
authorisation is only enforced when TLS is configured (`tls_cert` and
`tls_key`, their environment equivalents, or `serving_cert`). That
includes `POST /generate/<subject>`, which hands back a
signed certificate and its private key. `--host 127.0.0.1` is required rather
than advisable, and the `kill` above is part of the procedure, not tidying.
`--insecure-allow-plain-http-generate` is what lets that route answer at all
without TLS; keep it to this one start.

`--server-url` is needed because it defaults to HTTPS while that server speaks
plain HTTP, and the empty `--tls-cert=`/`--tls-key=` keep this start in plain
HTTP even if a `tls_cert` is configured elsewhere, such as in
`/etc/vx-cadno/config.yaml`.

`--out-dir` points at the directory vx-cadno
writes the key to anyway, so no second copy of it is left lying around; omit it
and one lands in the current directory. The certificate is printed on stdout,
and with the default filesystem backend vx-cadno also writes both halves under
`cadir`, at the two paths `--tls-cert` and `--tls-key` point at in step 2, so
once the temporary server is stopped you can start again with the TLS flags. For
other storage backends, or to run it under systemd, see [serving
certificate](configuration.md#serving-certificate).

#### 2. Restart with TLS

```bash
./bin/vx-cadno \
  --cadir "$PWD/tmp/ca-demo" \
  --tls-cert "$PWD/tmp/ca-demo/signed/puppet.example.com.pem" \
  --tls-key  "$PWD/tmp/ca-demo/private/puppet.example.com_key.pem" \
  --puppet-server puppet.example.com
```

When TLS is configured — `--tls-cert` and `--tls-key`, their environment
equivalents, or `serving_cert` — the server:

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

### Submitting, listing and signing a request

An agent submits its own certificate request on its first run, or with `puppet
ssl bootstrap`. Without one to hand, OpenSSL and `curl` can stand in for it.
Against the local demo above:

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
