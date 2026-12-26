# Exposing vx-cadno and network policy

For operators running the Helm chart. Back to [Deploying with Helm](../helm-chart.md).

## Exposing vx-cadno

### Service

```yaml
service:
  type: ClusterIP
  port: 443
```

For dual stack, set the Service policy. The default listen address, `0.0.0.0`,
also accepts IPv6 where the host supports IPv4-mapped addresses, as Linux
normally does; `[::]` below says the same explicitly:

```yaml
service:
  ipFamilyPolicy: RequireDualStack

listen:
  host: "[::]"

metrics:
  host: "[::]"
```

`ipFamilies` pins the families and their order (the first is primary), so
`[IPv6, IPv4]` gives an IPv6-primary Service. Leave both unset to inherit the
cluster default.

### Ingress

**The controller must pass TLS through.** A controller that terminates TLS
strips the client certificate, and every administrative endpoint stops
authenticating.

```yaml
ingress:
  enabled: true
  className: haproxy
  annotations:
    ingress.kubernetes.io/ssl-passthrough: "true"
  hosts:
    - host: ca.example.com
      paths:
        - path: /
          pathType: Prefix
```

The annotation is controller-specific: HAProxy uses
`ingress.kubernetes.io/ssl-passthrough`, ingress-nginx uses
`nginx.ingress.kubernetes.io/ssl-passthrough` (and needs the controller started
with `--enable-ssl-passthrough`). `ingress.tls` is *not* how you
serve TLS here. The serving certificate vx-cadno presents does that, from
the `tls` Secret, from `config.tls_cert`/`config.tls_key`, or from
`config.serving_cert` where vx-cadno issues its own. Only set it if
your controller needs a certificate for SNI routing.

Through a passthrough controller vx-cadno sees every connection come from the
controller's address, so `csr_rate_limit` and `ocsp_rate_limit` become one
budget shared by every client, and `rate_limit_ipv6_prefix_length` has no
effect; see [Rate limit](../configuration.md#rate-limit) to size them.

If you deliberately terminate TLS at the edge, set `config.no_tls_required:
true` and remove every TLS source: `tls.existingSecret`,
`config.tls_cert`/`config.tls_key`, `config.serving_cert`, the
`VX_CADNO_TLS_CERT`/`VX_CADNO_TLS_KEY` variables and any
`--tls-cert`/`--tls-key` in `extraArgs`. While a certificate
is still configured the listener keeps serving HTTPS and vx-cadno only warns, so
every plain-HTTP request from the proxy fails. Half a `tls_cert`/`tls_key` pair
is refused. Understand what it costs: the pod serves plain HTTP with no client
authentication, so the admin API answers anything that reaches the pod's port.
Restrict that with a [network policy](#network-policy).

### Gateway API

Use a **TLSRoute**, the Gateway API equivalent of ssl-passthrough. It forwards
the TLS connection without terminating it, so client certificates arrive
intact:

```yaml
gateway:
  tlsRoute:
    enabled: true
    parentRefs:
      - name: external
        namespace: gateway-system
        sectionName: tls-passthrough
    hostnames:
      - ca.example.com
```

The Gateway listener it attaches to needs `tls.mode: Passthrough`. TLSRoute is
in the Gateway API **experimental** channel (`v1alpha2`), so the CRD must be
installed from that channel; `gateway.tlsRoute.apiVersion` is available if your
implementation serves it elsewhere.

An **HTTPRoute** (`gateway.httpRoute`) is also available, but it makes the
Gateway terminate TLS. Reserve it for the anonymous endpoints, where no client
certificate is involved:

- CRL distribution, OCSP and health;
- certificate fetch (`GET /certificate/{subject}`);
- CSR submission (`PUT /certificate_request/{subject}`);
- `GET /expirations`;
- `GET /certificate_status/`, with `allow_public_status` set.

See [authorisation tiers](../api.md#authorization-tiers). OCSP is served only
with `config.enable_ocsp` set; see
[serving OCSP](../configuration.md#serving-ocsp).

Through an HTTPRoute every verifier arrives from the Gateway's address and shares
one `ocsp_rate_limit` budget on each vx-cadno replica it reaches, 300 a minute by
default. Size it for the whole fleet behind the Gateway, or set it to `0` and
limit at the Gateway. Agents submitting CSRs share one `csr_rate_limit` budget in
the same way, 60 a minute by default, so a fleet enrolling at once is refused
past the 60th request. See [rate limit](../configuration.md#rate-limit).

**The Gateway has to connect to vx-cadno over HTTPS.** While a certificate is
configured, port 443 of the Service accepts only HTTPS, so every request the
Gateway sends it as plain HTTP fails. Where your implementation supports it, a
`BackendTLSPolicy` in vx-cadno's namespace makes the Gateway use TLS:

- `targetRefs` names the vx-cadno Service;
- `validation.hostname` is a name in the certificate vx-cadno serves;
- `validation.caCertificateRefs` names a ConfigMap with the CA certificate that
  signed it under the key `ca.crt`. [Kubernetes
  export](certificates.md#kubernetes-export) can write one.

See the Gateway API's [TLS guide](https://gateway-api.sigs.k8s.io/guides/tls/).
Some implementations read the Service's `appProtocol` instead. Set that with
`service.appProtocol`, to the value yours documents.

This HTTPRoute serves only the CRL endpoint:

```yaml
gateway:
  httpRoute:
    enabled: true
    parentRefs:
      - name: internal
        namespace: gateway-system
    hostnames:
      - crl.example.com
    rules:
      - matches:
          - path:
              type: PathPrefix
              value: /puppet-ca/v1/certificate_revocation_list
        backendRefs:
          - name: vx-cadno
            port: 443
```

Both may be enabled at once if you want passthrough for agents and a plain-HTTP
CRL endpoint for verifiers.

## Network policy

Disabled by default. When enabled, the API port admits the whole cluster
(Puppet agents live in any namespace) and the metrics port only the namespaces
you list:

```yaml
networkPolicy:
  enabled: true
  apiAccess: any          # or "namespace", or "none" to define it yourself
  metricsNamespaces:
    - monitoring
  egress:
    enabled: true
    rules:
      - to:
          - podSelector:
              matchLabels:
                cnpg.io/cluster: vx-cadno-cnpg
        ports:
          - port: 5432
            protocol: TCP
```

**No `apiAccess` mode admits agents outside the cluster.** `any` matches every
pod in every namespace, and a connection from a VM or another cluster does not
come from a pod, so the policy drops it. The agents time out, and vx-cadno logs
nothing because nothing reaches it. Admit them with an `ipBlock`:

```yaml
networkPolicy:
  enabled: true
  extraIngress:
    - from:
        - ipBlock:
            cidr: 192.0.2.0/24   # the agents' network
      ports:
        - port: https
          protocol: TCP
```

The block has to cover the address the pod sees, and that depends on how the
connection arrives. Through a LoadBalancer or NodePort Service with
`service.externalTrafficPolicy: Local` it is the agent's own. With the default,
`Cluster`, it is usually the address of whichever node forwarded it, so the block
has to cover the nodes. It then admits every client the Service forwards, and
narrows nothing. Filter the source at the Service instead, with
`service.loadBalancerSourceRanges`, or use `Local`.

Through a TLS-passthrough Ingress or Gateway the connection comes from the
controller's pods. `apiAccess: any` admits those already, and `namespace` admits
them only when the controller runs in this namespace.

A Prometheus outside the cluster needs an `ipBlock` chosen the same way, with
`port: metrics`.

Turning egress on means you must enumerate everything **the pod** talks to. DNS
to the cluster's resolvers is always allowed; everything else is yours to list.
Four things about that are easy to get wrong:

- **DNS goes only to the resolvers in `egress.dns.to`.** By default that is
  the pods labelled `k8s-app: kube-dns` in `kube-system`, which is what CoreDNS
  carries on most distributions.
  - A DNS rule with no destination admits any traffic to any host on port 53,
    and queries straight to a resolver outside the cluster. The default closes
    both.
  - The default does not stop data leaving as queries the cluster's resolver
    recurses on: that needs a policy on the resolver itself, such as a CoreDNS
    forward allowlist.

  If your resolver is elsewhere (a node-local cache, a provider's resolver, the
  node's own for `dnsPolicy: Default`, or DNS pods labelled differently), list
  it instead:

  ```yaml
  networkPolicy:
    egress:
      enabled: true
      dns:
        to:
          - ipBlock:
              cidr: 169.254.20.10/32   # NodeLocal DNSCache
  ```

  The chart refuses `dnsPolicy: Default` while `dns.to` names only the
  kube-dns pods, since every lookup would then be dropped.

  The rule allows port 53, and network plugins generally match it after the
  DNS Service's address has been translated to a pod's. That is why a pod
  selector can name CoreDNS at all, and why a resolver listening on another
  port needs an `egress.rules` entry for that port too. A resolver on the host
  network, such as a node-local cache or DNS served by the node itself, is not
  a pod, so no pod selector matches it and it needs an `ipBlock`. An empty
  list allows DNS to any destination.

- **The policy governs the whole pod, not only the vx-cadno container.** A
  `NetworkPolicy` selects pods, so every `initContainers` and `extraContainers`
  entry you add is bound by the same rules. A sidecar that fetches something
  over the network needs its own destination listed, or it fails with a
  timeout and no file, which several of these features read as "nothing to
  say" rather than as an error. vx-cadno's own fetches for
  [`crl_chain.urls`](trust.md#fetching-with-crl_chainurls) come from the vx-cadno
  container itself, and need their hosts listed the same way.
- **OpenBao's Kubernetes auth needs no egress to the Kubernetes API.** The pod
  presents its own projected ServiceAccount token, which it reads from a mounted
  file, and OpenBao performs the `TokenReview` itself. The API server is
  therefore OpenBao's peer here, not vx-cadno's. Egress to the API is needed for
  [Kubernetes export](certificates.md#kubernetes-export), for
  [managed certificates](certificates.md#managed-certificates) kept in a Secret, and for
  [vx-cadno's own serving certificate](../configuration.md#vx-cadnos-own-serving-certificate)
  kept in one, all of which do call it. Listing it unconditionally opens
  a hole the deployment does not use.
- **A certificate in a Secret needs that egress; one in local files does not.**
  The distinction is the same one the
  [token-mount table](certificates.md#kubernetes-export) draws. Getting it
  wrong for a managed certificate fails quietly: the reconcile pass cannot
  write, logs it per entry, and retries. Readiness stays green and the
  certificate never appears. Getting it wrong for the serving
  certificate does not fail quietly at all: vx-cadno cannot read the Secret
  holding the certificate its listener presents, so it refuses to start.

So the list is:

- your storage backend;
- OpenBao, if the key lives there;
- each http(s) host in `config.crl_chain.urls` (or the proxy instead, when
  `http_config.proxy_url` or the proxy environment is in effect);
- anything your sidecars fetch;
- the Kubernetes API, if you export, or keep a managed certificate or vx-cadno's
  own serving certificate in a Secret.
