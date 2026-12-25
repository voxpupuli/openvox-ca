# Inside the container: memory, user and variants

For operators tuning or debugging the container images. Back to [Container images](../container-images.md).

## Memory limits

If you set a memory limit — `--memory`, podman's `-m`, or a compose `mem_limit`
— the launcher reads it from the container's **cgroup v2** ceiling and divides
it across the three processes it runs (a supervisor, an isolated signer and the
frontend), rather than letting each apply the whole of it. On a cgroup v1 host
nothing is derived; set `GOMEMLIMIT` on the container instead. `GOMEMLIMIT` set
on the container likewise names the budget for the whole tree, not for one
process. See [memory budget](../configuration.md#memory-budget).

## Runtime user

Both variants run as uid and gid **65532**: the distroless base image's own
`nonroot` user, and a `puppet` user created with that uid in the Alpine image.
Each declares its user numerically, so under
Kubernetes a pod that sets `runAsNonRoot` needs no `runAsUser`.

A named volume like the one in [running](../container-images.md#running) is created with the right ownership
automatically. A bind mount is not, so `chown` the host directory to
`65532:65532` before starting the container, or vx-cadno cannot write its state. Under rootless Podman
the container's uid maps to a subordinate uid on the host, so a plain `chown`
leaves the directory unwritable — use `podman unshare chown 65532:65532 <dir>`,
or mount with the `:U` suffix. Under Kubernetes, `fsGroup` on the pod covers
PersistentVolumeClaims and `emptyDir`, but the kubelet does not apply it to a
`hostPath`, which needs the same treatment as a bind mount.

**Data written by a container that ran as another uid** does not follow by
itself. The private keys are written `0600`, readable by their owner alone, and
vx-cadno never changes the owner or mode of an existing file in place; only a
file it rewrites is replaced by one it owns. Re-own a Docker
or Podman volume or bind mount to `65532:65532` before starting the container,
and do it for every volume vx-cadno reads, not only its `--cadir`: a
`crl_chain.file` kept on another volume and left unreadable fails every chain
refresh. Under Kubernetes the Helm chart runs the pod as `65532:65532` through
`podSecurityContext`. Where the kubelet applies `fsGroup` to the volume, as it
does to most PersistentVolumeClaims and to `emptyDir`, it re-groups data another
uid wrote and adds group read and write, so the pod can take it over; a
`hostPath`, or a driver without `fsGroup` support, needs re-owning like a bind
mount. See [choosing an image](../helm-chart.md#choosing-an-image).

## The distroless variant

With no shell in the image, anything that runs one inside the container does
not work, and needs another route:

- **Running `vx-cadno-ctl`.** Exec the binary directly, which needs no shell:
  `docker exec <container> vx-cadno-ctl …`, or `kubectl exec <pod> --
  vx-cadno-ctl …`. `sh -c '…'` fails. Most commands need an administrator's
  certificate: see [create your first
  administrator](../container-images.md#create-your-first-administrator).
- **Reloading on `SIGHUP`.** There is no `kill` to exec. Send the signal from
  outside instead: `docker kill --signal=HUP <container>`, or `podman kill
  --signal=HUP`.
  - Under Kubernetes, `kubectl rollout restart` works for every variant.
  - To signal without a restart, run `kill` from an ephemeral container that
    joins vx-cadno's process namespace: `kubectl debug -it <pod>
    --profile=restricted --image=docker.io/library/busybox:1.37@sha256:<digest>
    --target=vx-cadno -- kill -HUP 1`, where `vx-cadno` is the chart's container
    name.
  - That container must run as vx-cadno's uid, which a pod-level `runAsUser`
    gives it, and `--profile=restricted` lets a namespace that enforces the
    `restricted` Pod Security standard admit it.
  - It can read vx-cadno's private keys through its `/proc/1/root`, so pin the
    image by digest, and trust it as much as you trust the vx-cadno image
    itself.
- **Healthchecks.** A Docker or Compose healthcheck that runs `curl` or `wget`
  cannot run here. The image's own [health check](../container-images.md#health-check), `vx-cadno
  healthcheck`, needs neither, and Kubernetes `httpGet` probes are unaffected,
  because the kubelet sends each request from outside the container.
- **A policy-based autosign executable** written as a script needs its
  interpreter, which the image does not have. Use a statically linked
  executable, or another variant.
