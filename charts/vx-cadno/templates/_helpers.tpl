{{/*
Chart name, overridable, truncated to the 63-char label limit.
*/}}
{{- define "vx-cadno.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Fully qualified app name. Release names that already contain the chart name are
not doubled up, so `helm install vx-cadno` yields "vx-cadno" rather than
"vx-cadno-vx-cadno".
*/}}
{{- define "vx-cadno.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "vx-cadno.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "vx-cadno.namespace" -}}
{{- default .Release.Namespace .Values.namespaceOverride -}}
{{- end -}}

{{- define "vx-cadno.selectorLabels" -}}
app.kubernetes.io/name: {{ include "vx-cadno.name" . | quote }}
app.kubernetes.io/instance: {{ .Release.Name | quote }}
{{- end -}}

{{- define "vx-cadno.labels" -}}
helm.sh/chart: {{ include "vx-cadno.chart" . | quote }}
{{ include "vx-cadno.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service | quote }}
app.kubernetes.io/component: certificates
app.kubernetes.io/part-of: openvox
{{- with .Values.commonLabels }}
{{ toYaml . }}
{{- end }}
{{- end -}}

{{- define "vx-cadno.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "vx-cadno.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{/*
Container image reference.

A digest wins over a tag. An explicit tag is used verbatim — that is how you
select the Alpine variant, whose tags carry an -alpine suffix. With neither set,
the default is the chart's appVersion, the unsuffixed tag, which is the
distroless image; a -dev appVersion means the chart was built from an
unreleased tree, whose published image is the rolling "edge" tag rather than a
version that exists in the registry.
*/}}
{{- define "vx-cadno.image" -}}
{{- $ref := .Values.image.repository -}}
{{- if .Values.image.registry -}}
{{- $ref = printf "%s/%s" .Values.image.registry .Values.image.repository -}}
{{- end -}}
{{- if .Values.image.digest -}}
{{- printf "%s@%s" $ref .Values.image.digest -}}
{{- else -}}
{{- $tag := .Values.image.tag -}}
{{- if not $tag -}}
{{- $base := .Chart.AppVersion -}}
{{- if hasSuffix "-dev" $base -}}
{{- $base = "edge" -}}
{{- end -}}
{{- $tag = $base -}}
{{- end -}}
{{- printf "%s:%s" $ref $tag -}}
{{- end -}}
{{- end -}}

{{/*
Name of the ConfigMap holding config.yaml and its companion files.
*/}}
{{- define "vx-cadno.configMapName" -}}
{{- default (include "vx-cadno.fullname" .) .Values.existingConfigMap -}}
{{- end -}}

{{- define "vx-cadno.pvcName" -}}
{{- default (include "vx-cadno.fullname" .) .Values.persistence.existingClaim -}}
{{- end -}}

{{/*
Paths of the files the chart renders into the config ConfigMap.
*/}}
{{- define "vx-cadno.puppetServerFilePath" -}}
{{- printf "%s/puppet-server" (trimSuffix "/" .Values.configMount) -}}
{{- end -}}

{{- define "vx-cadno.autosignFilePath" -}}
{{- printf "%s/autosign.conf" (trimSuffix "/" .Values.configMount) -}}
{{- end -}}

{{- define "vx-cadno.configFilePath" -}}
{{- printf "%s/config.yaml" (trimSuffix "/" .Values.configMount) -}}
{{- end -}}

{{/*
The server's config.yaml.

Starts from what the chart's convenience blocks imply — cadir, listen address,
mounted TLS/CA paths, the metrics listener, the export targets — then merges
.Values.config over the top, so an explicit config key always wins — except
port, cadir and metrics_listen, which vx-cadno.validate refuses when they
disagree with the values that shape the matching Kubernetes object.
*/}}
{{- define "vx-cadno.config" -}}
{{- $c := dict -}}
{{- $_ := set $c "cadir" .Values.persistence.mountPath -}}
{{- $_ := set $c "host" .Values.listen.host -}}
{{- $_ := set $c "port" (.Values.listen.port | int) -}}
{{/*
  verbosity goes through the config file rather than a --verbosity flag: a
  flag would outrank the file unconditionally, which would make
  config.verbosity silently ineffective and break the chart's "config always
  wins" contract for that one key.
*/}}
{{- $_ := set $c "verbosity" (.Values.verbosity | int) -}}
{{- if .Values.tls.existingSecret -}}
{{- $_ := set $c "tls_cert" (printf "%s/%s" (trimSuffix "/" .Values.tls.mountPath) .Values.tls.certKey) -}}
{{- $_ := set $c "tls_key" (printf "%s/%s" (trimSuffix "/" .Values.tls.mountPath) .Values.tls.keyKey) -}}
{{- end -}}
{{- if .Values.ca.existingSecret -}}
{{- $_ := set $c "ca_cert_file" (printf "%s/%s" (trimSuffix "/" .Values.ca.mountPath) .Values.ca.certKey) -}}
{{- if not .Values.ca.certificateOnly -}}
{{- $_ := set $c "ca_key_file" (printf "%s/%s" (trimSuffix "/" .Values.ca.mountPath) .Values.ca.keyKey) -}}
{{- end -}}
{{- end -}}
{{- if .Values.caKeyPassphrase.existingSecret -}}
{{- $_ := set $c "encrypt_ca_key" true -}}
{{- $_ := set $c "ca_key_passphrase_file" (printf "%s/%s" (trimSuffix "/" .Values.caKeyPassphrase.mountPath) .Values.caKeyPassphrase.key) -}}
{{- end -}}
{{- if .Values.puppetServers -}}
{{- $_ := set $c "puppet_server_file" (include "vx-cadno.puppetServerFilePath" .) -}}
{{- end -}}
{{- if .Values.autosign.patterns -}}
{{- $_ := set $c "autosign_config" (include "vx-cadno.autosignFilePath" .) -}}
{{- else if .Values.autosign.mode -}}
{{- $_ := set $c "autosign_config" (.Values.autosign.mode | toString) -}}
{{- end -}}
{{- if .Values.metrics.enabled -}}
{{- $_ := set $c "metrics_listen" (printf "%s:%v" .Values.metrics.host .Values.metrics.port) -}}
{{- end -}}
{{- if .Values.kubernetesExport.enabled -}}
{{- $ke := dict "targets" .Values.kubernetesExport.targets -}}
{{- if .Values.kubernetesExport.fieldManager -}}
{{- $_ := set $ke "field_manager" .Values.kubernetesExport.fieldManager -}}
{{- end -}}
{{- $_ := set $c "kubernetes_export" $ke -}}
{{- end -}}
{{- toYaml (mergeOverwrite $c (deepCopy .Values.config)) -}}
{{- end -}}

{{/*
The rendered contents of the config ConfigMap, as a filename -> body map. Used
both by the ConfigMap itself and by the pod-template checksum annotation.
*/}}
{{- define "vx-cadno.configMapData" -}}
config.yaml: |
{{ include "vx-cadno.config" . | indent 2 }}
{{- if .Values.puppetServers }}
puppet-server: |
{{- range .Values.puppetServers }}
  {{ . }}
{{- end }}
{{- end }}
{{- if .Values.autosign.patterns }}
autosign.conf: |
{{- range .Values.autosign.patterns }}
  {{ . }}
{{- end }}
{{- end }}
{{- range $name, $body := .Values.extraConfigFiles }}
{{- /* Quoted so a key can never contribute YAML structure, whatever the guard in
       vx-cadno.validate lets through. Left-trimmed only: trimming both sides
       eats the newline before the key, and trimming neither emits a blank line
       into the rendered ConfigMap once per entry. */}}
{{ $name | quote }}: |
{{ $body | trimSuffix "\n" | indent 2 }}
{{- end }}
{{- end -}}

{{/*
Whether the pod needs to talk to the Kubernetes API: for the export feature, or
for OpenBao's native Kubernetes auth (which reads the projected SA token).

Reads the *merged* config, not .Values.config, so that export targets and an
openbao auth_method supplied through `config.kubernetes_export` /
`config.openbao` count — the server treats export as enabled whenever targets
are present, regardless of the chart's own kubernetesExport.enabled.

And when the configuration is not fully known the answer is "true", matching
what vx-cadno.tlsConfigured does with the same uncertainty: an unnecessary
projected token costs nothing, whereas a missing one makes the export or the
key provider fail while readiness still reports healthy.

That covers all four of configFullyKnown's inputs deliberately, not just
existingConfigMap — the fourth being a `--config` in `extraArgs`, which points
the server at a file the chart never rendered. Every one of them can carry the settings this decision turns
on, because they all outrank or replace the config file the chart renders:
`--openbao-auth-method=kubernetes` through `args`, and
VX_CADNO_OPENBAO_AUTH_METHOD through a ConfigMap or Secret named in `envFrom`
(see docs/openbao-transit.md). The chart cannot read any of them.

It can read `env`, `extraEnv` and `extraArgs`, though, and each of those carries
the same setting — so all three are scanned here, the way
vx-cadno.tlsSources scans them for VX_CADNO_TLS_CERT/KEY. Without
that, `config.ca_key_provider: openbao` plus any of
`env.VX_CADNO_OPENBAO_AUTH_METHOD: kubernetes`, the same variable in
`extraEnv`, or `extraArgs: [--openbao-auth-method=kubernetes]` would leave the
config fully known, the merged config's openbao.auth_method empty, and the pod
without the projected token its key provider needs.

Each scan follows the server's own precedence: an empty value does not override
what the config file said (cmd/vx-cadno/config.go only assigns when the
variable is non-empty), and a value the chart cannot read counts as needing the
token, because that is the fail-open direction.
*/}}
{{- define "vx-cadno.needsAPIAccess" -}}
{{- if ne (include "vx-cadno.configFullyKnown" .) "true" -}}
true
{{- else -}}
{{- $config := include "vx-cadno.config" . | fromYaml -}}
{{- $authMethod := dig "openbao" "auth_method" "" $config -}}
{{- range $name, $value := .Values.env -}}
{{- if and (eq $name "VX_CADNO_OPENBAO_AUTH_METHOD") $value }}{{ $authMethod = $value }}{{ end -}}
{{- end -}}
{{- range .Values.extraEnv -}}
{{- if and (eq .name "VX_CADNO_OPENBAO_AUTH_METHOD") .value }}{{ $authMethod = .value }}{{ end -}}
{{/*
  A valueFrom reference has no readable value, so its mere presence is the
  signal: the operator is feeding the auth method in from a Secret or ConfigMap
  and the chart cannot see which method it names. Tested on valueFrom's
  presence, so neither an explicit `value: ""` nor an entry naming no source at
  all is mistaken for one — the server ignores an empty variable either way,
  which is the precedence stated above. tlsSources discriminates identically for
  VX_CADNO_TLS_CERT/KEY — that scan moved out of tlsConfigured when the rule
  needed one home.
*/}}
{{- if and (eq .name "VX_CADNO_OPENBAO_AUTH_METHOD") (hasKey . "valueFrom") }}{{ $authMethod = "kubernetes" }}{{ end -}}
{{- end -}}
{{/*
  extraArgs is appended to the argument list the chart builds, so unlike `args`
  the chart can read it. `--openbao-auth-method=x` gives the method outright; the
  separated form leaves it in the next element, which is not worth reassembling
  — treat the bare flag as needing the token, again failing open.
*/}}
{{- range .Values.extraArgs -}}
{{- $arg := . | toString -}}
{{- if hasPrefix "--openbao-auth-method=" $arg }}{{ $authMethod = trimPrefix "--openbao-auth-method=" $arg }}{{ end -}}
{{- if eq $arg "--openbao-auth-method" }}{{ $authMethod = "kubernetes" }}{{ end -}}
{{- end -}}
{{- if eq (include "vx-cadno.exportConfigured" .) "true" -}}
true
{{- else if eq (include "vx-cadno.managedCertsNeedAPI" .) "true" -}}
true
{{- else if eq ($authMethod | toString) "kubernetes" -}}
true
{{- else -}}
false
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Whether Kubernetes export is configured, by either route the server honours:
the chart's own flag, or targets set directly in config.

One definition, because this predicate is read by the token decision, the
reason the NOTES warning gives, and the RBAC gate, and an earlier pair of
copies had already drifted — the NOTE tested only kubernetesExport.enabled and
so gave no reason for a config-supplied export.

Note the config half is read even under existingConfigMap, where the chart
renders no config.yaml and those targets never reach the server. That is
deliberate for the token and the Role, which fail open, but it means a
config-derived export reason in the NOTE may name inert values —
exportTargetNames takes the stricter view and reports "unknown" there.
*/}}
{{- define "vx-cadno.exportConfigured" -}}
{{- $config := include "vx-cadno.config" . | fromYaml -}}
{{- if or .Values.kubernetesExport.enabled (dig "kubernetes_export" "targets" list $config) -}}
true
{{- else -}}
false
{{- end -}}
{{- end -}}

{{/*
Whether the export Role and its bindings are rendered — export configured *and*
rbac.create.

One definition because several places need it and they have twice drifted
apart: rbac.yaml renders on it, the default-ServiceAccount and
cluster-wide-create refusals guard it, and two NOTES warnings disclose the
cluster-wide and the unnarrowed patch grants it produces. Moving rbac.yaml onto
exportConfigured while leaving the refusal on kubernetesExport.enabled opened a
privilege escalation; fixing the refusal while leaving the NOTES warning behind
then hid the residual over-grant on the same route. Both were the same mistake:
one side of a coupling moved.
*/}}
{{- define "vx-cadno.exportRBACRendered" -}}
{{- if and (eq (include "vx-cadno.exportConfigured" .) "true") .Values.kubernetesExport.rbac.create -}}
true
{{- else -}}
false
{{- end -}}
{{- end -}}

{{/*
The Secrets `config.managed_certs` and `config.serving_cert` store certificates
in, as a JSON list of {namespace, name} objects, or "unknown" when the chart
cannot read the configuration.

Two blocks rather than one, because they need the same grant for the same
reason: the serving certificate is the CA's own, but its store is read and
written exactly as a component's is. What differs is the cost of a refusal --
a component certificate is retried on the next pass, while the serving one is
what the listener presents, so the CA does not start without it.

Only entries whose store is a Secret: a managed certificate may equally keep
its material in local files, which needs no Kubernetes access at all. Which one
an entry uses is configuration and never inference, so this reads the store
block rather than guessing from the environment.

A namespace is resolved to the release namespace when the entry omits one,
because that is what the server does with it — the pod's own. Resolving it here
rather than leaving it empty is what lets the RBAC be rendered per namespace:
an entry without a namespace needs a Role in the release namespace, not a Role
in "".

Keyed on configFileKnown for the same reason exportTargetNames is: the question
is not "can the chart read the values" but "might the server be reading a
different file". Under existingConfigMap, args, or a --config in extraArgs the
answer is "unknown", and unlike the export there is no chart-level flag that
could tell us the feature is on at all — so the callers render nothing rather
than granting something in full. See the NOTES warning, which says so.
*/}}
{{- define "vx-cadno.managedCertSecrets" -}}
{{- if ne (include "vx-cadno.configFileKnown" .) "true" -}}
unknown
{{- else -}}
{{- $namespace := include "vx-cadno.namespace" . -}}
{{- $config := include "vx-cadno.config" . | fromYaml -}}
{{- $secrets := list -}}
{{- range (dig "managed_certs" list $config) -}}
{{- $secret := dig "store" "secret" dict . -}}
{{- with (dig "name" "" $secret) -}}
{{- $secrets = append $secrets (dict "namespace" (default $namespace (dig "namespace" "" $secret)) "name" .) -}}
{{- end -}}
{{- end -}}
{{/*
  And the CA's own serving certificate, which is a second source of the same
  thing: one entry, the same store block, the same two flavours. It needs the
  same grant for the same reason, and a Role that covered managed_certs alone
  would leave a self-provisioning CA unable to read or write the Secret holding
  the certificate its listener presents -- refused by RBAC at startup, which is
  fatal for that certificate rather than retried.
*/}}
{{- $serving := dict -}}
{{- if eq (include "vx-cadno.servingCertConfigured" .) "true" -}}
{{- $serving = include "vx-cadno.servingCertSecret" . | fromJson -}}
{{- end -}}
{{- with (dig "name" "" $serving) -}}
{{- $secrets = append $secrets (dict "namespace" (default $namespace (dig "namespace" "" $serving)) "name" .) -}}
{{- end -}}
{{- $secrets | toJson -}}
{{- end -}}
{{- end -}}

{{/*
Whether any managed certificate, or the CA's own serving certificate, stores its
material in a Kubernetes Secret -- and so whether the pod needs to talk to the
API server for one.

False for a file-only configuration, which is the systemd shape and must not be
given a projected token it has no use for.

The "unknown" arm answers true, and no caller can reach it today: needsAPIAccess
returns true from its own configFullyKnown test before it gets here, and the
NOTES gate is guarded by `and (eq configFileKnown "true") …` — which is exactly
the condition under which managedCertSecrets returns JSON rather than "unknown".
A test aimed at that arm therefore passes whether the arm is present or absent.

It stays because this is a general predicate about a feature, not about a
caller. A future consumer asking "do managed certificates need the API?" without
first establishing that the config is readable would otherwise get the
fail-closed answer from an empty list, which is the wrong direction for a
question about granting access. Deleting the arm would move that hazard to
whoever writes the next caller.
*/}}
{{- define "vx-cadno.managedCertsNeedAPI" -}}
{{- $raw := include "vx-cadno.managedCertSecrets" . -}}
{{- if or (eq $raw "unknown") (fromJsonArray $raw) -}}
true
{{- else -}}
false
{{- end -}}
{{- end -}}

{{/*
Whether the managed-certificate Role and its bindings are rendered.

The same coupling exportRBACRendered exists for, and kept separate for the same
reason it is one definition: the RBAC template renders on this, the
default-ServiceAccount refusal guards it, and the NOTES warning discloses what
it could not narrow. One of those moving without the others is the mistake the
export's own history records twice.
*/}}
{{- define "vx-cadno.managedCertRBACRendered" -}}
{{- $raw := include "vx-cadno.managedCertSecrets" . -}}
{{- if and .Values.managedCerts.rbac.create (ne $raw "unknown") (fromJsonArray $raw) -}}
true
{{- else -}}
false
{{- end -}}
{{- end -}}

{{/*
The namespaces a managed-certificate Role has to exist in: one per namespace
some managed certificate's Secret lives in.

Derived from the configuration rather than listed in values, unlike the
export's rbac.namespaces. The export's target namespaces are not in the config
in a form the chart can always resolve, whereas a managed certificate names its
own -- so asking an operator to repeat them would be a second place for the
same fact to be wrong.
*/}}
{{- define "vx-cadno.managedCertNamespaces" -}}
{{- $raw := include "vx-cadno.managedCertSecrets" . -}}
{{- $namespaces := list -}}
{{- if ne $raw "unknown" -}}
{{- range (fromJsonArray $raw) -}}
{{- $namespaces = append $namespaces .namespace -}}
{{- end -}}
{{- end -}}
{{- $namespaces | uniq | sortAlpha | toJson -}}
{{- end -}}

{{/*
The managed-certificate Role's rules for one namespace.

Three verbs, and the split between them is the whole of the design:

  * get is narrowed. The reconcile decision reads the stored material to
    decide whether a replacement is due, and reads the object's managedFields
    to tell an adoption from drift.
  * patch is narrowed. It is the server-side apply that writes the material.
  * create cannot be narrowed. resourceNames is documented as having no effect
    on create -- "this does not apply to create requests, because the object
    name is not known at authorization time" (Kubernetes RBAC reference,
    "Referring to resources"). An apply to a Secret that does not exist yet is
    authorised as create, so narrowing it would refuse the first install; a
    grant with resourceNames on create is not a tighter grant, it is one that
    never permits the request at all.

    It is kept rather than dropped: a pre-created Secret makes the apply a
    plain patch and works without it, but requiring N Secrets to exist first
    stops the CA being installable without this chart, and it is what makes
    "delete the Secret" a working remedy for a refused adoption.

    SECURITY: create on secrets grants more than creating the CA's own
    objects, and the wider part is worth naming. A principal that may create a
    Secret in a namespace may create one of type
    kubernetes.io/service-account-token annotated for a ServiceAccount there,
    and the token controller populates it with a usable token for that
    account. So this Role is bounded by the namespaces it is rendered into
    rather than by the Secret names in its get/patch rules: within each of
    those namespaces it reaches every ServiceAccount's authority.

    That is a reason to keep managed certificates in namespaces the CA is
    already trusted in, not a reason to drop the verb -- without it the CA
    cannot create the Secret it is being asked to fill. An operator who
    pre-creates every Secret can set managedCerts.rbac.create: false and bind
    a Role carrying get and patch alone, which does not.

list and watch are deliberately absent. Neither can be narrowed by
resourceNames, so an informer would need broad read access to every Secret in
the namespace; a periodic get per certificate is enough for a handful of them.

For comparison, cert-manager's controller ClusterRole takes get, list, watch,
create, update, delete and patch on secrets cluster-wide with no resourceNames
at all. This stays the tighter grant.

Call with (dict "root" $ "namespace" <ns>), matching the chart's other
dict-taking helpers.
*/}}
{{- define "vx-cadno.managedCertRules" -}}
{{- $names := list -}}
{{- range (fromJsonArray (include "vx-cadno.managedCertSecrets" .root)) -}}
{{- if eq .namespace $.namespace -}}
{{- $names = append $names .name -}}
{{- end -}}
{{- end -}}
rules:
  # create cannot be restricted by resourceNames -- the object has no name yet
  # at admission time -- but get and patch can, so reading and overwriting an
  # *existing* Secret is held to the ones config.managed_certs and
  # config.serving_cert name.
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["create"]
  {{- if $names }}
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["get", "patch"]
    resourceNames:
      {{- toYaml ($names | uniq | sortAlpha) | nindent 6 }}
  {{- end }}
  {{- /*
    The guard is not decoration. RBAC reads an absent resourceNames list as
    EVERY resource, and toYaml of an empty list renders `[]`, which the
    authoriser treats the same way -- so an empty list here would grant get and
    patch on every Secret in the namespace, including the CA's own. No caller
    can reach this with no names today (managedCertRBACRendered refuses an
    empty list), but this is the callee half of that coupling, and the export's
    equivalent helper carries the same guard for the same reason after one side
    of a coupling moved.
  */}}
{{- end -}}

{{/*
Why the pod needs the Kubernetes API, as an operator-facing phrase, or empty
when the chart cannot name a reason.

Exists so the NOTES warning names the same reason the token decision acted on
instead of re-deriving it: an earlier copy tested only
.Values.kubernetesExport.enabled, so an export configured through
config.kubernetes_export got no reason at all even though that is precisely
what had made needsAPIAccess true. Both now go through
vx-cadno.exportConfigured.

Export is reported whenever it is configured, including when the wider
configuration is unknown — kubernetesExport.enabled and config are readable
whatever existingConfigMap or args are doing, so suppressing a reason the chart
does have would be a step backwards. Empty means only that no reason is
visible, which is the honest answer when the token is being mounted because the
chart cannot see far enough to rule anything out.
*/}}
{{- define "vx-cadno.apiAccessReason" -}}
{{- if eq (include "vx-cadno.exportConfigured" .) "true" -}}
Kubernetes export
{{- else if and (eq (include "vx-cadno.configFileKnown" .) "true") (eq (include "vx-cadno.managedCertsNeedAPI" .) "true") -}}
managed or serving certificates stored in Secrets
{{- else if eq (include "vx-cadno.configFullyKnown" .) "true" -}}
{{- if eq (include "vx-cadno.needsAPIAccess" .) "true" -}}
OpenBao Kubernetes auth
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
automountServiceAccountToken: honour an explicit value, otherwise mount the
token only when something actually needs it.
*/}}
{{- define "vx-cadno.automountServiceAccountToken" -}}
{{- if kindIs "bool" .Values.automountServiceAccountToken -}}
{{- .Values.automountServiceAccountToken -}}
{{- else -}}
{{- include "vx-cadno.needsAPIAccess" . -}}
{{- end -}}
{{- end -}}

{{/*
Which Service port a route or ingress forwards to, given a backendPort
selection ("https" or "metrics"). Two spellings because the two APIs differ: an
Ingress backend references the port by name, a Gateway API backendRef by
number. Centralised so the rule lives in one place instead of being re-derived
in ingress.yaml, httproute.yaml and tlsroute.yaml.

Call with (dict "backendPort" <value> "root" $).
*/}}
{{- define "vx-cadno.routeBackendName" -}}
{{- if eq .backendPort "metrics" -}}metrics{{- else -}}https{{- end -}}
{{- end -}}

{{- define "vx-cadno.routeBackendPort" -}}
{{- if eq .backendPort "metrics" -}}
{{- .root.Values.metrics.port -}}
{{- else -}}
{{- .root.Values.service.port | int -}}
{{- end -}}
{{- end -}}

{{/*
Whether the config file the server reads is the one the chart rendered.

Narrower than configFullyKnown on purpose. That one asks whether the chart can
see every setting, so it counts envFrom — a Secret can carry any VX_CADNO_*
variable. This one asks only whether the *file* is the chart's, which envFrom
cannot change: the chart always passes its own --config, and a flag outranks
VX_CADNO_CONFIG.

The distinction matters where a decision is about the file's contents rather than
the configuration as a whole. exportTargetNames is the case: keying it on
configFullyKnown widened the export patch grant from the configured target names
to every Secret in scope whenever envFrom was used, which is a privilege
escalation dressed as a fail-open.
*/}}
{{- define "vx-cadno.configFileKnown" -}}
{{- if and (eq (include "vx-cadno.ownConfigFlag" .) "true") (not .Values.existingConfigMap) -}}
true
{{- else -}}
false
{{- end -}}
{{- end -}}

{{/*
Whether the server reads the file at configFilePath: whether the --config the
chart renders is the one in effect. It is not when args replaces argv, or when
a --config in extraArgs, rendered after the chart's, wins over it.

configFileKnown is this and one more term, because existingConfigMap mounts
somebody else's file at the same path. The VX_CADNO_CONFIG the chart sets in
the container asks only this question: it names the file the server reads, so
it is set exactly where that file is configFilePath, whoever wrote it.
*/}}
{{- define "vx-cadno.ownConfigFlag" -}}
{{- $configOverridden := false -}}
{{- range .Values.extraArgs -}}
{{- $arg := . | toString -}}
{{- if or (eq $arg "--config") (hasPrefix "--config=" $arg) }}{{ $configOverridden = true }}{{ end -}}
{{- end -}}
{{- if or .Values.args $configOverridden -}}
false
{{- else -}}
true
{{- end -}}
{{- end -}}

{{/*
Defined in terms of configFileKnown rather than repeating its inputs, because
the two differ by exactly one term: the configuration is fully known when the
file is the chart's *and* nothing arrives through envFrom. Spelling the
--config scan out twice meant a change to the detection could land on one
predicate and not the other, which is the defect class this branch kept
reopening — and the scan is the half that took a separate round to get right.
*/}}
{{/*
Whether the chart can see the server's whole configuration.

It cannot when the config file is somebody else's (existingConfigMap), when
argv has been replaced outright (args), or when settings arrive from a
ConfigMap or Secret the chart never reads (envFrom) — each of those layers
outranks or replaces what the chart renders. Where the answer is "no", the
chart says so rather than asserting: it neither refuses an install it cannot
judge nor claims to know which scheme the probes should use.

A --config in extraArgs counts too, and is the subtlest of the four. The
chart renders its own --config and appends extraArgs straight after it, so a
second one wins outright (it is a plain pflag StringVar) and the server reads
a file the chart never saw — while the ConfigMap it did render goes unread.
Both spellings are caught: --config=/path, and the bare --config whose value
sits in the following element.
*/}}
{{- define "vx-cadno.configFullyKnown" -}}
{{- if and (eq (include "vx-cadno.configFileKnown" .) "true") (not .Values.envFrom) -}}
true
{{- else -}}
false
{{- end -}}
{{- end -}}

{{/*
The storage backend kind a storage_backend value selects, by the server's own
spelling rules (storage.ParseBackendKind): case-insensitive, trimmed, empty
meaning filesystem, and the aliases folded onto their kind. The NOTES warnings
used to compare the raw value against "filesystem" and "sqlite", which let
`fs`, `local` and `sqlite3` past both.

The table lists every kind with every spelling ParseBackendKind accepts for it,
canonical name included, so that `mage dev:check` can compare the two as sets
(verifyChartBackendAliases). A spelling missing here would fail open: the
refusals key on the kind, and an unrecognised name matches none.

A value the server does not recognise comes back trimmed and lowercased, so it
matches no kind; the server refuses it at startup with a message of its own.
*/}}
{{- define "vx-cadno.backendKind" -}}
{{- $name := . | toString | trim | lower -}}
{{- $kinds := dict -}}
{{- $_ := set $kinds "filesystem" (list "" "filesystem" "file" "fs" "disk" "local") -}}
{{- $_ := set $kinds "etcd" (list "etcd") -}}
{{- $_ := set $kinds "redis" (list "redis" "valkey") -}}
{{- $_ := set $kinds "sqlite" (list "sqlite" "sqlite3") -}}
{{- $_ := set $kinds "postgres" (list "postgres" "postgresql" "pg") -}}
{{- $_ := set $kinds "mysql" (list "mysql" "mariadb") -}}
{{- $kind := $name -}}
{{- range $candidate, $spellings := $kinds -}}
{{- if has $name $spellings }}{{ $kind = $candidate }}{{ end -}}
{{- end -}}
{{- $kind -}}
{{- end -}}

{{/*
The storage backend kind the server will run with, or nothing when the chart
cannot tell.

The server's precedence, lowest first: the config file, then
VX_CADNO_STORAGE_BACKEND when it is non-empty, then --storage-backend, which
the chart appends to its argv through extraArgs and which wins whenever it is
given, even empty. A flag with its value attached settles the question whatever
the environment held, so it restores a verdict a Secret-fed variable had
withheld.

The variable is resolved the way the container gets it before the server reads
it, as far as the chart can follow. env is rendered before extraEnv, and
Kubernetes gives a name that appears
more than once the value of its last entry — so the last entry decides, even
when it is empty or names no source at all. An empty variable then defers to
the config file, because the server ignores it. Taking each non-empty value as
it came instead let a later empty duplicate keep an earlier `postgres`, while
the pod ran the filesystem default.

The kubelet also expands a $(NAME) reference in an env value or an argument
from a variable set earlier in the container, which the chart cannot follow: it
would read "$(BACKEND)" as a name matching no kind and pass a filesystem CA it
should have refused. So a value carrying "$(" counts as unreadable, the same
as one fed from a Secret, and the docs recommend that indirection for the DSN,
so it is not hypothetical.

Nothing comes back when the configuration is not fully known, when extraEnv
feeds the variable from a Secret or ConfigMap, when the value or the flag
carries a $(NAME) reference, or when the flag's value is in the following
element of extraArgs. Callers that refuse an install must treat
nothing as "cannot judge" and not refuse, since a guard that fires on a
configuration it cannot read is worse than none.
*/}}
{{- define "vx-cadno.storageBackend" -}}
{{- if eq (include "vx-cadno.configFullyKnown" .) "true" -}}
{{- $config := include "vx-cadno.config" . | fromYaml -}}
{{- $name := dig "storage_backend" "" $config | toString -}}
{{- $envValue := "" -}}
{{- $known := true -}}
{{- range $envName, $value := .Values.env -}}
{{- if eq $envName "VX_CADNO_STORAGE_BACKEND" }}{{ $envValue = $value | default "" | toString }}{{ $known = not (contains "$(" $envValue) }}{{ end -}}
{{- end -}}
{{- range .Values.extraEnv -}}
{{- if eq .name "VX_CADNO_STORAGE_BACKEND" -}}
{{- if hasKey . "valueFrom" }}{{ $known = false }}{{ else }}{{ $envValue = .value | default "" | toString }}{{ $known = not (contains "$(" $envValue) }}{{ end -}}
{{- end -}}
{{- end -}}
{{- if $envValue }}{{ $name = $envValue }}{{ end -}}
{{- range .Values.extraArgs -}}
{{- $arg := . | toString -}}
{{- if hasPrefix "--storage-backend=" $arg }}{{ $name = trimPrefix "--storage-backend=" $arg }}{{ $known = not (contains "$(" $name) }}{{ end -}}
{{- if eq $arg "--storage-backend" }}{{ $known = false }}{{ end -}}
{{- end -}}
{{- if $known -}}
{{ include "vx-cadno.backendKind" $name }}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Whether config.serving_cert names a block at all.

Present-and-a-map, not merely present. The two spellings mean different things
to the server and the chart has to agree with it:

  * `serving_cert: {}` decodes to a non-nil *certstore.Entry naming no store,
    which the server refuses with a message saying so. The chart must call that
    TLS, or it refuses the install first for having no certificate and the
    operator never sees the real reason.
  * `serving_cert:` with no value decodes to a nil pointer, and the server reads
    that as the feature being off. The chart must agree, or it reports TLS
    configured, skips its own no-certificate refusal, sets the probes to HTTPS,
    and the pod dies on the plain-HTTP refusal instead.

Testing `hasKey` alone got the second case wrong, and `dig` on the nil value
aborted the render with an interface-conversion error rather than any message an
operator could act on.
*/}}
{{- define "vx-cadno.servingCertConfigured" -}}
{{- $config := include "vx-cadno.config" . | fromYaml -}}
{{- if and (hasKey $config "serving_cert") (kindIs "map" (index $config "serving_cert")) -}}
true
{{- else -}}
false
{{- end -}}
{{- end -}}

{{/*
config.serving_cert's `store` block as a map, or an empty map when it is absent,
null, or not a map.

sprig's dig walks intermediates with an unchecked type assertion, so
`dig "serving_cert" "store" "files" dict $config` aborts the whole render with
"interface conversion: interface {} is nil, not map[string]interface {}" when
`store:` is written with nothing under it -- which is the state an operator is
in half way through typing the block. servingCertConfigured was added for
exactly that hazard one level up and guarded only the top-level key; this is the
same guard for the level below, so every serving_cert dig goes through one place
that cannot abort.
*/}}
{{- define "vx-cadno.servingCertStore" -}}
{{- $config := include "vx-cadno.config" . | fromYaml -}}
{{- $store := dict -}}
{{- if eq (include "vx-cadno.servingCertConfigured" .) "true" -}}
{{- $block := index $config "serving_cert" -}}
{{- if and (hasKey $block "store") (kindIs "map" (index $block "store")) -}}
{{- $store = index $block "store" -}}
{{- end -}}
{{- end -}}
{{- $store | toJson -}}
{{- end -}}

{{/*
config.serving_cert.store.secret as a map, or an empty one.

The same guard servingCertStore applies to `store`, one level down, and for the
same reason: sprig's `dig` asserts its last argument is a map with no recovery,
so a `secret:` key holding anything but a map aborts the whole render with Go's
raw "interface conversion" panic instead of this chart's own fail() messages.

The shapes that reach it are ordinary operator mistakes, not abuse. `secret:`
with nothing after it is YAML null -- the half-way-through-typing-the-block
shape servingCertConfigured already exists to survive one level up -- and
`secret: my-cert` is the reasonable guess that it takes a name directly. Both
now degrade to "not a Secret store", which is the answer every caller here can
already handle.

Two mechanisms here stop the panic and only one is obvious, which is worth
saying because a mutation test finds the non-obvious one first. Routing both
callers through this helper means they receive a value that has been through
toJson/fromJson, and that round-trip alone normalises a null into something
`dig` tolerates -- so deleting the kindIs test below leaves the chart rendering
correctly and the suite green. It is kept for the scalar case and because
"secret must be a map to be read as one" is the actual rule; the round-trip is
an accident of how the value is passed, not a guarantee anyone should rely on.
Assert this helper's behaviour by reverting BOTH callers to a direct
`dig "secret" ...` on servingCertStore, which is the shape that panicked.
*/}}
{{- define "vx-cadno.servingCertSecret" -}}
{{- $store := include "vx-cadno.servingCertStore" . | fromJson -}}
{{- $secret := dict -}}
{{- if and (hasKey $store "secret") (kindIs "map" (index $store "secret")) -}}
{{- $secret = index $store "secret" -}}
{{- end -}}
{{- $secret | toJson -}}
{{- end -}}

{{/*
Whether config.serving_cert keeps its certificate in a Kubernetes Secret.

Distinct from vx-cadno.managedCertSecrets, which answers for both blocks at
once. Anything whose consequence is specific to the serving certificate has to
ask this instead: a NOTE saying the CA will not start is true of a serving
Secret and false of a component one, and the combined list cannot tell them
apart.
*/}}
{{- define "vx-cadno.servingCertUsesSecret" -}}
{{- if eq (include "vx-cadno.servingCertConfigured" .) "true" -}}
{{- $secret := include "vx-cadno.servingCertSecret" . | fromJson -}}
{{- if dig "name" "" $secret -}}
true
{{- else -}}
false
{{- end -}}
{{- else -}}
false
{{- end -}}
{{- end -}}

{{/*
Where the server's TLS certificate and key come from, as {"cert": <source>, "key": <source>} JSON.

Each value is the NAME of the highest-precedence route supplying that half, or
empty when nothing supplies it. The precedence is the server's own, lowest
first: the config file, then VX_CADNO_TLS_CERT/KEY in env or extraEnv which
outrank the file, then --tls-cert/--tls-key in extraArgs, which the chart
appends to the argv it builds and which therefore outrank everything.
`tls.existingSecret` is reported under its own name rather than as
config.tls_cert, because it sets those keys and an operator told to remove
"config.tls_cert" would not find it in their values.

This exists because the rule had two copies and they disagreed. tlsConfigured
scanned the config, env and extraEnv; validate's serving_cert conflict check
scanned those plus extraArgs. An operator supplying the pair only as flags got
an HTTP probe against an HTTPS listener and an install refused for having no
certificate the other copy could plainly see.

`args` is deliberately not scanned: it replaces the argv wholesale, so the
chart cannot see what is in it. That is the same reason configFullyKnown gates
the callers rather than this helper.

**The three callers ask different questions of this and must keep doing so.**
tlsConfigured needs BOTH halves, because the server refuses tls_cert without
tls_key and a chart that called one half "configured" would set HTTPS probes
against a listener that never binds. validate's conflict check needs EITHER
half, because either one alongside serving_cert is the contradiction it
refuses. validate's pair check needs EXACTLY ONE, which the server refuses on
any listen address. Collapsing the first two onto one non-emptiness test was
tried, and reported half a pair as configured.
*/}}
{{- define "vx-cadno.tlsSources" -}}
{{- $config := include "vx-cadno.config" . | fromYaml -}}
{{- $cert := "" -}}
{{- $key := "" -}}
{{- if dig "tls_cert" "" $config }}{{ $cert = "config.tls_cert" }}{{ end -}}
{{- if dig "tls_key" "" $config }}{{ $key = "config.tls_key" }}{{ end -}}
{{- if .Values.tls.existingSecret -}}
{{- if $cert }}{{ $cert = "tls.existingSecret" }}{{ end -}}
{{- if $key }}{{ $key = "tls.existingSecret" }}{{ end -}}
{{- end -}}
{{/*
  Non-empty only, following the server's own precedence: applyServerEnv assigns
  from VX_CADNO_* only when the variable is non-empty (cmd/vx-cadno/config.go),
  so an empty one leaves whatever the config file said. Assigning
  unconditionally let `env: {VX_CADNO_TLS_CERT: ""}` clear a certificate the
  config had set, and the TLS precondition then refused a perfectly good install.
*/}}
{{- range $name, $value := .Values.env -}}
{{- if and (eq $name "VX_CADNO_TLS_CERT") $value }}{{ $cert = "env.VX_CADNO_TLS_CERT" }}{{ end -}}
{{- if and (eq $name "VX_CADNO_TLS_KEY") $value }}{{ $key = "env.VX_CADNO_TLS_KEY" }}{{ end -}}
{{- end -}}
{{/*
  A valueFrom reference counts because the chart cannot read it and assuming
  TLS is the fail-open direction. Tested on valueFrom's PRESENCE rather than
  value's absence: `extraEnv: [{name: VX_CADNO_TLS_CERT}]` also has no value
  key, but Kubernetes renders it as the empty string, which the server
  discards -- an absence test counted that as configured and suppressed the
  TLS precondition, the plaintext NOTES warning and the HTTPS probe scheme for
  a pod with no certificate at all.
*/}}
{{- range .Values.extraEnv -}}
{{- if and (eq .name "VX_CADNO_TLS_CERT") (or .value (hasKey . "valueFrom")) }}{{ $cert = "extraEnv VX_CADNO_TLS_CERT" }}{{ end -}}
{{- if and (eq .name "VX_CADNO_TLS_KEY") (or .value (hasKey . "valueFrom")) }}{{ $key = "extraEnv VX_CADNO_TLS_KEY" }}{{ end -}}
{{- end -}}
{{- range .Values.extraArgs -}}
{{- $arg := . | toString -}}
{{/*
  "--tls-cert=" with nothing after it clears what a lower route set, which the
  server honours for a flag though not for an empty variable.
*/}}
{{- if hasPrefix "--tls-cert" $arg }}{{ $cert = ternary "" (printf "extraArgs %s" $arg) (eq $arg "--tls-cert=") }}{{ end -}}
{{- if hasPrefix "--tls-key" $arg }}{{ $key = ternary "" (printf "extraArgs %s" $arg) (eq $arg "--tls-key=") }}{{ end -}}
{{- end -}}
{{- dict "cert" $cert "key" $key | toJson -}}
{{- end -}}

{{/*
Whether the server will serve HTTPS.

It does so when a certificate and a key are BOTH configured — on any layer —
or when the CA issues its own. Which layers supply them is vx-cadno.tlsSources'
question, not this one's; this helper only insists on both halves, because the
server refuses tls_cert without tls_key and a chart calling one half
"configured" would set HTTPS probes against a listener that never binds.
config.serving_cert is the third way, and is mutually exclusive with the other
two: the server refuses to start with both.

When the configuration is not fully known this answers "true": HTTPS is the
normal case, and it is the answer that neither blocks a correct install nor
makes the probes fail on one.
*/}}
{{- define "vx-cadno.tlsConfigured" -}}
{{- if ne (include "vx-cadno.configFullyKnown" .) "true" -}}
true
{{- else -}}
{{/*
  A self-provisioned serving certificate is TLS too, and is the one way to get
  it with neither tls_cert nor tls_key set -- the server refuses that
  combination. Answered first, and on the block's presence rather than its
  contents, because the server treats an empty serving_cert as a configuration
  error rather than as an absence; a chart that read it as "off" would refuse
  the install for having no certificate and hide the real message.
*/}}
{{- if eq (include "vx-cadno.servingCertConfigured" .) "true" -}}
true
{{- else -}}
{{- $src := include "vx-cadno.tlsSources" . | fromJson -}}
{{- $cert := dig "cert" "" $src -}}
{{- $key := dig "key" "" $src -}}
{{- if and $cert $key -}}
true
{{- else -}}
false
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Scheme for the HTTP probes. The kubelet has to speak whatever the server
speaks, and without TLS the server serves cleartext.
*/}}
{{- define "vx-cadno.probeScheme" -}}
{{- if eq (include "vx-cadno.tlsConfigured" .) "true" -}}HTTPS{{- else -}}HTTP{{- end -}}
{{- end -}}

{{/*
One probe, with the scheme filled in when the operator has not chosen one. The
"enabled" key is a chart concept and never belongs in the emitted spec.
*/}}
{{- define "vx-cadno.probe" -}}
{{- $probe := omit .probe "enabled" -}}
{{- if and $probe.httpGet (not $probe.httpGet.scheme) -}}
{{- $httpGet := merge (dict "scheme" (include "vx-cadno.probeScheme" .root)) (deepCopy $probe.httpGet) -}}
{{- $probe = merge (dict "httpGet" $httpGet) (omit $probe "httpGet") -}}
{{- end -}}
{{- toYaml $probe -}}
{{- end -}}

{{/*
The Deployment called .name in the release's namespace, as JSON, or {} when
there is none, for the beta1 release check in vx-cadno.validate. It looks up one
name rather than listing the namespace, so it needs only the get that Helm's own
upgrade already uses, and no list. A template of its own so that chart:test can
replace it with a fixture: `helm template` cannot reach a cluster, and lookup
returns nothing there.
*/}}
{{- define "vx-cadno.clusterDeployment" -}}
{{- toJson (lookup "apps/v1" "Deployment" (include "vx-cadno.namespace" .root) .name | default dict) -}}
{{- end -}}

{{/*
Preconditions, checked once from the Deployment so that every one of them
fails at `helm install` time with an explanation, rather than at runtime with a
CrashLoopBackOff or a Service that silently routes nowhere.
*/}}
{{- define "vx-cadno.validate" -}}
{{- $config := include "vx-cadno.config" . | fromYaml -}}

{{/*
  This chart was called openvox-ca until v1.0.0-beta2 (#738), and the chart
  name is part of every object name and of the Deployment's selector. So
  upgrading a release the old chart installed, with nothing overridden, gives
  it a new Deployment, Service and PersistentVolumeClaim under new names. Helm
  removes the old ones, except the claim while persistence.retain keeps it,
  and the new Deployment starts vx-cadno on a new, empty volume, where on the
  filesystem backend it bootstraps a CA certificate and key of its own. A
  fullnameOverride keeps the names but not the selector, which is immutable,
  so that upgrade fails instead. nameOverride: openvox-ca keeps both.

  The old chart named the Deployment as fullname does now, with openvox-ca as
  the chart name, so this looks up the name a release without nameOverride
  had, and refuses any nameOverride but openvox-ca while it finds one: another
  would move that release to new names just the same. A release that had a
  nameOverride of its own had another name and is not found, so keeping its
  nameOverride upgrades it as before.

  The chart can only see this where Helm can read the cluster: `helm template`
  and tools that render with it see no Deployment, and the check passes. Two
  more moves it cannot see, and the upgrade guide names instead: a release
  with a nameOverride of its own upgraded with openvox-ca, which a render
  cannot tell from a release installed with openvox-ca under the new chart,
  since lookup returns nothing in a client-side dry run or helm diff either;
  and a release uninstalled and installed again, whose Deployment is gone and
  whose kept claim the new name does not reach.
*/}}
{{- if ne (toString .Values.nameOverride) "openvox-ca" -}}
{{- $beta1 := .Values.fullnameOverride | default (ternary .Release.Name (printf "%s-openvox-ca" .Release.Name) (contains "openvox-ca" .Release.Name)) | trunc 63 | trimSuffix "-" -}}
{{- $found := include "vx-cadno.clusterDeployment" (dict "root" . "name" $beta1) | fromJson -}}
{{- $labels := dig "metadata" "labels" dict $found -}}
{{- if and (eq (toString (get $labels "app.kubernetes.io/instance")) .Release.Name) (eq (toString (get $labels "app.kubernetes.io/name")) "openvox-ca") -}}
{{- $under := ternary (printf "nameOverride: %s" (toString .Values.nameOverride)) "the new chart name" (ne (toString .Values.nameOverride) "") -}}
{{- $outcome := "the release would get a new Deployment, Service and PersistentVolumeClaim, and vx-cadno would start on the new, empty volume — on the filesystem backend, with a new CA certificate and key of its own" -}}
{{- if .Values.ca.existingSecret -}}
{{- $outcome = "the release would get a new Deployment, Service and PersistentVolumeClaim, and vx-cadno would start on the new, empty volume — on the filesystem backend, with the key from ca.existingSecret but an empty inventory and CRL, so every certificate revoked before, administrator credentials included, would authenticate again" -}}
{{- end -}}
{{- if .Values.fullnameOverride -}}
{{- $outcome = "the object names would stay but the Deployment's selector would change, which Kubernetes refuses, so the upgrade would fail" -}}
{{- end -}}
{{- fail (printf "Deployment %q belongs to release %q as the openvox-ca chart installed it, and v1.0.0-beta2 renamed that chart to vx-cadno. Upgraded under %s, %s. Set nameOverride: openvox-ca to keep every object name and selector the release already has, and upgrade with --reset-then-reuse-values rather than --reuse-values, which keeps the old image repository. See https://github.com/voxpupuli/vx-cadno/blob/main/docs/upgrading/kubernetes.md#helm-chart-renamed-to-vx-cadno" $beta1 .Release.Name $under $outcome) -}}
{{- end -}}
{{- end -}}

{{/*
  The old chart mounted its configuration at /etc/openvox-ca, its volume at
  /var/lib/openvox-ca and its Secrets under /run/secrets/openvox-ca-*, and
  v1.0.0-beta2 moved every one of those defaults to the new name. The chart
  derives what it writes from the mounts, so only a path an operator spelled
  out stays behind: a sqlite DSN, a cadir, a file a setting names. In the new
  pod that path is on the read-only root filesystem, or nowhere: a file there
  is missing, and a store there is a new, empty one. So each path a value
  names under one of those directories is refused unless a mount covers that
  path: the chart's own mount kept at the old directory, or an
  extraVolumeMounts entry at the path or above it. A mount below the old
  directory covers what is under it and nothing else. A Secret's mountPath
  counts only while its existingSecret is set, which is when the Deployment
  mounts it.

  A path is a run of path characters, so it ends at a quote, a space, a comma,
  an `=` or a `:`, which finds it after --flag= and in file: URIs alike. It is
  cleaned before it is compared, so doubled slashes and `.` and `..` segments
  do not hide it, and a file://host/ authority is dropped first, as the sqlite
  backend ignores it. A percent-encoded path is not decoded. The sources are
  every value the chart writes into the vx-cadno container: config, env,
  extraEnv, command, args, extraArgs, extraConfigFiles, lifecycle and the
  three probes, whose exec commands run there too. With existingConfigMap,
  config and extraConfigFiles reach no object at all, so they are not
  scanned. A value that reaches the container some other way, from envFrom or
  an existingConfigMap, say, the chart cannot see. initContainers and extraContainers are not scanned: they
  have mounts of their own, which these defaults never set.
*/}}
{{- $mounts := list .Values.configMount .Values.persistence.mountPath -}}
{{- range $secret := list .Values.tls .Values.ca .Values.caKeyPassphrase -}}
{{- if $secret.existingSecret -}}{{- $mounts = append $mounts $secret.mountPath -}}{{- end -}}
{{- end -}}
{{- range .Values.extraVolumeMounts -}}{{- $mounts = append $mounts (toString .mountPath) -}}{{- end -}}
{{- $sources := dict "config" (include "vx-cadno.config" .) "env" (toYaml (.Values.env | default dict)) "extraEnv" (toYaml (.Values.extraEnv | default list)) "command" (toYaml (.Values.command | default list)) "args" (toYaml (.Values.args | default list)) "extraArgs" (toYaml (.Values.extraArgs | default list)) "extraConfigFiles" (toYaml (.Values.extraConfigFiles | default dict)) "lifecycle" (toYaml (.Values.lifecycle | default dict)) "livenessProbe" (toYaml (.Values.livenessProbe | default dict)) "readinessProbe" (toYaml (.Values.readinessProbe | default dict)) "startupProbe" (toYaml (.Values.startupProbe | default dict)) -}}
{{- if .Values.existingConfigMap -}}
{{- $_ := unset $sources "config" -}}
{{- $_ := unset $sources "extraConfigFiles" -}}
{{- end -}}
{{- $retired := dict "/etc/openvox-ca" "configMount" "/var/lib/openvox-ca" "persistence.mountPath" "/run/secrets/openvox-ca-tls" "tls.mountPath" "/run/secrets/openvox-ca-ca" "ca.mountPath" "/run/secrets/openvox-ca-passphrase" "caKeyPassphrase.mountPath" -}}
{{- range $old := keys $retired | sortAlpha -}}
{{- $keep := printf "%s: %s" (get $retired $old) $old -}}
{{- range $source := keys $sources | sortAlpha -}}
{{- $text := regexReplaceAll "file://[A-Za-z0-9.-]+/" (get $sources $source) "file:///" -}}
{{- range $run := regexFindAll "[A-Za-z0-9._/-]+" $text -1 -}}
{{- $path := clean $run -}}
{{- if or (eq $path $old) (hasPrefix (printf "%s/" $old) $path) -}}
{{- $covered := false -}}
{{- range $mounts -}}
{{- $m := clean (toString .) -}}
{{- if or (eq $path $m) (hasPrefix (printf "%s/" $m) $path) -}}{{- $covered = true -}}{{- end -}}
{{- end -}}
{{- if not $covered -}}
{{- fail (printf "%s names %s, under %s, which this chart no longer mounts: v1.0.0-beta2 moved the chart's mounts from /etc/openvox-ca, /var/lib/openvox-ca and /run/secrets/openvox-ca-* to the same paths under the vx-cadno name. Left as it is, the path points at the read-only root filesystem or at nothing: a file there is missing, and a store there is a new, empty one. Change it to the new directory, keep the old one with %s, or mount a volume at the path or above it with an extraVolumeMounts entry. See https://github.com/voxpupuli/vx-cadno/blob/main/docs/upgrading/kubernetes.md#helm-chart-renamed-to-vx-cadno" $source $path $old $keep) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
  Three settings decide one thing each in two places: the convenience value
  shapes the Kubernetes object, and the merged config tells the server. `config`
  wins by contract, so overriding one of these there moves the server and leaves
  the Service, the container port or the volume mount behind — and two of the
  three fail silently. A wrong `port` never becomes ready; a wrong
  `metrics_listen` leaves the Service and any ServiceMonitor scraping a port
  nothing listens on while readiness stays green; a wrong `cadir` points the CA
  at a path outside its volume, which readOnlyRootFilesystem then makes
  unwritable.

  Only checked when the chart can read the whole configuration, and only when
  the two disagree — the convenience values are what the chart writes into
  config in the first place, so they agree unless someone overrode one.
*/}}
{{- if eq (include "vx-cadno.configFullyKnown" .) "true" -}}
{{- $cfgPort := dig "port" (.Values.listen.port | int) $config | int -}}
{{- if ne $cfgPort (.Values.listen.port | int) -}}
{{- fail (printf "config.port is %d but listen.port is %d, and listen.port is what the container port, the Service and the probes use — so the server would listen where nothing reaches it and the pod would never become ready. Set listen.port to %d as well, or drop the config override." $cfgPort (.Values.listen.port | int) $cfgPort) -}}
{{- end -}}
{{- /*
  Containment, not equality: the mount point itself and any directory under it
  are fine — the server creates what it needs — so only a cadir outside the
  volume is a problem. Equality refused a trailing slash and refused the
  conventional `<mount>/ca` subdirectory, with a message asserting they were
  outside the volume they were in.

  Not gated on persistence.enabled, because deployment.yaml mounts something at
  mountPath either way (an emptyDir when persistence is off), so the same
  read-only-root failure applies.
*/ -}}
{{- $mount := trimSuffix "/" .Values.persistence.mountPath -}}
{{- $cfgCadir := dig "cadir" "" $config | toString | trimSuffix "/" -}}
{{- if and $cfgCadir (ne $cfgCadir $mount) (not (hasPrefix (printf "%s/" $mount) $cfgCadir)) -}}
{{- fail (printf "config.cadir is %q, which is outside the volume mounted at %q, and the root filesystem is read-only by default so vx-cadno could not write there. Point cadir inside the mount, or set persistence.mountPath to a parent of it." $cfgCadir $mount) -}}
{{- end -}}
{{/*
  serving_cert makes the CA issue the certificate its own listener presents, and
  the server refuses to start when it is set alongside tls_cert or tls_key --
  they are two answers to which certificate the listener presents, and
  self-provisioning never writes to the paths those name.

  The chart is what produces the refused combination: vx-cadno.config writes
  tls_cert and tls_key from tls.existingSecret, so `tls.existingSecret` plus
  `config.serving_cert` renders a config.yaml the server rejects. Without this
  the install succeeds, the pod CrashLoopBackOffs, and on an upgrade the rollout
  wedges with the old ReplicaSet still serving.

  Every route to those two keys that the chart can read is checked, because
  each reaches the same server-side refusal: the tls block, a direct config
  override, the environment variables that outrank the file, and extraArgs,
  which is appended to the argv the chart builds and so outranks all of them.
  `args` is the one route left out, and deliberately -- it replaces the argv
  wholesale, so the chart cannot see what is in it, which is the same reason
  configFullyKnown gates this whole helper.
*/ -}}
{{- if eq (include "vx-cadno.servingCertConfigured" .) "true" -}}
{{/*
  Either half is the contradiction, unlike tlsConfigured which needs both: one
  of the pair alongside serving_cert is already two answers to which
  certificate the listener presents, and the server refuses it.
*/}}
{{- $src := include "vx-cadno.tlsSources" . | fromJson -}}
{{- $conflict := dig "cert" "" $src -}}
{{- if not $conflict }}{{ $conflict = dig "key" "" $src }}{{ end -}}
{{- if $conflict -}}
{{- fail (printf "config.serving_cert makes vx-cadno issue and renew the certificate its own listener presents, but %s also supplies one — and vx-cadno refuses to start with both, because they are two answers to which certificate the listener presents. Self-provisioning never writes to the paths tls_cert/tls_key name, so it cannot take them over. Remove %s to let vx-cadno issue its own, or drop config.serving_cert to keep supplying one." $conflict $conflict) -}}
{{- end -}}
{{/*
  A serving_cert file store has to satisfy two constraints at once, and under
  this chart's defaults they collide -- which is why both are checked here
  rather than left to be discovered.

  It must be somewhere the CA can write: readOnlyRootFilesystem defaults to
  true, so the data volume at persistence.mountPath is the only writable path
  in the pod. And it must be outside the cadir, because the server reserves
  that whole subtree against every file store -- a store overwrites its paths
  on every issuance, and pointed at the CA's own directory that destroys the
  CA key.

  The collision is that this chart sets cadir TO the mount (see
  vx-cadno.config above), so out of the box there is no path that satisfies
  both: outside the mount is unwritable, inside it is inside the cadir. Making
  a file store work therefore means narrowing cadir to a subdirectory first.
  Refusing here with that remedy is the whole point -- an operator who is told
  only "point it inside the mount" follows the advice and gets a pod that
  starts, refuses at startup, and CrashLoopBackOffs.

  Unlike a managed_certs file store, whose write failure is logged and retried,
  this one is fatal.
*/ -}}
{{- $files := dig "files" dict (include "vx-cadno.servingCertStore" . | fromJson) -}}
{{- $cadir := dig "cadir" "" $config | toString | trimSuffix "/" -}}
{{- range $field := list "cert" "key" "ca" -}}
{{- $path := dig $field "" $files | toString | trimSuffix "/" -}}
{{- if $path -}}
{{- if and (ne $path $mount) (not (hasPrefix (printf "%s/" $mount) $path)) -}}
{{- fail (printf "config.serving_cert.store.files.%s is %q, which is outside the volume mounted at %q, and the root filesystem is read-only by default so vx-cadno could not write there — unless you mounted that path yourself through extraVolumes, which this check cannot see. Unlike a managed certificate, an unwritable serving store is fatal: vx-cadno refuses to start rather than retrying. Use a Secret store, which is the better fit in Kubernetes and needs no volume — or put the pair at the mount root and set config.cadir to a subdirectory of it, since vx-cadno also refuses a store inside its cadir and will not create a directory of its own." $field $path $mount) -}}
{{- end -}}
{{- if and $cadir (or (eq $path $cadir) (hasPrefix (printf "%s/" $cadir) $path)) -}}
{{- fail (printf "config.serving_cert.store.files.%s is %q, which is inside the cadir (%q) — and vx-cadno refuses any file store there, because a store overwrites its paths on every issuance and those are vx-cadno's own files. By default this chart sets cadir to persistence.mountPath (%q), which is also the only writable path in the pod, so a file store needs config.cadir narrowed (for example %q/ca) and the pair kept at the mount root (%q/tls.crt, %q/tls.key) — the root rather than a subdirectory, because vx-cadno will not create one and an unwritable serving store stops it starting. A Secret store avoids all of this and is the better fit in Kubernetes." $field $path $cadir $mount $mount $mount $mount) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- $listen := dig "metrics_listen" "" $config -}}
{{- if and $listen (not .Values.metrics.enabled) -}}
{{- /*
  The server starts the exporter on any non-empty metrics_listen, whatever the
  chart's flag says — config outranks it, as everywhere else. But the container
  port, the Service port, the ServiceMonitor and the NetworkPolicy ingress rule
  are all gated on the flag, so this renders a pod exporting metrics that nothing
  can reach, with readiness green.
*/ -}}
{{- fail (printf "config.metrics_listen is %q, which starts the exporter, but metrics.enabled is false — so the chart renders no container port, no Service port, no ServiceMonitor and no NetworkPolicy rule for it, and nothing could scrape it. Set metrics.enabled: true (with metrics.host/metrics.port), or drop the config override." $listen) -}}
{{- end -}}
{{- if .Values.metrics.enabled -}}
{{- if $listen -}}
{{- $parts := splitList ":" $listen -}}
{{- $cfgMetricsPort := last $parts | int -}}
{{- if and $cfgMetricsPort (ne $cfgMetricsPort (.Values.metrics.port | int)) -}}
{{- fail (printf "config.metrics_listen is %q but metrics.port is %d, and metrics.port is what the container port, the Service and any ServiceMonitor use — so they would scrape a port nothing listens on, silently, while readiness stayed green. Set metrics.port to %d as well, or drop the config override." $listen (.Values.metrics.port | int) $cfgMetricsPort) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
  The server refuses to serve plain HTTP on a non-loopback address, because an
  on-path host could then inject forged certificates. Reproduce its condition
  so the operator is told at install time, with the same remedies, instead of
  watching the pod crash-loop.

  Only checked when the chart can see the whole configuration: a guard that
  fires on a configuration it cannot read is worse than no guard at all.

  The loopback forms are exactly the ones that work end to end. The server
  tests net.ParseIP(host).IsLoopback() or host == "localhost"
  (cmd/vx-cadno/main.go), which rejects the bracketed "[::1]"; and it builds
  its listen address as host + ":" + port, which turns a bare "::1" into the
  unparseable "::1:8140". That leaves 127.0.0.0/8 and localhost. Note that
  "[::]" — the chart's documented dual-stack spelling — is not loopback and
  correctly does not qualify.
*/}}
{{- if eq (include "vx-cadno.configFullyKnown" .) "true" -}}
{{/*
  Half a pair is refused by the server whatever the listen address and
  no_tls_required say, so it is checked on its own and before them. Not beside
  serving_cert: the conflict above has already refused either half there.
*/}}
{{- $tls := include "vx-cadno.tlsSources" . | fromJson -}}
{{- $tlsCert := dig "cert" "" $tls -}}
{{- $tlsKey := dig "key" "" $tls -}}
{{- if and $tlsCert (not $tlsKey) -}}
{{- fail (printf "vx-cadno will refuse to start: %s supplies a server TLS certificate but nothing supplies its key, and it needs both to serve TLS. Set config.tls_key (or VX_CADNO_TLS_KEY in env/extraEnv) as well, or use tls.existingSecret, which supplies both; to run without TLS, remove %s." $tlsCert $tlsCert) -}}
{{- end -}}
{{- if and $tlsKey (not $tlsCert) -}}
{{- fail (printf "vx-cadno will refuse to start: %s supplies a server TLS key but nothing supplies its certificate, and it needs both to serve TLS. Set config.tls_cert (or VX_CADNO_TLS_CERT in env/extraEnv) as well, or use tls.existingSecret, which supplies both; to run without TLS, remove %s." $tlsKey $tlsKey) -}}
{{- end -}}
{{- $host := dig "host" "" $config | toString -}}
{{/*
  An IPv6 address without brackets cannot be told from the port after it, so
  the server refuses either listen address spelled that way (#834). With
  metrics_listen that means a colon left over once the port is taken off.
*/}}
{{- if regexMatch `^[^\[]*:` $host -}}
{{- fail (printf "vx-cadno will refuse to start: the listen address %q has an IPv6 address without brackets, or a port, in it. Set listen.host to the address alone, with an IPv6 one in brackets, such as \"[::]\"." $host) -}}
{{- end -}}
{{- $metricsListen := dig "metrics_listen" "" $config | toString -}}
{{- if regexMatch `^[^\[]*:.*:` $metricsListen -}}
{{- fail (printf "vx-cadno will refuse to start: the metrics listen address %q has an IPv6 address without brackets in it. Set metrics.host to the address in brackets, such as \"[::]\"." $metricsListen) -}}
{{- end -}}
{{- $loopback := or (hasPrefix "127." $host) (eq $host "localhost") -}}
{{- if and (ne (include "vx-cadno.tlsConfigured" .) "true") (not (dig "no_tls_required" false $config)) (not $loopback) -}}
{{- fail (printf "vx-cadno will refuse to start: no server TLS certificate is configured and the listen address (%s) is not loopback, which it rejects as vulnerable to certificate injection.\n\nSet one of:\n  tls.existingSecret       a kubernetes.io/tls Secret holding the server certificate (recommended; Puppet agents require HTTPS)\n  config.tls_cert/tls_key  paths to a certificate you mount yourself\n  config.serving_cert      let vx-cadno issue and renew its own, into a Secret or a file pair\n  env/extraEnv             VX_CADNO_TLS_CERT and VX_CADNO_TLS_KEY, to feed those paths in from a Secret\n  config.no_tls_required   true, only behind a trusted TLS proxy that re-originates TLS\n  listen.host              127.0.0.1 or localhost, for a sidecar-only deployment" $host) -}}
{{- end -}}
{{- end -}}

{{/*
  v1.0.0-beta2 renamed the OPENVOX_CA_* variables to VX_CADNO_*, and the
  program refuses to start while one of the old names is set, so a values file
  carried over from beta1 would otherwise install cleanly and crash-loop the
  new pod. Refused here instead, by the program's own rule: a name in the
  settings' shape (uppercase, digits and underscores), set to something,
  that is neither the CLI's prefix (OPENVOX_CA_CTL_, which the program leaves
  to the CLI) nor a Kubernetes service-link variable. A valueFrom has no value
  the chart can read, so it counts as set. envFrom is refused by its prefix,
  since the keys behind it are the Secret's or ConfigMap's.
*/}}
{{- $retired := list -}}
{{- $linkName := `_(SERVICE_HOST|SERVICE_PORT(_[A-Z0-9_]+)?|PORT_[0-9]+_(TCP|UDP|SCTP)(_PROTO|_PORT|_ADDR)?)$` -}}
{{- $candidates := list -}}
{{- range $name, $value := .Values.env -}}
{{- $candidates = append $candidates (dict "name" $name "value" (toString $value) "set" (ne (toString $value) "")) -}}
{{- end -}}
{{- range .Values.extraEnv -}}
{{- $candidates = append $candidates (dict "name" (toString .name) "value" (toString (.value | default "")) "set" (or (ne (toString (.value | default "")) "") (hasKey . "valueFrom"))) -}}
{{- end -}}
{{- range $candidates -}}
{{- $name := .name -}}
{{- if and .set (hasPrefix "OPENVOX_CA_" $name) (not (hasPrefix "OPENVOX_CA_CTL_" $name)) (regexMatch `^[A-Z][A-Z0-9_]*$` $name) -}}
{{- $link := or (regexMatch $linkName $name) (and (hasSuffix "_PORT" $name) (regexMatch `^(tcp|udp|sctp)://` .value)) -}}
{{- if not $link -}}
{{- $retired = append $retired (printf "%s to VX_CADNO_%s" $name (trimPrefix "OPENVOX_CA_" $name)) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if $retired -}}
{{- fail (printf "env or extraEnv sets a variable under the prefix v1.0.0-beta2 retired, and the pod would refuse to start on it. Rename %s (see docs/upgrading.md)." (join ", " (uniq (sortAlpha $retired)))) -}}
{{- end -}}
{{- range .Values.envFrom -}}
{{- $prefix := toString (.prefix | default "") -}}
{{- if and (hasPrefix "OPENVOX_CA_" $prefix) (not (hasPrefix "OPENVOX_CA_CTL_" $prefix)) -}}
{{- fail (printf "envFrom gives the prefix %q, which v1.0.0-beta2 retired, and the pod would refuse to start on the variables it produces. Use %q (see docs/upgrading.md)." $prefix (printf "VX_CADNO_%s" (trimPrefix "OPENVOX_CA_" $prefix))) -}}
{{- end -}}
{{- end -}}

{{/*
  The images moved from voxpupuli/openvox-ca to voxpupuli/vx-cadno in
  v1.0.0-beta2, and nothing new is published under the old name. A release
  upgraded with --reuse-values keeps the old repository, and with no tag set
  the chart asks it for this chart's appVersion, which it will never have:
  under the Recreate strategy the running pod is stopped and the new one never
  pulls. A tag or digest of the operator's own is left alone, since an old
  release pinned there still exists. Any registry counts, not only ghcr.io: a
  mirror or pull-through cache serves only what was published upstream. So
  does any spelling of the repository that ends in voxpupuli/openvox-ca, with
  a cache's project prefix in front, or the registry written into it.
*/}}
{{- if and (regexMatch "(^|/)voxpupuli/openvox-ca$" (toString .Values.image.repository)) (not .Values.image.tag) (not .Values.image.digest) -}}
{{- fail (printf "image.repository is %s, the old voxpupuli/openvox-ca image, where nothing is published after v1.0.0-beta1, and with no image.tag the chart would pull this chart's version from it, which does not exist. Set image.repository: voxpupuli/vx-cadno, keeping any mirror prefix in front of it. helm upgrade --reuse-values keeps the repository a release was installed with; use --reset-then-reuse-values instead. See https://github.com/voxpupuli/vx-cadno/blob/main/docs/upgrading/kubernetes.md#helm-chart-renamed-to-vx-cadno" .Values.image.repository) -}}
{{- end -}}

{{/*
  Service links put a Docker-link variable into the pod for every Service in
  the namespace, named after the Service: one called vx-cadno yields
  VX_CADNO_PORT=tcp://<clusterIP>:8140. vx-cadno reads VX_CADNO_PORT as
  its listen port and refuses a value that is not a number, so the pod would
  crash-loop on its own Service. So a release whose Service is named
  vx-cadno (`helm install vx-cadno`, or a fullnameOverride of vx-cadno) is
  refused here, at install, rather than at startup. A Service kept at
  openvox-ca by nameOverride sets OPENVOX_CA_* links, which vx-cadno leaves
  alone: it skips service-link variables when it refuses the old prefix.
  Another Service named vx-cadno in
  the namespace would crash-loop the pod the same way, and the chart cannot
  see it, which is why enableServiceLinks defaults to false.
*/}}
{{- if .Values.enableServiceLinks -}}
{{- $linkPrefix := include "vx-cadno.fullname" . | upper | replace "-" "_" | replace "." "_" -}}
{{- if eq $linkPrefix "VX_CADNO" -}}
{{- fail (printf "enableServiceLinks is true and this release's Service is named %q, so Kubernetes would set VX_CADNO_PORT=tcp://<clusterIP>:<port> in the pod. vx-cadno reads VX_CADNO_PORT as its listen port and refuses to start on a value that is not a number. Leave enableServiceLinks false (the default), or give the release another name or a fullnameOverride." (include "vx-cadno.fullname" .)) -}}
{{- end -}}
{{- end -}}

{{/*
  A route pointed at the metrics port when the exporter is off installs
  cleanly and then routes to a Service port that was never created.
*/}}
{{- if not .Values.metrics.enabled -}}
{{- range $name, $route := dict "ingress" .Values.ingress "gateway.tlsRoute" .Values.gateway.tlsRoute "gateway.httpRoute" .Values.gateway.httpRoute -}}
{{- if and $route.enabled (eq $route.backendPort "metrics") -}}
{{- fail (printf "%s.backendPort is \"metrics\", but metrics.enabled is false, so the Service has no metrics port to route to. Set metrics.enabled: true, or point it at \"https\"." $name) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
  TLSRoute has required hostnames since v1alpha3, while the chart's default is
  an empty list, so enabling the route alone renders one the API server
  refuses. v1alpha2 is the only version that takes a route without them, so it
  alone is let through, and any other is held to the stricter rule.
*/}}
{{- if .Values.gateway.tlsRoute.enabled -}}
{{- if and (not .Values.gateway.tlsRoute.hostnames) (ne .Values.gateway.tlsRoute.apiVersion "gateway.networking.k8s.io/v1alpha2") -}}
{{- fail (printf "gateway.tlsRoute.enabled is true, but gateway.tlsRoute.hostnames is empty, and a TLSRoute in %s needs at least one. Set gateway.tlsRoute.hostnames to the names agents connect to." .Values.gateway.tlsRoute.apiVersion) -}}
{{- end -}}
{{- end -}}

{{/*
  Binding the export Role to the namespace's default ServiceAccount would
  hand create/patch on every Secret in the namespace to every pod in it.
*/}}
{{- if eq (include "vx-cadno.exportRBACRendered" .) "true" -}}
{{- if eq (include "vx-cadno.serviceAccountName" .) "default" -}}
{{- fail "kubernetesExport.rbac.create would bind the export Role to the namespace's default ServiceAccount, granting create/patch on Secrets to every pod in the namespace. Set serviceAccount.create: true, or serviceAccount.name to a dedicated account." -}}
{{- end -}}
{{- end -}}

{{/*
  The same refusal for the managed-certificate Role, which is worse to hand out
  by accident: it carries `get` as well, so every pod in the namespace could
  read the private keys of the certificates this CA issues -- including OpenVox
  Server's, which is an admin credential for this CA.

  Its own `if` rather than an `or` with the export's, so the message names the
  setting the operator actually set.
*/}}
{{- if eq (include "vx-cadno.managedCertRBACRendered" .) "true" -}}
{{- if eq (include "vx-cadno.serviceAccountName" .) "default" -}}
{{- fail "managedCerts.rbac.create would bind the managed-certificate Role to the namespace's default ServiceAccount, granting get/create/patch on those Secrets to every pod in the namespace -- which means every pod could read the private keys vx-cadno issues. Set serviceAccount.create: true, or serviceAccount.name to a dedicated account." -}}
{{- end -}}
{{- end -}}

{{/*
  The ClusterRole scope grants create on Secrets in every namespace, and create
  cannot be narrowed by resourceNames. create on Secrets is enough to mint a
  kubernetes.io/service-account-token Secret for any ServiceAccount in scope, so
  cluster-wide it reaches kube-system's. Nothing needs it: the Role scope binds
  into the release namespace, where a target without a namespace lands, and
  into each namespace listed in rbac.namespaces, which together cover every
  target the exporter can name. So the cluster-wide grant renders only once the
  operator has said in values that they accept it — a NOTES warning alone never
  reaches helm template, Argo CD or Flux.

  Keyed on exportRBACRendered, like the export's default-ServiceAccount refusal,
  so it fires exactly when rbac.yaml would render the ClusterRole and never when
  it renders nothing.

  Only a real boolean true allows it. Any non-empty string is true to a
  template, so a quoted "false" would otherwise allow the grant wherever schema
  validation is skipped — the schema's boolean type is the first refusal, not
  the only one.
*/}}
{{- $allowClusterWide := .Values.kubernetesExport.rbac.allowClusterWideSecretCreate -}}
{{- $allowClusterWide = and (kindIs "bool" $allowClusterWide) $allowClusterWide -}}
{{- if and (eq (include "vx-cadno.exportRBACRendered" .) "true") (eq .Values.kubernetesExport.rbac.scope "ClusterRole") (not $allowClusterWide) -}}
{{- fail "kubernetesExport.rbac.scope: ClusterRole would grant the vx-cadno ServiceAccount create on Secrets and ConfigMaps in every namespace. create cannot be narrowed to the export targets, and create on Secrets lets the holder mint a token for any ServiceAccount in the cluster, kube-system included. Set kubernetesExport.rbac.scope: Role and list each namespace you export into under kubernetesExport.rbac.namespaces, or set kubernetesExport.rbac.allowClusterWideSecretCreate: true to allow the cluster-wide grant." -}}
{{- end -}}

{{/*
  extraConfigFiles is emitted into the same ConfigMap `data` map as the files the
  chart renders, and it is ranged last, so a colliding key produces two entries
  of one name and the operator's wins. Then every decision the chart made — the
  TLS precondition, the probe scheme, the token, export RBAC — was computed from
  a config.yaml the pod never reads, which is the failure existingConfigMap and a
  --config in extraArgs are both treated as unknown to avoid. For puppet-server
  the substituted file is the mTLS admin allow list, and it escapes the
  entry-by-entry validation applied to puppetServers below.

  The set is derived from what configMapData will actually emit, not hardcoded:
  puppet-server and autosign.conf are conditional, and existingConfigMap renders
  no ConfigMap at all, so a fixed list refused working configurations —
  puppetServers left empty with the allow list supplied by hand, say — and
  pushed the operator toward existingConfigMap, which is a worse posture (no
  config checksum, and the export grant widens to unnarrowed patch).

  The shape is checked first, and that is the load-bearing half. Comparing the
  key against a name set is comparing a Go string to something that gets
  interpolated raw into YAML, so equality here is not YAML's equality: a padded
  key parses back to the trimmed name, a key wrapped in quotes parses to the
  unquoted name, and a key containing a newline injects a whole extra entry
  because the block is re-indented. Two attempts at enumerating those spellings
  were both bypassed. So the key must look like a ConfigMap key, and it is quoted
  where it is emitted, so a hostile key cannot contribute YAML structure even if
  this guard is edited badly later.

  The rule is Kubernetes' own IsConfigMapKey: the character set, a 253-character
  cap, and three exclusions a bare character class misses — ".", ".." and any
  name beginning "..". Those pass a character-class check and render a manifest
  the API server then refuses.
*/}}
{{- $rendered := dict -}}
{{- if not .Values.existingConfigMap -}}
{{- $_ := set $rendered "config.yaml" true -}}
{{- if .Values.puppetServers -}}{{- $_ := set $rendered "puppet-server" true -}}{{- end -}}
{{- if .Values.autosign.patterns -}}{{- $_ := set $rendered "autosign.conf" true -}}{{- end -}}
{{- end -}}
{{- range $name, $body := .Values.extraConfigFiles -}}
{{- if or (not (regexMatch "^[-._a-zA-Z0-9]{1,253}$" $name)) (eq $name ".") (eq $name "..") (hasPrefix ".." $name) -}}
{{- fail (printf "extraConfigFiles key %q is not a valid ConfigMap key: at most 253 of letters, digits, '-', '_' and '.', and not '.', '..' or a name beginning '..'. Whitespace, quotes and newlines are refused outright because YAML folds such a key onto a different one, which is how a name that looked distinct came to replace a file the chart renders." $name) -}}
{{- end -}}
{{- if hasKey $rendered $name -}}
{{- fail (printf "extraConfigFiles key %q is one the chart renders into the same ConfigMap, and yours would silently take its place. Use existingConfigMap for a config.yaml of your own, puppetServers for the admin allow list, or autosign.patterns for autosign.conf." $name) -}}
{{- end -}}
{{- end -}}

{{/*
  A ServiceMonitor for an exporter that is switched off scrapes nothing.
*/}}
{{- if and .Values.metrics.serviceMonitor.enabled (not .Values.metrics.enabled) -}}
{{- fail "metrics.serviceMonitor.enabled requires metrics.enabled: the exporter is off, so there is nothing to scrape." -}}
{{- end -}}

{{/*
  An autoscaler with no metric configured does not autoscale: it pins the
  replica count at minReplicas and reports healthy while doing it.
*/}}
{{- if .Values.autoscaling.enabled -}}
{{- if not (or .Values.autoscaling.targetCPUUtilizationPercentage .Values.autoscaling.targetMemoryUtilizationPercentage .Values.autoscaling.metrics) -}}
{{- fail "autoscaling.enabled is set but no metric is configured, so the HorizontalPodAutoscaler would hold the replica count at minReplicas rather than scale. Set autoscaling.targetCPUUtilizationPercentage, targetMemoryUtilizationPercentage, or metrics." -}}
{{- end -}}
{{/*
  The API server refuses an HPA whose minReplicas is above its maxReplicas, at
  apply time — after Helm has created everything ordered before it, and with
  Argo CD or Flux as a partial sync. Lowering maxReplicas alone reaches this
  from the defaults (minReplicas: 2), and the remedy the filesystem refusal
  below gives used to lead there.
*/}}
{{- if gt (int .Values.autoscaling.minReplicas) (int .Values.autoscaling.maxReplicas) -}}
{{- fail (printf "autoscaling.minReplicas is %d but autoscaling.maxReplicas is %d, and the API server refuses a HorizontalPodAutoscaler whose minimum is above its maximum. Lower minReplicas or raise maxReplicas." (int .Values.autoscaling.minReplicas) (int .Values.autoscaling.maxReplicas)) -}}
{{- end -}}
{{- end -}}

{{/*
  The filesystem and sqlite backends support exactly one running instance:
  nothing reconciles the serial index, OCSP cache and cached CRL that each
  process holds. A second replica either fails on the store-wide instance lock
  and crash-loops, never starts because the ReadWriteOnce volume is attached to
  another node, or — on an emptyDir — bootstraps a CA of its own and signs
  half the fleet's certificates with a different key. This used to be a NOTES
  warning, which helm template, Argo CD and Flux never show.

  Under autoscaling the bound is maxReplicas, since the autoscaler may scale up
  to it at any time. Checked only when the chart can see the backend:
  vx-cadno.storageBackend returns nothing when it cannot, and the NOTES
  warning covers those configurations.
*/}}
{{- $kind := include "vx-cadno.storageBackend" . -}}
{{- if has $kind (list "filesystem" "sqlite") -}}
{{- if and .Values.autoscaling.enabled (gt (int .Values.autoscaling.maxReplicas) 1) -}}
{{- fail (printf "autoscaling.maxReplicas is %d, but the %s storage backend supports exactly one running instance: a second replica crash-loops on the store lock, cannot attach a ReadWriteOnce volume, or on an emptyDir bootstraps a CA certificate and key of its own. Set autoscaling.enabled: false with replicaCount: 1, or move vx-cadno to postgres, mysql, etcd or redis — see https://github.com/voxpupuli/vx-cadno/blob/main/docs/storage-backends.md. The chart reads the backend from config.storage_backend, VX_CADNO_STORAGE_BACKEND in env or extraEnv, and --storage-backend in extraArgs, and an unset one is filesystem; if a command wrapper supplies it some other way, set config.storage_backend too." (int .Values.autoscaling.maxReplicas) $kind) -}}
{{- else if and (not .Values.autoscaling.enabled) (gt (int .Values.replicaCount) 1) -}}
{{- fail (printf "replicaCount is %d, but the %s storage backend supports exactly one running instance: a second replica crash-loops on the store lock, cannot attach a ReadWriteOnce volume, or on an emptyDir bootstraps a CA certificate and key of its own. Set replicaCount: 1, or move vx-cadno to postgres, mysql, etcd or redis — see https://github.com/voxpupuli/vx-cadno/blob/main/docs/storage-backends.md. The chart reads the backend from config.storage_backend, VX_CADNO_STORAGE_BACKEND in env or extraEnv, and --storage-backend in extraArgs, and an unset one is filesystem; if a command wrapper supplies it some other way, set config.storage_backend too." (int .Values.replicaCount) $kind) -}}
{{- end -}}
{{- end -}}

{{/*
  With dnsPolicy: Default the pod resolves through the node's own resolvers,
  not the cluster's, so a restricted egress policy that sends DNS only to the
  kube-dns pods drops every lookup the CA makes: the storage backend, OpenBao
  and the export targets all time out, and nothing in the CA's log names the
  policy. The chart holds every value involved, so it refuses rather than
  renders. Only when every peer in dns.to is the kube-dns pods, which is what
  the default carries: a list that names anything else as well may reach the
  node's resolver, and the chart cannot tell an ipBlock that does from one that
  does not.
*/}}
{{- if and .Values.networkPolicy.enabled .Values.networkPolicy.egress.enabled (eq (.Values.dnsPolicy | toString) "Default") -}}
{{- $peers := dig "dns" "to" list .Values.networkPolicy.egress -}}
{{- $onlyKubeDNS := gt (len $peers) 0 -}}
{{- range $peer := $peers -}}
{{- if ne (dig "podSelector" "matchLabels" "k8s-app" "" $peer | toString) "kube-dns" }}{{ $onlyKubeDNS = false }}{{ end -}}
{{- end -}}
{{- if $onlyKubeDNS -}}
{{- fail "dnsPolicy is Default, so the pod resolves names through the node's own resolvers, but networkPolicy.egress.dns.to names only the kube-dns pods, which such a pod never queries, so every lookup vx-cadno makes would be dropped. Replace them under networkPolicy.egress.dns.to with the node's resolvers (an ipBlock for each), set it to [] to allow DNS to any destination, or leave dnsPolicy at the cluster default." -}}
{{- end -}}
{{- end -}}

{{/*
  puppetServers and autosign.patterns are written one per line into the config
  ConfigMap, and extraConfigFiles bodies are indented into it. Anything YAML
  treats as a line break ends the block scalar early and injects a key of its
  own — and the entries in question are the mTLS admin allow list and the
  autosign allow list, so a mangled one fails open.

  Checking for "\n" alone is not enough, which is how this was got round a
  fourth time. sprig's indent/nindent split on "\n" only, while every YAML
  parser in the path also breaks on CR, NEL (U+0085), LS (U+2028) and PS
  (U+2029) — see is_break in the go-yaml the server itself uses. So an
  unindented continuation lands at the data-key column and wins by
  last-key-wins: a body carrying a bare CR replaced the admin allow list
  outright, with every chart decision still computed from the config.yaml the
  pod no longer reads.
*/}}
{{- $yamlBreaks := "[\\r\\x{0085}\\x{2028}\\x{2029}]" -}}
{{- range $list := list .Values.puppetServers .Values.autosign.patterns -}}
{{- range $entry := $list -}}
{{- if or (contains "\n" ($entry | toString)) (regexMatch $yamlBreaks ($entry | toString)) (not (trim ($entry | toString))) -}}
{{- fail (printf "puppetServers and autosign.patterns entries must each be a single non-empty line, with no carriage return or Unicode line separator; got %q" $entry) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- range $name, $body := .Values.extraConfigFiles -}}
{{- if regexMatch $yamlBreaks ($body | toString) -}}
{{- fail (printf "extraConfigFiles %q contains a carriage return or a Unicode line separator. Those are not re-indented into the ConfigMap, so the text after one would land at the data-key column and could take the place of a file the chart renders. Use plain newlines." $name) -}}
{{- end -}}
{{- end -}}

{{/*
  `config` is written verbatim into a ConfigMap, which anyone allowed to read
  ConfigMaps in the namespace can read, and which neither Secret RBAC nor
  Secret encryption at rest covers. So a credential set there is refused rather
  than rendered. vx-cadno also reads each of these from a VX_CADNO_*
  variable, and the environment outranks the config file, so extraEnv with
  valueFrom.secretKeyRef is the remedy.

  One entry per config key that can hold a credential inline, mapped to what
  replaces it. OpenBao has none: its secret_id and token are only ever read
  from files, and approle_role_id is an identifier the docs set inline — the
  approle method refuses to start without approle_secret_id_file, so a role_id
  never authenticates on its own.

  A new server setting that can hold a credential inline needs an entry here
  and a reject case in chart:test; AGENTS.md says so too.
  sql_dsn counts only when it carries a password — see vx-cadno.dsnHasPassword
  — because a DSN without one is not a secret, and SQLite's is a file path.

  Not checked with existingConfigMap, where `config` reaches no object at all.
  The value itself is never echoed, since the error lands in CI logs.
*/}}
{{- if not .Values.existingConfigMap -}}
{{- $credentials := dict -}}
{{- $_ := set $credentials "etcd_password" "VX_CADNO_ETCD_PASSWORD" -}}
{{- $_ := set $credentials "redis_password" "VX_CADNO_REDIS_PASSWORD" -}}
{{- $_ := set $credentials "redis_sentinel_password" "VX_CADNO_REDIS_SENTINEL_PASSWORD" -}}
{{- $_ := set $credentials "sql_dsn" "VX_CADNO_SQL_DSN from a Secret holding the whole DSN, or with the password as $(VAR) set from a Secret earlier in extraEnv (percent-encoded, for a URL), or sql_dsn_file pointing at the Secret mounted as a file" -}}
{{- $found := list -}}
{{- range $key, $remedy := $credentials -}}
{{- $value := index $config $key -}}
{{- if and (not (kindIs "invalid" $value)) (ne (toString $value) "") -}}
{{- if or (ne $key "sql_dsn") (eq (include "vx-cadno.dsnHasPassword" (dict "dsn" (toString $value) "backend" (dig "storage_backend" "" $config | toString))) "true") -}}
{{- $found = append $found (printf "  config.%s: set %s instead" $key $remedy) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if $found -}}
{{- fail (printf "config holds a credential the chart would write in clear text into its ConfigMap, where anyone allowed to read ConfigMaps in the namespace can read it. Keep it in a Secret, drop it from config, and feed it in through extraEnv with valueFrom.secretKeyRef — environment variables outrank the config file:\n%s\nSee https://github.com/voxpupuli/vx-cadno/blob/main/docs/helm-chart.md#how-the-chart-is-configured for a worked example." (join "\n" $found)) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Whether a sql_dsn carries a password. Takes a dict: "dsn", and "backend", the
configured storage_backend.

Both drivers the server uses put the password between the first colon and an
@: pgdriver's URLs (postgres://, postgresql://, unix://) through net/url, and
go-sql-driver's user:password@tcp(host)/db. Mirroring either split exactly lets
a malformed DSN through: a password carrying an unencoded / (or, in a URL, ?
or #), or a user part carrying an @, cuts the driver's userinfo short, and
although the server cannot use that DSN the ConfigMap would hold the password
all the same. So this asks one question instead: is there a colon followed by
text anywhere before the DSN's last @? An empty password ("user:@host") is not
a secret.

A URL's scheme is set aside first, since its colon is not a separator, but only
for those three schemes and only when the backend is not mysql or mariadb: the
server picks the driver from storage_backend, not from the DSN, and to
go-sql-driver "postgres://x@tcp(db)/ca" is user "postgres" with password "//x".
Keying on those schemes rather than on any "scheme://" keeps a MySQL password
that begins with // from being read as a URL when the backend is set some other
way, such as VX_CADNO_STORAGE_BACKEND.

The cost is one class of false refusal: a DSN with an @ after its host, in a
database name or a query value, is refused when a port or any other colon comes
before that @, although it works. That is the direction to err in, and moving
such a DSN into extraEnv is harmless.

SQLite's DSN is a file path, which may hold an @ and starts "file:", so with a
sqlite backend a "file:" DSN faces only the password= check below; a bare path
needs no exemption, having no colon before its @. Both conditions are needed: the backend comes from
`config`, which VX_CADNO_STORAGE_BACKEND outranks, so a postgres or MySQL DSN
left beside a sqlite backend is still judged as one. Without a sqlite backend,
a file: path containing @ falls into the class above.

A password= parameter counts wherever it appears, sslpassword included, and
with spaces around the = as libpq's keyword/value form allows: no driver here
takes a password that way, but the ConfigMap would hold it all the same. Only
an empty value is not a secret.

Returns "true", or nothing.
*/}}
{{- define "vx-cadno.dsnHasPassword" -}}
{{- $dsn := .dsn -}}
{{- $backend := include "vx-cadno.backendKind" .backend -}}
{{- $userinfo := "" -}}
{{- if not (and (eq $backend "sqlite") (hasPrefix "file:" $dsn)) -}}
{{- $rest := $dsn -}}
{{- if and (ne $backend "mysql") (regexMatch "(?i)^(postgres|postgresql|unix)://" $dsn) -}}
{{- $rest = regexReplaceAll "(?s)^[^:]*://" $dsn "" -}}
{{- end -}}
{{- if contains "@" $rest -}}
{{- $userinfo = regexReplaceAll "(?s)^(.*)@.*$" $rest "${1}" -}}
{{- end -}}
{{- end -}}
{{- if or (regexMatch "(?s)^[^:]*:." $userinfo) (regexMatch "(?i)password\\s*=\\s*[^&\\s]" $dsn) -}}true{{- end -}}
{{- end -}}

{{/*
The names the exporter will apply to, gathered from the merged config so that
targets supplied through config.kubernetes_export count too.

Returns the literal string "unknown" — distinct from an empty list — when the
export config is not the chart's to read, because the two mean opposite things
to the caller: "no targets, so grant nothing" versus "unknown targets, so grant
everything". A marker rather than a JSON null because Helm's fromJson rejects
anything that is not an object, so the caller has to test before decoding
anyway.
*/}}
{{- define "vx-cadno.exportTargetNames" -}}
{{- /*
  Keyed on configFileKnown, not existingConfigMap alone and not configFullyKnown.
  Testing existingConfigMap alone left `args` and a --config in extraArgs with a
  create-only Role, so an exporter whose real config carries targets was refused
  on its first patch with readiness green. But widening to configFullyKnown
  over-corrected: it counts envFrom, which cannot carry export targets —
  kubernetes_export exists only as a YAML key, applyServerEnv has no variable for
  it, and the chart always passes its own --config, which outranks
  VX_CADNO_CONFIG. So envFrom would have widened patch from the configured names
  to every Secret and ConfigMap in scope, including the TLS and CA-key Secrets,
  on the chart's own documented way to feed a DSN in from a Secret.

  The question here is narrower than configFullyKnown's: not "can the chart read
  the configuration" but "might the server be reading a different file".
*/ -}}
{{- if ne (include "vx-cadno.configFileKnown" .) "true" -}}
unknown
{{- else -}}
{{- $config := include "vx-cadno.config" . | fromYaml -}}
{{- $names := list -}}
{{- range (dig "kubernetes_export" "targets" list $config) -}}
{{- with (dig "metadata" "name" "" .) -}}
{{- $names = append $names . -}}
{{- end -}}
{{- end -}}
{{- $names | uniq | sortAlpha | toJson -}}
{{- end -}}
{{- end -}}

{{/*
The export Role's rules, shared by both scopes.

One definition because the ClusterRole and the Role branches of rbac.yaml need
the identical grant, and they held byte-for-byte copies of it. A narrowing
applied to one and not the other would leave `rbac.scope: Role` and
`rbac.scope: ClusterRole` granting different permissions for the same
configuration — silently, since the tests pin each branch's behaviour
separately and nothing asserted the two stayed in step. That is the same
one-setting-decided-in-two-places shape as the export Role's own gate, which
opened a privilege escalation earlier on this branch.

Three outcomes, and the middle one is why an empty resourceNames list is never
emitted: RBAC reads an absent list as every resource, so "no targets" has to
mean no patch rule at all rather than an unrestricted one.
*/}}
{{- define "vx-cadno.exportRules" -}}
{{- $rawNames := include "vx-cadno.exportTargetNames" . -}}
{{- $unknownTargets := eq $rawNames "unknown" -}}
{{- $names := list -}}
{{- if not $unknownTargets }}{{ $names = fromJsonArray $rawNames }}{{ end -}}
rules:
  # create cannot be restricted by resourceNames — the object has no name yet
  # at admission time — but patch can, so overwriting an *existing* Secret is
  # held to the objects actually configured as export targets. Names come from
  # the merged config, so targets set through config.kubernetes_export count.
  - apiGroups: [""]
    resources: ["secrets", "configmaps"]
    verbs: ["create"]
  {{- if $names }}
  - apiGroups: [""]
    resources: ["secrets", "configmaps"]
    verbs: ["patch"]
    resourceNames:
      {{- toYaml $names | nindent 6 }}
  {{- else if $unknownTargets }}
  # The export config lives somewhere the chart does not render, so the target
  # names are unknown and patch cannot be narrowed. Grant it in full, visibly,
  # rather than appearing to restrict something.
  - apiGroups: [""]
    resources: ["secrets", "configmaps"]
    verbs: ["patch"]
  {{- end }}
  {{- /*
    Otherwise: export is on but no target is configured, so the exporter will
    never apply anything and needs no patch rule at all.
  */}}
{{- end -}}

{{/*
The post-install notes.

Held in a named template rather than inline in NOTES.txt so that they can be
rendered — and therefore asserted — offline. `helm template` does not evaluate
NOTES.txt at all, and `helm install --dry-run` reaches for a cluster on Helm 3,
so a probe template that includes this is the only portable way to test the
warnings. They were the operator-facing half of a defect once already.
*/}}
{{- define "vx-cadno.notes" -}}
{{- $fullName := include "vx-cadno.fullname" . -}}
{{- $namespace := include "vx-cadno.namespace" . -}}
{{- $config := include "vx-cadno.config" . | fromYaml -}}
{{- /*
  The backend the server will run with where the chart can see it, and
  otherwise the one the chart's own config names: the notes describe the
  deployment, and an operator with the backend in a Secret still wants the
  persistence warning about the config they wrote.
*/ -}}
{{- $resolvedBackend := include "vx-cadno.storageBackend" . -}}
{{- $backend := $resolvedBackend | default (include "vx-cadno.backendKind" (dig "storage_backend" "" $config)) -}}
{{- $tls := eq (include "vx-cadno.tlsConfigured" .) "true" -}}
{{- $replicas := ternary (int .Values.autoscaling.maxReplicas) (int .Values.replicaCount) .Values.autoscaling.enabled -}}
{{- $autosign := dig "autosign_config" "" $config | toString -}}
vx-cadno {{ .Chart.AppVersion }} has been deployed as {{ $fullName }} in namespace {{ $namespace }}.

Image:           {{ include "vx-cadno.image" . }}
Storage backend: {{ $backend }}
Service:         {{ $fullName }}.{{ $namespace }}.svc:{{ .Values.service.port }}

Watch it come up:

  kubectl --namespace {{ $namespace }} rollout status deployment/{{ $fullName }}

Fetch the CA certificate once it is ready:

  kubectl --namespace {{ $namespace }} port-forward svc/{{ $fullName }} 8140:{{ .Values.service.port }}
  curl {{ if $tls }}-k https{{ else }}http{{ end }}://localhost:8140/puppet-ca/v1/certificate/ca

{{- if not $tls }}

WARNING: no server TLS certificate is configured, so vx-cadno is serving
plain HTTP. Puppet agents require HTTPS, and every endpoint authenticated by
client certificate — signing, revoking, listing — is unavailable. This is only
safe behind a proxy that terminates TLS and re-originates it to the pod. Set
tls.existingSecret to a kubernetes.io/tls Secret to serve TLS directly.
{{- end }}
{{- if and (has $backend (list "filesystem" "sqlite")) (not .Values.persistence.enabled) }}

WARNING: the {{ $backend }} backend keeps all of vx-cadno's state — including
the CA private key — in {{ .Values.persistence.mountPath }},
but persistence is disabled, so that directory is an emptyDir. The CA key and
certificate will be regenerated from scratch on every restart and previously
issued certificates will stop verifying. Set persistence.enabled: true, or
switch to an external storage backend.
{{- end }}
{{- /*
  Where the chart can see the backend, vx-cadno.validate has already refused
  this and the notes never render, so the warning only ever reaches the
  configurations it cannot judge.
*/}}
{{- if and (has $backend (list "filesystem" "sqlite")) (gt $replicas 1) }}

WARNING: {{ if .Values.autoscaling.enabled }}autoscaling may run up to {{ $replicas }} replicas{{ else }}replicaCount is {{ $replicas }}{{ end }}, and as far as this chart
can see the backend is {{ $backend }}, which supports exactly one running instance.
The chart cannot see the backend the server will actually use (existingConfigMap,
args, envFrom, a --config in extraArgs, a backend fed in from a Secret or
ConfigMap or through a $(NAME) reference, or a --storage-backend whose value is
a separate argument), so it has not refused this. If it is filesystem or sqlite, run one replica; use postgres,
mysql, etcd, or redis to run more than one — see
https://github.com/voxpupuli/vx-cadno/blob/main/docs/storage-backends.md
{{- end }}
{{- if eq $autosign "true" }}

WARNING: autosigning is set to "true", so every CSR that reaches vx-cadno
is signed without review. Anyone who can reach the API can obtain a valid
certificate for any name. Use this in development only.
{{- end }}
{{- if .Values.gateway.httpRoute.enabled }}

WARNING: gateway.httpRoute is enabled. An HTTPRoute makes the Gateway terminate
TLS, so vx-cadno never sees an agent's client certificate and every endpoint
authenticated by one — signing, revoking, listing — stops authenticating. Use
gateway.tlsRoute for agent traffic, which passes the connection through intact,
and keep the HTTPRoute for the anonymous endpoints (CRL, OCSP, health) only.
{{- end }}
{{- if and (eq (include "vx-cadno.exportRBACRendered" .) "true") (eq .Values.kubernetesExport.rbac.scope "ClusterRole") }}

WARNING: Kubernetes export RBAC was created as a ClusterRole, so the vx-cadno
ServiceAccount holds create on Secrets and ConfigMaps in every namespace. That
is enough to mint a token for any ServiceAccount in the cluster, kube-system
included. kubernetesExport.rbac.allowClusterWideSecretCreate allowed this;
kubernetesExport.rbac.scope: Role with each target namespace listed in
kubernetesExport.rbac.namespaces confines it to those namespaces.
{{- end }}
{{- if and (eq (include "vx-cadno.exportRBACRendered" .) "true") (eq (include "vx-cadno.exportTargetNames" .) "unknown") }}

WARNING: Kubernetes export RBAC was created with {{ if eq .Values.kubernetesExport.rbac.scope "ClusterRole" }}cluster-wide{{ else }}namespace-wide{{ end }} patch on every
Secret and ConfigMap in scope. The chart cannot read the configuration that names
the export targets{{ if .Values.existingConfigMap }} (existingConfigMap){{ else }} (args, or a --config in extraArgs){{ end }}, so it
cannot narrow the grant to their names.
{{- if .Values.existingConfigMap }}
To restrict it, move the targets into kubernetesExport.targets, or drop
kubernetesExport.rbac.create and manage the Role yourself with an explicit
resourceNames list.
{{- else }}
Moving the targets into kubernetesExport.targets will not help while the config
stays unreadable — drop kubernetesExport.rbac.create and manage the Role yourself
with an explicit resourceNames list.
{{- end }}
{{- end }}
{{- if and (not .Values.managedCerts.rbac.create) (eq (include "vx-cadno.servingCertUsesSecret" .) "true") }}

NOTE: managedCerts.rbac.create is false, so no Role was created — and
config.serving_cert keeps its certificate in a Secret. vx-cadno will be
refused get/create/patch on that Secret and will NOT START: it holds the
certificate the listener presents, so the failure is fatal rather than the
retried-and-green one a managed certificate gets. Create the Role yourself
before the pod rolls, or move the serving certificate to a file store.
{{- end }}
{{- if and .Values.managedCerts.rbac.create (eq (include "vx-cadno.configFileKnown" .) "false") }}

NOTE: if your config.yaml has a managed_certs entry with a Secret store, you
have to create its Role by hand. The chart cannot read the configuration{{ if .Values.existingConfigMap }} (existingConfigMap){{ else }} (args, or a --config in
extraArgs){{ end }}, so no Role was created for managed certificates, and vx-cadno
will be refused by RBAC when it tries to write that Secret — while readiness
stays green. If it has a serving_cert with a Secret store, the consequence is the
opposite and worse: that Secret holds the certificate vx-cadno's own listener
presents, so the refusal is fatal and the pod never starts at all. Create a Role
yourself, in each of those namespaces, with two rules: one granting create on
secrets, which cannot be narrowed because an object has no name at admission
time, and a second granting get and patch narrowed by resourceNames to the
Secrets it names. If you use neither managed_certs nor serving_cert, set
managedCerts.rbac.create: false to silence this — the chart cannot tell them
apart from here.
{{- end }}
{{- if eq (include "vx-cadno.managedCertRBACRendered" .) "true" }}

WARNING: vx-cadno is configured to issue certificates into Secrets. It can
read and overwrite every Secret those entries name, and — because a Secret has
no name at admission time, so `create` cannot be narrowed — it can also create
any Secret that does not yet exist in each of those namespaces. A certificate
for a certname listed in puppetServers — a component's, or vx-cadno's own
serving certificate — is a vx-cadno admin credential,
because that listing is what grants administrative access — so treat those
Secrets and their namespaces with the care you would give the CA key.
{{- end }}
{{- if and .Values.metrics.enabled (not .Values.networkPolicy.enabled) }}

NOTE: the Prometheus exporter is enabled on port {{ .Values.metrics.port }}. Its
leaf-certificate series carry node hostnames as label values, and no
NetworkPolicy is in place to restrict who can scrape it. Consider
networkPolicy.enabled: true.
{{- end }}
{{- if and .Values.networkPolicy.enabled .Values.networkPolicy.egress.enabled (eq (include "vx-cadno.needsAPIAccess" .) "true") }}

NOTE: this pod may talk to the Kubernetes API{{ with (include "vx-cadno.apiAccessReason" .) }} ({{ . }}){{ end }}, but
egress is restricted and the chart cannot know your API server's address. If it
does, add a rule for it to networkPolicy.egress.rules, or the feature will fail
while readiness still reports healthy.
{{- end }}
{{- if not (or .Values.puppetServers (dig "puppet_server" "" $config) (dig "puppet_server_file" "" $config)) }}

NOTE: no puppetServers are listed, so no CN is granted admin API access over
mTLS. Your OpenVox/Puppet Server compilers need to be listed here (or via
config.puppet_server) before they can sign, revoke, or list certificates.
{{- end }}

Full configuration reference: https://github.com/voxpupuli/vx-cadno/blob/main/docs/configuration.md
Chart documentation:          https://github.com/voxpupuli/vx-cadno/blob/main/docs/helm-chart.md
{{- end -}}
