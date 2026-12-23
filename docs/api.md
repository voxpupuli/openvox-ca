# HTTP API reference

`vx-cadno` implements the same HTTP API that OpenVox and Puppet agents, and
the `puppetserver ca` / `puppet ssl` tooling, already use — the Puppet CA API.

All endpoints are served under both the bare path and `/puppet-ca/v1/<path>`, so vx-cadno can be used directly by agents or placed behind a proxy that strips the prefix.

## When storage fails

A `404 Not Found` for a certificate, a request, a status or the CRL means storage
said it is not there. When vx-cadno could not read it, because the database is
unreachable or a file is unreadable, it answers `503 Service Unavailable`
instead, which says nothing about whether the object exists. An agent waiting for its certificate
treats the `503` as an error, waits, and tries again.

The body sends you to the vx-cadno log, where the cause is. The cause is not in
the response because it can name storage paths. Where a request was for one
object, or for the list of statuses, the body also names what could not be read.
For the `GET` routes that serve a single object, the log line is a warning at
most once a minute on each route, so that polling agents cannot fill the log
during an outage; the rest are logged at debug level.

Revoking, signing, cleaning, deleting a request and listing the pending requests
for `POST /sign/all` answer `503` too when they fail this way. Submitting a
request, renewing, generating or importing a certificate and reissuing the CRL
answer `500 Internal Server Error`, as OpenVox Server does for any storage
failure.

`/healthz/ready` does not check storage, so it stays `200` through such a
failure.

## Certificate status

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/certificate_status/{subject}` | Get status: `signed`, `requested`, or `revoked`; `404 Not Found` when the subject has neither a certificate nor a request, and `503 Service Unavailable` when either [could not be read](#when-storage-fails) |
| `PUT` | `/certificate_status/{subject}` | Change state (`signed` or `revoked`); supports `cert_ttl` (seconds). `revoked` returns `404 Not Found`, with a body naming the subject, when the inventory has no entry for it and no request is queued for it; `409 Conflict` when the subject has only an unsigned CSR, matching Puppet Server, which decides this on whether a request exists; `503 Service Unavailable` when it cannot read whether one is queued, since neither other answer would be measured; `409 Conflict` when the stored CRL was not signed by the CA certificate this process loaded — see the note below; and `503 Service Unavailable`, with the cause in the vx-cadno log, when the revocation failed for any other reason. `signed` returns `409 Conflict` when the queued CSR requests subject alternative names policy refuses ([`allow_subject_alt_names`](configuration.md#subject-alternative-names-requested-by-a-csr)) or extensions that disallow signing; both carry a body naming the cause. It also returns `409 Conflict` for a CSR queued under a subject ending in `.` or `-` before vx-cadno refused such names: the body begins `Subject hostname format is invalid`, as OpenVox Server's does, and says to clean the request, since nothing will make it signable. With no pending CSR, `signed` decides as OpenVox Server does, on whether the subject was ever issued: `409 Conflict` with the body `Cannot sign certificate for host <subject> without a certificate request` when it holds a certificate or an inventory entry (so a revoked or cleaned one too), `404 Not Found` when it has neither, and `503 Service Unavailable`, with the cause in the vx-cadno log, when storage could not say which. A queued CSR it will not sign for another reason, such as a key below policy, a CSR that cannot be parsed or an expired CA certificate, is `409 Conflict` with a body giving the reason; a signature that failed, on storage, on a lock or in the CA key's signer, is `503 Service Unavailable` |
| `DELETE` | `/certificate_status/{subject}` | Revoke + delete cert and CSR (`puppet cert clean`). The delete happens even if the revocation fails, as does the deletion of any pending request — see the note below and [Authorization tiers](#authorization-tiers). `404 Not Found` when the subject has neither; `503 Service Unavailable`, with nothing revoked or deleted, when vx-cadno could not read whether it has |
| `PUT` | `/certificate_status_by_serial/{serial}` | Revoke one specific serial, rather than whatever is newest for a subject — see [Revocation by serial](#revocation-by-serial); admin-only |

`PUT` body:

```json
{ "desired_state": "signed", "cert_ttl": 86400 }
```

A revocation takes the per-subject lock that signing and [renewal](#certificate-renewal) take, so it waits for an issuance already under way for that subject instead of overlapping it. That leaves two orderings, and both are answers rather than races: the revocation commits first and the renewal's under-lock re-check refuses it, or the renewal completes and the revocation then retires the serial it has just issued. Note what the second ordering does *not* promise. A revocation retires the subject's latest serial and no other, so it leaves the agent nothing usable only where the renewal retired the certificate it replaced — the default, but not a guarantee: `revoke_on_auto_renew: false` keeps the predecessor deliberately, and on both paths that revoke is best-effort and only warns when it fails. [`superseded_cert_revoke_after_sec`](configuration.md#delayed-supersession) does *not* belong on that list, and the difference matters when you are containing an agent: a predecessor inside its overlap window is recorded, so revoking the subject retires it too, in the same call. What the setting does change is the failure mode above — a predecessor whose supersession was never recorded is not on the pending list either, so nothing but `revoke --serial` reaches it, and `vx_cadno_supersede_failures_total` is what tells you one exists. A predecessor left behind stays valid for its own key, and still authenticates, because admission tests the serial presented rather than whatever certificate is on disk. Three further consequences worth knowing. The wait is not short, and it is not bounded the way you would expect. A renewal holds that lock across its own wait for the CRL lock, so a busy deployment can keep a revocation queued; and vx-cadno's 60-second `lockTimeout` bounds only a wait for *another replica*, because every backend serialises callers within one process on a lock that ignores the deadline. A revocation queued behind an issuance on the same replica therefore waits as long as that issuance takes — `SaveRequest` holds the subject lock across an autosign signature, which has no bound of its own. Once that wait passes 60 seconds the revocation fails on every backend — never as a late success — but it fails in two different places, and the difference is visible in your monitoring. On PostgreSQL, MySQL, etcd and Redis it reaches its cross-node acquisition with the deadline already spent and is rejected there, before any CRL work: nothing is written and no counter moves. On SQLite and the filesystem — the default — there is no *cross-node* acquisition to reject it, so a wait behind another goroutine in this same process proceeds into the CRL work still carrying the spent deadline and fails on its first storage read instead. Nothing is written there either, but that failure *is* counted into `vx_cadno_crl_update_failures_total`, so on a single-node deployment a revocation that merely queued too long counts towards `VxCadnoCRLUpdateFailing`, which fires on a second failure within its window (see [storage-retry alerts](metrics.md#storage-retry-alerts)). The one exception is a wait for a *different process on the same host* — a `vx-cadno-ctl` command, a second vx-cadno server — which SQLite and the filesystem reject at acquisition like the others, uncounted, with an error naming the lock; see [running a second process against a live store](storage-backends.md#running-a-second-process-against-a-live-store). `vx-cadno-ctl` gives up after 30 seconds regardless, so treat a client-side timeout as *unknown* rather than failed. To settle it, ask the replica that served the request — `GET /certificate_status/{subject}` answers from the CRL the revocation would have amended — or simply repeat the revocation, which is a no-op if the first one landed. The logs settle only the failure direction (`Revoke failed`, a warning); a revocation that commits is logged at debug level, so it is silent at the default verbosity. Either way the answer is `503 Service Unavailable`, with the cause in the vx-cadno log; retrying is always safe, because revoking a serial already on the CRL is a no-op. `POST /generate/{subject}` takes that same per-subject lock, so a revocation waits for a server-side key generation exactly as it waits for a signature, on every replica rather than only within one process. Close off issuance before revoking when you are containing an agent.

A subject the inventory has no entry for is a `404 Not Found`, with a body naming it, matching Puppet Server and the [by-serial route's `404`](#revocation-by-serial). It is the only `404` this arm produces. A revocation that failed — a CRL or an inventory vx-cadno cannot read, a CRL it could not write, a lock it could not take — is a `503`, and the only `409`s are the two described below: a subject holding only a request, and a stored CRL that the CA certificate did not sign.

One case that looks like it belongs with the `404` does not, and the split is deliberate: a subject holding **only an unsigned CSR** answers `409 Conflict` with a body saying so. It has no inventory entry either, so vx-cadno reports the same absence internally — but Puppet Server decides this on whether a *request* exists rather than on anything about the certificate, and `puppetserver-ca-cli` branches on the pair, printing different messages and exiting `1` against `24`. Sign the request or [clean](#certificate-status) it; there is nothing to revoke until it is signed.

A third outcome exists and is neither: if vx-cadno cannot *read* whether a request is queued, it answers `503 Service Unavailable` rather than guessing. Both other answers would assert something it has not established — `404` that the subject is unknown, `409` that a request is waiting — so it declines to, and puts the cause in the vx-cadno log, where it may name storage paths.

> **Upstream reference.** The behaviour above is Puppet Server's
> `certificate_status` resource in
> `src/clj/puppetlabs/services/ca/certificate_authority_core.clj`, read at
> commit `88c5cd3b305293c078d0b7c995023df9b9dd0725`: `:exists?` is
> `(or (certificate-issued? …) (csr-exists? …))`, `:can-put-to-missing?` is
> `false`, and `:conflict?` fires `(when-not (certificate-issued? …) …)` for a
> revoke. Neither present therefore reaches `:handle-not-implemented`, whose
> own comment says "we want to return a 404". The commit is pinned because
> upstream line numbers move; the predicates are the durable part.

Usually it means a mistyped certname, but do not read it as proof of one: a lost inventory answers the same way. On the structured backends it always does. On the [filesystem backend](storage-backends.md#filesystem-backend-default), the default, it does so only if the integrity file went with it — an inventory lost while `.inventory.hmac` remains fails verification instead, which is a counted `503`. That is why the body says only that there is no inventory entry rather than that nothing was ever issued, and why the counter will not separate the two for you: both are uncounted. What does separate them, on the filesystem backend, is the log line the serving replica emits at info level, `No inventory entry for subject; revocation cannot proceed` — its error attribute names the inventory path when the inventory is what is missing, and names no path when the subject is simply not listed. The structured backends answer from an index that verifies nothing, so both cases arrive identical there; compare against `GET /certificate_statuses` (`vx-cadno-ctl list --all`) instead, which reads the certificate index rather than the inventory — a subject it still reports as `signed` is one whose inventory entry has gone, not whose certificate has.

Nor is either status code a statement about [`vx_cadno_crl_update_failures_total`](metrics.md#crl) in either direction: a revocation refused at the subject lock is an uncounted `503` (the case described above), and a `404` may still have moved the counter on its way out, because a revocation retires any superseded predecessor before it looks the subject up.

> **Note:** revoking amends the CA certificate's own CRL, so it fails with
> `409 Conflict` when the stored CRL was not signed by the CA certificate this
> process loaded — re-signing it would destroy a list vx-cadno cannot
> reproduce. The usual cause is a CA certificate replaced under a running
> process, since it is read once at startup; the response body names the cause
> and the remedy, which is to restart the replica holding the stale
> certificate. `PUT /certificate_revocation_list/ca` refuses the same state for
> the same reason.
>
> **`clean` is not symmetric with `revoke` here.** Clean's job is to remove the
> certificate, so a revocation that fails does not stop it: `DELETE
> /certificate_status/{subject}` and `PUT /clean` return success, delete the
> certificate, and leave it unrevoked and usable as a credential until it expires.
> In the `409` state above that means the whole revoke family does *not* fail
> closed — the `PUT` refuses, the `DELETE` succeeds. The revoke failure is logged
> at `WARN` ("stays a valid credential until it expires") and counted in
> `vx_cadno_crl_update_failures_total`. One failure is below
> [`VxCadnoCRLUpdateFailing`](metrics.md#storage-retry-alerts)'s threshold,
> but that replica's hourly CRL refresh is refused for the same reason and
> counts too, so the alert fires within about an hour and a quarter (unless
> `disable_crl_refresh` is set, when only further revocations count);
> `VxCadnoCRLSyncFailing` fires on the same replica within minutes. Recovering means restarting
> the stale replica and then revoking the certificate that was deleted but not
> revoked — `clean` cannot be repeated, because the certificate is no longer in
> storage. The inventory row outlives the delete, so
> `PUT /certificate_status/{subject}` still resolves to that serial and is enough
> on its own; [revocation by serial](#revocation-by-serial) is needed only once a
> replacement has been issued for the same name, which makes the by-subject
> lookup resolve to the replacement instead. That is common after a clean, since
> the agent re-enrols.
>
> In this state the `WARN` line names the serial. A revocation that failed
> *before* the CRL was reached — a lock it could not take, or a subject the
> inventory could not resolve — does not, and the serial has to come from the
> inventory instead. On the filesystem backend the inventory writes it with a
> `0x` prefix, which this API accepts as it is.

`GET` response:

```json
{
  "name": "agent.example.com",
  "state": "signed",
  "fingerprint": "AA:BB:...",
  "fingerprints": { "SHA256": "AA:BB:...", "default": "AA:BB:..." },
  "dns_alt_names": ["DNS:agent.example.com"],
  "subject_alt_names": ["DNS:agent.example.com"],
  "authorization_extensions": {},
  "serial_number": 211659643165621965746051058369188784120,
  "not_before": "2025-01-01T00:00:00Z",
  "not_after": "2030-01-01T00:00:00Z"
}
```

Fingerprints are uppercase hex pairs and each SAN carries its `DNS:` or `IP:` prefix, as OpenVox Server renders them. `fingerprints` holds `SHA256` and `default` unless [`status_fingerprint_algorithms`](configuration.md#status-fingerprints) adds `SHA1` or `SHA512`, as OpenVox Server always does. `authorization_extensions` keys each extension by the short name OpenVox Server gives it, or by its dotted OID where OpenVox Server has none: `1.3.6.1.4.1.34380.1.3.2`, which Puppet calls `pp_auth_auto_renew`, is keyed by OID. Only extensions below the authorisation arc are listed, so an extension whose OID is `1.3.6.1.4.1.34380.1.3`, the arc itself, is not. `subject_alt_names` lists the IP SANs first and then the DNS SANs; `dns_alt_names` lists the DNS SANs alone. Email and URI SANs appear in neither, as in OpenVox Server, although a signed certificate carries them. The response is checked against OpenVox Server's own: see [Differences from OpenVox Server](#differences-from-openvox-server).

> **Note:** `serial_number` is the certificate's full serial, a random 128-bit value, as a bare JSON number. That is how OpenVox Server sends it. It is omitted for certificates in the `requested` state. The number is exact in the response, but a parser that reads every JSON number as a double — JavaScript's `JSON.parse`, or `jq` before 1.7 — rounds a value this large. Where you need the exact serial, use a parser that keeps the digits (`jq` 1.7 or later does), or read it from the certificate itself.
>
> With [`serial_number_format: hex`](configuration.md#serial-number-format) vx-cadno sends it instead as a string of uppercase hex bytes separated by colons, `"9F:3C:2A:1B:4D:5E:6F:70:81:92:A3:B4:C5:D6:E7:F8"` for the serial above. These are the digits `openssl x509 -noout -serial` prints, with a colon between bytes: padded to whole bytes, with no `00` sign byte when the top bit is set. For a serial longer than 8 bytes, which includes every serial vx-cadno issues, `openssl x509 -noout -text` prints the same bytes in lower case; for a shorter one, such as a certificate imported from a CA with sequential serials, it prints the serial in decimal instead (`10 (0xa)` where this field says `"0A"`). That setting changes the field's JSON type from number to string, so it deliberately departs from OpenVox Server's API, and a client that reads `serial_number` as a number breaks against it. [Revocation by serial](#revocation-by-serial) takes the same digits without the colons.

### Revocation by serial

`PUT /certificate_status/{subject}` with `desired_state: revoked` revokes
whichever serial is *newest* for that subject. That is what an operator almost
always wants, but it leaves one state unreachable: a certificate that a later
issuance for the same subject displaced without retiring, and *without vx-cadno
recording that it owes it a revocation*. Asking for the subject then revokes the
live replacement and leaves the superseded certificate valid — worse than doing
nothing.

A predecessor inside an overlap window is not in that state: it is on the
pending-supersession list, and revoking the subject retires everything of that
subject's the list names, in the same call. What stays unreachable is a
predecessor whose retirement was never recorded at all — an immediate-path
revoke that failed, or a supersession vx-cadno could not write down.
`vx_cadno_supersede_failures_total` is what tells you one exists. A third
cause is deliberate rather than a failure: with
[`allow_duplicate_certs`](configuration.md#duplicate-certificate-requests) on,
signing a request queued beside a certificate replaces that certificate
without retiring it. No metric counts that; the `INFO` line logged when the
request was accepted (`Accepting a duplicate certificate request
(allow_duplicate_certs)`) names the serial left valid, and the inventory has it
too. `PUT /certificate_status_by_serial/{serial}` names the
certificate instead of the subject, so it can reach any of these.

The serial is hexadecimal, in any case, with or without leading zeros and with
or without one `0x` prefix (as the filesystem inventory writes it); it is
matched against the inventory in canonical form — uppercase and unpadded, which
is how `vx-cadno` logs it. `openssl x509 -noout -serial` prints the same digits
zero-padded to whole bytes, a rendering this route accepts unchanged.

`PUT` body:

```json
{ "desired_state": "revoked", "force": false }
```

`desired_state` must be `revoked` — there is no by-serial signing operation, and
any other value is a `400` rather than a revocation. Responses:

| Status | Meaning |
| --- | --- |
| `204 No Content` | Revoked, or already revoked (repeating the call is a no-op) |
| `400 Bad Request` | The serial is not hexadecimal, or `desired_state` was not `revoked` |
| `404 Not Found` | No inventory entry carries that serial |
| `409 Conflict` | The serial is the certificate currently stored for its subject; the stored certificate could not be read, so that could not be determined; or the stored CRL was not signed by this process's CA certificate (see the note above). Each returns a body naming which, and what to do about it |
| `503 Service Unavailable` | vx-cadno could not service the request — an inventory read (including an integrity failure), a CRL read/sign/write, or a lock it could not take. The cause is in the vx-cadno log, not the response, because the message can name storage paths |

A `409` always carries a descriptive body. `"force": true` is the documented way
past the first two causes and **only** those two — not the foreign CRL, and not a
`503`; re-running with it would revoke without the live-certificate guard having
run.

Two refusals are deliberate:

- **A serial the inventory has no record of is refused, and `force` does not
  override it.** `CleanupExpiredCerts` drops CRL entries only for serials it
  finds in the inventory, so an entry admitted for an unknown serial could never
  be removed again — permanent growth in a document served to every agent.
- **The serial of the certificate currently stored for its subject is refused
  unless `force` is set.** That case is exactly what `PUT
  /certificate_status/{subject}` is for, so reaching it by serial is more likely
  a mistyped digit than an intent, and the cost of being wrong is a working node
  losing its credential. The `409` body names the subject and the by-name
  command. Set `"force": true` to revoke it anyway — the legitimate case is a
  compromise where the serial, not the name, is what you have.

  If the stored certificate cannot be read at all (corrupt, or an I/O failure),
  the request is refused for the same reason: vx-cadno cannot show that the serial
  is *not* in circulation. That is a distinct `409` whose body says so and names
  the subject — the guard did not fire, it could not run, and the first thing to
  try is the request again once storage is healthy. `force` overrides this too,
  revoking with the guard never having run, and logs that it did.

## Certificate statuses (list)

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/certificate_statuses/{any}` | List all certificates; filter with `?state=requested\|signed\|revoked` |

The list is complete or it is refused: `503 Service Unavailable` when any
certificate or request [could not be read](#when-storage-fails), rather than a
list with that subject missing. An entry deleted while the list was being put
together is left out.

## CSR management

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/certificate_request/{subject}` | Retrieve a pending CSR PEM |
| `PUT` | `/certificate_request/{subject}` | Submit a new CSR (body: raw PEM) |
| `DELETE` | `/certificate_request/{subject}` | Delete a pending CSR |

`PUT /certificate_request/{subject}` answers `200 OK` when the CSR is accepted —
whether it was autosigned immediately or queued for manual signing. It answers
`400 Bad Request` for a CSR that cannot be decoded or parsed, whose signature
does not verify, or whose Common Name does not match the subject in the path,
and for a subject that already holds a CSR or a certificate — see [duplicate
certificate requests](#duplicate-certificate-requests) below. It also answers
`400`, with the body `Subject hostname format is invalid`, for a subject ending
in `.` or `-`, as OpenVox Server 8.19.0 and 9.3.0 do. Those are refused
whatever the autosign policy, because they are decided before it. Two more are
not, and both are signing-policy refusals: a CSR requesting subject alternative
names it may not have, which
[`allow_subject_alt_names`](configuration.md#subject-alternative-names-requested-by-a-csr)
governs, and a CSR asking for extensions that disallow signing, today Basic
Constraints `CA:TRUE`. Each is refused here with `400` **only when the
submission is autosigned**, since that is the only case in which this endpoint
signs anything. With manual signing the CSR is accepted (`200`) and queued as
usual, and the refusal surfaces later — at `PUT /certificate_status` as a `409`,
or in `POST /sign`'s signing-errors list. An operator testing a setting with
autosign off should expect the `200`. The SAN refusal is deliberately generic —
it names no entries, so a caller on this unauthenticated endpoint cannot use it
to discover which names vx-cadno would issue; the refused entries go to the
vx-cadno log at `WARN`. Anything else is a `500`, whose message is withheld for the same
reason — except a submission refused by
[`csr_rate_limit`](configuration.md#rate-limit), which answers `429 Too Many Requests`
before the CSR is read at all.

`DELETE /certificate_request/{subject}` is an operator rejecting a request
rather than signing it, and it takes the same per-subject lock that `POST
/sign`, `PUT /certificate_request`'s autosign and [renewal](#certificate-renewal)
take. The rejection therefore orders against those issuances rather than racing
them, and both orderings are answers. Win the lock and the pending CSR is gone
before the sign looks for it, so the sign fails with nothing to sign. Lose it
and the CSR has usually been consumed already — signing removes it once the
certificate is stored — so the delete answers `404` with the certificate
issued. That removal is best-effort and only warns when it fails, so on a
storage fault there the delete removes the CSR instead and answers `204` for a
subject that already has a certificate. What the lock rules out is a `204`
telling the operator the request was rejected while a certificate was being
issued for it.

The endpoint answers `400 Bad Request` for a subject that fails validation,
`404 Not Found` when there is no pending CSR for the subject, and `503 Service
Unavailable` when the deletion could not be carried out — a storage fault, or a
lock it could not take. The `404` and the `503` are deliberately different
answers: a `404` says the request is no longer queued, so reporting a failed
deletion as one would tell an operator their rejection had landed while the CSR
was still there and still signable. Nothing is deleted in any of the `503`
cases, so retrying is always safe.

The wait for that lock is bounded the way a revocation's is, which is to say
not uniformly.
vx-cadno's 60-second `lockTimeout` bounds only a wait for *another replica*,
because every backend serialises callers within one process on a lock that
ignores the deadline — so a delete queued behind an issuance on the same
replica waits as long as that issuance takes, and an autosigning `SaveRequest`
holds the subject lock across a signature that has no bound of its own. Note
too that vx-cadno's `WriteTimeout` is itself 60 seconds: a wait that exhausts
the lock budget reaches the response write with the connection's deadline
already spent, so expect a dropped connection rather than the `503` above. The
`DeleteRequest failed` line in the serving replica's log is the authoritative
record. To settle it from the outside, repeat the `DELETE` — it is a safe
retry, and its three answers distinguish all three outcomes. `GET
/certificate_request/{subject}` tells the same three apart without deleting
anything: `200`, `404`, or `503` when [the request could not be
read](#when-storage-fails).

### Duplicate certificate requests

As in OpenVox Server, a CSR is refused with `400 Bad Request` when its subject
already has any of:

1. a pending CSR — including an identical resubmission of the same CSR;
2. a signed certificate;
3. a revoked certificate, until the subject is cleaned.

The body is OpenVox Server's, naming what was found:

```text
<subject> already has a {requested|signed|revoked} certificate; ignoring certificate request
```

A certificate is reported in preference to a pending CSR when a subject has
both. Whether it reads `signed` or `revoked` comes from the serving replica's
cached CRL, so a replica that has not yet synced a revocation says `signed`;
the refusal itself reads storage and holds on every replica at once.

The body is kept word for word for parity, and that has a cost worth knowing:
it tells an unauthenticated caller whether a subject has a pending request,
which `GET /certificate_request/{subject}` and `GET /certificate_status/{subject}`
otherwise reveal only to the node itself or an administrator. (`signed` and
`revoked` are public already, through `GET /certificate/{subject}` and the CRL.)
The agent acts on the status, not the body.

It is a `400` because that is what the agent expects: OpenVox's SSL state
machine reads a `400` on CSR submission as "keep waiting for the certificate"
and goes on polling `GET /certificate/{subject}`, while any other non-2xx status
— a `409` included — ends the run.

To let the subject enrol again, clean it (`vx-cadno-ctl clean`, or
`DELETE /certificate_status/{subject}`), which removes both the certificate and
any pending CSR. A pending CSR on its own can instead be rejected with
`DELETE /certificate_request/{subject}`.
[`allow_duplicate_certs`](configuration.md#duplicate-certificate-requests)
turns the refusal off.

The first request for a subject is the one that is kept. This endpoint needs no
client certificate, and a request the autosign policy does not sign — under an
allowlist or a plugin, or with autosign off, or one the policy admits but
signing refuses, for its subject alternative names, a CA flag or a weak key —
stays pending and refuses every
later request for its subject, the node's own included, until it is signed,
rejected or cleaned. So before signing a pending request by name, compare its
fingerprint (`GET /certificate_status/{subject}`) with the one the node
reports, and reject a request you do not recognise rather than sign it.

## Certificate retrieval

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/certificate/{subject}` | Retrieve a signed certificate PEM (`ca` returns the CA cert) |

## Certificate renewal

| Method | Path | Description |
| --- | --- | --- |
| `POST` | `/certificate_renewal` | Renew an existing certificate; body: raw CSR PEM, or empty; returns new certificate PEM. Restricted to certificates signed by the CA certificate — see [renewal eligibility](#renewal-eligibility) |

Requires a valid CA-signed client certificate. The new certificate is issued immediately without entering the pending-CSR queue or autosign evaluation, and the certificate it replaces is retired once the new one is safely stored (see `revoke_on_auto_renew` below for the auto-renewal case). "Retired" means revoked before the response is returned, unless [`superseded_cert_revoke_after_sec`](configuration.md#delayed-supersession) grants an overlap window, in which case the replaced serial is recorded and a sweep revokes it once the window elapses — so both certificates verify for the length of the window, on this path including the replaced private key.

- **CSR body (re-key):** the CSR Common Name must match the authenticated client CN — an agent can only renew its own certificate, not another's. Issues a certificate for the new key in the CSR. The key is the **only** thing taken from the CSR: any other subject attributes, SANs or extensions it carries are ignored, not refused.
- **Empty body (wire-compatible auto-renewal):** matches the request real OpenVox/Puppet agents send by default (`hostcert_renewal_interval`, and the `puppet ssl renew_cert` CLI action). Identity and key possession come solely from the mTLS-presented client certificate, and the same public key is reissued with a fresh serial and validity.

Either way the new certificate recreates the presented one, as OpenVox Server's renewal does: its subject and every extension are carried forward, the extensions unchanged and with their criticality. The extensions carried include all four SAN types, key usage and extended key usage, and every Puppet OID extension — **authorization-arc OIDs included** (`1.3.6.1.4.1.34380.1.3.*`, such as `pp_cli_auth`). They were vetted when the presented certificate was issued, so a certificate that legitimately holds them keeps them across renewal and re-key alike, and a renewal can neither add nor drop a name or a usage. The exceptions are the extensions that must describe the *new* certificate, which vx-cadno sets afresh:

- the authority and subject key identifiers, which name the CA certificate signing now and the key being certified — the two OpenVox Server also replaces;
- CRL distribution points and authority information access, taken from vx-cadno's current `crl_url` and `ocsp_url` (see [configuration](configuration.md)), so a renewed certificate points wherever vx-cadno publishes today;
- basic constraints, which mark every certificate vx-cadno renews as a leaf.

The subject is re-encoded the way vx-cadno encodes every subject it issues, so a certificate vx-cadno issued keeps it byte for byte; one issued under an imported CA key by earlier software keeps its common attributes (CN, O, OU, C and the like) and loses any other, such as DC or emailAddress.

Renewal, here and [by an operator](#renewal-by-an-operator), does not refuse a certname ending in `.` or `-`, which [CSR submission](#csr-management) and every other issuing route do. OpenVox Server's renewal behaves the same way: it reissues a name already issued rather than creating one. So a certificate issued under such a name before vx-cadno refused them keeps renewing; to retire one, revoke or clean it rather than waiting for it to expire.

A presented certificate carrying no key usage or no extended key usage at all is unrestricted in that respect. It receives vx-cadno's default (`digitalSignature`, `keyEncipherment`; `serverAuth`, `clientAuth`) rather than staying unrestricted. Beyond the extensions listed above and that subject re-encoding, that is the only respect in which a renewal differs from its original, and it can only narrow it.

OpenVox Server's renewal takes no CSR at all, so the re-key form is vx-cadno's own addition. To change a certificate's names or extensions, clean it and sign a new request instead.

If vx-cadno has not finished initialising, the request returns `503 Service Unavailable` (retry once it is ready).

If the presented certificate's (or CSR's) key falls below vx-cadno's key-strength policy — for example an RSA-1024 key imported from a legacy CA — the request is rejected with `422 Unprocessable Entity` rather than renewed; the agent must re-key via the CSR path with a compliant key.

[`allow_subject_alt_names`](configuration.md#subject-alternative-names-requested-by-a-csr) does not apply to renewal, whatever its value. It governs the names a CSR may ask for on a first issuance; a renewal takes no names from its CSR, so a re-key requesting a SAN the presented certificate lacks is renewed without it rather than refused. Nor does [`promote_cn_to_san`](configuration.md): a certificate issued without a SAN is renewed without one, as OpenVox Server renews it, so clean and re-sign it to add one.

If the presented certificate has been revoked, both paths reject the request with `403 Forbidden`. That check re-reads the CRL from storage rather than trusting the in-memory copy the mTLS layer uses, so it holds even on a replica that has not yet picked up a revocation performed elsewhere — renewal does not become a way out of a lockout during the propagation window.

It is also asked *again* once the per-subject lock is held, immediately before the replacement is issued. Acquiring that lock can wait behind an issuance already under way for the subject, and a revocation landing inside that window would otherwise be outrun: the first answer has already been given, and nothing between it and the signing looks again. Revoking takes the same lock, so a revocation cannot slip into the gap between the second answer and the issuance either — see [Certificate status](#certificate-status).

The re-read is best-effort in one direction: if the storage read itself fails, the check falls back to the CRL already in memory rather than refusing every renewal in the fleet over a storage blip. A renewal in that window is then bounded by the same propagation window as everything else, not by the stronger guarantee above. `vx_cadno_crl_sync_failures_total` counts those failures — see [metrics](metrics.md#crl). See also [Revocation across replicas](configuration.md#revocation-across-replicas).

`revoke_on_auto_renew` (env `VX_CADNO_REVOKE_ON_AUTO_RENEW`, default `true`) controls whether the certificate replaced by an auto-renewal (empty body) is revoked, and likewise for an operator's empty-body [`POST /renew/{subject}`](#renewal-by-an-operator). The default keeps only the newest serial per subject valid. Set to `false` to match OpenVox Server's own (Clojure) CA exactly, which leaves the replaced certificate valid — for the same key — until it naturally expires. This setting has no effect on the CSR-body (re-key) path, which always retires the certificate it replaces. It is a *whether*, not a *when*: [`superseded_cert_revoke_after_sec`](configuration.md#delayed-supersession) decides how long the replaced certificate stays valid first, on both paths, and with `revoke_on_auto_renew: false` the auto-renewal path records nothing at all rather than deferring anything.

> **CRL growth:** with the default `true`, every auto-renewal appends the retired serial to the CRL, and the entry stays there until the certificate expires. Entries are only pruned by the expired-certificate cleanup job, which is off by default — enable `enable_expired_cert_cleanup` to bound CRL size on a busy deployment, and watch `vx_cadno_crl_revoked_certificates` to keep an eye on it. Revocation is best-effort (a failure never fails the renewal), and `vx_cadno_supersede_failures_total` counts a failure whichever path retired the certificate, the CRL lock acquisition included. Retiring it *immediately*, with no overlap window configured, nothing will try again, and a CRL that could not be read, re-signed or written also counts in `vx_cadno_crl_update_failures_total`. Retiring it *later*, with [`superseded_cert_revoke_after_sec`](configuration.md#delayed-supersession) set, the counter takes every failure to record the supersession, because a supersession that was never recorded is lost outright rather than merely missing from the CRL. See [delayed supersession](metrics.md#delayed-supersession). A superseded certificate left valid this way is reachable only by [revocation by serial](#revocation-by-serial): asking for its subject would revoke the replacement instead. See [Authorization tiers](#authorization-tiers) for the same distinction on the clean path.

### Renewal eligibility

The presented client certificate must be **signed by the CA certificate**, must not be revoked, must not be one a previous renewal already superseded, and must be the certificate for the subject being renewed.

The revocation condition is reached in ordinary operation: vx-cadno re-reads the CRL from storage before renewing, so a replica whose in-memory copy has not yet caught up — up to `crl_sync_interval_sec`, see [revocation across replicas](configuration.md#revocation-across-replicas) — admits the certificate at the middleware and then refuses it here, with `403 access denied`. That is what stops renewal being a way out of a lockout during the propagation window.

The supersession condition can only *refuse* where an overlap window is configured — nothing is ever recorded without one — and it is what keeps that window a grace period for relying parties rather than a reprieve for the credential. A superseded certificate is deliberately absent from the CRL, so the revocation check above cannot see it — and a renewal mints a fresh full-lifetime certificate. Without this condition the replaced credential could renew itself out of the window entirely, which on the re-key path means the *previous private key* doing it. A match, and an unparseable list, both answer `403 access denied`, like the revocation condition. A list that cannot be *read* fails closed too, but answers `500 internal server error`: vx-cadno cannot determine the certificate's status, which is not an authorisation decision, and the same is true of the revocation check when its storage read fails. Note that this check runs on every renewal whatever `superseded_cert_revoke_after_sec` says — a store that cannot serve the pending-supersession key refuses renewals on a deployment that never enabled a window, and raises `vx_cadno_supersede_failures_total`.

Renewal is scoped to domain zero, the CA certificate's own: a certificate from a `client_ca` entry (see [trusting client certificates from another CA](configuration.md#trusting-client-certificates-from-another-ca)) authenticates and may hold admin authority in its own domain, but it has no standing to renew, because renewal reissues under the CA certificate's authority using the presented certificate's own subject, which is only safe for names assigned under the CA certificate. The authorisation middleware refuses it with `403 access denied`, logged as `Auth: rejecting a foreign client certificate for an own-domain operation`. The handler's own issuer check, answered `403 certificate not eligible for renewal`, is defence in depth: domain zero trusts only certificates signed by the CA certificate, so that condition is unreachable.

The subject condition cannot be reached from HTTP at all, because the handler derives the subject from the presented certificate; it guards future callers of the internal API.

## Renewal by an operator

| Method | Path | Description |
| --- | --- | --- |
| `POST` | `/renew/{subject}` | Renew the certificate stored for `{subject}`; body: raw CSR PEM, or empty; returns the new certificate PEM. Admin only. vx-cadno's own route: OpenVox Server has no equivalent |

For a certificate whose holder runs no agent to renew it — a host running only vx-cadno, or a component certificate minted with `POST /generate/{subject}` — this renews it on the caller's authority rather than its own. [`vx-cadno-ctl renew`](operator-cli.md#subcommands) drives it.

It behaves as [`POST /certificate_renewal`](#certificate-renewal) would if the stored certificate had presented itself:

- **Empty body:** the stored certificate's own public key is reissued with a fresh serial and validity. That needs no private key, so it works for a certificate whose key the operator does not hold.
- **CSR body (re-key):** the CSR's key is certified instead. Its Common Name must be `{subject}`, and the key is the only thing taken from it.

Either way the new certificate recreates the stored one exactly as an agent renewal does: same subject, every extension carried forward, nothing added. The certificate it replaces is retired as the matching agent path retires it — always on a re-key, and on an empty body only while `revoke_on_auto_renew` is on — and [`superseded_cert_revoke_after_sec`](configuration.md#delayed-supersession) decides whether that is at once or after the overlap window, so both certificates verify while whatever holds the old one picks up the new.

| Status | When |
| --- | --- |
| `400 Bad Request` | An invalid subject, or a CSR that does not parse, whose signature does not verify, or whose Common Name is not `{subject}` |
| `404 Not Found` | No certificate is stored for `{subject}` |
| `409 Conflict` | The certificate is revoked, already superseded, expired, not signed by the CA certificate, or managed by vx-cadno (a [`managed_certs`](configuration.md) entry or vx-cadno's own self-provisioned serving certificate, which it renews itself); or the request is a re-key of a certificate carrying an authorisation-arc extension such as `pp_cli_auth` |
| `422 Unprocessable Entity` | The key, stored or in the CSR, falls below vx-cadno's key-strength policy |
| `503 Service Unavailable` | vx-cadno has not finished initialising |

**An expired certificate cannot be renewed.** An agent's renewal never meets one, because the mTLS layer refuses an expired certificate before it can ask; a stored certificate passes no such check, so this route makes its own. Clean a lapsed certificate and generate a new one instead.

**A certificate carrying `pp_cli_auth` can be renewed only over its own key.** Renewal carries authorisation-arc extensions forward, so a re-key here would hand a vx-cadno administrator credential to whoever holds the new key, which no other route can do. The same-key reissue extends the credential only for the key that already held it. A new administrator credential still takes [`vx-cadno generate --pp-cli-auth`](operator-cli.md#generate-minting-a-certificate-offline).

## Bulk signing

| Method | Path | Description |
| --- | --- | --- |
| `POST` | `/sign` | Sign one or more CSRs; body: `{"certnames":["a","b"]}` |
| `POST` | `/sign/all` | Sign every pending CSR |

Response:

```json
{ "signed": ["a"], "no-csr": ["b"], "signing-errors": [] }
```

An empty, absent or `null` `certnames` signs nothing and answers `200` with three empty lists. A `certnames` that is not a list of strings answers `422` with a JSON body that hands back the value as submitted, and signs none of the names in it:

```json
{ "kind": "schema-violation", "submitted": "a", "error": "certnames must be a list of strings" }
```

Both are OpenVox Server's answers. A body that is not a JSON object answers `400`.

A subject whose CSR could not be looked up is listed under `signing-errors`, not `no-csr`. `POST /sign/all` answers `503 Service Unavailable` when it could not list the pending CSRs at all.

## Bulk clean

| Method | Path | Description |
| --- | --- | --- |
| `PUT` | `/clean` | Revoke + delete multiple certificates in bulk; body: `{"certnames":["a","b"]}` |

Response:

```json
{ "cleaned": ["a.example.com"], "not-found": ["missing.example.com"], "clean-errors": [] }
```

Each subject goes through the same path as `DELETE
/certificate_status/{subject}`, with the same best-effort revoke and deletes, so
`clean-errors` does not capture any of them: a subject whose revocation or
deletion failed is reported under `cleaned`. The CRL is the authority for what
was actually revoked — see [Authorization tiers](#authorization-tiers).
`clean-errors` lists the subjects vx-cadno did nothing for, because it could not
read what they hold, could not take their lock, or the name is not a valid
certname; `not-found` lists only those that hold nothing.

## CRL

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/certificate_revocation_list/ca` | Download the stored CRL PEM verbatim. When the store holds a CRL **chain** — imported with `--crl-chain`, or published from [`crl_chain.urls` or `crl_chain.file`](configuration.md#publishing-an-upstream-crl-chain) — the response is that whole chain, the CA certificate's own CRL first, so agents can perform full-chain revocation checking (Puppet's default `certificate_revocation = chain`). Ancestor CRLs are preserved across re-signing. vx-cadno never *issues* them — it cannot re-sign another CA's list. With `crl_chain` configured, the published ancestors follow that source: it adds them, replaces them with newer copies and, when the file stops listing one or an authoritative `crl_chain.urls` round stops serving it, removes them. Without it they stay as current as what was imported |
| `PUT` | `/certificate_revocation_list/ca` | Re-sign **the CA certificate's own** CRL with a fresh validity window (preserves all revocations, and every ancestor block unless `crl_chain.file` is set — with it, that file decides which ancestors are published); admin-only. Returns the whole stored chain, the CA certificate's own CRL first. Returns `409 Conflict` when the stored CRL was not signed by the CA certificate this process loaded — the usual cause is a replaced CA certificate on an unrestarted replica, and the response body names the remedy |

A `GET` answers `404 Not Found` when no CRL is stored, and `503 Service Unavailable` when storage could not be read. A `PUT` answers `503 Service Unavailable` when the re-sign was written but the CRL could not be read back to return it; the re-sign stands. Either way the cause is in the vx-cadno log rather than the response.

## Expirations

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/expirations` | CA certificate and CRL expiry dates. `ca-certs` maps the subject CN of every certificate in the CA bundle to its `notAfter`, and `crls` maps the issuer CN of every CRL in the published chain to its `nextUpdate`, as OpenVox Server does; a CN that appears twice keeps the last. `ca_certificate.expiration` and `ca_crl.next_update` are vx-cadno's own: the latter is **the CA certificate's own CRL (block 0) only**, so an ancestor can be past its `nextUpdate` while it reports a comfortable date. Read `crls` for the whole chain, or see [metrics](metrics.md#crl). The route still answers `200` when it cannot read them: if the CA bundle cannot be read or parsed, `ca-certs` lists the CA certificate alone, and if the CRL chain cannot be read, holds no CRL, or any CRL in it fails to parse, `crls` is `{}` and `ca_crl.next_update` is empty. Each failure is logged; alert on the metrics rather than on an empty map |

## Server-side key generation

| Method | Path | Description |
| --- | --- | --- |
| `POST` | `/generate/{subject}` | Generate key + cert server-side; optional `?dns=alt.name`. Key algorithm follows `leaf_key_algo` / `leaf_key_size` in the [config file](configuration.md#config-file), or `VX_CADNO_LEAF_KEY_ALGO` / `VX_CADNO_LEAF_KEY_SIZE` (default: RSA 2048) |

Response:

```json
{ "private_key": "-----BEGIN RSA PRIVATE KEY-----\n...", "certificate": "-----BEGIN CERTIFICATE-----\n..." }
```

It refuses with `403 Forbidden` and the body `private key delivery requires
TLS` whenever vx-cadno has no TLS of its own, wherever it is bound and
whether or not `no_tls_required` is set, unless
[`insecure_allow_plain_http_generate`](configuration.md#server-side-key-generation-without-tls)
is set: without TLS the key would cross the network in cleartext, and nothing
would authenticate the caller.

This route serialises on the same per-subject lock as signing, so it can block
while another replica holds that lock. It answers `400 Bad Request` for an
invalid subject, a subject ending in `.` or `-`, or a bad `?dns=` value, and
`409 Conflict` when the subject already has a certificate.

It refuses the subject `ca` with `400`, before any key is generated. The key it
writes for a subject goes to `private/<subject>_key.pem` under the cadir, so the
key for `ca` would be `private/ca_key.pem`: a leaf key under the CA key's own
file name, easily taken for the CA key. No other route refuses `ca`: a CSR for it
(`PUT /certificate_request/ca`) is accepted, as OpenVox Server accepts it,
because a CSR carries the requester's own key and nothing is written to
`private/`.

It cannot issue a certificate carrying `pp_cli_auth` — see
[authorization tiers](#authorization-tiers) — and it needs vx-cadno running.
Neither is true of [`vx-cadno generate`](operator-cli.md#generate-minting-a-certificate-offline),
which mints against storage directly.

`POST /generate/{subject}` always keeps a copy of the key in `<cadir>/private/`,
whatever the storage backend, so on a platform that may run vx-cadno as a
different uid from one run to the next it needs a stable uid: see [server-side
key generation and the
uid](storage-backends.md#server-side-key-generation-and-the-uid).

## Certificate import

| Method | Path | Description |
| --- | --- | --- |
| `PUT` | `/certificate/{subject}` | Import a certificate issued outside vx-cadno's normal signing flow into the inventory; admin-only |

Shares its path with `GET /certificate/{subject}` (certificate retrieval, above) but is a distinct, admin-only operation. Request body: raw certificate PEM. `{subject}` must match the certificate's CN or one of its DNS Subject Alternative Names — this lets an operator import under a specific identity even when the certificate's SANs list several names. A `{subject}` ending in `.` or `-` is refused with `400`, as it is everywhere vx-cadno adopts a name or issues one for the first time. A certificate already held under such a name can still be [renewed](#certificate-renewal).

This is for certificates that were signed by the CA key but never went through `Sign`/`Generate` — most commonly certificates migrated from a legacy CA installation that shared the same CA key material. The certificate's signature must verify against the CA certificate (a pure cryptographic check, so an already-expired certificate is still accepted for record-keeping); CA certificates (`IsCA: true`) are rejected — use `vx-cadno-ctl import` for CA bundle import instead (or `vx-cadno import-ca-cert` when the CA key is held by a provider, which `vx-cadno-ctl import` cannot reach — see [offline subcommands on the server binary](operator-cli.md#offline-subcommands-on-the-server-binary)).

Once imported, the certificate is tracked exactly like a normally-issued one: it appears in listings and status lookups, is cleaned up by the normal expiry sweep, and can be revoked via the usual `PUT /certificate_status/{subject}` (`desired_state: "revoked"`) mechanism.

Conflict handling, in priority order:

1. If the exact same certificate (same serial, byte-identical) is already the tracked certificate for the subject, the request succeeds as a no-op (`"imported": false` in the response).
2. Otherwise, if the certificate's serial number is already tracked anywhere in the inventory (under this subject or another), the request is rejected with `409 Conflict`.
3. Otherwise, if the subject already has an active (non-revoked) certificate, the request is rejected with `409 Conflict`. If the subject's existing certificate is revoked, it is evicted and the import proceeds.

Invalid certificates — malformed or multi-block PEM, a signature that does not chain to the CA certificate, a CA certificate (`IsCA: true`), a subject that matches neither the CN nor any DNS SAN, a non-positive serial, or a bad validity window — are rejected with `400 Bad Request`. If vx-cadno has not finished initialising, the request returns `503 Service Unavailable` (retry once it is ready).

Response:

```json
{ "subject": "legacy-node.example.com", "serial": "1A2B3C4D5E6F", "not_before": "2020-01-01T00:00:00Z", "not_after": "2025-01-01T00:00:00Z", "imported": true }
```

`serial` is uppercase hex without separators, matching the inventory/CRL/OCSP convention. It is not the `serial_number` field of certificate status responses, which is a JSON number by default, as OpenVox Server sends it.

## OCSP

| Method | Path | Description |
| --- | --- | --- |
| `POST` | `/ocsp` | RFC 6960 OCSP request; body is DER-encoded `OCSPRequest` |
| `GET` | `/ocsp/{request}` | RFC 6960 GET form; `{request}` is standard or URL-safe base64-encoded DER |

Served only when [`enable_ocsp`](configuration.md#serving-ocsp) is set; otherwise both paths answer `404`, as they would from OpenVox Server, which has no responder. A client address over [`ocsp_rate_limit`](configuration.md#rate-limit) (300 requests a minute by default, counted across both methods and both paths) is answered RFC 6960 `tryLater` over HTTP `429` before its request is read. The responder at its CA-key signing bound also answers `tryLater`, over HTTP `503`. Both paths are also served under `/puppet-ca/v1/`. Responses are signed by the CA key directly (`Content-Type: application/ocsp-response`). The AIA extension is embedded in issued certificates when `--ocsp-url` is set, which neither requires nor implies `enable_ocsp`.

The responder answers only for certificates issued by the CA certificate — the first in `ca_crt.pem`, not the ancestors of an imported chain. A request whose issuer name hash or issuer key hash does not match that certificate is answered with RFC 6960 `unauthorized` over HTTP 403, whatever the serial. The hashes are checked with whichever algorithm the request used (SHA-1, SHA-256, SHA-384 or SHA-512), and the response names the certificate with that same algorithm, so a client that matches the two — `openssl ocsp` does — finds its answer; a request using any other algorithm is answered `malformedRequest` over HTTP 400. With `openssl ocsp`, an `unauthorized` usually means `-issuer` named the root or another intermediate rather than the CA certificate.

A GET carries `Cache-Control: max-age=…, public` for a `good` or `revoked` answer to a nonce-free request, and `Cache-Control: no-store` otherwise. Two cases get `no-store`: a request carrying a nonce, since an RFC 8954 response answers that request and no other and so also bypasses the pre-signed cache; and an `unknown`, which additionally carries no `NextUpdate`, because a later inventory read can overturn it — see [OCSP status across replicas](configuration.md#ocsp-status-across-replicas). A POST carries no `Cache-Control` at all.

## Health probes

These endpoints are served at bare paths only (no `/puppet-ca/v1` prefix) and require no client certificate.

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/healthz/live` | Liveness probe: always `200` while the process is running |
| `GET` | `/healthz/ready` | Readiness probe: `200` once vx-cadno is initialised, `503` before. With [`crl_chain.urls`](configuration.md#fetching-upstream-crls) set and no upstream CRL stored when vx-cadno started (or a stored chain it could not read), also `503` until a fetch round stores one |
| `GET` | `/healthz/startup` | Startup probe: `200` once vx-cadno is initialised, `503` before. Unlike readiness, it does not wait for upstream CRLs, so a pod held for them keeps running rather than being restarted |

Response body: `{"status":"ok"}` (200) or `{"status":"not_ready"}` (503). A
readiness `503` held for `crl_chain.urls` adds
`"reason":"waiting_for_upstream_crl_chain"`.

## Authorization tiers

When mTLS is enabled — TLS configured by any route: `--tls-cert`/`--tls-key`, their environment equivalents, or [`serving_cert`](configuration.md#vx-cadnos-own-serving-certificate) — each endpoint requires a minimum client certificate tier:

| Tier | Required client cert | Endpoints |
| --- | --- | --- |
| **Public** | None | `GET /healthz/*`, `GET /certificate/{subject}`, `GET /certificate_revocation_list/ca`, `PUT /certificate_request/{subject}`, `GET /expirations`, `POST /ocsp` and `GET /ocsp/{request}` (served only with [`enable_ocsp`](configuration.md#serving-ocsp)) |
| **Own client** | A cert **signed by the CA certificate**, with `clientAuth` EKU | `POST /certificate_renewal` — restricted to certificates signed by the CA certificate (see [renewal eligibility](#renewal-eligibility)); renewal reissues under the CA certificate's authority using that certificate's own subject, which is only safe for names assigned under the CA certificate. Both paths carry that certificate's subject and extensions forward unchanged, authorisation-arc OIDs included; the CSR path takes only a new key from the CSR (see [Certificate renewal](#certificate-renewal)) |
| **Self or admin** | Cert CN matches path subject **and was signed by the CA certificate**, OR cert is admin | `GET /certificate_request/{subject}` |
| **Admin** | Cert is admin (see below) | `GET /certificate_status/{subject}` (public with `--allow-public-status`), `PUT /certificate_status/{subject}`, `DELETE /certificate_status/{subject}`, `DELETE /certificate_request/{subject}`, `GET /certificate_statuses/*`, `POST /sign`, `POST /sign/all`, `POST /generate/{subject}`, `POST /renew/{subject}`, `PUT /clean`, `PUT /certificate_revocation_list/ca`, `PUT /certificate/{subject}`, `PUT /certificate_status_by_serial/{serial}` |

Above the public tier, a presented certificate must also be **currently valid,
not revoked, and carry the `clientAuth` extended key usage**: an expired
certificate, one listed in the CRL, or one issued for `serverAuth` only is
refused at every tier above public — including `POST /certificate_renewal`, so
revoking an agent's certificate cuts off its access to every *authenticated*
endpoint, not merely its next renewal.

That is unconditional for certificates **signed by the CA certificate**. For a
client from a configured [`client_ca`](configuration.md#trusting-client-certificates-from-another-ca) domain, the
revocation half is governed by `client_revocation_policy`: the default
`require` refuses a client whose issuer has no currently valid CRL, `check`
consults whatever CRLs are loaded and admits the client when there are none, and
`skip` does not check at all. Under `skip` — and under `check` for an issuer
publishing no CRL — a foreign certificate its own issuer has revoked **is**
admitted above the public tier, including where its CN grants it admin.

The public tier is unaffected, because it examines no client certificate at
all. A revoked agent can still fetch the CA certificate and the CRL, read
`/expirations`, query OCSP where it is served, and submit a CSR to
`PUT /certificate_request/{subject}`.

**The two forms of revocation differ in whether the subject can enrol again.**
As in OpenVox Server, and with `allow_duplicate_certs` off (the default), a CSR
for a subject that still holds a certificate, revoked or not, is refused with
`400` until the subject is cleaned — see
[duplicate certificate requests](#duplicate-certificate-requests). With
`allow_duplicate_certs` on, neither form stops re-enrolment, and closing off
issuance is the only thing that does. With it off, the two differ as follows:

- `PUT /certificate_status/{subject}` with `{"desired_state":"revoked"}` adds
  the serial to the CRL and leaves the certificate in storage, so every later
  CSR for the subject is refused. That refusal reads storage rather than any
  replica's CRL cache, so it holds on every replica as soon as the revocation
  returns.
- `DELETE /certificate_status/{subject}` revokes, then deletes the certificate
  and any pending request, all against shared storage, so no step depends on a
  replica's cache. All three are best-effort: each failure is logged and the
  handler carries on, and the endpoint answers `204` regardless — so a `204`
  records that the subject existed, not that it was revoked or removed. Since
  admission reads the CRL rather than storage, the dangerous combination is a
  delete whose revocation failed: the file is gone and the certificate still
  works. Confirm the serial in `GET /certificate_revocation_list/ca`; one that is
  missing there can still be retired. The inventory row outlives the delete, so
  `PUT /certificate_status/{subject}` still resolves to it and is enough on its
  own — unless a replacement has since been issued for the same subject, which
  makes it resolve to the replacement instead and leaves
  [revocation by serial](#revocation-by-serial) the only way back to the
  original.
  [`vx_cadno_clean_failures_total{step}`](metrics.md#revocation-and-cleaning)
  is the complete signal: it counts every failed step, as `revoke`,
  `delete_cert` or `delete_csr`, and vx-cadno's `Clean: revoke failed`,
  `Clean: delete cert failed` and `Clean: delete CSR failed` warnings name the
  subject. `vx_cadno_crl_update_failures_total` covers most of the first — a CRL that
  could not be read, signed or written all count, as does an inventory read that
  *failed* while resolving the subject's serial — but not a revocation refused
  because the CRL lock could not be taken at all, which never reaches the CRL
  work and which `clean` leaves uncounted on every backend, since it takes that
  lock directly rather than through the counted helper; not a re-sign that
  failed on a faulty `crl_chain.file`, which deliberately moves
  [`vx_cadno_crl_chain_refresh_failures_total`](metrics.md#upstream-crl-chain) instead so that
  counter's runbook stays "check the file"; not a revocation that found no
  inventory entry for the subject; and not a failed delete at all. The no-inventory-entry exclusion is the one `clean` swallows
  rather than surfaces: it revokes only when a certificate is in storage, so
  here it means the certificate is present and the inventory entry is gone, and
  the call still answers `204`, counting `step="revoke"` with a
  `Clean: revoke failed` warning — where
  [`PUT /certificate_status`](#certificate-status) answers `404` for that same
  state. `PUT /clean` shares this path. Neither of the other two states reaches
  the revoke path at all, since `clean` revokes only under its `hasCert` arm: a
  subject with no certificate and no pending request is a `404` that revokes and
  deletes nothing, and one holding only a pending request is a `204` whose sole
  reachable failure is `step="delete_csr"`.

After a `DELETE` the next CSR is accepted: with autosign enabled it is signed at
once and the agent is back with a fresh, unrevoked certificate; with autosign
off it queues for manual signing. The CRL entry for the old serial persists in both
cases, so the old certificate stays refused — but that is not the same as
locking the *agent* out.

When containing a compromised agent, apply the levers that hold, in this order:

1. Close off issuance: disable autosign, or use an autosign policy that
   excludes the subject, and block the agent at the network layer.
2. Revoke the certificate.
3. Wait one sync interval, or force it. Each replica re-reads the stored CRL
   every `crl_sync_interval_sec` (60s by default) and installs it once it has
   advanced, so that interval is the worst case for a replica that did not
   perform the revocation — see [revocation across
   replicas](configuration.md#revocation-across-replicas). To not wait, force a
   re-sign against a replica's own address (`vx-cadno-ctl reissue-crl`, or
   `PUT /certificate_revocation_list/ca`); each call refreshes only the replica
   that serves it, so through a load balancer it refreshes whichever one the
   VIP picked.

   To confirm a given replica, ask that address. `GET
   /certificate_status/{subject}` reports `revoked` from the very cache the
   admission check reads, and where [`enable_ocsp`](configuration.md#serving-ocsp)
   serves the responder, an `/ocsp` query carrying a nonce (`openssl ocsp`
   sends one unless you pass `-no_nonce`) resolves status from it too; the
   `vx_cadno_crl_cached_number` gauge is the same answer as a number. Each is
   reliable only while issuance stays closed off, per step 1, since the status
   answer describes whatever certificate is in storage for that subject now.
   The status probe also needs that certificate to still be there, so it suits
   the `PUT` route: after a `DELETE` — what `vx-cadno-ctl clean` sends — every
   replica answers `404` and it distinguishes nothing, so record the serial
   beforehand and use the gauge, or OCSP where it is served. OCSP answers `Unknown` — not
   `revoked` — for a serial a peer issued that this replica has not yet indexed,
   which the index sync bounds at `ocsp_index_sync_interval_sec` (5 minutes by
   default); see [OCSP status across
   replicas](configuration.md#ocsp-status-across-replicas). Send the nonce
   (`openssl ocsp` does unless you pass `-no_nonce`), because a nonce-free query
   may be answered from a response pre-signed up to four hours ago. That cache
   cannot contradict this replica's own CRL — every install of a new CRL drops
   the responses it revokes — but for a probe, a freshly signed answer is the
   one worth having. What cannot answer it at all is anything reading shared
   storage: `GET /certificate_revocation_list/ca`, `vx_cadno_crl_number` and
   `vx_cadno_crl_revoked_certificates` all read the same on a stale replica as
   on a fresh one.

The order matters. With `allow_duplicate_certs` off, a revoked certificate left
in storage refuses every CSR for its subject, but cleaning the subject —
`DELETE`, or `vx-cadno-ctl clean` — re-opens enrolment, so a clean while
autosign is still open hands whoever holds the compromised key a fresh, valid
certificate. With `allow_duplicate_certs` on, nothing in storage refuses the
next CSR at all, and step 1 is the only lever that does.

> **Revocation is not enforced cluster-wide instantly.** Every admission
> decision reads an in-memory copy of the CRL, not storage: the hot path of an
> authenticated request cannot afford a storage round trip. A revocation reaches
> shared storage at once and `GET /certificate_revocation_list/ca` serves it
> from there immediately, but the replica that performed it is the only one that
> rewrites its own copy on the spot. The rest pick it up on the
> `crl_sync_interval_sec` poll, which is what bounds the window — 60 seconds by
> default. Two things it does not cover: OCSP responses already handed out
> (signed with four hours of validity, and a client's cache cannot be recalled),
> and other live certificates the same subject already holds. Both are set out
> under [revocation across
> replicas](configuration.md#revocation-across-replicas).

In plain HTTP mode (no TLS), all endpoints are accessible without authentication:
the authorisation middleware is only installed when TLS is configured — by
`--tls-cert`/`--tls-key` (`tls_cert`/`tls_key` in the config file), by the
`VX_CADNO_TLS_CERT`/`VX_CADNO_TLS_KEY` environment variables, or by
[`serving_cert`](configuration.md#vx-cadnos-own-serving-certificate), where vx-cadno
issues its own.

> **Note:** `GET /certificate_status/{subject}` is **admin-only**, matching Puppet Server's shipped `auth.conf`, which grants `certificate_status` and `certificate_statuses` to `pp_cli_auth` only. An ordinary agent certificate is refused with 403. Use `--allow-public-status` to make it public instead, for environments where bootstrapping agents need to poll status before obtaining a client certificate — note that this removes authentication from the route entirely rather than relaxing it to any client. The response exposes state, fingerprint, serial number, and authorization extensions. If tooling of yours read statuses with an agent certificate, see [Authorisation parity](migrating-from-puppet-server.md#authorisation-parity) for the ways to restore it and what each one grants.

### Admin credential resolution

A client certificate is considered an admin credential if **either** condition is met:

1. **CN allow list:** the certificate's Common Name appears in the `--puppet-server` comma-separated list or in the file pointed to by `--puppet-server-file` (one CN per line; `#` comments and blank lines ignored). Both sources can be used simultaneously; their CNs are merged.
2. **`pp_cli_auth` extension:** the certificate carries the Puppet authorization extension OID `1.3.6.1.4.1.34380.1.3.39` with the UTF8String value `"true"`. OpenVox Server embeds this extension in its own certificate by default, so the `puppetserver ca` CLI can authenticate without being listed by CN.

The `pp_cli_auth` check is enabled by default. Disable it with `--no-pp-cli-auth` (or `no_pp_cli_auth: true` in the config file) if you prefer strict CN-only authorization.

Both conditions are scoped to the **issuer** that signed the certificate. A CN means something only within the namespace of the CA that signed it, so `--puppet-server` and `pp_cli_auth` grant admin to certificates **signed by the CA certificate**. Certificates from another issuer are granted admin by **that entry's** `admin_cns` and `allow_pp_cli_auth` — *entry*, not certificate: where an entry's `file` bundles more than one anchor the grant spans all of them, which vx-cadno warns about at startup, so give each issuer its own entry — see [trusting client certificates from another CA](configuration.md#trusting-client-certificates-from-another-ca). With no `client_ca` configured there is one issuer and this distinction has no effect.

The CN allow list is not fixed for the life of the process: `SIGHUP` (or `systemctl reload`) rebuilds it from the current contents of `--puppet-server-file`, merged with the `--puppet-server` value the process started with, so CN-based admin access can be granted or withdrawn without a restart. The swap is atomic with respect to in-flight requests, and the CNs added or removed are named in the log. See [reloading configuration](configuration.md#reloading-configuration).

Two limits are worth knowing before relying on that to decommission a host. `--puppet-server` itself is frozen at startup — only the file is re-read — and condition 2 is untouched by a reload: a certificate carrying `pp_cli_auth=true`, which OpenVox Server issues to itself by default, remains an admin credential until it is revoked or vx-cadno is restarted with `--no-pp-cli-auth`. Revoking the certificate (`vx-cadno-ctl revoke`, or `PUT /certificate_status/{subject}` with `desired_state: revoked`) is the step that actually removes admin authority.

No *new* `pp_cli_auth` grant can be requested through this API: authorization-arc OIDs are stripped from submitted CSRs so that no request can ask for elevated privileges. Mint one offline with [`vx-cadno generate --pp-cli-auth`](operator-cli.md#administrator-credentials), which also documents what the grant covers and the three steps needed to withdraw it.

An existing holder can still obtain a *fresh certificate* carrying the grant, because renewal preserves authorization-arc OIDs deliberately, with or without a CSR (see [Certificate renewal](#certificate-renewal) above). That is not an escalation — it requires already holding one — but it does mean a compromised admin credential can renew itself into a new serial and a new validity window, and through the CSR path onto a new key, which is why withdrawing one is not simply a matter of waiting for it to expire. Each such renewal writes the same [audit record](configuration.md#audit-events) that minting one does, `event=certificate.auth_grant_issued`, with a `renewal` attribute saying whether the key changed — see [administrator credentials](operator-cli.md#administrator-credentials).

> **OID source:** [`lib/puppet/ssl/oids.rb`](https://github.com/puppetlabs/puppet/blob/main/lib/puppet/ssl/oids.rb)

## Differences from OpenVox Server

The routes OpenVox Server also serves are checked against responses recorded from a real OpenVox Server: the `Puppet CA API contract` specs in `internal/api/contract_test.go` (see [the contract](development/testing.md#the-puppet-ca-api-contract)). The rule is that vx-cadno may add, but not take away:

- The status code must match, and where OpenVox Server sent a body, so must its media type (parameters such as `charset` aside).
- Every JSON field OpenVox Server sent must be present, with the same JSON type. vx-cadno may add fields, and routes.
- Values derived from the certificate, such as fingerprints, SANs, serial numbers and dates, must match exactly, which pins their formatting too.
- `authorization_extensions` must list exactly the same extensions: its keys are data, so an extra one is a difference rather than an added field.

Not part of the Puppet-parity contract: error-body wording, response headers other than `Content-Type`, the order of `certificate_statuses`, and the body and media type of a request no route serves. Nor is who may reach a route: the fixtures are recorded with OpenVox Server's `auth.conf` opened up, so that each request reaches the CA, and vx-cadno's own authorisation is checked separately (see [Authorization tiers](#authorization-tiers)).

This is the parity contract with OpenVox Server. What vx-cadno promises across its own releases is declared in [what the version number promises](development/releasing.md#what-the-version-number-promises).

Where vx-cadno still differs, the spec carries an exception for each difference.

Tracked as defects, each with an issue:

- `PUT /certificate_revocation_list` (CRL upload) is not implemented ([#413](https://github.com/voxpupuli/vx-cadno/issues/413)).
- `GET /certificate/{subject}` ignores `If-Modified-Since` ([#414](https://github.com/voxpupuli/vx-cadno/issues/414)).

Deliberate, and kept. Each has a fixture that records it, except where marked *not recorded*: those are known only from OpenVox Server's source, mostly because they need a server state or setting the recording does not set up.

- `PUT /clean` answers JSON (`cleaned`, `not-found`, `clean-errors`) rather than a sentence. It also removes CSRs, and ignores `async` (*not recorded*).
- `GET /certificate_statuses` returns `[]` for an unknown `state`, and lists a subject holding both a certificate and a pending CSR once (the certificate).
- `GET /certificate_status/{subject}` for an unknown subject answers `404` with a plain-text body labelled `text/plain`; OpenVox Server sends the same kind of body labelled `application/json`.
- An authorisation-extension value that is not a DER string renders as hex.
- An IPv6 SAN is written in compressed form, `IP:2001:db8::1`, where OpenVox Server writes `IP:2001:db8:0:0:0:0:0:1`. Both name the same address, so compare them as addresses rather than as strings.
- A stored certificate vx-cadno cannot parse is reported in part: its status omits the SANs, serial number and validity dates rather than failing. Go refuses, for one, a certificate whose SAN holds an IPv4-mapped IPv6 address, which OpenVox Server signs and reports in full. Such a certificate can still be revoked, but its holder cannot complete TLS to vx-cadno, so it cannot use auto-renewal.
- An unparseable CSR answers `400` rather than `500`.
- A CSR whose IP SAN is an IPv4-mapped IPv6 address is unparseable to vx-cadno for the same reason as the certificate above, so it is refused when submitted (`400`), whatever [`allow_subject_alt_names`](configuration.md#subject-alternative-names-requested-by-a-csr) says. OpenVox Server's parser reads such an address (*not recorded*).
- A CSR asking for authorisation extensions is signed with them stripped (`204`), where OpenVox Server refuses it (`409`).
- *Not recorded:* `POST /sign` and `POST /sign/all` list a CSR queued under a subject ending in `.` or `-` in `signing-errors` rather than signing it, as `PUT /certificate_status` refuses it. OpenVox Server checks the subject only on the single-subject route, so its bulk signing would sign such a CSR, which it can only hold from before 8.19.0.
- Responses are JSON only: a request asking for pson gets JSON.
- `POST /certificate_renewal` without a client certificate answers `403` rather than `400`.
- The CRL is served at `/certificate_revocation_list/ca` only. An empty `certificate_statuses` segment answers `404` and an invalid subject `400`, where OpenVox Server answers `400` and `404`. A method a route does not serve answers `405`. An `If-Modified-Since` that is not an HTTP date, which names the day of the week, is ignored.
- Dates are RFC 3339 by default; `puppet_datetime_format: true` gives OpenVox Server's layout, and the contract is checked under that setting.
- `fingerprints` holds `SHA256` and `default` by default; `status_fingerprint_algorithms: [SHA1, SHA256, SHA512]` adds OpenVox Server's other two, and the contract is checked under that setting too.
- *Not recorded:* a missing CRL answers `404`, and a storage failure `503` on [the routes listed there](#when-storage-fails), where OpenVox Server answers `500`; a `POST /sign` body that is not a JSON object answers `400`, where OpenVox Server answers `200` with nothing signed; `POST /certificate_renewal` is always served (OpenVox Server's default is off) and a CSR body re-keys; `DELETE /certificate_status/{subject}` revokes before it deletes; `cert_ttl` of zero or less means the default validity.
