# Development documentation

Documentation for people working **on** vx-cadno, as opposed to deploying it.
If you are deploying vx-cadno, start with the [README](../../README.md) and the
user-facing [docs](../).

Start here: [`CONTRIBUTING.md`](../../CONTRIBUTING.md) for how to build, test, and
submit changes, and [`AGENTS.md`](../../AGENTS.md) for the authoritative
repository conventions (testing framework, compatibility contracts, commit
style).

## Contents

| Document | What it covers |
| --- | --- |
| [Testing](testing.md) | Unit, integration, compose, and load test suites and how to run them |
| [Container and fixture checks](testing/container-guards.md) | Image identity guards, the build context check and the fixture image command contract |
| [Storage internals](storage-internals.md) | Backend key layouts, cross-node coordination, SQL schema, and how to add a backend |
| [Locking and concurrency](locking.md) | Lock ordering, read-path policy and rules for new code |
| [The three tiers](locking/tiers.md) | Cluster-wide named locks, storage-service mutexes, the in-memory lock and revocation priority |
| [Known gaps](locking/known-gaps.md) | Open and closed concurrency limitations |
| [Locking tests](locking/tests.md) | Which specs cover each locking rule |
| [Inventory store](inventory-store.md) | Internal design of the structured (`InventoryStore`) inventory capability |
| [Inventory integrity](inventory-store/integrity.md) | The threat model for the inventory integrity check |
| [etcd and Redis decompositions](inventory-store/key-value-stores.md) | Key layouts and commit rules for the structured inventory on etcd and Redis |
| [Publishing container images](publishing-images.md) | The GHCR publishing workflow and one-time repository setup |
| [Cutting a release](releasing.md) | Tagging a release, what the automation publishes, and release notes |
| [What the version number promises](releasing/versioning.md) | The public API and which changes need a major release |
| [Rehearsing on your own fork](releasing/rehearsal.md) | Running and cleaning up a release on a fork |
| [Design notes](design-notes.md) | Why vx-cadno is built the way it is, by topic |
