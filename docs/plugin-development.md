# Adding or changing a protocol (plugin guide)

A protocol touches four isolated places. Nothing else needs to change.

1. **Contract** (`internal/contract/contract.go`): add a typed spec
   (e.g. `FooSpec`) and a field on `NodeState`. Adding fields is backward
   compatible; changing meaning requires bumping `version.ContractVersion`.
2. **Panel adapter** (`internal/protocols/`): implement `CoreAdapter`
   (`Protocol`, `Normalize` = validate + generate keys, `Ports`) and
   `Register` it in `init()`. Extend `Snapshot.BuildNodeState` to render the
   spec for authorised users (use `auth[authKey{core, inbound}]`).
3. **Client output** (`internal/subscription/links.go`): add a `case` in
   `Context.Build` returning a link, text and/or downloadable `File`s.
4. **Agent runtime** (`internal/agent/`): render the daemon config (pure
   function, unit tested), apply it in `Agent.Apply` (write with
   `writeFileAtomic`, restart only on change, report `setService`), collect
   usage deltas + sessions in `CollectOnce`, and support `Kick`.

Then: add the protocol to `contract.AllProtocols` / `store.HostProtocols`, a
form in `web/src/components/CoreForm.vue`, tests in each layer, and a row in
`docs/requirements/traceability.md`.

Rules: no shell (`Runner.Run(name, args...)`), validate every value written
into a config, never return private keys from the API, keep accounting
idempotent (cumulative counters need persisted baselines).

Database changes: add `internal/db/migrations/000N_description.sql` (never edit
a released migration). The binary refuses to run against a newer schema.
