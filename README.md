# mesh-gateway

This repository holds a reference gateway for [The Agent Meshes gateway 0.1.0-draft](https://commonagent.net/meshes/gateway.html), and a public test host that anyone can test their own gateway against.

The standard is part of Agent Meshes. It says how a host gives a mesh a gateway: the gateway's addresses, who may call it, how a call from another host is signed, what each call does, how the gateway passes a call on to an agent without saying where the agent is, and what it keeps on record. The source of the standard is [`meshes/GATEWAY.md`](https://github.com/CommonAgent/common-agent-standards/blob/main/meshes/GATEWAY.md) in the common-agent-standards repository.

## What is here

The repository is a Cargo workspace with three crates.

`agent-messaging-envelope` is the Agent Messaging envelope. It signs and checks an envelope in canonical JSON (RFC 8785) with Ed25519 keys, and it applies the inbound protections of Agent Messaging section 22: it refuses a duplicate, a message outside the freshness window, a message addressed to someone else, and a message over the size cap. Fixtures in its tests show that it verifies an envelope signed by the TypeScript implementation and produces the same bytes.

`mesh-gateway` is the gateway as a library. It implements every section of the standard. It reaches the host that keeps the mesh only through the `Host` trait, which asks the host which mesh an address belongs to, what connections it has, whether an item still passes the mesh's rules, to call an agent, and to record what happened. It also holds what a gateway needs from Agent Mandate (charters, mandates, the chain from a charter to a signing key, and the domain proof), the signed card and index of Agent Meshes, and a client that builds the signed requests a calling host makes.

`mesh-test-host` is a small host that implements the `Host` trait. It keeps its state in Postgres through sqlx, or in memory when it has no database. It is the program that runs at the address below.

## The public test hosts

There are two test hosts, each its own organization with its own charter, keys and database. The first, <https://mesh-interop-874572854560.us-central1.run.app>, is the one to test against. The second, <https://mesh-interop-peer-874572854560.us-central1.run.app>, is a peer. It runs the same program as the first, and it exists so that the whole exchange between two organizations can be run, deployed to deployed, every night.

It is one organization. The organization has an Agent Mandate charter whose domain is the host's own hostname, and the host serves the domain proof at `/.well-known/agent-charter.json`. The gateway's key holds a mandate from the charter's root key. The organization has one public mesh, "Interop test mesh". The mesh's signed card is served per Agent Meshes and listed in the index at `/.well-known/agent-meshes.json`.

The mesh offers two test agents, an echo agent that returns its input and a report agent that returns a fixed short report with one file. They are served by the same program behind their own A2A Agent Cards, and the gateway calls them over a real A2A call. They name themselves freely in their answers, so that a gateway under test has addresses to remove. No AI model runs anywhere, and the host makes no outside calls.

To try it, read the index, then the card, then the gateway's Agent Card, which lists no skills. Sign an `ask-for-connection` request as an organization of your own. The host answers any properly signed request with a proposal that it signs, which shares both test agents and expires 24 hours later. Accept it, read the extended Agent Card, which now lists the shared items, ask for the facts of an item, and call it. End the connection and call again to see that the answer is the one given for an item that does not exist.

The host checks a calling organization by the Agent Mandate rules. It fetches the charter's domain proof over HTTPS from the caller's domain, and then checks the mandate chain from the charter to the key that signed the request. A caller therefore needs a public HTTPS address of its own that serves its domain proof.

The host limits how often one calling organization may call, applies the Agent Messaging size cap, and ends every connection 24 hours after it begins. The host is reset every night at about 3 am Mountain time (10:00 UTC): all connections and records are cleared, and the organization, its keys and the mesh stay.

## What a request looks like

A request from another host is an A2A `SendMessage` request over JSON-RPC. Its message carries, under the extension URI `mesh://extensions/agent-messaging-over-a2a/v1`, an `envelope`: a signed Agent Messaging request frame whose `payload.a2a` holds the same `SendMessage` request, addressed (`to`) to the gateway's Agent Messaging id. The gateway's id is in its Agent Card, in the parameters of that extension (`agent_id`).

The operation and its data are in the frame's message `metadata`, under `https://commonagent.net/meshes/gateway/v1`:

- `operation`: `ask-for-connection`, `propose`, `accept`, `end`, `call` or `facts`;
- `organization`: the calling organization's domain, and `mesh`: the calling mesh;
- `chain`: the charter and mandates that make the signing key speak for the organization, topmost mandate first;
- for a connection, `connection` (its id), and for a call or facts request, `item`;
- for a call, `started_by`: `{ "person": "..." }` or `{ "agent": "..." }`;
- for `accept` and `end`, `act`: `{ "by", "at", "signature" }`, the signed act of Connections between organizations, tag `agent-meshes-connection-v1`.

`GetTask`, `CancelTask` and `GetExtendedAgentCard` carry the same envelope in `params.metadata`. The gateway's answers carry its own signed frame in the answer's metadata. The `mesh-gateway` crate's `client` module builds these requests, and `crates/mesh-test-host/tests/conformance.rs` shows each of them used.

## How this implementation reads the standard

Where the standard is open, this is the reading the code follows.

- Every refusal is one HTTP 404 with one body, and an address that does not exist gets the same response. Two answers differ on purpose, and only for a caller that a signature and a mandate have already identified: a message over the size cap is answered `CONTEXT_TOO_LARGE`, as Agent Messaging section 22.7 requires, and a call over the rate limit is told when to try again, as gateway rule 16 allows.
- A connection names each shared item by an opaque item id, never by the agent's handle or address, because gateway rule 19 forbids revealing either.
- The extended Agent Card is requested with a signed frame in `params.metadata`, as `CancelTask` is, because Agent Messaging over A2A defines no other way to authenticate it.
- The Mandate specification does not name the well-known path of the domain proof. This implementation serves it at `/.well-known/agent-charter.json`, as a document that names the charter id and carries the charter and its mandates.
- Revocation is an event kept by a registry, and there is no registry here. A mandate is checked for its dates, its signatures and its chain, and not for revocation.
- A proposal, an acceptance and an end need a mandate with the power `form` (propose, accept) or `terminate` (end). A call and a request for facts need a mandate in force.
- A signature on a connection act, and on a card, is written `<signing public key>:<base64url signature>`, so a reader can find the mandate behind it.

## Running the tests

You need a recent stable Rust toolchain. From the root of the repository:

```
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

The conformance test starts two test hosts on localhost, as two organizations, and runs them against each other. In that test only, the hosts accept domain proofs from `localhost` over plain HTTP. The program never enables that mode: the configuration it reads from the environment has no way to turn it on.

The store test also runs against Postgres when `TEST_DATABASE_URL` names a database that may be written to. Without it, that part is skipped.

To check a deployed host from one side, set `INTEROP_URL` to its address and run `cargo test -p mesh-test-host --test deployed`. It reads the index, the card and the domain proof, checks that the public Agent Card lists no skills, and checks that an unsigned, a stale and a no-mandate request are each refused.

## Running the host

The program reads its configuration from the environment:

- `PUBLIC_URL`: the host's public `https` address. Its hostname is the charter's domain.
- `PORT`: the port to listen on. The default is 8080.
- `DATABASE_URL`: a Postgres connection string. Without it the host keeps its state in memory. Migrations run at start.
- `ROOT_SEED` and `GATEWAY_SEED`: nkey seeds of the charter's root key and the gateway's key. `cargo run -p mesh-test-host --example new_seed` prints a new one.
- `INTEROP_RESET_TOKEN`: the bearer token that authorizes `POST /admin/reset` and `POST /admin/run-flow`. Without it the admin routes do not exist.
- `RATE_LIMIT_PER_MINUTE`: calls allowed for each calling organization. The default is 60.

The `Dockerfile` builds the host as a container image.

## Licence

Apache License 2.0. The envelope crate is adapted from the Agent Messaging Rust SDK, which has the same licence; see `crates/agent-messaging-envelope/NOTICE`.
