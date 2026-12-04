# hodor-adapters-dns

## Overview

The DNS adapter crate (package `hodor-adapters-dns`). Its manifest describes it as looking up "the TXT records of verified domains through the resolvers the operator names" (`Cargo.toml` `description`).

It implements the tenant context port `hodor_tenant::api::DomainResolver`, from `crates/tenant`: `impl DomainResolver for DnsResolver` (`src/lib.rs`). It is specified in `docs/architecture/contexts/tenant.md`, "The resolver", and Decision 0123.

## Interface

- `DnsResolver::new(servers, transport)`: a stub resolver of Hickory DNS over `servers`, each asked in turn, over `Transport::UdpThenTcp` (UDP, then TCP on the same port when an answer is truncated) or `Transport::TcpOnly`; with no server, the servers of the host's own configuration, its search domains and options set aside. `HostConfigurationUnreadable` when the host's configuration cannot be read or names no server.
- `DomainResolver::txt(name)`: asks for the fully qualified name, with a final dot; reads no hosts file; keeps no answer (`cache_size` 0); one attempt of 4 seconds a server, and the whole lookup within `LOOKUP_TIME_LIMIT` = 10 seconds. Answers each `TXT` record of the answer, its strings joined as they are, a `CNAME` followed; `NoRecords` for a name without `TXT` record or that does not exist; `Failed` for any other error, logged at debug level for the worker to tell once a pass, or no answer in time.
- `parse_resolvers(value)`: the value of `HODOR_DNS_RESOLVERS`, IP addresses with an optional port separated by commas, port 53 when none; empty is no server. `ResolversInvalid` names the first entry that does not read.
- Hickory DNS is built without DNSSEC, DNS over TLS or HTTPS (`Cargo.toml` of the workspace).

## Subdirectories & Boundaries

- `src`: the adapter, in `lib.rs`. Its side effect is DNS traffic to the operator's resolvers when a record is looked up.
- `tests`: `coredns.rs`, lookups against CoreDNS in a container serving a zone of its own, over UDP and over TCP, and a server that cannot be reached. Never the public internet.

## Workspace Dependencies

From `Cargo.toml`:

- Hodor crates: `hodor-tenant`.
- Runtime: `async-trait`, `hickory-resolver`, `thiserror`, `tokio`, `tracing`.
- Development only: `hodor-test-containers`, `testcontainers`, `tokio`.

## Verification

- Run: `cargo test -p hodor-adapters-dns`; the integration tests need Docker.
