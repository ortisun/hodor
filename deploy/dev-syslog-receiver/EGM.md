# dev-syslog-receiver

## Overview

A development syslog receiver in one file, `receiver.mjs`, using only Node.js and its standard library (`node:tls`, `node:http`, `node:fs`). The header comment says it is "NOT FOR ANYTHING REAL". It takes the audit streams of the format `syslog` over TLS, messages of RFC 5424 framed by octet counting as RFC 5425 says, keeps them, and shows them as JSON, so that the development stack and the demonstration of Milestone 22 ([demo](../demo/EGM.md)) have a security event management system to stream a tenant's audit log to. In the stack it is the `syslog-receiver` service of [docker](../docker/EGM.md), reached by Hodor as `syslog-receiver:6514` and from this machine as `localhost:9700`. Its human-maintained notes are in [README.md](./README.md).

## Interface

Configuration, read from the environment at start:

| Variable | Default | Meaning |
| --- | --- | --- |
| `PORT` | `9700` | the port of the view over plain HTTP |
| `SYSLOG_PORT` | `6514` | the port of syslog over TLS |
| `FOLDER` | `/receiver` | where `key.pem` and `certificate.pem` are read from |

Files: `certificate-authority.pem`, the authority a stream is given; `certificate.pem` and `key.pem`, the receiver's certificate for `syslog-receiver` and `localhost`, and its key.

Routes of the view:

| Route | Behavior |
| --- | --- |
| `GET /health` | `200 ok`, used by the compose health check |
| `GET /received` | `{ "items": [ … ] }`, oldest first, each `{ tenant_id, sequence, record, message, received_at }`: `tenant_id` and `sequence` read from the structured data element `hodor@32473`, `null` when absent; `record`, the JSON after the byte order mark, `null` when it does not read; `message`, the message as it came. `?tenant_id=` keeps those of one tenant |
| anything else | `404` |

## Invariants

- Only the last 5000 messages are kept, in memory: a restart forgets them all.
- A frame whose length is not a positive decimal number, or longer than one mebibyte, closes the connection; what came before it is kept.
- It checks nothing of the messages, and answers nothing on the TLS connection.
