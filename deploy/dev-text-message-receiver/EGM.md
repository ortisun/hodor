# dev-text-message-receiver

## Overview

A development receiver of text messages in one file, `receiver.mjs`, using only Node.js and its standard library (`node:http`, `node:crypto`). The header comment says it is "NOT FOR ANYTHING REAL". It stands in for the gateway of text messages: it answers as Twilio's Programmable Messaging does and as an operator's relay does, sends nothing, and keeps what it got, so that the development stack and the demonstrations ([demo](../demo/EGM.md)) can read the codes Hodor texts. It checks no credential. In the stack it is the `text-message-receiver` service of [docker](../docker/EGM.md), reached by the worker as `text-message-receiver:9800` and from this machine as `localhost:9800`. The specification is `docs/development/local-setup.md`, "The development receiver of text messages".

## Interface

Configuration, read from the environment at start:

| Variable | Default | Meaning |
| --- | --- | --- |
| `PORT` | `9800` | listening port |

Routes:

| Route | Behavior |
| --- | --- |
| `GET /health` | `200 ok`, used by the compose health check |
| `POST /2010-04-01/Accounts/{account}/Messages.json` | As Twilio: reads the form's `To`, `Body`, and `From` or `MessagingServiceSid`, keeps the text and answers `201` with `{ sid, account_sid, to, status: "queued" }`, the `sid` `SM` and 32 hexadecimal digits |
| `POST /relay` | As an operator's relay: reads the JSON `{ message_id, to, from, body }`, keeps the text and answers `202` with `{ status: "accepted" }`; a body that is not JSON is `400` |
| `GET /received` | `{ "items": [ … ] }`, oldest first, each `{ provider, id, to, from, body, received_at }`, `provider` being `twilio` or `http`, a Twilio text with its `account` too. `?to=` keeps those sent to one number, written in E.164 with `%2B` for the `+` |
| anything else | `404` |

## Invariants

- A number that ends in `0000` is refused and not kept: Twilio's `400` with the code `21211`, or the relay's `422`.
- Only the last 500 texts are kept, in memory: a restart forgets them all.
- A body over 16 kibibytes is refused with `413` and not kept.
- Every JSON answer carries `cache-control: no-store`.
