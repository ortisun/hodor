// A development syslog receiver. NOT FOR ANYTHING REAL.
//
// It takes syslog over TLS, the transport of Hodor's audit streams of the
// format `syslog`: messages of RFC 5424, framed by octet counting as
// RFC 5425 says. Its certificate is for the name `syslog-receiver`, signed
// by a certificate authority of its own; both are written in this folder
// with the receiver's key, so anyone can pretend to be it. It keeps what it
// got and shows it as JSON over plain HTTP, so that the demonstration of
// Milestone 22 can see that a tenant's audit log arrived, in order and
// complete. It checks nothing else.
//
// One file, no dependencies: Node.js and its standard library.
// See docs/development/local-setup.md.

import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { createServer as createTlsServer } from "node:tls";

const PORT = Number(process.env.PORT ?? 9700);
const SYSLOG_PORT = Number(process.env.SYSLOG_PORT ?? 6514);
const FOLDER = process.env.FOLDER ?? "/receiver";
// How many messages are kept, the oldest forgotten first.
const KEPT = 5000;
// The longest frame taken; a longer one closes the connection.
const LARGEST = 1024 * 1024;

/** What was received, oldest first. */
const received = [];

// The structured data element Hodor writes, and its parameters.
const ELEMENT = /\[hodor@32473((?: [a-z_]+="(?:[^"\\\]]|\\.)*")*)\]/;
const PARAMETER = / ([a-z_]+)="((?:[^"\\\]]|\\.)*)"/g;
const BYTE_ORDER_MARK = "﻿";

/** One message of RFC 5424, as far as the demonstration reads it. */
function parse(message) {
  const element = ELEMENT.exec(message);
  const parameters = {};
  if (element) {
    for (const [, name, value] of element[1].matchAll(PARAMETER)) {
      parameters[name] = value.replace(/\\(["\\\]])/g, "$1");
    }
  }
  const start = message.indexOf(BYTE_ORDER_MARK);
  let record = null;
  if (start >= 0) {
    try {
      record = JSON.parse(message.slice(start + BYTE_ORDER_MARK.length));
    } catch {
      record = null;
    }
  }
  const sequence = Number(parameters.sequence);
  return {
    tenant_id: parameters.tenant_id ?? null,
    sequence: Number.isInteger(sequence) ? sequence : null,
    record,
    message,
    received_at: new Date().toISOString(),
  };
}

function keep(message) {
  received.push(parse(message));
  if (received.length > KEPT) {
    received.shift();
  }
}

const syslog = createTlsServer(
  {
    key: readFileSync(`${FOLDER}/key.pem`),
    cert: readFileSync(`${FOLDER}/certificate.pem`),
  },
  (socket) => {
    let pending = Buffer.alloc(0);
    socket.on("data", (part) => {
      pending = Buffer.concat([pending, part]);
      // Each frame is its length in decimal, a space, and that many bytes.
      for (;;) {
        const space = pending.indexOf(0x20);
        if (space < 0) {
          if (pending.length > 10) {
            socket.destroy();
          }
          return;
        }
        const length = Number(pending.subarray(0, space).toString("ascii"));
        if (!Number.isInteger(length) || length <= 0 || length > LARGEST) {
          socket.destroy();
          return;
        }
        if (pending.length < space + 1 + length) {
          return;
        }
        keep(pending.subarray(space + 1, space + 1 + length).toString("utf8"));
        pending = pending.subarray(space + 1 + length);
      }
    });
    socket.on("error", (error) => {
      console.log(`a connection ended with ${error.code ?? error.message}`);
      socket.destroy();
    });
  },
);

const view = createServer((request, response) => {
  const url = new URL(request.url ?? "/", "http://receiver");
  if (request.method === "GET" && url.pathname === "/health") {
    response.writeHead(200, { "content-type": "text/plain" });
    response.end("ok");
    return;
  }
  if (request.method === "GET" && url.pathname === "/received") {
    const tenant = url.searchParams.get("tenant_id");
    const items = received.filter((item) => tenant === null || item.tenant_id === tenant);
    response.writeHead(200, { "content-type": "application/json", "cache-control": "no-store" });
    response.end(JSON.stringify({ items }));
    return;
  }
  response.writeHead(404, { "content-type": "application/json" });
  response.end(JSON.stringify({ error: "not found" }));
});

// As the first process of its container, Node.js has no default handler
// for these: without one, stopping the container waits ten seconds.
for (const signal of ["SIGTERM", "SIGINT"]) {
  process.on(signal, () => process.exit(0));
}

syslog.listen(SYSLOG_PORT, () => {
  console.log(`syslog receiver listening for TLS on ${SYSLOG_PORT}`);
});
view.listen(PORT, () => {
  console.log(`what the syslog receiver got is at ${PORT}/received`);
});
