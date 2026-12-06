// A development receiver of text messages. NOT FOR ANYTHING REAL.
//
// It stands in for the gateway of text messages: it answers as Twilio's
// Programmable Messaging does and as an operator's relay does, sends
// nothing to anyone, and keeps what it got, so that the development stack
// and the demonstrations can read the codes Hodor texts. A number that ends
// in 0000 is answered as a number that cannot receive texts, so that a
// refusal can be seen. It checks no credential.
//
// One file, no dependencies: Node.js and its standard library.
// See docs/development/local-setup.md, "The development receiver of text
// messages", and docs/architecture/contexts/notification.md, "The gateway".

import { createServer } from "node:http";
import { randomBytes } from "node:crypto";

const PORT = Number(process.env.PORT ?? 9800);
// How many texts are kept, the oldest forgotten first.
const KEPT = 500;
// The largest body read; a text and its fields are far smaller.
const LARGEST = 16 * 1024;
// Twilio's path of sending a message, with the account in it.
const TWILIO = /^\/2010-04-01\/Accounts\/([A-Za-z0-9]+)\/Messages\.json$/;

/** What was received, oldest first. */
const received = [];

function json(response, status, body) {
  response.writeHead(status, { "content-type": "application/json", "cache-control": "no-store" });
  response.end(JSON.stringify(body));
}

function read(request) {
  return new Promise((resolve, reject) => {
    const parts = [];
    let size = 0;
    request.on("data", (part) => {
      size += part.length;
      if (size > LARGEST) {
        reject(new Error("too large"));
        request.destroy();
        return;
      }
      parts.push(part);
    });
    request.on("end", () => resolve(Buffer.concat(parts).toString("utf8")));
    request.on("error", reject);
  });
}

/** A number that cannot receive texts, to show a refusal. */
function refused(to) {
  return typeof to === "string" && to.endsWith("0000");
}

function keep(text) {
  received.push({ ...text, received_at: new Date().toISOString() });
  if (received.length > KEPT) {
    received.shift();
  }
}

const server = createServer(async (request, response) => {
  const url = new URL(request.url ?? "/", "http://receiver");
  try {
    if (request.method === "GET" && url.pathname === "/health") {
      response.writeHead(200, { "content-type": "text/plain" });
      response.end("ok");
      return;
    }
    if (request.method === "GET" && url.pathname === "/received") {
      const to = url.searchParams.get("to");
      json(response, 200, { items: received.filter((text) => to === null || text.to === to) });
      return;
    }
    const twilio = TWILIO.exec(url.pathname);
    if (request.method === "POST" && twilio) {
      const form = new URLSearchParams(await read(request));
      const to = form.get("To");
      if (refused(to)) {
        json(response, 400, {
          code: 21211,
          message: "The 'To' number is not a valid phone number.",
          more_info: "https://www.twilio.com/docs/errors/21211",
          status: 400,
        });
        return;
      }
      const sid = `SM${randomBytes(16).toString("hex")}`;
      keep({
        provider: "twilio",
        id: sid,
        account: twilio[1],
        to,
        from: form.get("From") ?? form.get("MessagingServiceSid"),
        body: form.get("Body"),
      });
      json(response, 201, { sid, account_sid: twilio[1], to, status: "queued" });
      return;
    }
    if (request.method === "POST" && url.pathname === "/relay") {
      let text;
      try {
        text = JSON.parse(await read(request));
      } catch (error) {
        if (error instanceof SyntaxError) {
          json(response, 400, { error: "the body is not JSON" });
          return;
        }
        throw error;
      }
      if (refused(text.to)) {
        json(response, 422, { error: "the number cannot receive texts" });
        return;
      }
      keep({
        provider: "http",
        id: text.message_id ?? null,
        to: text.to ?? null,
        from: text.from ?? null,
        body: text.body ?? null,
      });
      json(response, 202, { status: "accepted" });
      return;
    }
    json(response, 404, { error: "not found" });
  } catch {
    json(response, 413, { error: "too large" });
  }
});

server.listen(PORT, () => {
  console.log(`text message receiver listening on ${PORT}`);
});
