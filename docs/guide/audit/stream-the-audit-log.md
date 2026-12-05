# Stream the audit log

An audit stream sends your tenant's audit log, as it is written, to your security event management system: as syslog messages over TLS, or as JSON lines over HTTPS. It sends the records in the order of the chain, and when your receiver is down it holds its place and sends everything it held once the receiver is back ([audit streams](../../architecture/contexts/webhooks.md#audit-streams), [Decision 0121](../../decisions/0121-alerts-and-audit-streams.md)).

## Before you begin

- A receiver your security event management system listens on: a syslog collector that accepts TLS on a port such as 6514, or an HTTPS address that takes `POST` requests.
- The permission `webhooks:write`, which the role `tenant_administrator` holds, for the console and the administration interface; or `hodor-cli` on a machine that reaches the tenant's database. In the console, making, rotating and removing a stream need a sign-in of the last five minutes.
- The worker runs with `HODOR_SECRET_KEYS`, and may reach your receiver's address and port.

## To stream to a syslog receiver

#### With the administration console

1. Under **Audit**, choose **Audit streams**, then **Make a stream**.
2. Choose **Syslog over TLS**, and type the **Address** of your collector, such as `siem.acme.example:6514`.
3. Type a **Description**, if you want one. When your collector's certificate is signed by your own certificate authority, paste it in **Certificate authority**.
4. Type the tenant's slug to confirm, and choose **Make stream**.

#### With hodor-cli

```bash
hodor-cli webhook add-stream --tenant acme --format syslog --address siem.acme.example:6514 \
  --description "Our security event management system"
```

```text
created 0193f4a0-1b2c-7d3e-8f4a-5b6c7d8e9f0a syslog 4210
```

The last number is the stream's place: the sequence of the last record before it. The stream sends what is recorded from then on. When your collector's certificate is signed by your own certificate authority, give it with `--certificate-authority ca.pem`; the stream then trusts only that authority.

Each record is one RFC 5424 message, of facility "log audit" and severity "informational", whose message is the record as a line of JSON: its tenant, sequence, action, actor, address, details and hashes. The tenant and the sequence are also in the message's structured data, `[hodor@32473 tenant_id="…" sequence="4211"]`, for a collector that indexes structured data without reading the message.

## To stream to an HTTPS address

#### With the administration console

1. Under **Audit**, choose **Audit streams**, then **Make a stream**.
2. Choose **JSON lines over HTTPS**, and type the **Address**, such as `https://siem.acme.example/hodor`.
3. Type the tenant's slug to confirm, and choose **Make stream**.
4. Copy the secret the console shows, and keep it with your receiver: the console never shows it again.

#### With hodor-cli

```bash
hodor-cli webhook add-stream --tenant acme --format json_lines --address https://siem.acme.example/hodor
```

```text
created 0193f4a1-… json_lines 4210
secret whsec_8h2D…
```

Keep the secret: it is shown once. Each batch of up to 100 records arrives as one `POST` of type `application/x-ndjson`, signed as webhooks are, with `webhook-id`, `webhook-timestamp` and `webhook-signature`. Check the signature with a [Standard Webhooks](https://www.standardwebhooks.com/) library before you store anything. Do not drop a batch because you saw its `webhook-id` before, nor keep one because you did not: a batch sent again may carry more records, and another `webhook-id`. Drop duplicates record by record, as the next section says.

## To drop records you already have

Delivery is at least once: after a failure, your receiver may get some records twice. Every record carries its tenant and its sequence, in the line of JSON and, for syslog, in the structured data. A record is the same record when its `tenant_id` and its `sequence` are, so store each pair once, and drop a record whose pair you already have.

## To see how a stream is doing

In the console, **Audit**, **Audit streams** lists each stream with its status, a failing one marked in red, its place and when it last delivered. Choose one to see its failed attempts in a row, when it is tried next, and its last error. With `hodor-cli`:

```bash
hodor-cli webhook streams --tenant acme
```

```text
0193f4a0-1b2c-7d3e-8f4a-5b6c7d8e9f0a syslog delivering 4388 0
```

The columns are the stream, its format, its status, its place and its failed attempts in a row. `GET /audit-streams` answers the same, with the last error.

## When the receiver fails

1. The stream sends its records again from the first one the receiver refused, after 30 seconds, then after a minute, two, and so on up to an hour.
2. After eight failures in a row it is `failing`, and the security posture reports `audit_stream_failing`, of severity high. The alert `posture_worsened` tells your security contacts within the hour.
3. Fix the receiver. Read why it failed in the stream's `last_error`.
4. Ask for an attempt at once, or wait for the next hourly one. In the console, choose the stream, then **Try now**. With `hodor-cli`:

   ```bash
   hodor-cli webhook retry-stream --tenant acme --id 0193f4a0-1b2c-7d3e-8f4a-5b6c7d8e9f0a
   ```

5. The stream is `delivering` again, and sends every record it held, in order. Your receiver may get some of them twice: [drop them](#to-drop-records-you-already-have) by their `tenant_id` and `sequence`.

A stream that fails longer than your [retention](keep-records-for-a-time.md) misses the records the retention removed; it never misses one younger than 30 days.

## To rotate the secret of a stream of JSON lines

In the console, choose the stream, then **Rotate the secret**. Say how many hours the previous secret keeps signing, 24 unless you change it, so that your receiver has time to take the new one; type the stream's address to confirm. Copy the new secret: it is shown once.

## To remove a stream

In the console, choose the stream, then **Remove**, and type its address to confirm. With `hodor-cli`:

```bash
hodor-cli webhook remove-stream --tenant acme --id 0193f4a0-1b2c-7d3e-8f4a-5b6c7d8e9f0a
```

A stream's address and format never change: to move it, make a new one and remove the old. The new one starts at the chain head; [export](export-and-verify-the-audit-log.md) the records in between.

## Related

- [Audit streams](../../architecture/contexts/webhooks.md#audit-streams), every rule and bound
- [The administration interface](../../api/admin-api.md#audit-streams)
- [Receive security alerts](../administration/receive-security-alerts.md)
