# The development syslog receiver

**Not for anything real.** `key.pem` is a private key written in the repository: anyone can pretend to be this receiver with it. It exists so that the development stack and the demonstration of Milestone 22 have a receiver of Hodor's audit streams over syslog with TLS, whose certificate Hodor checks.

- `receiver.mjs`: the receiver, one file for Node.js with no dependencies. It takes syslog over TLS on port 6514, messages of RFC 5424 framed by octet counting, keeps the last 5000, and shows them as JSON at `GET /received` on port 9700.
- `certificate-authority.pem`: a certificate authority of its own, P-256, made with `openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 36500` with `basicConstraints=critical,CA:TRUE`. Its key was not kept: a new certificate means a new authority.
- `certificate.pem`, `key.pem`: the receiver's certificate for `syslog-receiver` and `localhost`, signed by that authority, `serverAuth`, and its P-256 key.

A stream trusts it by being given `certificate-authority.pem` as its certificate authority. How to use it is in [local setup](../../docs/development/local-setup.md#the-development-syslog-receiver).
