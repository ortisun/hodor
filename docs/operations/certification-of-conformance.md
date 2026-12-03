# The Certification of Conformance, drafted for 0.5.0 and 0.6.0

**DRAFTS, NOT SIGNED.** This page holds the fields of the OpenID Foundation's Certification of Conformance ([the form](https://openid.net/wordpress-content/uploads/2021/07/OpenID-Certification-of-Conformance.pdf), updated on 20 July 2021), drafted for each profile of 0.5.0 and for the FAPI-CIBA profiles of 0.6.0, for the owner to check, complete and sign. Nothing here is a declaration: the project prepares the fields, and only a person who works for the implementer may sign ([who does what](certification.md#who-does-what)). The owner signs through DocuSign once the request is submitted, as [how certification is obtained](certification.md#what-the-foundation-asks) says. Nothing has been submitted.

Issue-143 drafted the fields of 0.5.0, and Issue-158 those of [FAPI-CIBA](#the-drafts-for-fapi-ciba-060). Fill in each field marked **the owner fills in**, then copy the fields into the Foundation's form or its submission at `submissions.openid.net`.

## What the form asks, and what is certified

The form has one page of fields and terms, and one page of contacts:

- **Name of Entity ("Implementer") Making this Certification.**
- **Software or Service ("Deployment") Name & Version #.**
- **OpenID Conformance Profile**, one profile for each form, named as the Foundation's tables name it.
- **Conformance Test Suite Software**: the hosted suite and its version.
- **Test Date.**
- The terms the signer accepts: 1. that the implementer tested the deployment with the suite and certifies that it conforms to the profile; 2. that it will correct the deployment or revoke the certification if the deployment stops conforming; 3. that the Foundation's [terms and conditions](https://openid.net/wordpress-content/uploads/2019/03/OpenID-Certification-Terms-and-Conditions.pdf) apply; 4. consent to the processing of the personal data submitted and to the publication of the whole application and the signed form.
- **Authorized Signature, Name, Title, Date.**
- **Implementer's Authorized Contact Information**: name, title, phone, email, address, city, state or province and postal code, country; and, optionally, a secondary contact.

Term 4 means that the names and contacts given are published. Give only what the signer agrees to have published.

## The fields every draft shares

| Field | Draft | Where it comes from |
|---|---|---|
| Implementer | **The owner fills in**: the person or organization that makes the certification, and for which the signer works | The signer "cannot be … an external consultant" ([submission rules](https://openid.net/certification/fapi_op_submission/)) |
| Deployment, name and version | `Hodor 0.5.0, at https://<name>`, where `<name>` is the host name of [the certification deployment](certification-deployment.md#what-the-owner-needs-first) | `version` in what `certification.mjs make` prints, which is the version of `hodor-cli` in the image; it must say `0.5.0` |
| Conformance Test Suite Software | `OpenID Foundation conformance suite, https://www.certification.openid.net, version` **the owner fills in**, as the hosted suite shows it on the day of the runs | The hosted suite; results count only from it |
| Test Date | **The owner fills in**: the date of the last run of the profile's plans | The plans' pages on the hosted suite |
| Authorized Signature, Name, Title, Date | **The owner fills in and signs**, through DocuSign | — |
| Contacts | **The owner fills in** | — |

## The drafts, one for each profile

Each draft is one form, with the shared fields above and the profile below. The packages are those the hosted suite makes with **Publish for certification** for each plan run listed, as [running the plans on the hosted suite](certification-deployment.md#running-the-plans-on-the-hosted-suite) says; `plans.json` of `deploy/certification/` lists the same runs, and continuous integration runs every one of them against the image ([what runs](conformance.md#what-runs)).

| Profile on the form | Plan runs whose packages go with it | Tenant |
|---|---|---|
| Basic OP | `oidcc-basic-certification-test-plan`, `server_metadata=discovery`, `client_registration=static_client` | `certification` |
| Config OP | `oidcc-config-certification-test-plan` | `certification` |
| Implicit OP | `oidcc-implicit-certification-test-plan`, `server_metadata=discovery`, `client_registration=static_client` | `certification` |
| Hybrid OP | `oidcc-hybrid-certification-test-plan`, `server_metadata=discovery`, `client_registration=static_client` | `certification` |
| Form Post OP | `oidcc-formpost-basic-certification-test-plan`, `oidcc-formpost-implicit-certification-test-plan` and `oidcc-formpost-hybrid-certification-test-plan`, each `server_metadata=discovery`, `client_registration=static_client`: one for each flow, as the Foundation asks | `certification` |
| Dynamic OP | `oidcc-dynamic-certification-test-plan`, `response_type=code` | `certification-dynamic` |
| 3rd Party-Init OP | `oidcc-3rdparty-init-login-certification-test-plan`, `response_type=code` | `certification-dynamic` |
| RP-Initiated OP | `oidcc-rp-initiated-logout-certification-test-plan`, `client_registration=static_client`, once for each `response_type`: `code`, `id_token`, `code id_token`, `id_token token`, `code token`, `code id_token token` | `certification` |
| Back-Channel OP | `oidcc-backchannel-rp-initiated-logout-certification-test-plan`, the same six runs | `certification` |
| Front-Channel OP | `oidcc-frontchannel-rp-initiated-logout-certification-test-plan`, the same six runs | `certification` |
| Session OP | `oidcc-session-management-certification-test-plan`, the same six runs | `certification-session` |

Eleven forms, then, one for each profile, and 33 packages. A logout submission holds RP-Initiated with at least one of Session, Front-Channel and Back-Channel ([logout testing](https://openid.net/certification/connect_op_logout_testing/)); 0.5.0 asks for all three. The profiles go in one batch, under one fee or one waiver ([what it costs](certification.md#what-it-costs)).

### Before signing

The owner checks, for every form:

1. Every test of every plan run of the profile ended passed, in review, with a warning or skipped, and none failed or unfinished; every test in review was looked at by a person.
2. The deployment, its address and its version are the same on every form, and are those the hosted suite ran against.
3. `certification.mjs retire` ran after the last package was downloaded, and every one of its checks held: the logs published with the certification then hold no secret that still works ([retiring what was made](certification-deployment.md#retiring-what-was-made)).
4. The names and contacts given are ones the signer agrees to have published.

## The drafts for FAPI-CIBA, 0.6.0

**DRAFTS, NOT SIGNED.** Four more forms, with the shared fields above, the deployment `Hodor 0.6.0, at https://<name>` once 0.6.0 is released, and the profiles below. FAPI is certified apart from OpenID Connect, under [the FAPI submission rules](https://openid.net/certification/fapi_op_submission/), and its fee is its own ([what it costs](certification.md#what-it-costs)). The profile names are those of the Foundation's table of FAPI-CIBA certifications; the owner checks them against the submission page before copying them.

| Profile on the form | Plan run whose package goes with it | Short name in `plans.json` |
|---|---|---|
| FAPI-CIBA OP poll w/ MTLS | `fapi-ciba-id1-test-plan`, `ciba_mode=poll`, `client_auth_type=mtls`, `fapi_ciba_profile=plain_fapi`, `client_registration=static_client` | `fapi-ciba-poll-mtls` |
| FAPI-CIBA OP poll w/ Private Key | the same, `client_auth_type=private_key_jwt` | `fapi-ciba-poll-private-key` |
| FAPI-CIBA OP Ping w/ MTLS | the same, `ciba_mode=ping`, `client_auth_type=mtls` | `fapi-ciba-ping-mtls` |
| FAPI-CIBA OP Ping w/ Private Key | the same, `ciba_mode=ping`, `client_auth_type=private_key_jwt` | `fapi-ciba-ping-private-key` |

The Foundation asks poll in every FAPI-CIBA submission; ping is offered too, so all four go in one batch. There is no form for CIBA without FAPI: the suite has no plan of it.

**Not ready to submit.** None of the four runs has passed: each presents the client's certificate at the token endpoint, so each waits for the conformance stack's address for mutual TLS, Issue-153 ([the FAPI-CIBA plan](conformance.md#the-fapi-ciba-plan)), and for [the certification deployment](certification-deployment.md) to serve the same. Before signing, the owner checks every point of [before signing](#before-signing) for these four forms too, and that the deployment's web server asks for and forwards client certificates at the address `mtls_endpoint_aliases` names.

## What only the owner does

- Fills in the implementer, the suite's version, the test dates and the contacts.
- Joins the Foundation and asks for the open-source fee waiver at `certification@oidf.org`, or pays the fee, to get a payment code ([what it costs](certification.md#what-it-costs)).
- Submits the eleven profiles at `submissions.openid.net`, with the packages attached; and, for 0.6.0, the four FAPI-CIBA profiles once their runs pass, under the FAPI fee or waiver.
- Signs each declaration sent by DocuSign, "Declaration of Conformance signing".
