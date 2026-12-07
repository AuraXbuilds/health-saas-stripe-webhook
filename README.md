# Health SaaS Stripe-format webhook

Completed local Python integration for Job belGqMWDPnO9YLAp6HXQ. Fixed compensation: INR 719. This uses supplied synthetic fixtures and local HTTP only; it does not create Checkout sessions or process live Stripe payments.

## Requirements and setup

Python 3.9+ and its standard library. No pip dependencies, Stripe credentials, Stripe CLI or authentication are needed. Work from this repository directory. `.env.example` documents the variables; Python does not automatically load `.env` files.

In PowerShell, generate local credentials and configure the receiver:

```powershell
$env:WEBHOOK_SECRET = python -c "import secrets; print(secrets.token_hex(32))"
$env:RECEIVER_TOKEN = python -c "import secrets; print(secrets.token_hex(32))"
$env:RECEIVER_URL = 'http://127.0.0.1:8091/notifications'
$env:RECEIVER_MODE = 'normal'
```

Start `python receiver.py` and `python webhook.py` in separate terminals with the SAME environment values. Set those same values in a third terminal and run `python sign_and_send.py fixtures/paid.json`. Environment variables are inherited only by child processes; existing terminals need the values configured separately. Never save the generated secrets in version control or deliverables.

| Variable | Purpose |
| --- | --- |
| WEBHOOK_SECRET | Required shared HMAC secret for sender/listener |
| RECEIVER_TOKEN | Required bearer token for listener/receiver |
| RECEIVER_URL | Required local HTTP receiver URL |
| RECEIVER_MODE | Supplied receiver: normal, fail (503), slow (4-second delay, 503) |

`POST http://127.0.0.1:8090/webhook` accepts the original signed event bytes. `POST http://127.0.0.1:8091/notifications` accepts mapped JSON with `Authorization: Bearer <RECEIVER_TOKEN>`. Both servers bind loopback. The receiver writes `notifications.jsonl` in its working directory.

## Authentication and validation

`Stripe-Signature: t=<epoch>,v1=<hex>` authenticates HMAC-SHA256 over `timestamp + '.' + original request bytes`. Verification uses constant-time comparison and an absolute 300-second tolerance, including future timestamps. Duplicate timestamp components, malformed signatures and missing headers fail authentication. Multiple validly formatted v1 signatures support rotation. Authentication runs before JSON decoding. Duplicate JSON keys, non-finite numbers and invalid encoding are rejected.

Only `checkout.session.completed` is processed. A nonempty event ID and paid session are required. Session ID, email, integer amount in minor units (booleans excluded), and currency must match `checkout_transactions.csv` exactly. Other event types are acknowledged without forwarding.

| Input path | Notification key |
| --- | --- |
| data.object.id | session_id |
| data.object.customer_details.email | customer_email |
| data.object.amount_total | amount_total |
| data.object.currency | currency |

Only these four keys are forwarded; metadata, event IDs and payment status are excluded. Receiver requests have a two-second timeout. Proxies and redirects are disabled and the destination must be local HTTP to keep the bearer token on loopback.

| HTTP | Meaning |
| --- | --- |
| 200 | Delivered, duplicate already delivered, or unrelated event ignored |
| 400 | Malformed JSON or invalid request framing/body size |
| 401 | Missing/invalid signature or stale/future timestamp |
| 404 | Wrong endpoint |
| 422 | Missing/invalid payment data, unknown session or CSV mismatch |
| 500 | Missing/unusable transaction reference or receiver configuration |
| 502 | Receiver non-200 or connection failure |
| 504 | Receiver timeout |

Responses contain generic errors without credentials, payloads or exception details. Listener request logging is disabled. Maximum request body size is 65,536 bytes; reads have a five-second timeout.

## Reproduce genuine tests

Stop manual servers so ports 8090 and 8091 are free, then run:

```powershell
python run_acceptance.py
python -m unittest -v test_security
```

The acceptance runner creates random in-memory credentials, launches the unmodified supplied receiver and sender, executes all 12 scenarios in order (14 requests including retries), records actual responses/timestamps and receiver line deltas, asserts exact notification values, saves evidence before case 12's state reset, and stops its services. Runtime receiver logs stay in a temporary directory. Output: `TEST_RESULTS.json`, `testing_logs.txt`, completed `Test_Case_Matrix.csv`. A port readiness probe sends no event. Unit tests separately cover security boundaries and use mocked forwarding where explicitly indicated; they are not counted as local HTTP scenarios. `unit_test_logs.txt` contains their captured output.

All 12 supplied scenarios passed, including 502 then 200 and 504 then 200 with notification deltas 0 then 1. The evidence contains only synthetic `example.invalid` fixture data. `Integration_Summary.pdf` describes the result.

## Delivery guarantees and limits

Successful event IDs are retained in a process-local set only after receiver HTTP 200. A lock serializes check/forward/record. Failed or timed-out deliveries remain retryable. Restarting clears deduplication; distinct event IDs for the same session can each deliver. If a receiver persists a notification but its response is lost, a retry can duplicate it. Production exactly-once effects require durable receiver-side idempotency and an outbox; neither is claimed here. This single-process loopback exercise is not a production deployment. The fixture receiver's slow mode intentionally persists nothing.

The original starter contract, fixtures, CSV, sender and receiver are included. `.env`, credentials, runtime logs and bytecode must remain excluded. Public repository and link-viewable Drive access were requested by the user. No SkillNexa submission or live payment processing has been performed.
