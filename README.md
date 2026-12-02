# Stripe Checkout, hardened

A security and reliability hardening of a minimal Stripe Checkout example, brought up to
current Stripe practice (as of 2026-12-02). The starting point is the teaching demo
[WebDevSimplified/stripe-checkout-simple](https://github.com/WebDevSimplified/stripe-checkout-simple);
this repository keeps its structure and flow and documents every change and the reason for it.

## What the original already did correctly

It is worth stating plainly, because it is the control that matters most on a checkout:

- **Prices are server-side.** The browser sends only an item `id` and a `quantity`. The amount
  is looked up in a server catalog, so a tampered request cannot change what is charged. This is
  the correct defence against client-side amount tampering, and it is preserved here unchanged.
- **Hosted Stripe Checkout.** Card data never touches the server (it is entered on Stripe's
  hosted page), which keeps the PCI scope small.
- **The secret key is read from the environment and `.env` is gitignored.**

So this is not a story about a broken demo. It is about the steps a real deployment needs that a
deliberately minimal example leaves out.

## What this hardening adds

### Order fulfilment via a signature-verified webhook (the production-critical piece)
A real store grants something when a payment succeeds (access, a download, a shipment). That
grant must be driven by a **signature-verified** `checkout.session.completed` webhook, never by
the `success_url` redirect, which the buyer controls and can open without having paid.

- The webhook route verifies every event with `stripe.webhooks.constructEvent(...)` against the
  signing secret, and returns `400` on any event it cannot verify (an unverified event is
  attacker-controlled and fulfils nothing).
- The route is registered with `express.raw({ type: "application/json" })` and **before**
  `express.json()`. Stripe signs the exact bytes it sent, so a JSON body parser that runs first
  re-serialises the body and makes every signature fail. This ordering is the single most common
  cause of "signature verification keeps failing".
- Fulfilment should be keyed on `session.id` (or the payment intent) so a retried or duplicated
  event grants access only once.

### Input validation and honest error handling
- `items` is required to be a non-empty array; each `id` must exist in the catalog and each
  `quantity` must be an integer in `[1, 100]`. An unknown id or a bad quantity returns `400`
  (the caller's error), not an uncaught exception surfaced as `500`.
- The `500` path returns a generic message and logs the detail server-side, instead of returning
  the raw exception text (which can disclose library internals).

### Current, pinned Stripe integration
- `stripe` upgraded from `^8.x` to `^23.2.0` (the latest line as of 2026-12-02), which also
  raises the minimum Node version to 20.
- The API version is **pinned** in the client constructor (`apiVersion: "2026-09-30.endive"`) so
  an account-level Stripe API upgrade cannot silently change the integration's behaviour.
- An optional `Idempotency-Key` request header is forwarded to Stripe so a retried session
  creation returns the same session instead of opening a duplicate checkout.

### Baseline service hardening
- `helmet()` for secure response headers and `x-powered-by` disabled.
- A per-IP rate limit on the session-creation endpoint (abuse and cost control).
- A dependency-free single-origin CORS policy: the allowed origin is fixed from config, never
  reflected from the request, and no credentials are allowed (this API uses no cookies), so an
  attacker page cannot read an authenticated cross-site response.
- Required environment variables are validated at startup; a missing secret stops the process at
  boot rather than failing per request.

### Dependency currency
Every runtime dependency is a current (2025 or newer) release: `stripe` 23, `express` 5.1,
`helmet` 8, `express-rate-limit` 8, `dotenv` 17. The unmaintained `cors` package (last released in
2018) was removed in favour of the small CORS handler above, so there is no pre-2025 dependency in
the tree.

## Running it

```bash
cd server
npm install
cp .env.example .env     # then fill in your Stripe test keys
npm run devStart
```

Serve the `client/` directory on the origin set in `CLIENT_URL` (for example with a static server
on `http://localhost:5500`). To exercise the webhook locally, forward events with the Stripe CLI:

```bash
stripe listen --forward-to localhost:3000/webhook
```

and set `STRIPE_WEBHOOK_SECRET` to the signing secret that `stripe listen` prints.

## Credit

Based on the teaching demo by Web Dev Simplified:
https://github.com/WebDevSimplified/stripe-checkout-simple. This repository is a hardening and
learning exercise, not a drop-in production system; treat it as a reference for the controls a
real checkout needs.
