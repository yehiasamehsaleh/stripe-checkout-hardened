require("dotenv").config()

const express = require("express")
const helmet = require("helmet")
const rateLimit = require("express-rate-limit")
const Stripe = require("stripe")

// A request that asks for something the catalog does not offer is the caller's error (400),
// not a server fault (500). Thrown inside the handler, mapped to 400 below.
class BadRequest extends Error {}

// Fail fast: a missing secret must stop the process at boot, not surface as a 500 per request.
const REQUIRED_ENV = ["STRIPE_SECRET_KEY", "STRIPE_WEBHOOK_SECRET", "CLIENT_URL"]
const missingEnv = REQUIRED_ENV.filter(k => !process.env[k])
if (missingEnv.length > 0) {
  console.error(`Missing required environment variables: ${missingEnv.join(", ")}`)
  process.exit(1)
}

// Pin the API version so an account-level Stripe API upgrade cannot silently change behaviour.
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY, {
  apiVersion: "2026-09-30.endive",
})

const app = express()
app.disable("x-powered-by")
app.use(helmet())

// Server-authoritative catalog. Prices live ONLY on the server; the client sends an item id and
// a quantity, never an amount, so a tampered request cannot change what is charged. (The original
// demo already did this correctly - it is kept, not changed.)
const storeItems = new Map([
  [1, { priceInCents: 10000, name: "Learn React Today" }],
  [2, { priceInCents: 20000, name: "Learn CSS Today" }],
])
const MAX_QUANTITY = 100

// --- Webhook route ---
// MUST read the RAW body and MUST be registered BEFORE express.json(): Stripe signs the exact
// bytes it sent, so a JSON parser that re-serialises the body first makes every signature fail.
app.post("/webhook", express.raw({ type: "application/json" }), (req, res) => {
  let event
  try {
    event = stripe.webhooks.constructEvent(
      req.body,
      req.headers["stripe-signature"],
      process.env.STRIPE_WEBHOOK_SECRET
    )
  } catch (err) {
    // An unverified event is attacker-controlled: never fulfil anything from it.
    console.error("Webhook signature verification failed:", err.message)
    return res.status(400).send("Invalid signature")
  }

  if (event.type === "checkout.session.completed") {
    const session = event.data.object
    // Fulfil the order HERE, driven by a signature-verified event - never from the success_url
    // redirect, which the buyer controls and can reach without having paid. Key fulfilment on
    // session.id (or payment_intent) so a retried/duplicated event grants access only once.
    console.log(`Fulfilling paid checkout session ${session.id}`)
  }

  res.json({ received: true })
})

// Everything below the webhook uses the JSON body parser, a single-origin CORS policy, and a
// per-IP rate limit on the endpoint that creates Stripe sessions.
app.use(express.json())

// Single-origin CORS, dependency-free. Only the configured client origin may call the API from a
// browser. The origin is fixed from config and never reflected from the request, and no
// credentials are allowed (this API uses no cookies), so an attacker page cannot read responses.
app.use((req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", process.env.CLIENT_URL)
  res.setHeader("Vary", "Origin")
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS")
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Idempotency-Key")
  if (req.method === "OPTIONS") return res.sendStatus(204)
  next()
})

const checkoutLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 20,
  standardHeaders: true,
  legacyHeaders: false,
})

app.post("/create-checkout-session", checkoutLimiter, async (req, res) => {
  try {
    const items = req.body?.items
    if (!Array.isArray(items) || items.length === 0) {
      throw new BadRequest("items must be a non-empty array")
    }

    const line_items = items.map(item => {
      const storeItem = storeItems.get(item.id)
      if (storeItem == null) {
        throw new BadRequest(`Unknown item id: ${JSON.stringify(item.id)}`)
      }
      const quantity = item.quantity
      if (!Number.isInteger(quantity) || quantity < 1 || quantity > MAX_QUANTITY) {
        throw new BadRequest(`Invalid quantity for item ${item.id}`)
      }
      return {
        price_data: {
          currency: "usd",
          product_data: { name: storeItem.name },
          unit_amount: storeItem.priceInCents,
        },
        quantity,
      }
    })

    const session = await stripe.checkout.sessions.create(
      {
        payment_method_types: ["card"],
        mode: "payment",
        line_items,
        success_url: `${process.env.CLIENT_URL}/success.html`,
        cancel_url: `${process.env.CLIENT_URL}/cancel.html`,
      },
      // Honour a client-supplied Idempotency-Key so a retried create returns the SAME session
      // instead of opening a duplicate checkout.
      { idempotencyKey: req.get("Idempotency-Key") || undefined }
    )

    res.json({ url: session.url })
  } catch (e) {
    if (e instanceof BadRequest) {
      return res.status(400).json({ error: e.message })
    }
    // Do not leak internal error detail (library internals, keys in messages) to the client.
    console.error("create-checkout-session failed:", e)
    res.status(500).json({ error: "Unable to create checkout session" })
  }
})

const PORT = process.env.PORT || 3000
app.listen(PORT, () => console.log(`Server listening on port ${PORT}`))
