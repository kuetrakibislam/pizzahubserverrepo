import Stripe from "stripe";
import { ObjectId } from "mongodb";

import { sendError } from "./helpers.js";

let stripeClient = null;
let cachedPrice = null;

function getStripe() {
  const secretKey = process.env.STRIPE_SECRET_KEY;
  if (!secretKey) {
    return null;
  }
  if (!stripeClient) {
    stripeClient = new Stripe(secretKey.trim());
  }
  return stripeClient;
}

function getPriceId() {
  return (process.env.STRIPE_PRICE_ID || "").trim();
}

function getClientUrl() {
  return (process.env.CLIENT_URL || "http://localhost:3000")
    .split(",")[0]
    .trim()
    .replace(/\/+$/, "");
}

async function getOneTimePrice(stripe, priceId) {
  if (cachedPrice && cachedPrice.id === priceId) {
    return cachedPrice;
  }

  const price = await stripe.prices.retrieve(priceId);

  if (!price || price.active === false) {
    const error = new Error("The configured Premium price is not active.");
    error.code = "PRICE_INACTIVE";
    throw error;
  }

  if (price.recurring) {
    const error = new Error(
      "The configured Premium price is recurring. Vendor Premium must be a one-time payment price."
    );
    error.code = "PRICE_NOT_ONE_TIME";
    throw error;
  }

  cachedPrice = price;
  return price;
}

function serializePayment(record) {
  return {
    id: String(record._id),
    userId: record.userId ? String(record.userId) : null,
    userName: record.userName ?? null,
    userEmail: record.userEmail ?? null,
    sessionId: record.sessionId ?? null,
    paymentIntentId: record.paymentIntentId ?? null,
    priceId: record.priceId ?? null,
    amount: typeof record.amount === "number" ? record.amount : null,
    currency: record.currency ?? null,
    paymentStatus: record.paymentStatus ?? "paid",
    createdAt: record.createdAt ?? null,
    verifiedAt: record.verifiedAt ?? null,
  };
}

/**
 * Vendor Premium payments. Deliberately NO Stripe webhooks anywhere:
 * the frontend redirects back with ?session_id=... and the Express server
 * retrieves and verifies the Checkout Session directly from Stripe before
 * flipping `premium` on the Better Auth user document.
 */
export function registerPaymentRoutes(app, { db, verifyJWT, requireRole }) {
  const userCollection = db.collection("user");
  const paymentCollection = db.collection("payments");

  // Create a one-time Checkout Session for the authenticated vendor.
  app.post(
    "/api/stripe/create-checkout-session",
    verifyJWT,
    requireRole("vendor"),
    async (req, res) => {
      const stripe = getStripe();

      if (!stripe) {
        return sendError(
          res,
          503,
          "Payments are not configured on the server yet.",
          "STRIPE_NOT_CONFIGURED"
        );
      }

      const priceId = getPriceId();
      if (!priceId) {
        return sendError(
          res,
          503,
          "The Premium price is not configured on the server yet.",
          "STRIPE_PRICE_NOT_CONFIGURED"
        );
      }

      // Re-read the user from MongoDB — never trust client premium state.
      const user = await userCollection.findOne({
        _id: new ObjectId(req.user.id),
      });

      if (!user) {
        return sendError(res, 404, "Account not found", "NOT_FOUND");
      }

      if (user.role !== "vendor") {
        return sendError(
          res,
          403,
          "Only vendor accounts can purchase Vendor Premium.",
          "FORBIDDEN"
        );
      }

      if (user.premium === true) {
        return sendError(
          res,
          409,
          "You already have Vendor Premium. You will not be charged again.",
          "ALREADY_PREMIUM"
        );
      }

      if (!user.email) {
        return sendError(
          res,
          400,
          "Your account has no email address for the receipt.",
          "EMAIL_REQUIRED"
        );
      }

      try {
        const price = await getOneTimePrice(stripe, priceId);
        const clientUrl = getClientUrl();

        const session = await stripe.checkout.sessions.create({
          mode: "payment",
          line_items: [{ price: price.id, quantity: 1 }],
          customer_email: user.email,
          client_reference_id: req.user.id,
          metadata: {
            userId: req.user.id,
            email: user.email,
            purpose: "vendor_premium",
          },
          payment_intent_data: {
            receipt_email: user.email,
            metadata: {
              userId: req.user.id,
              purpose: "vendor_premium",
            },
          },
          success_url: `${clientUrl}/payment/success?session_id={CHECKOUT_SESSION_ID}`,
          cancel_url: `${clientUrl}/payment/cancel`,
        });

        return res.status(201).json({
          url: session.url,
          sessionId: session.id,
          priceId: price.id,
        });
      } catch (error) {
        console.error(
          "Stripe checkout session creation failed:",
          error?.message ?? error
        );

        if (
          error?.code === "PRICE_INACTIVE" ||
          error?.code === "PRICE_NOT_ONE_TIME"
        ) {
          return sendError(res, 500, error.message, error.code);
        }

        return sendError(
          res,
          502,
          "We couldn't start the Stripe checkout right now. Please try again.",
          "STRIPE_ERROR"
        );
      }
    }
  );

  // Verify the returned Checkout Session directly with Stripe.
  app.post(
    "/api/stripe/verify-payment",
    verifyJWT,
    requireRole("vendor"),
    async (req, res) => {
      const stripe = getStripe();

      if (!stripe) {
        return sendError(
          res,
          503,
          "Payments are not configured on the server yet.",
          "STRIPE_NOT_CONFIGURED"
        );
      }

      const priceId = getPriceId();
      if (!priceId) {
        return sendError(
          res,
          503,
          "The Premium price is not configured on the server yet.",
          "STRIPE_PRICE_NOT_CONFIGURED"
        );
      }

      const sessionIdRaw = req.body?.session_id ?? req.body?.sessionId;
      const sessionId =
        typeof sessionIdRaw === "string" ? sessionIdRaw.trim() : "";

      if (!sessionId || !/^cs_(test|live)_[A-Za-z0-9_]+$/.test(sessionId)) {
        return sendError(
          res,
          400,
          "A valid Stripe Checkout Session ID is required.",
          "INVALID_SESSION_ID"
        );
      }

      const userId = req.user.id;
      const userObjectId = new ObjectId(userId);

      const user = await userCollection.findOne({ _id: userObjectId });
      if (!user) {
        return sendError(res, 404, "Account not found", "NOT_FOUND");
      }

      let session;
      try {
        session = await stripe.checkout.sessions.retrieve(sessionId, {
          expand: ["line_items.data.price"],
        });
      } catch (error) {
        if (error?.statusCode === 404 || error?.code === "resource_missing") {
          return sendError(
            res,
            404,
            "That Stripe Checkout Session could not be found.",
            "SESSION_NOT_FOUND"
          );
        }
        console.error("Stripe session retrieve failed:", error?.message ?? error);
        return sendError(
          res,
          502,
          "We couldn't reach Stripe to verify this payment. Please try again.",
          "STRIPE_ERROR"
        );
      }

      // 1. Session must belong to the authenticated vendor.
      const metadataUserId =
        typeof session.metadata?.userId === "string"
          ? session.metadata.userId
          : "";

      if (
        metadataUserId !== userId ||
        session.client_reference_id !== userId
      ) {
        return sendError(
          res,
          403,
          "This payment does not belong to your account.",
          "SESSION_OWNER_MISMATCH"
        );
      }

      const sessionEmail =
        typeof session.customer_email === "string"
          ? session.customer_email
          : typeof session.metadata?.email === "string"
            ? session.metadata.email
            : "";

      if (
        user.email &&
        sessionEmail &&
        sessionEmail.toLowerCase() !== user.email.toLowerCase()
      ) {
        return sendError(
          res,
          403,
          "This payment was made with a different email address.",
          "SESSION_EMAIL_MISMATCH"
        );
      }

      // 2. It must be a completed, paid, one-time Checkout Session.
      if (session.mode !== "payment") {
        return sendError(
          res,
          400,
          "This Checkout Session is not a one-time payment.",
          "INVALID_PAYMENT_MODE"
        );
      }

      if (
        session.payment_status !== "paid" ||
        session.status !== "complete"
      ) {
        return res.status(409).json({
          verified: false,
          pending: true,
          message:
            "This payment has not been completed yet. If you just paid, wait a moment and retry verification.",
          code: "PAYMENT_NOT_COMPLETED",
        });
      }

      // 3. Verify the exact price, quantity and amount.
      try {
        const price = await getOneTimePrice(stripe, priceId);
        const lineItems = session.line_items?.data ?? [];

        if (lineItems.length !== 1) {
          return sendError(
            res,
            400,
            "The payment does not match the Vendor Premium product.",
            "INVALID_LINE_ITEMS"
          );
        }

        const lineItem = lineItems[0];
        const itemPriceId =
          typeof lineItem.price === "string"
            ? lineItem.price
            : lineItem.price?.id;

        if (itemPriceId !== price.id) {
          return sendError(
            res,
            400,
            "The payment used an unexpected price.",
            "INVALID_PRICE"
          );
        }

        if (lineItem.quantity !== 1) {
          return sendError(
            res,
            400,
            "The payment quantity must be exactly 1.",
            "INVALID_QUANTITY"
          );
        }

        const expectedAmount =
          typeof price.unit_amount === "number" ? price.unit_amount : null;
        const expectedCurrency = (price.currency || "").toLowerCase();

        if (
          session.amount_total == null ||
          expectedAmount == null ||
          session.amount_total !== expectedAmount ||
          (session.currency || "").toLowerCase() !== expectedCurrency
        ) {
          return sendError(
            res,
            400,
            "The amount paid does not match the Vendor Premium price.",
            "AMOUNT_MISMATCH"
          );
        }
      } catch (error) {
        console.error("Stripe price verification failed:", error?.message ?? error);
        return sendError(
          res,
          502,
          "We couldn't verify the payment details with Stripe. Please try again.",
          "STRIPE_ERROR"
        );
      }

      const paymentIntentId =
        typeof session.payment_intent === "string"
          ? session.payment_intent
          : session.payment_intent?.id ?? null;

      const now = new Date();

      const buildRecord = () => ({
        userId: userObjectId,
        userEmail: user.email ?? sessionEmail ?? null,
        userName: user.name ?? null,
        sessionId: session.id,
        paymentIntentId,
        priceId,
        amount: session.amount_total,
        currency: (session.currency || "usd").toLowerCase(),
        paymentStatus: session.payment_status,
        mode: session.mode,
        createdAt: now,
        verifiedAt: now,
      });

      // 4. Idempotency — the same session never creates a second record and
      // repeated verification is safe. The unique index on `sessionId` also
      // protects against simultaneous verification requests.
      const existing = await paymentCollection.findOne({
        sessionId: session.id,
      });

      if (existing && String(existing.userId) !== userId) {
        return sendError(
          res,
          403,
          "This payment record belongs to another account.",
          "SESSION_OWNER_MISMATCH"
        );
      }

      if (existing) {
        if (user.premium !== true) {
          // Recover from a crash between verification and activation.
          await userCollection.updateOne(
            { _id: userObjectId, premium: { $ne: true } },
            {
              $set: {
                premium: true,
                premiumActivatedAt: existing.verifiedAt ?? now,
                premiumSessionId: session.id,
                premiumPriceId: priceId,
                updatedAt: now,
              },
            }
          );
        }

        return res.json({
          verified: true,
          premium: true,
          alreadyVerified: true,
          message: "Vendor Premium is already active on your account.",
          payment: serializePayment(existing),
        });
      }

      // 5. Atomically claim Premium for this user. Only one session can ever
      // activate Premium; a retry of the same session (after a crash) is
      // recognised by premiumSessionId.
      const claimed = await userCollection.findOneAndUpdate(
        { _id: userObjectId, premium: { $ne: true } },
        {
          $set: {
            premium: true,
            premiumActivatedAt: now,
            premiumSessionId: session.id,
            premiumPriceId: priceId,
            updatedAt: now,
          },
        },
        { returnDocument: "after" }
      );

      if (!claimed) {
        const latest = await userCollection.findOne({ _id: userObjectId });

        if (!latest) {
          return sendError(res, 404, "Account not found", "NOT_FOUND");
        }

        if (
          latest.premium === true &&
          latest.premiumSessionId === session.id
        ) {
          // Same session already activated Premium; only the receipt record
          // is missing (e.g. previous request died mid-way). Record it below.
        } else if (latest.premium === true) {
          return sendError(
            res,
            409,
            "Vendor Premium is already active from another payment. You were not charged again by this request.",
            "ALREADY_PREMIUM"
          );
        } else {
          return sendError(
            res,
            503,
            "We couldn't activate Premium right now. Please retry verification.",
            "ACTIVATION_FAILED"
          );
        }
      }

      let record;
      try {
        const result = await paymentCollection.findOneAndUpdate(
          { sessionId: session.id },
          { $setOnInsert: buildRecord() },
          { upsert: true, returnDocument: "after" }
        );
        record = result;
      } catch (error) {
        if (error?.code === 11000) {
          record = await paymentCollection.findOne({ sessionId: session.id });
        } else {
          console.error("Failed to store payment record:", error?.message ?? error);
          return sendError(
            res,
            500,
            "Premium was verified but the payment record could not be saved. Please retry verification.",
            "PAYMENT_RECORD_FAILED"
          );
        }
      }

      return res.json({
        verified: true,
        premium: true,
        alreadyVerified: false,
        message: "Vendor Premium is now active on your account.",
        payment: record ? serializePayment(record) : null,
      });
    }
  );

  // Current premium status + own payment history for the signed-in vendor.
  app.get(
    "/api/stripe/payment-status",
    verifyJWT,
    requireRole("vendor", "admin"),
    async (req, res) => {
      const user = await userCollection.findOne({
        _id: new ObjectId(req.user.id),
      });

      if (!user) {
        return sendError(res, 404, "Account not found", "NOT_FOUND");
      }

      const payments = await paymentCollection
        .find({ userId: user._id })
        .sort({ createdAt: -1 })
        .limit(50)
        .toArray();

      return res.json({
        premium: user.premium === true,
        premiumActivatedAt: user.premiumActivatedAt ?? null,
        payments: payments.map(serializePayment),
      });
    }
  );

  // Payment records: admins see every Vendor Premium payment, vendors only
  // their own. Never exposes any ability to flip Premium manually.
  app.get(
    "/api/stripe/payments",
    verifyJWT,
    requireRole("vendor", "admin"),
    async (req, res) => {
      const isAdmin = req.user.role === "admin";
      const filter = isAdmin ? {} : { userId: new ObjectId(req.user.id) };

      const status =
        typeof req.query.status === "string"
          ? req.query.status.trim().toLowerCase()
          : "";
      if (status && status !== "all") {
        if (!["paid", "pending", "failed", "unpaid"].includes(status)) {
          return sendError(
            res,
            400,
            "Status filter must be paid, pending, failed or unpaid",
            "VALIDATION_ERROR"
          );
        }
        filter.paymentStatus = status;
      }

      const records = await paymentCollection
        .find(filter)
        .sort({ createdAt: -1 })
        .limit(500)
        .toArray();

      return res.json(records.map(serializePayment));
    }
  );
}
