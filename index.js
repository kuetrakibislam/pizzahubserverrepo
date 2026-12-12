import "dotenv/config";
import express from "express";
import cors from "cors";
import { MongoClient, ObjectId } from "mongodb";
import { z } from "zod";

import { createVerifyJWT } from "./middlewares/verifyJWT.js";
import { requireRole } from "./middlewares/requireRole.js";

const app = express();
const port = process.env.PORT || 5000;

const allowedOrigins = (process.env.CLIENT_URL || "http://localhost:3000")
  .split(",")
  .map((origin) => origin.trim())
  .filter(Boolean);

// Configure CORS. The Authorization header must be allowed so the client can
// send the Better Auth JWT.
app.use(
  cors({
    origin: allowedOrigins,
    credentials: true,
    allowedHeaders: ["Content-Type", "Authorization"],
    methods: ["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"],
  })
);

app.use(express.json());

const client = new MongoClient(process.env.MONGODB_URI);

export async function connectToMongoDB() {
  try {
    await client.connect();
    console.log("You successfully connected to MongoDB!");
    return client;
  } catch (err) {
    console.dir(err);
  }
}

const connectedClient = await connectToMongoDB();
const db = connectedClient.db("pizzahubdb");
const menuitemCollection = db.collection("menuitems");
const orderCollection = db.collection("orders");

const authBaseUrl = (process.env.BETTER_AUTH_URL || "http://localhost:3000").replace(
  /\/$/,
  ""
);

const verifyJWT = createVerifyJWT({
  db,
  jwksUrl:
    process.env.BETTER_AUTH_JWKS_URL || `${authBaseUrl}/api/auth/jwks`,
  issuer: process.env.BETTER_AUTH_ISSUER || authBaseUrl,
  audience: process.env.BETTER_AUTH_AUDIENCE || authBaseUrl,
});

// Home route
app.get("/", (req, res) => {
  res.send("Hello World!");
});

app.get("/api/health", (req, res) => {
  res.json({ status: "ok" });
});

// Add menu item
app.post("/add-menuitem", async (req, res) => {
  const data = req.body;

  const result = await menuitemCollection.insertOne(data);
  res.send({ result });
});

// http://localhost:5000/menuitems
app.get("/menuitems", async (req, res) => {
  const result = await menuitemCollection.find().toArray();
  res.send(result);
});

// http://localhost:5000/menuitems/:id
app.get("/menuitems/:id", async (req, res) => {
  const { id } = req.params;

  if (!ObjectId.isValid(id)) {
    return res
      .status(400)
      .json({ message: "Invalid menu item id", code: "INVALID_ID" });
  }

  const result = await menuitemCollection.findOne({ _id: new ObjectId(id) });

  if (!result) {
    return res
      .status(404)
      .json({ message: "Menu item not found", code: "NOT_FOUND" });
  }

  res.send(result);
});

// Sanitized current user, useful for checking the JWT flow end to end.
app.get("/api/me", verifyJWT, (req, res) => {
  res.json({ user: req.user });
});

const orderBodySchema = z.object({
  itemId: z.string().regex(/^[a-f\d]{24}$/i, "Invalid menu item id"),
  deliveryDate: z
    .string()
    .regex(/^\d{4}-\d{2}-\d{2}$/, "Delivery date must be YYYY-MM-DD"),
  deliveryAddress: z
    .string()
    .trim()
    .min(5, "Delivery address is too short")
    .max(300, "Delivery address is too long"),
  message: z.string().trim().max(1000, "Message is too long").optional(),
});

const ACTIVE_ORDER_STATUSES = ["pending", "accepted"];

function isTodayOrLater(dateString) {
  const [year, month, day] = dateString.split("-").map(Number);
  const requested = new Date(year, month - 1, day);

  // Reject impossible dates such as 2026-02-31 (JS would roll them over).
  if (
    requested.getFullYear() !== year ||
    requested.getMonth() !== month - 1 ||
    requested.getDate() !== day
  ) {
    return false;
  }

  const today = new Date();
  today.setHours(0, 0, 0, 0);

  return requested.getTime() >= today.getTime();
}

/**
 * POST /api/orders - customers only.
 * customerId and vendorId always come from the verified token and the database,
 * never from the request body.
 */
app.post(
  "/api/orders",
  verifyJWT,
  requireRole("customer"),
  async (req, res) => {
    const parsed = orderBodySchema.safeParse(req.body);

    if (!parsed.success) {
      return res.status(400).json({
        message:
          parsed.error.issues[0]?.message ?? "Invalid order details",
        code: "VALIDATION_ERROR",
      });
    }

    const { itemId, deliveryDate, deliveryAddress, message } = parsed.data;

    if (!isTodayOrLater(deliveryDate)) {
      return res.status(400).json({
        message: "Delivery date must be today or later",
        code: "INVALID_DELIVERY_DATE",
      });
    }

    const item = await menuitemCollection.findOne({
      _id: new ObjectId(itemId),
    });

    if (!item) {
      return res
        .status(404)
        .json({ message: "Menu item not found", code: "NOT_FOUND" });
    }

    const itemStatus = String(item.status ?? "approved").toLowerCase();

    if (
      (itemStatus && itemStatus !== "approved") ||
      item.available === false
    ) {
      return res.status(400).json({
        message: "This item is not available for ordering",
        code: "ITEM_UNAVAILABLE",
      });
    }

    const vendorId = item.vendorId ? String(item.vendorId) : null;

    if (vendorId && vendorId === req.user.id) {
      return res.status(403).json({
        message: "You cannot order your own item",
        code: "OWN_ITEM",
      });
    }

    const duplicate = await orderCollection.findOne({
      itemId: new ObjectId(itemId),
      customerId: new ObjectId(req.user.id),
      deliveryDate,
      status: { $in: ACTIVE_ORDER_STATUSES },
    });

    if (duplicate) {
      return res.status(409).json({
        message:
          "You already have an active order for this item on that date",
        code: "DUPLICATE_ORDER",
      });
    }

    const order = {
      itemId: new ObjectId(itemId),
      vendorId: item.vendorId ?? null,
      customerId: new ObjectId(req.user.id),
      deliveryDate,
      deliveryAddress,
      message: message ?? "",
      status: "pending",
      createdAt: new Date(),
    };

    const result = await orderCollection.insertOne(order);

    res.status(201).json({
      message: "Order placed successfully",
      order: {
        id: String(result.insertedId),
        itemId,
        deliveryDate,
        deliveryAddress,
        message: order.message,
        status: order.status,
        createdAt: order.createdAt,
      },
    });
  }
);

// JSON 404 for unknown API routes so the client can parse failures.
app.use("/api", (req, res) => {
  res.status(404).json({ message: "Route not found", code: "NOT_FOUND" });
});

// Global error handler.
app.use((err, req, res, next) => {
  console.error(err);
  if (res.headersSent) return next(err);
  res.status(500).json({ message: "Something went wrong", code: "SERVER_ERROR" });
});

app.listen(port, () => {
  console.log(`Example app listening on port ${port}`);
});
