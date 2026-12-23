import "dotenv/config";
import express from "express";
import cors from "cors";
import { ObjectId } from "mongodb";
import { z } from "zod";
import { toNodeHandler } from "better-auth/node";

import { auth, authBaseUrl } from "./auth.js";
import { ensureIndexes, getDatabase } from "./db.js";
import { createVerifyJWT } from "./middlewares/verifyJWT.js";
import { requireRole } from "./middlewares/requireRole.js";
import { registerAdminRoutes } from "./routes/admin.js";
import { registerPaymentRoutes } from "./routes/payments.js";
import { registerProductRoutes } from "./routes/products.js";
import { registerProfileRoutes } from "./routes/profile.js";
import { registerUploadRoutes } from "./routes/upload.js";

const app = express();
const port = process.env.PORT || 5000;

const allowedOrigins = (process.env.CLIENT_URL || "http://localhost:3000")
  .split(",")
  .map((origin) => origin.trim())
  .filter(Boolean);

// Configure CORS. The Authorization header must be allowed so the client can
// send the Better Auth JWT.
app.use(cors({
  origin: allowedOrigins,
  credentials: true,
  methods: ["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"],
  allowedHeaders: ["Content-Type", "Authorization"],
}));

// Better Auth owns /api/auth/* on this Express server and needs the raw body,
// so it is mounted BEFORE express.json(). No Next.js API route is involved.
app.all(/^\/api\/auth(?:\/.*)?$/, (req, res) => toNodeHandler(auth)(req, res));

app.use(express.json({ limit: "1mb" }));

const db = await getDatabase();
await ensureIndexes(db);

const menuitemCollection = db.collection("menuitems");
const orderCollection = db.collection("orders");
const userCollection = db.collection("user");
const sessionCollection = db.collection("session");

const verifyJWT = createVerifyJWT({
  db,
  jwksUrl:
    process.env.BETTER_AUTH_JWKS_URL || `${authBaseUrl}/api/auth/jwks`,
  issuer: process.env.BETTER_AUTH_ISSUER || authBaseUrl,
  audience: process.env.BETTER_AUTH_AUDIENCE || authBaseUrl,
});

registerProductRoutes(app, { db });
registerPaymentRoutes(app, { db, verifyJWT, requireRole });
registerUploadRoutes(app);
registerProfileRoutes(app, { db, verifyJWT });
registerAdminRoutes(app, { db, verifyJWT, requireRole });

// Home route
app.get("/", (req, res) => {
  res.send("Hello World!");
});

app.get("/api/health", (req, res) => {
  res.json({ status: "ok" });
});

const menuItemBodySchema = z.object({
  name: z
    .string()
    .trim()
    .min(1, "Item name is required")
    .max(120, "Item name is too long"),
  category: z
    .string()
    .trim()
    .min(1, "Category is required")
    .max(60, "Category is too long"),
  price: z
    .number()
    .gt(0, "Price must be greater than 0")
    .max(100000, "Price is too high"),
  originalPrice: z
    .number()
    .gt(0, "Original price must be greater than 0")
    .max(100000, "Original price is too high")
    .nullable()
    .optional(),
  description: z.string().trim().max(1000).nullable().optional(),
  imageUrl: z.string().trim().max(2000).nullable().optional(),
  imageFileName: z.string().trim().max(255).nullable().optional(),
  prepTime: z.string().trim().max(60).nullable().optional(),
  available: z.boolean(),
  vegetarian: z.boolean(),
  tags: z.array(z.string().trim().min(1).max(40)).max(20).default([]),
});

// Add menu item (vendor owner or admin).
app.post(
  "/add-menuitem",
  verifyJWT,
  requireRole("vendor", "admin"),
  async (req, res) => {
    const parsed = menuItemBodySchema.safeParse(req.body);

    if (!parsed.success) {
      return res.status(400).json({
        message:
          parsed.error.issues[0]?.message ?? "Invalid menu item details",
        code: "VALIDATION_ERROR",
      });
    }

    const data = parsed.data;

    // Creating products is a Vendor Premium feature. Premium is read from the
    // MongoDB user document by verifyJWT, never trusted from the client.
    if (req.user.role === "vendor" && req.user.premium !== true) {
      return res.status(403).json({
        message:
          "Vendor Premium is required to add products. Upgrade once to unlock unlimited product creation.",
        code: "PREMIUM_REQUIRED",
      });
    }

    if (data.originalPrice != null && data.originalPrice <= data.price) {
      return res.status(400).json({
        message: "Original price must be higher than the price",
        code: "VALIDATION_ERROR",
      });
    }

    const now = new Date();
    const menuItem = {
      name: data.name,
      category: data.category,
      price: data.price,
      originalPrice: data.originalPrice ?? null,
      description: data.description || null,
      imageUrl: data.imageUrl || null,
      imageFileName: data.imageFileName || null,
      prepTime: data.prepTime || null,
      available: data.available,
      vegetarian: data.vegetarian,
      tags: data.tags,
      // Ownership comes from the verified token, never from the request body.
      vendorId:
        req.user.role === "vendor" ? new ObjectId(req.user.id) : null,
      vendorName: req.user.businessName || req.user.name || null,
      vendorEmail: req.user.email || null,
      // Vendor submissions wait for an admin decision; admin-created items go
      // live immediately.
      status: req.user.role === "vendor" ? "pending" : "approved",
      createdAt: now,
      updatedAt: now,
    };

    const result = await menuitemCollection.insertOne(menuItem);

    res.status(201).send({ result, item: { ...menuItem, _id: result.insertedId } });
  }
);

// http://localhost:5000/menuitems - the public menu.
// Only approved dishes go live: vendors publish items as "pending" until an
// admin reviews them (see PATCH /api/menuitems/:id/status). Legacy rows without
// a status field are treated as approved.
app.get("/menuitems", async (req, res) => {
  const result = await menuitemCollection
    .find({ status: { $not: { $regex: "^(pending|rejected)$", $options: "i" } } })
    .toArray();
  res.send(result);
});

// The signed-in vendor's own menu items (JWT; admins see all).
// Registered before /menuitems/:id so "mine" is not parsed as an item id.
app.get(
  "/menuitems/mine",
  verifyJWT,
  requireRole("vendor", "admin"),
  async (req, res) => {
    const filter =
      req.user.role === "admin"
        ? {}
        : {
            $or: [
              { vendorId: { $in: [new ObjectId(req.user.id), req.user.id] } },
              { vendorId: null },
            ],
          };

    const result = await menuitemCollection
      .find(filter)
      .sort({ createdAt: -1 })
      .toArray();

    res.send(result);
  }
);

// http://localhost:5000/menuitems/featured - homepage showcase: the first
// four admin-approved, available pizzas. Registered before /menuitems/:id
// so "featured" is not parsed as an item id.
const FEATURED_PIZZA_CATEGORIES = ["Classic", "Vegetarian", "Meat Lovers", "Gourmet"];

app.get("/menuitems/featured", async (req, res) => {
  const result = await menuitemCollection
    .find({
      status: { $not: { $regex: "^(pending|rejected)$", $options: "i" } },
      available: { $ne: false },
      $or: [
        { category: { $in: FEATURED_PIZZA_CATEGORIES } },
        { category: { $regex: "pizza", $options: "i" } },
      ],
    })
    .limit(4)
    .toArray();

  res.send(result);
});

// http://localhost:5000/menuitems/categories - distinct categories of live
// (admin-approved) menu items with counts, for the homepage Categories
// section. Registered before /menuitems/:id so "categories" is not parsed
// as an item id.
app.get("/menuitems/categories", async (req, res) => {
  const rows = await menuitemCollection
    .aggregate([
      {
        $match: {
          status: { $not: { $regex: "^(pending|rejected)$", $options: "i" } },
          category: { $exists: true, $ne: null, $ne: "" },
        },
      },
      { $group: { _id: "$category", count: { $sum: 1 } } },
    ])
    .toArray();

  const order = ["Classic", "Vegetarian", "Meat Lovers", "Gourmet", "Sides", "Desserts"];
  const rank = (category) => {
    const index = order.findIndex(
      (known) => known.toLowerCase() === String(category).trim().toLowerCase()
    );
    return index === -1 ? order.length : index;
  };

  const categories = rows
    .map((row) => ({ category: String(row._id).trim(), count: row.count }))
    .filter((entry) => entry.category)
    .sort((a, b) => rank(a.category) - rank(b.category) || a.category.localeCompare(b.category));

  res.send(categories);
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

  // Pending or rejected products must never be publicly visible. Vendors use
  // /menuitems/:id/edit and admins use /api/menuitems for those.
  const publicStatus = String(result?.status ?? "approved").toLowerCase();
  if (!result || (publicStatus && publicStatus !== "approved")) {
    return res
      .status(404)
      .json({ message: "Menu item not found", code: "NOT_FOUND" });
  }

  res.send(result);
});

// Single item for the vendor update page: JWT + owner-or-admin only.
app.get(
  "/menuitems/:id/edit",
  verifyJWT,
  requireRole("vendor", "admin"),
  async (req, res) => {
    const { id } = req.params;

    if (!ObjectId.isValid(id)) {
      return res
        .status(400)
        .json({ message: "Invalid menu item id", code: "INVALID_ID" });
    }

    const item = await menuitemCollection.findOne({
      _id: new ObjectId(id),
    });

    if (!item) {
      return res
        .status(404)
        .json({ message: "Menu item not found", code: "NOT_FOUND" });
    }

    if (!canManageMenuItem(req.user, item)) {
      return forbidden(res);
    }

    res.send(item);
  }
);

const availabilityBodySchema = z.object({
  available: z.boolean({ message: "Available must be true or false" }),
});

/**
 * Vendors may only manage their own dishes; admins may manage any item.
 * Legacy items created before vendor ownership was recorded have no
 * vendorId: any vendor can see/manage them, and the first vendor to save an
 * edit claims ownership (see PUT /menuitems/:id).
 */
function canManageMenuItem(user, item) {
  if (user.role === "admin") return true;
  if (!item.vendorId) return true;
  return String(item.vendorId) === user.id;
}

function forbidden(res) {
  return res.status(403).json({
    message: "You can only manage your own menu items",
    code: "FORBIDDEN",
  });
}

// Toggle availability for a menu item (vendor owner or admin).
app.patch(
  "/menuitems/:id",
  verifyJWT,
  requireRole("vendor", "admin"),
  async (req, res) => {
    const { id } = req.params;

    if (!ObjectId.isValid(id)) {
      return res
        .status(400)
        .json({ message: "Invalid menu item id", code: "INVALID_ID" });
    }

    const parsed = availabilityBodySchema.safeParse(req.body);

    if (!parsed.success) {
      return res.status(400).json({
        message:
          parsed.error.issues[0]?.message ?? "Invalid availability value",
        code: "VALIDATION_ERROR",
      });
    }

    const item = await menuitemCollection.findOne({
      _id: new ObjectId(id),
    });

    if (!item) {
      return res
        .status(404)
        .json({ message: "Menu item not found", code: "NOT_FOUND" });
    }

    if (!canManageMenuItem(req.user, item)) {
      return forbidden(res);
    }

    await menuitemCollection.updateOne(
      { _id: new ObjectId(id) },
      { $set: { available: parsed.data.available, updatedAt: new Date() } }
    );

    res.json({
      message: parsed.data.available
        ? "Menu item is now available"
        : "Menu item is now unavailable",
      item: { id, available: parsed.data.available },
    });
  }
);

// Replace all editable menu item fields (vendor owner or admin).
app.put(
  "/menuitems/:id",
  verifyJWT,
  requireRole("vendor", "admin"),
  async (req, res) => {
    const { id } = req.params;

    if (!ObjectId.isValid(id)) {
      return res
        .status(400)
        .json({ message: "Invalid menu item id", code: "INVALID_ID" });
    }

    const parsed = menuItemBodySchema.safeParse(req.body);

    if (!parsed.success) {
      return res.status(400).json({
        message:
          parsed.error.issues[0]?.message ?? "Invalid menu item details",
        code: "VALIDATION_ERROR",
      });
    }

    const data = parsed.data;

    if (data.originalPrice != null && data.originalPrice <= data.price) {
      return res.status(400).json({
        message: "Original price must be higher than the price",
        code: "VALIDATION_ERROR",
      });
    }

    const item = await menuitemCollection.findOne({
      _id: new ObjectId(id),
    });

    if (!item) {
      return res
        .status(404)
        .json({ message: "Menu item not found", code: "NOT_FOUND" });
    }

    if (!canManageMenuItem(req.user, item)) {
      return forbidden(res);
    }

    await menuitemCollection.updateOne(
      { _id: new ObjectId(id) },
      {
        $set: {
          name: data.name,
          category: data.category,
          price: data.price,
          originalPrice: data.originalPrice ?? null,
          description: data.description || null,
          imageUrl: data.imageUrl || null,
          imageFileName: data.imageFileName || null,
          prepTime: data.prepTime || null,
          available: data.available,
          vegetarian: data.vegetarian,
          tags: data.tags,
          // A vendor saving a legacy ownerless item claims ownership of it.
          ...(req.user.role === "vendor" && !item.vendorId
            ? {
                vendorId: new ObjectId(req.user.id),
                vendorName: req.user.businessName || req.user.name || null,
                vendorEmail: req.user.email || null,
              }
            : {}),
          // A vendor's edit sends the product back for admin approval; admin
          // edits never change the approval decision.
          ...(req.user.role === "vendor"
            ? { status: "pending", reviewedAt: null, reviewedBy: null }
            : {}),
          updatedAt: new Date(),
        },
      }
    );

    const updated = await menuitemCollection.findOne({
      _id: new ObjectId(id),
    });

    res.json({ message: "Menu item updated", item: updated });
  }
);

// Delete a menu item (vendor owner or admin).
app.delete(
  "/menuitems/:id",
  verifyJWT,
  requireRole("vendor", "admin"),
  async (req, res) => {
    const { id } = req.params;

    if (!ObjectId.isValid(id)) {
      return res
        .status(400)
        .json({ message: "Invalid menu item id", code: "INVALID_ID" });
    }

    const item = await menuitemCollection.findOne({
      _id: new ObjectId(id),
    });

    if (!item) {
      return res
        .status(404)
        .json({ message: "Menu item not found", code: "NOT_FOUND" });
    }

    if (!canManageMenuItem(req.user, item)) {
      return forbidden(res);
    }

    await menuitemCollection.deleteOne({ _id: new ObjectId(id) });

    res.json({ message: "Menu item deleted" });
  }
);

// ---------------------------------------------------------------------------
// Admin menu review
// ---------------------------------------------------------------------------

const menuReviewSchema = z.object({
  status: z.enum(["approved", "rejected"], {
    message: "Status must be approved or rejected",
  }),
});

/**
 * Partial edit used by the admin review table. Only the supplied fields are
 * written, so imagery, tags and availability the admin did not touch survive.
 */
const adminMenuEditSchema = z
  .object({
    name: z
      .string()
      .trim()
      .min(1, "Item name is required")
      .max(120, "Item name is too long")
      .optional(),
    category: z
      .string()
      .trim()
      .min(1, "Category is required")
      .max(60, "Category is too long")
      .optional(),
    price: z
      .number()
      .gt(0, "Price must be greater than 0")
      .max(100000, "Price is too high")
      .optional(),
    originalPrice: z
      .number()
      .gt(0, "Original price must be greater than 0")
      .max(100000, "Original price is too high")
      .nullable()
      .optional(),
    description: z
      .string()
      .trim()
      .max(1000, "Description is too long")
      .nullable()
      .optional(),
    prepTime: z
      .string()
      .trim()
      .max(60, "Preparation time is too long")
      .nullable()
      .optional(),
    available: z.boolean().optional(),
    vegetarian: z.boolean().optional(),
  })
  .refine(
    (value) => Object.values(value).some((entry) => entry !== undefined),
    { message: "Nothing to update" }
  );

/**
 * GET /api/menuitems - admin review queue. Every dish from every vendor with
 * the vendor's display name attached and pending rows first. Image data is
 * never selected: it can be megabytes of base64 and the table does not use it.
 */
app.get("/api/menuitems", verifyJWT, requireRole("admin"), async (req, res) => {
  const items = await menuitemCollection
    .aggregate([
      {
        $lookup: {
          from: "user",
          localField: "vendorId",
          foreignField: "_id",
          as: "vendor",
        },
      },
      { $unwind: { path: "$vendor", preserveNullAndEmptyArrays: true } },
      { $addFields: { reviewStatus: { $toLower: { $ifNull: ["$status", "approved"] } } } },
      {
        $addFields: {
          reviewRank: {
            $switch: {
              branches: [
                { case: { $eq: ["$reviewStatus", "pending"] }, then: 0 },
                { case: { $eq: ["$reviewStatus", "rejected"] }, then: 2 },
              ],
              default: 1,
            },
          },
        },
      },
      { $sort: { reviewRank: 1, createdAt: -1, name: 1 } },
      {
        $project: {
          _id: 0,
          id: { $toString: "$_id" },
          name: { $ifNull: ["$name", null] },
          category: { $ifNull: ["$category", null] },
          price: { $ifNull: ["$price", null] },
          originalPrice: { $ifNull: ["$originalPrice", null] },
          description: { $ifNull: ["$description", null] },
          prepTime: { $ifNull: ["$prepTime", null] },
          available: { $ifNull: ["$available", true] },
          vegetarian: { $ifNull: ["$vegetarian", false] },
          status: { $ifNull: ["$status", "approved"] },
          vendorId: {
            $cond: [
              { $ifNull: ["$vendorId", false] },
              { $toString: "$vendorId" },
              null,
            ],
          },
          vendorName: {
            $ifNull: ["$vendor.businessName", { $ifNull: ["$vendor.name", null] }],
          },
          createdAt: 1,
          updatedAt: 1,
          reviewedAt: 1,
        },
      },
    ])
    .toArray();

  res.json(items);
});

/**
 * PATCH /api/menuitems/:id/status - approve or reject a dish. Admin only: a
 * vendor can never publish its own item.
 */
app.patch(
  "/api/menuitems/:id/status",
  verifyJWT,
  requireRole("admin"),
  async (req, res) => {
    const { id } = req.params;

    if (!ObjectId.isValid(id)) {
      return res
        .status(400)
        .json({ message: "Invalid menu item id", code: "INVALID_ID" });
    }

    const parsed = menuReviewSchema.safeParse(req.body);

    if (!parsed.success) {
      return res.status(400).json({
        message: parsed.error.issues[0]?.message ?? "Invalid review status",
        code: "VALIDATION_ERROR",
      });
    }

    const targetId = new ObjectId(id);
    const item = await menuitemCollection.findOne(
      { _id: targetId },
      { projection: { name: 1 } }
    );

    if (!item) {
      return res
        .status(404)
        .json({ message: "Menu item not found", code: "NOT_FOUND" });
    }

    const reviewedAt = new Date();

    await menuitemCollection.updateOne(
      { _id: targetId },
      {
        $set: {
          status: parsed.data.status,
          reviewedAt,
          reviewedBy: new ObjectId(req.user.id),
          updatedAt: reviewedAt,
        },
      }
    );

    res.json({
      message:
        parsed.data.status === "approved"
          ? "Menu item approved"
          : "Menu item rejected",
      item: {
        id,
        name: item.name ?? null,
        status: parsed.data.status,
        reviewedAt,
      },
    });
  }
);

/**
 * PATCH /api/menuitems/:id/details - admin edit of the fields customers see.
 * Partial update: omitted keys keep their stored value.
 */
app.patch(
  "/api/menuitems/:id/details",
  verifyJWT,
  requireRole("admin"),
  async (req, res) => {
    const { id } = req.params;

    if (!ObjectId.isValid(id)) {
      return res
        .status(400)
        .json({ message: "Invalid menu item id", code: "INVALID_ID" });
    }

    const parsed = adminMenuEditSchema.safeParse(req.body);

    if (!parsed.success) {
      return res.status(400).json({
        message:
          parsed.error.issues[0]?.message ?? "Invalid menu item details",
        code: "VALIDATION_ERROR",
      });
    }

    const data = parsed.data;
    const targetId = new ObjectId(id);
    const item = await menuitemCollection.findOne({ _id: targetId });

    if (!item) {
      return res
        .status(404)
        .json({ message: "Menu item not found", code: "NOT_FOUND" });
    }

    const nextPrice = data.price ?? item.price ?? 0;
    const nextOriginalPrice =
      data.originalPrice === undefined
        ? (item.originalPrice ?? null)
        : data.originalPrice;

    if (nextOriginalPrice != null && nextOriginalPrice <= nextPrice) {
      return res.status(400).json({
        message: "Original price must be higher than the price",
        code: "VALIDATION_ERROR",
      });
    }

    const changes = { updatedAt: new Date() };

    if (data.name !== undefined) changes.name = data.name;
    if (data.category !== undefined) changes.category = data.category;
    if (data.price !== undefined) changes.price = data.price;
    if (data.originalPrice !== undefined) {
      changes.originalPrice = data.originalPrice ?? null;
    }
    if (data.description !== undefined) {
      changes.description = data.description || null;
    }
    if (data.prepTime !== undefined) {
      changes.prepTime = data.prepTime || null;
    }
    if (data.available !== undefined) changes.available = data.available;
    if (data.vegetarian !== undefined) changes.vegetarian = data.vegetarian;

    await menuitemCollection.updateOne({ _id: targetId }, { $set: changes });

    res.json({
      message: "Menu item updated",
      item: {
        id,
        name: changes.name ?? item.name ?? null,
        category: changes.category ?? item.category ?? null,
        price: changes.price ?? item.price ?? null,
        originalPrice:
          changes.originalPrice === undefined
            ? (item.originalPrice ?? null)
            : changes.originalPrice,
        description:
          changes.description === undefined
            ? (item.description ?? null)
            : changes.description,
        prepTime:
          changes.prepTime === undefined
            ? (item.prepTime ?? null)
            : changes.prepTime,
        available: changes.available ?? item.available ?? true,
        vegetarian: changes.vegetarian ?? item.vegetarian ?? false,
        status: item.status ?? "approved",
        updatedAt: changes.updatedAt,
      },
    });
  }
);

// Sanitized current user, useful for checking the JWT flow end to end.
app.get("/api/me", verifyJWT, (req, res) => {
  res.json({ user: req.user });
});

const orderBodySchema = z.object({
  itemId: z
    .string()
    .regex(/^[a-f\d]{24}$/i, "Invalid menu item id")
    .optional(),
  productId: z
    .string()
    .regex(/^[a-f\d]{24}$/i, "Invalid product id")
    .optional(),
  quantity: z.coerce
    .number()
    .int("Quantity must be a whole number")
    .min(1, "Quantity must be at least 1")
    .max(50, "Quantity cannot be more than 50")
    .optional(),
  deliveryDate: z
    .string()
    .regex(/^\d{4}-\d{2}-\d{2}$/, "Delivery date must be YYYY-MM-DD")
    .optional(),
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

    const itemIdRaw = parsed.data.itemId ?? parsed.data.productId;
    const quantity = parsed.data.quantity ?? 1;
    const deliveryAddress = parsed.data.deliveryAddress;
    const message = parsed.data.message;
    const deliveryDate = parsed.data.deliveryDate ?? "";

    if (!itemIdRaw) {
      return res.status(400).json({
        message: "A product is required to place an order",
        code: "PRODUCT_REQUIRED",
      });
    }

    if (!deliveryDate) {
      return res.status(400).json({
        message: "A delivery date is required",
        code: "INVALID_DELIVERY_DATE",
      });
    }

    if (!isTodayOrLater(deliveryDate)) {
      return res.status(400).json({
        message: "Delivery date must be today or later",
        code: "INVALID_DELIVERY_DATE",
      });
    }

    const item = await menuitemCollection.findOne({
      _id: new ObjectId(itemIdRaw),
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
      itemId: new ObjectId(itemIdRaw),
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

    // Money is always computed on the server from the database price. The
    // client only sends a quantity and the product id.
    const unitPrice = Number(item.price) || 0;
    const totalAmount = Math.round(unitPrice * quantity * 100) / 100;

    const order = {
      itemId: new ObjectId(itemIdRaw),
      productId: new ObjectId(itemIdRaw),
      vendorId: item.vendorId ?? null,
      customerId: new ObjectId(req.user.id),
      // Immutable snapshots so history survives later product edits/deletes.
      productName: item.name ?? null,
      productImage: item.imageUrl ?? null,
      unitPrice,
      quantity,
      totalAmount,
      deliveryDate,
      deliveryAddress,
      message: message ?? "",
      status: "pending",
      createdAt: new Date(),
      updatedAt: new Date(),
    };

    const result = await orderCollection.insertOne(order);

    res.status(201).json({
      message: "Order placed successfully",
      order: {
        id: String(result.insertedId),
        itemId: itemIdRaw,
        productName: order.productName,
        productImage: order.productImage,
        unitPrice: order.unitPrice,
        quantity: order.quantity,
        totalAmount: order.totalAmount,
        deliveryDate: order.deliveryDate,
        deliveryAddress: order.deliveryAddress,
        message: order.message,
        status: order.status,
        createdAt: order.createdAt,
      },
    });
  }
);

// ---------------------------------------------------------------------------
// Vendor order queue
// ---------------------------------------------------------------------------

const orderDecisionSchema = z.object({
  status: z.enum(["accepted", "cancelled", "rejected", "completed"], {
    message: "Status must be accepted, cancelled or completed",
  }),
});

/**
 * Vendors may only decide their own orders. Legacy orders (placed before item
 * ownership was recorded) carry no vendorId: like the menu endpoints, they
 * stay visible to every vendor while their item has no owner, and follow the
 * item once a vendor claims it through an edit.
 */
function canManageOrder(user, order, item) {
  if (order.vendorId) return String(order.vendorId) === user.id;
  if (item?.vendorId) return String(item.vendorId) === user.id;
  return true;
}

/**
 * GET /api/orders/vendor - the signed-in vendor's orders with the customer
 * and dish attached. Pending orders come first so the queue is actionable.
 * Snapshot fields (productName, unitPrice, quantity) are preferred so history
 * survives product edits/deletes; older orders fall back to the joined item.
 */
app.get(
  "/api/orders/vendor",
  verifyJWT,
  requireRole("vendor"),
  async (req, res) => {
    const vendorId = new ObjectId(req.user.id);

    const result = await orderCollection
      .aggregate([
        {
          $lookup: {
            from: "menuitems",
            localField: "itemId",
            foreignField: "_id",
            as: "item",
          },
        },
        { $unwind: { path: "$item", preserveNullAndEmptyArrays: true } },
        {
          $lookup: {
            from: "user",
            localField: "customerId",
            foreignField: "_id",
            as: "customer",
          },
        },
        { $unwind: { path: "$customer", preserveNullAndEmptyArrays: true } },
        {
          $match: {
            $or: [
              { vendorId: { $in: [vendorId, req.user.id] } },
              {
                vendorId: null,
                $or: [
                  { "item.vendorId": null },
                  { "item.vendorId": { $in: [vendorId, req.user.id] } },
                ],
              },
            ],
          },
        },
        {
          $addFields: {
            statusRank: {
              $switch: {
                branches: [
                  {
                    case: {
                      $eq: [{ $ifNull: ["$status", "pending"] }, "pending"],
                    },
                    then: 0,
                  },
                  {
                    case: {
                      $eq: [{ $ifNull: ["$status", "pending"] }, "accepted"],
                    },
                    then: 1,
                  },
                ],
                default: 2,
              },
            },
          },
        },
        { $sort: { statusRank: 1, createdAt: -1 } },
        {
          $project: {
            _id: 0,
            id: { $toString: "$_id" },
            itemId: { $toString: "$itemId" },
            productName: {
              $ifNull: ["$productName", { $ifNull: ["$item.name", null] }],
            },
            itemName: {
              $ifNull: ["$productName", { $ifNull: ["$item.name", null] }],
            },
            productImage: {
              $ifNull: ["$productImage", { $ifNull: ["$item.imageUrl", null] }],
            },
            unitPrice: {
              $ifNull: ["$unitPrice", { $ifNull: ["$item.price", null] }],
            },
            quantity: { $ifNull: ["$quantity", 1] },
            totalAmount: {
              $ifNull: [
                "$totalAmount",
                {
                  $multiply: [
                    { $ifNull: ["$quantity", 1] },
                    { $ifNull: ["$item.price", 0] },
                  ],
                },
              ],
            },
            customerName: {
              $ifNull: ["$customerName", { $ifNull: ["$customer.name", null] }],
            },
            customerEmail: {
              $ifNull: [
                "$customerEmail",
                { $ifNull: ["$customer.email", null] },
              ],
            },
            deliveryDate: { $ifNull: ["$deliveryDate", null] },
            deliveryAddress: { $ifNull: ["$deliveryAddress", null] },
            message: { $ifNull: ["$message", null] },
            status: { $ifNull: ["$status", "pending"] },
            createdAt: 1,
            decidedAt: 1,
            completedAt: 1,
            cancelledAt: 1,
          },
        },
      ])
      .toArray();

    res.json(result);
  }
);

/**
 * PATCH /api/orders/:id/status - move an order through the vendor workflow:
 * pending -> accepted | cancelled, accepted -> completed. Terminal states
 * (completed/cancelled) can never be changed again. Only the owning vendor
 * may decide, and the atomic filter below stops stale tabs from overwriting
 * a decision.
 */
app.patch(
  "/api/orders/:id/status",
  verifyJWT,
  requireRole("vendor"),
  async (req, res) => {
    const { id } = req.params;

    if (!ObjectId.isValid(id)) {
      return res
        .status(400)
        .json({ message: "Invalid order id", code: "INVALID_ID" });
    }

    const parsed = orderDecisionSchema.safeParse(req.body);

    if (!parsed.success) {
      return res.status(400).json({
        message: parsed.error.issues[0]?.message ?? "Invalid order status",
        code: "VALIDATION_ERROR",
      });
    }

    const order = await orderCollection.findOne({ _id: new ObjectId(id) });

    if (!order) {
      return res
        .status(404)
        .json({ message: "Order not found", code: "NOT_FOUND" });
    }

    const item = order.itemId
      ? await menuitemCollection.findOne({ _id: order.itemId })
      : null;

    if (!canManageOrder(req.user, order, item)) {
      return res.status(403).json({
        message: "You can only manage orders for your own menu items",
        code: "FORBIDDEN",
      });
    }

    const nextStatus = parsed.data.status;
    const currentStatus = String(order.status ?? "pending").toLowerCase();

    // Enforce the state machine server-side, not just in the UI.
    if (nextStatus === "completed" && currentStatus !== "accepted") {
      return res.status(409).json({
        message: "Only accepted orders can be marked as completed",
        code: "INVALID_STATUS_TRANSITION",
      });
    }

    if (
      nextStatus !== "completed" &&
      !["pending", ""].includes(currentStatus)
    ) {
      return res.status(409).json({
        message: "This order is no longer pending",
        code: "ORDER_ALREADY_DECIDED",
      });
    }

    const decidedAt = new Date();
    const changes = {
      status: nextStatus,
      decidedAt,
      decidedBy: new ObjectId(req.user.id),
      updatedAt: decidedAt,
    };

    if (nextStatus === "completed") {
      changes.completedAt = decidedAt;
    }

    if (nextStatus === "cancelled" || nextStatus === "rejected") {
      changes.cancelledAt = decidedAt;
    }

    // The filter makes the transition atomic, so a second click or a stale
    // tab cannot overwrite an order another tab decided.
    const result = await orderCollection.updateOne(
      {
        _id: order._id,
        $or:
          nextStatus === "completed"
            ? [{ status: "accepted" }]
            : [
                { status: "pending" },
                { status: { $exists: false } },
                { status: null },
              ],
      },
      { $set: changes }
    );

    if (result.matchedCount === 0) {
      return res.status(409).json({
        message: "This order has already been decided",
        code: "ORDER_ALREADY_DECIDED",
      });
    }

    res.json({
      message:
        nextStatus === "accepted"
          ? "Order accepted"
          : nextStatus === "completed"
            ? "Order completed"
            : "Order cancelled",
      order: {
        id,
        status: nextStatus,
        decidedAt,
        completedAt: changes.completedAt ?? null,
        cancelledAt: changes.cancelledAt ?? null,
      },
    });
  }
);

// ---------------------------------------------------------------------------
// Customer order history
// ---------------------------------------------------------------------------

/**
 * GET /api/orders/mine - the signed-in customer's orders (newest first) with
 * the dish and vendor attached. Legacy orders may have no `vendorId`: the
 * vendor name then follows the dish's owner.
 */
app.get(
  "/api/orders/mine",
  verifyJWT,
  requireRole("customer"),
  async (req, res) => {
    const customerId = new ObjectId(req.user.id);

    const result = await orderCollection
      .aggregate([
        {
          $match: {
            customerId: { $in: [customerId, req.user.id] },
          },
        },
        {
          $lookup: {
            from: "menuitems",
            localField: "itemId",
            foreignField: "_id",
            as: "item",
          },
        },
        { $unwind: { path: "$item", preserveNullAndEmptyArrays: true } },
        {
          $lookup: {
            from: "user",
            let: { vendor: { $ifNull: ["$item.vendorId", "$vendorId"] } },
            pipeline: [
              {
                $match: {
                  $expr: {
                    $or: [
                      { $eq: ["$_id", "$$vendor"] },
                      { $eq: [{ $toString: "$_id" }, "$$vendor"] },
                    ],
                  },
                },
              },
              { $project: { name: 1, businessName: 1 } },
            ],
            as: "vendor",
          },
        },
        { $unwind: { path: "$vendor", preserveNullAndEmptyArrays: true } },
        { $sort: { createdAt: -1, _id: -1 } },
        {
          $project: {
            _id: 0,
            id: { $toString: "$_id" },
            itemId: { $toString: "$itemId" },
            productName: {
              $ifNull: ["$productName", { $ifNull: ["$item.name", null] }],
            },
            itemName: {
              $ifNull: ["$productName", { $ifNull: ["$item.name", null] }],
            },
            itemCategory: { $ifNull: ["$item.category", "Menu"] },
            productImage: {
              $ifNull: ["$productImage", { $ifNull: ["$item.imageUrl", null] }],
            },
            itemImageUrl: {
              $ifNull: ["$productImage", { $ifNull: ["$item.imageUrl", null] }],
            },
            unitPrice: {
              $ifNull: ["$unitPrice", { $ifNull: ["$item.price", null] }],
            },
            itemPrice: {
              $ifNull: ["$unitPrice", { $ifNull: ["$item.price", null] }],
            },
            quantity: { $ifNull: ["$quantity", 1] },
            totalAmount: {
              $ifNull: [
                "$totalAmount",
                {
                  $multiply: [
                    { $ifNull: ["$quantity", 1] },
                    { $ifNull: ["$item.price", 0] },
                  ],
                },
              ],
            },
            vendorId: {
              $cond: [
                { $ifNull: ["$vendorId", false] },
                { $toString: "$vendorId" },
                null,
              ],
            },
            vendorName: {
              $ifNull: ["$vendor.businessName", "$vendor.name"],
            },
            deliveryDate: { $ifNull: ["$deliveryDate", null] },
            deliveryAddress: { $ifNull: ["$deliveryAddress", null] },
            message: { $ifNull: ["$message", null] },
            status: { $ifNull: ["$status", "pending"] },
            createdAt: 1,
            decidedAt: 1,
            completedAt: 1,
            cancelledAt: 1,
          },
        },
      ])
      .toArray();

    res.json(result);
  }
);

/**
 * PATCH /api/orders/:id/cancel - a customer can cancel their own order only
 * while it is still pending. Once a vendor accepts it, it can no longer be
 * cancelled (the atomic filter below is the source of truth, not the UI).
 */
app.patch(
  "/api/orders/:id/cancel",
  verifyJWT,
  requireRole("customer"),
  async (req, res) => {
    const { id } = req.params;

    if (!ObjectId.isValid(id)) {
      return res
        .status(400)
        .json({ message: "Invalid order id", code: "INVALID_ID" });
    }

    const order = await orderCollection.findOne({ _id: new ObjectId(id) });

    if (!order) {
      return res
        .status(404)
        .json({ message: "Order not found", code: "NOT_FOUND" });
    }

    if (String(order.customerId) !== req.user.id) {
      return res.status(403).json({
        message: "You can only cancel your own orders",
        code: "FORBIDDEN",
      });
    }

    const cancelledAt = new Date();

    const result = await orderCollection.updateOne(
      {
        _id: order._id,
        $or: [
          { status: "pending" },
          { status: { $exists: false } },
          { status: null },
        ],
      },
      {
        $set: {
          status: "cancelled",
          cancelledAt,
          updatedAt: cancelledAt,
        },
      }
    );

    if (result.matchedCount === 0) {
      // Re-read so the message reflects the decision that beat this request.
      const latest = await orderCollection.findOne({ _id: order._id });
      const status = String(latest?.status ?? "pending").toLowerCase();

      return res.status(409).json({
        message:
          status === "accepted"
            ? "This order was accepted by the vendor and can no longer be cancelled"
            : "This order can no longer be cancelled",
        code: "ORDER_NOT_CANCELLABLE",
      });
    }

    res.json({
      message: "Order cancelled",
      order: { id, status: "cancelled", cancelledAt },
    });
  }
);

// ---------------------------------------------------------------------------
// Admin user management
// ---------------------------------------------------------------------------

const userBlockSchema = z.object({
  blocked: z.boolean({ message: "Blocked must be true or false" }),
});

const userRoleSchema = z.object({
  role: z.enum(["customer", "vendor", "admin"], {
    message: "Role must be customer, vendor or admin",
  }),
});

const MANAGED_ROLES = ["customer", "vendor", "admin"];

function normalizeRole(value) {
  return MANAGED_ROLES.includes(value) ? value : "customer";
}

/**
 * GET /api/users - admin-only directory for Manage Users. Supports a
 * name/email search (`q`) and a role filter (`role`). Profile images are never
 * selected: they can be megabytes of base64 and are useless in a table.
 */
app.get("/api/users", verifyJWT, requireRole("admin"), async (req, res) => {
  const query = typeof req.query.q === "string" ? req.query.q.trim() : "";
  const role =
    typeof req.query.role === "string"
      ? req.query.role.trim().toLowerCase()
      : "";

  const filter = {};

  if (role && role !== "all") {
    if (!MANAGED_ROLES.includes(role)) {
      return res.status(400).json({
        message: "Role filter must be customer, vendor or admin",
        code: "VALIDATION_ERROR",
      });
    }
    filter.role = role;
  }

  if (query) {
    const escaped = query
      .slice(0, 120)
      .replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

    filter.$or = [
      { name: { $regex: escaped, $options: "i" } },
      { email: { $regex: escaped, $options: "i" } },
    ];
  }

  const users = await userCollection
    .find(filter, {
      projection: {
        name: 1,
        email: 1,
        role: 1,
        isBlocked: 1,
        createdAt: 1,
      },
    })
    .sort({ name: 1, _id: 1 })
    .limit(200)
    .toArray();

  res.json(
    users.map((user) => ({
      id: String(user._id),
      name: user.name ?? null,
      email: user.email ?? null,
      role: normalizeRole(user.role),
      isBlocked: user.isBlocked === true,
      isSelf: String(user._id) === req.user.id,
    }))
  );
});

/**
 * PATCH /api/users/:id/block - block or unblock an account. Blocking also
 * revokes the target's sessions, and Better Auth refuses to create new ones
 * while `isBlocked` is true (see src/lib/auth.ts), so the lockout is real.
 * Admins cannot block themselves.
 */
app.patch(
  "/api/users/:id/block",
  verifyJWT,
  requireRole("admin"),
  async (req, res) => {
    const { id } = req.params;

    if (!ObjectId.isValid(id)) {
      return res
        .status(400)
        .json({ message: "Invalid user id", code: "INVALID_ID" });
    }

    const parsed = userBlockSchema.safeParse(req.body);

    if (!parsed.success) {
      return res.status(400).json({
        message: parsed.error.issues[0]?.message ?? "Invalid block state",
        code: "VALIDATION_ERROR",
      });
    }

    if (id === req.user.id) {
      return res.status(409).json({
        message: "You cannot block your own account",
        code: "CANNOT_BLOCK_SELF",
      });
    }

    const targetId = new ObjectId(id);
    const user = await userCollection.findOne(
      { _id: targetId },
      { projection: { name: 1, email: 1 } }
    );

    if (!user) {
      return res
        .status(404)
        .json({ message: "User not found", code: "NOT_FOUND" });
    }

    const blocked = parsed.data.blocked;

    await userCollection.updateOne(
      { _id: targetId },
      { $set: { isBlocked: blocked, updatedAt: new Date() } }
    );

    let revokedSessions = 0;

    if (blocked) {
      // Session documents store userId as an ObjectId, but match strings too
      // so rows written by other tooling still get revoked.
      const result = await sessionCollection.deleteMany({
        userId: { $in: [targetId, id] },
      });
      revokedSessions = result.deletedCount ?? 0;
    }

    res.json({
      message: blocked ? "User blocked" : "User unblocked",
      user: { id, isBlocked: blocked, revokedSessions },
    });
  }
);

/**
 * PATCH /api/users/:id/role - change a user's role. Admins cannot change
 * their own role, which also prevents accidentally locking every admin out.
 * The role is read from MongoDB on every authenticated request, so it applies
 * immediately; blocked users are still stopped by verifyJWT.
 */
app.patch(
  "/api/users/:id/role",
  verifyJWT,
  requireRole("admin"),
  async (req, res) => {
    const { id } = req.params;

    if (!ObjectId.isValid(id)) {
      return res
        .status(400)
        .json({ message: "Invalid user id", code: "INVALID_ID" });
    }

    const parsed = userRoleSchema.safeParse(req.body);

    if (!parsed.success) {
      return res.status(400).json({
        message: parsed.error.issues[0]?.message ?? "Invalid role",
        code: "VALIDATION_ERROR",
      });
    }

    if (id === req.user.id) {
      return res.status(409).json({
        message: "You cannot change your own role",
        code: "CANNOT_CHANGE_OWN_ROLE",
      });
    }

    const targetId = new ObjectId(id);

    const result = await userCollection.updateOne(
      { _id: targetId },
      { $set: { role: parsed.data.role, updatedAt: new Date() } }
    );

    if (result.matchedCount === 0) {
      return res
        .status(404)
        .json({ message: "User not found", code: "NOT_FOUND" });
    }

    res.json({
      message: "Role updated",
      user: { id, role: parsed.data.role },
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


console.log("CLIENT_URL:", process.env.CLIENT_URL);
console.log("Allowed Origins:", allowedOrigins);