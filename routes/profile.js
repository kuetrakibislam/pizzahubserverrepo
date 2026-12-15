import { ObjectId } from "mongodb";
import { z } from "zod";

import { sendError, serializeUser } from "./helpers.js";

const profileSchema = z
  .object({
    name: z
      .string()
      .trim()
      .min(1, "Name is required")
      .max(120, "Name is too long")
      .optional(),
    image: z
      .union([
        z.string().trim().url("Image must be a valid URL").max(2000),
        z.null(),
        z.literal(""),
      ])
      .optional(),
    businessName: z
      .union([z.string().trim().max(120, "Business name is too long"), z.null(), z.literal("")])
      .optional(),
  })
  .refine((value) => Object.keys(value).length > 0, {
    message: "Nothing to update",
  });

export function registerProfileRoutes(app, { db, verifyJWT }) {
  const userCollection = db.collection("user");

  app.get("/api/profile", verifyJWT, async (req, res) => {
    const user = await userCollection.findOne({
      _id: new ObjectId(req.user.id),
    });

    if (!user) {
      return sendError(res, 404, "Account not found", "NOT_FOUND");
    }

    return res.json({ user: serializeUser(user) });
  });

  app.patch("/api/profile", verifyJWT, async (req, res) => {
    const parsed = profileSchema.safeParse(req.body);

    if (!parsed.success) {
      return sendError(
        res,
        400,
        parsed.error.issues[0]?.message ?? "Invalid profile details",
        "VALIDATION_ERROR"
      );
    }

    const changes = { updatedAt: new Date() };

    if (parsed.data.name !== undefined) {
      changes.name = parsed.data.name;
    }

    if (parsed.data.image !== undefined) {
      changes.image = parsed.data.image ? parsed.data.image : null;
    }

    if (parsed.data.businessName !== undefined) {
      changes.businessName = parsed.data.businessName
        ? parsed.data.businessName
        : null;
    }

    const result = await userCollection.findOneAndUpdate(
      { _id: new ObjectId(req.user.id) },
      { $set: changes },
      { returnDocument: "after" }
    );

    if (!result) {
      return sendError(res, 404, "Account not found", "NOT_FOUND");
    }

    return res.json({
      message: "Profile updated",
      user: serializeUser(result),
    });
  });
}
