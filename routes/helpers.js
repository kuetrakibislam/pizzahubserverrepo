import { ObjectId } from "mongodb";

export function sendError(res, status, message, code = "ERROR") {
  return res.status(status).json({ message, code });
}

export function escapeRegex(value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function parsePagination(query, { defaultLimit = 12, maxLimit = 48 } = {}) {
  const rawPage = Number.parseInt(String(query.page ?? "1"), 10);
  const rawLimit = Number.parseInt(String(query.limit ?? defaultLimit), 10);
  const page = Number.isFinite(rawPage) && rawPage > 0 ? rawPage : 1;
  const limit = Number.isFinite(rawLimit) && rawLimit > 0
    ? Math.min(rawLimit, maxLimit)
    : defaultLimit;

  return { page, limit, skip: (page - 1) * limit };
}

export function toObjectId(value) {
  if (value instanceof ObjectId) return value;
  if (typeof value === "string" && ObjectId.isValid(value)) {
    return new ObjectId(value);
  }
  return null;
}

export function idVariants(value) {
  const objectId = toObjectId(value);
  return objectId ? [objectId, String(objectId)] : [];
}

export function serializeUser(user) {
  return {
    id: String(user._id),
    name: user.name ?? null,
    email: user.email ?? null,
    image: user.image ?? null,
    role:
      user.role === "vendor" || user.role === "admin" ? user.role : "customer",
    premium: user.premium === true,
    premiumActivatedAt: user.premiumActivatedAt ?? null,
    businessName: user.businessName ?? null,
    isBlocked: user.isBlocked === true,
    createdAt: user.createdAt ?? null,
  };
}

/**
 * Public-facing user fields only — never passwords, accounts, sessions or
 * tokens from Better Auth's collections.
 */
export function publicUserProjection() {
  return {
    name: 1,
    email: 1,
    image: 1,
    role: 1,
    premium: 1,
    premiumActivatedAt: 1,
    businessName: 1,
    isBlocked: 1,
    createdAt: 1,
  };
}
