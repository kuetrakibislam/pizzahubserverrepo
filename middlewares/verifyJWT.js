import { ObjectId } from "mongodb";
import { createRemoteJWKSet, jwtVerify } from "jose";

function unauthorized(res, message = "Authentication required") {
  return res.status(401).json({ message, code: "UNAUTHENTICATED" });
}

/**
 * Builds the auth middleware used by protected routes.
 *
 * Flow: Authorization: Bearer <token> -> verify against Better Auth's JWKS ->
 * load the user from MongoDB by token `sub` -> block check -> attach req.user.
 * Role and other claims from the token are never trusted.
 */
export function createVerifyJWT({ db, jwksUrl, issuer, audience }) {
  if (!jwksUrl) {
    throw new Error(
      "BETTER_AUTH_JWKS_URL is required to verify access tokens"
    );
  }

  const jwks = createRemoteJWKSet(new URL(jwksUrl));
  const userCollection = db.collection("user");

  return async function verifyJWT(req, res, next) {
    const header = req.headers.authorization ?? "";
    const [scheme, token] = header.split(" ");

    if (scheme !== "Bearer" || !token) {
      return unauthorized(res);
    }

    let payload;

    try {
      ({ payload } = await jwtVerify(token, jwks, {
        ...(issuer ? { issuer } : {}),
        ...(audience ? { audience } : {}),
        clockTolerance: 5,
      }));
    } catch {
      return unauthorized(res, "Your session is invalid or has expired");
    }

    if (!payload.sub || !ObjectId.isValid(payload.sub)) {
      return unauthorized(res, "Your session is invalid or has expired");
    }

    const user = await userCollection.findOne({
      _id: new ObjectId(payload.sub),
    });

    if (!user) {
      return unauthorized(res, "Your account could not be found");
    }

    if (user.isBlocked === true) {
      return res
        .status(403)
        .json({ message: "Your account is blocked", code: "ACCOUNT_BLOCKED" });
    }

    req.user = {
      id: String(user._id),
      name: user.name ?? null,
      email: user.email ?? null,
      image: user.image ?? null,
      role:
        user.role === "vendor" || user.role === "admin"
          ? user.role
          : "customer",
      // Premium, role and block state always come from MongoDB, never from
      // the token or the request body.
      premium: user.premium === true,
      businessName: user.businessName ?? null,
    };

    next();
  };
}
