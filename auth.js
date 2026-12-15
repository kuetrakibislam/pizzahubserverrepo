import { betterAuth } from "better-auth";
import { APIError } from "better-auth/api";
import { jwt } from "better-auth/plugins";
import { mongodbAdapter } from "@better-auth/mongo-adapter";
import { ObjectId } from "mongodb";

import { getDatabase, getMongoClient } from "./db.js";

const authSecret = process.env.BETTER_AUTH_SECRET;

if (!authSecret) {
  throw new Error(
    "BETTER_AUTH_SECRET is missing on the Express server (copy it from the client .env)."
  );
}

const port = process.env.PORT || 5000;
const authBaseUrl = (
  process.env.BETTER_AUTH_URL || `http://localhost:${port}`
).replace(/\/+$/, "");

const client = await getMongoClient();
const db = await getDatabase();

const trustedOrigins = (process.env.CLIENT_URL || "http://localhost:3000")
  .split(",")
  .map((origin) => origin.trim())
  .filter(Boolean);

const googleClientId = process.env.GOOGLE_CLIENT_ID;
const googleClientSecret = process.env.GOOGLE_CLIENT_SECRET;

const socialProviders =
  googleClientId && googleClientSecret
    ? {
        google: {
          clientId: googleClientId,
          clientSecret: googleClientSecret,
        },
      }
    : undefined;

const ALLOWED_SIGNUP_ROLES = new Set(["customer", "vendor"]);

/**
 * Better Auth server handler for PizzaHub. It runs inside the existing
 * Express server (mounted at /api/auth/* in index.js) and uses the same
 * MongoDB singleton/client as every other API route.
 */
export const auth = betterAuth({
  baseURL: authBaseUrl,
  secret: authSecret,
  trustedOrigins,

  advanced: {
    defaultCookieAttributes: {
      sameSite: "none",
      secure: true,
      httpOnly: true,
    },
  },
  
  emailAndPassword: {
    enabled: true,
    minPasswordLength: 6,
  },
  ...(socialProviders ? { socialProviders } : {}),
  user: {
    additionalFields: {
      role: {
        type: "string",
        required: false,
        defaultValue: "customer",
        input: true,
      },
      premium: {
        type: "boolean",
        required: false,
        defaultValue: false,
        input: false,
      },
      isBlocked: {
        type: "boolean",
        required: false,
        defaultValue: false,
        input: false,
      },
      businessName: {
        type: "string",
        required: false,
        input: true,
      },
    },
  },
  database: mongodbAdapter(db, {
    client,
  }),
  databaseHooks: {
    user: {
      create: {
        before: async (user) => {
          // Never trust the client for role or premium. Signup may only pick
          // "customer" or "vendor"; admin accounts are promoted in MongoDB.
          const requested =
            typeof user.role === "string" ? user.role.toLowerCase() : "";
          const role = ALLOWED_SIGNUP_ROLES.has(requested)
            ? requested
            : "customer";

          return {
            data: {
              ...user,
              role,
              premium: false,
              isBlocked: false,
            },
          };
        },
      },
      update: {
        before: async (user) => {
          // updateUser must never be able to change privileged fields.
          const safe = { ...user };
          delete safe.role;
          delete safe.premium;
          delete safe.isBlocked;
          delete safe.premiumActivatedAt;
          delete safe.premiumActivatedBySession;
          return { data: safe };
        },
      },
    },
    session: {
      create: {
        before: async (session) => {
          // Admins block accounts by flipping `isBlocked`. Refuse to issue a
          // new session for them so a blocked user cannot simply sign back in;
          // blocking also deletes their existing sessions.
          const userId = ObjectId.isValid(session.userId)
            ? new ObjectId(session.userId)
            : null;

          if (userId) {
            const user = await db
              .collection("user")
              .findOne(
                { _id: userId },
                { projection: { isBlocked: 1 } }
              );

            if (user?.isBlocked === true) {
              throw new APIError("FORBIDDEN", {
                message:
                  "This account has been blocked. Please contact PizzaHub support.",
                code: "ACCOUNT_BLOCKED",
              });
            }
          }

          return { data: session };
        },
      },
    },
  },
  plugins: [
    // Issues short-lived JWTs so the Express API can verify requests through
    // the JWKS endpoint. Only small, stable claims are signed; the Express
    // API reads role/premium/block state from MongoDB on every request.
    jwt({
      jwt: {
        issuer: authBaseUrl,
        audience: authBaseUrl,
        expirationTime: "15m",
        definePayload: ({ user }) => ({
          id: user.id,
          role: user.role,
          email: user.email,
        }),
      },
    }),
  ],
});

export { authBaseUrl };
