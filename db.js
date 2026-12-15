import { MongoClient } from "mongodb";

const uri = process.env.MONGODB_URI;

if (!uri) {
  throw new Error("MONGODB_URI is missing");
}

export const DB_NAME = (process.env.DB_NAME || "pizzahubdb").trim();

const options = {
  maxPoolSize: 10,
  minPoolSize: 0,
  serverSelectionTimeoutMS: 10000,
};

/**
 * A single MongoClient + connection promise is cached on globalThis so every
 * module in the Express process (Better Auth, JWT verification, API routes)
 * shares the same pool. Caching on globalThis also survives dev hot-reloads
 * and Vercel serverless module re-evaluation within the same instance, which
 * is what causes "MongoTopologyClosedError" when several clients/connections
 * are created and dropped.
 *
 * The connection is never closed per request. If the very first connect fails
 * the cached promise is cleared so the next request can try again.
 */
const globalForMongo = globalThis;

function getState() {
  if (!globalForMongo.__pizzahubMongo) {
    globalForMongo.__pizzahubMongo = {
      client: null,
      clientPromise: null,
      indexesPromise: null,
    };
  }
  return globalForMongo.__pizzahubMongo;
}

export function getMongoClient() {
  const state = getState();

  if (!state.clientPromise) {
    const client = new MongoClient(uri, options);
    state.client = client;
    state.clientPromise = client.connect().catch((error) => {
      state.clientPromise = null;
      state.client = null;
      try {
        void client.close();
      } catch {
        // ignore close errors on a client that never connected
      }
      throw error;
    });
  }

  return state.clientPromise;
}

export async function getDatabase() {
  const client = await getMongoClient();
  return client.db(DB_NAME);
}

/**
 * Clears the cached client. Only used when the driver reports a closed
 * topology (for example after an instance was frozen/recycled) so the next
 * request can establish a fresh singleton instead of failing forever.
 */
export function resetMongoConnection() {
  const state = getState();
  const client = state.client;
  state.client = null;
  state.clientPromise = null;
  state.indexesPromise = null;
  if (client) {
    try {
      void client.close();
    } catch {
      // ignore
    }
  }
}

/**
 * Creates the indexes the API relies on (idempotent, runs once per process).
 */
export async function ensureIndexes(db) {
  const state = getState();

  if (!state.indexesPromise) {
    state.indexesPromise = (async () => {
      await Promise.all([
        db.collection("payments").createIndex(
          { sessionId: 1 },
          { unique: true, name: "unique_stripe_checkout_session" }
        ),
        db.collection("payments").createIndex({ userId: 1, createdAt: -1 }),
        db.collection("orders").createIndex({ customerId: 1, createdAt: -1 }),
        db.collection("orders").createIndex({ vendorId: 1, status: 1, createdAt: -1 }),
        db.collection("orders").createIndex({ status: 1, createdAt: -1 }),
        db.collection("menuitems").createIndex({ status: 1, category: 1, createdAt: -1 }),
        db.collection("menuitems").createIndex({ vendorId: 1, createdAt: -1 }),
        db.collection("user").createIndex({ email: 1 }, { unique: false }),
        db.collection("user").createIndex({ role: 1 }),
      ]);
    })().catch((error) => {
      state.indexesPromise = null;
      console.error("Failed to create MongoDB indexes:", error?.message ?? error);
    });
  }

  return state.indexesPromise;
}
