import { ObjectId } from "mongodb";

import {
  escapeRegex,
  parsePagination,
  sendError,
} from "./helpers.js";

const PUBLIC_STATUS_FILTER = {
  status: { $not: { $regex: "^(pending|rejected)$", $options: "i" } },
};

const SORTS = {
  newest: { createdAt: -1, _id: -1 },
  "price-asc": { price: 1, _id: 1 },
  "price-desc": { price: -1, _id: 1 },
  "name-asc": { name: 1, _id: 1 },
};

/**
 * Public, paginated product catalogue. Only approved products are ever
 * returned; vendors and admins have their own protected endpoints.
 */
export function registerProductRoutes(app, { db }) {
  const itemCollection = db.collection("menuitems");

  app.get("/api/products", async (req, res) => {
    const { page, limit, skip } = parsePagination(req.query, {
      defaultLimit: 12,
      maxLimit: 48,
    });

    const search =
      typeof req.query.q === "string"
        ? req.query.q.trim().slice(0, 120)
        : "";
    const category =
      typeof req.query.category === "string"
        ? req.query.category.trim()
        : "";
    const minPrice = Number.parseFloat(String(req.query.minPrice ?? ""));
    const maxPrice = Number.parseFloat(String(req.query.maxPrice ?? ""));
    const sortKey =
      typeof req.query.sort === "string" &&
      Object.hasOwn(SORTS, req.query.sort)
        ? req.query.sort
        : "newest";

    const match = { ...PUBLIC_STATUS_FILTER };

    if (category && category.toLowerCase() !== "all") {
      match.category = {
        $regex: `^${escapeRegex(category)}$`,
        $options: "i",
      };
    }

    if (search) {
      const regex = { $regex: escapeRegex(search), $options: "i" };
      match.$or = [
        { name: regex },
        { description: regex },
        { category: regex },
        { tags: regex },
      ];
    }

    if (Number.isFinite(minPrice) || Number.isFinite(maxPrice)) {
      match.price = {};
      if (Number.isFinite(minPrice)) match.price.$gte = minPrice;
      if (Number.isFinite(maxPrice)) match.price.$lte = maxPrice;
      if (
        Number.isFinite(minPrice) &&
        Number.isFinite(maxPrice) &&
        minPrice > maxPrice
      ) {
        return sendError(
          res,
          400,
          "Minimum price cannot be greater than maximum price.",
          "INVALID_PRICE_RANGE"
        );
      }
    }

    const [result] = await itemCollection
      .aggregate([
        { $match: match },
        {
          $lookup: {
            from: "user",
            localField: "vendorId",
            foreignField: "_id",
            as: "vendor",
          },
        },
        { $unwind: { path: "$vendor", preserveNullAndEmptyArrays: true } },
        { $sort: SORTS[sortKey] },
        {
          $facet: {
            total: [{ $count: "count" }],
            items: [
              { $skip: skip },
              { $limit: limit },
              {
                $project: {
                  _id: 0,
                  id: { $toString: "$_id" },
                  name: { $ifNull: ["$name", null] },
                  category: { $ifNull: ["$category", "Menu"] },
                  price: { $ifNull: ["$price", 0] },
                  originalPrice: { $ifNull: ["$originalPrice", null] },
                  description: { $ifNull: ["$description", null] },
                  imageUrl: { $ifNull: ["$imageUrl", null] },
                  imageFileName: { $ifNull: ["$imageFileName", null] },
                  prepTime: { $ifNull: ["$prepTime", null] },
                  available: { $ifNull: ["$available", true] },
                  vegetarian: { $ifNull: ["$vegetarian", false] },
                  tags: { $ifNull: ["$tags", []] },
                  status: { $ifNull: ["$status", "approved"] },
                  createdAt: 1,
                  updatedAt: 1,
                  vendorId: {
                    $cond: [
                      { $ifNull: ["$vendorId", false] },
                      { $toString: "$vendorId" },
                      null,
                    ],
                  },
                  vendorName: {
                    $ifNull: [
                      "$vendor.businessName",
                      { $ifNull: ["$vendor.name", null] },
                    ],
                  },
                },
              },
            ],
          },
        },
      ])
      .toArray();

    const total = result?.total?.[0]?.count ?? 0;
    const items = result?.items ?? [];

    return res.json({
      items,
      total,
      page,
      limit,
      totalPages: Math.max(1, Math.ceil(total / limit)),
    });
  });

  app.get("/api/products/:id", async (req, res) => {
    const { id } = req.params;

    if (!ObjectId.isValid(id)) {
      return sendError(res, 400, "Invalid product id", "INVALID_ID");
    }

    const [item] = await itemCollection
      .aggregate([
        { $match: { _id: new ObjectId(id), ...PUBLIC_STATUS_FILTER } },
        {
          $lookup: {
            from: "user",
            localField: "vendorId",
            foreignField: "_id",
            as: "vendor",
          },
        },
        { $unwind: { path: "$vendor", preserveNullAndEmptyArrays: true } },
        {
          $project: {
            _id: 0,
            id: { $toString: "$_id" },
            name: { $ifNull: ["$name", null] },
            category: { $ifNull: ["$category", "Menu"] },
            price: { $ifNull: ["$price", 0] },
            originalPrice: { $ifNull: ["$originalPrice", null] },
            description: { $ifNull: ["$description", null] },
            imageUrl: { $ifNull: ["$imageUrl", null] },
            imageFileName: { $ifNull: ["$imageFileName", null] },
            prepTime: { $ifNull: ["$prepTime", null] },
            available: { $ifNull: ["$available", true] },
            vegetarian: { $ifNull: ["$vegetarian", false] },
            tags: { $ifNull: ["$tags", []] },
            status: { $ifNull: ["$status", "approved"] },
            createdAt: 1,
            vendorId: {
              $cond: [
                { $ifNull: ["$vendorId", false] },
                { $toString: "$vendorId" },
                null,
              ],
            },
            vendorName: {
              $ifNull: [
                "$vendor.businessName",
                { $ifNull: ["$vendor.name", null] },
              ],
            },
          },
        },
      ])
      .toArray();

    if (!item) {
      return sendError(res, 404, "Product not found", "NOT_FOUND");
    }

    return res.json(item);
  });
}
