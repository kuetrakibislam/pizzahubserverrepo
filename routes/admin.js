import { ObjectId } from "mongodb";

import {
  escapeRegex,
  idVariants,
  parsePagination,
  publicUserProjection,
  sendError,
} from "./helpers.js";

const ORDER_STATUSES = ["pending", "accepted", "cancelled", "completed", "rejected"];

function serializeOrder(row) {
  return {
    id: String(row._id),
    itemId: row.itemId ? String(row.itemId) : null,
    productName: row.productName ?? null,
    productImage: row.productImage ?? null,
    unitPrice: row.unitPrice ?? null,
    quantity: row.quantity ?? 1,
    totalAmount: row.totalAmount ?? null,
    status: row.status ?? "pending",
    deliveryDate: row.deliveryDate ?? null,
    deliveryAddress: row.deliveryAddress ?? null,
    message: row.message ?? null,
    customerId: row.customerId ? String(row.customerId) : null,
    customerName: row.customerName ?? null,
    customerEmail: row.customerEmail ?? null,
    vendorId: row.vendorId ? String(row.vendorId) : null,
    vendorName: row.vendorName ?? null,
    vendorEmail: row.vendorEmail ?? null,
    createdAt: row.createdAt ?? null,
    decidedAt: row.decidedAt ?? null,
    completedAt: row.completedAt ?? null,
    cancelledAt: row.cancelledAt ?? null,
  };
}

/**
 * Shared order join used by the admin table, vendor queue and customer
 * history so all three sides display the same snapshot data.
 */
export function orderPipeline(match = {}) {
  return [
    { $match: match },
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
      $lookup: {
        from: "user",
        let: { vendor: { $ifNull: ["$vendorId", "$item.vendorId"] } },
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
          { $project: { name: 1, businessName: 1, email: 1 } },
        ],
        as: "vendorUser",
      },
    },
    { $unwind: { path: "$vendorUser", preserveNullAndEmptyArrays: true } },
    {
      $project: {
        _id: 1,
        itemId: 1,
        status: { $ifNull: ["$status", "pending"] },
        deliveryDate: 1,
        deliveryAddress: 1,
        message: 1,
        createdAt: 1,
        decidedAt: 1,
        completedAt: 1,
        cancelledAt: 1,
        customerId: { $ifNull: ["$customerId", "$customer._id"] },
        customerName: { $ifNull: ["$customerName", "$customer.name"] },
        customerEmail: { $ifNull: ["$customerEmail", "$customer.email"] },
        vendorId: { $ifNull: ["$vendorId", "$item.vendorId"] },
        vendorName: {
          $ifNull: [
            "$vendorUser.businessName",
            { $ifNull: ["$vendorUser.name", "$vendorName"] },
          ],
        },
        vendorEmail: { $ifNull: ["$vendorUser.email", "$vendorEmail"] },
        productName: {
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
      },
    },
  ];
}

export function registerAdminRoutes(app, { db, verifyJWT, requireRole }) {
  const userCollection = db.collection("user");
  const itemCollection = db.collection("menuitems");
  const orderCollection = db.collection("orders");
  const paymentCollection = db.collection("payments");

  // Role-aware dashboard statistics.
  app.get("/api/dashboard/stats", verifyJWT, async (req, res) => {
    const userId = req.user.id;
    const userObjectId = new ObjectId(userId);

    if (req.user.role === "admin") {
      const [
        totalUsers,
        totalVendors,
        totalCustomers,
        totalAdmins,
        totalPremiumVendors,
        totalProducts,
        pendingProducts,
        totalOrders,
        pendingOrders,
        completedOrders,
        cancelledOrders,
        premiumPayments,
      ] = await Promise.all([
        userCollection.countDocuments({}),
        userCollection.countDocuments({ role: "vendor" }),
        userCollection.countDocuments({
          $or: [{ role: "customer" }, { role: { $exists: false } }],
        }),
        userCollection.countDocuments({ role: "admin" }),
        userCollection.countDocuments({ role: "vendor", premium: true }),
        itemCollection.countDocuments({}),
        itemCollection.countDocuments({ status: "pending" }),
        orderCollection.countDocuments({}),
        orderCollection.countDocuments({ status: "pending" }),
        orderCollection.countDocuments({ status: "completed" }),
        orderCollection.countDocuments({ status: "cancelled" }),
        paymentCollection
          .aggregate([
            { $match: { paymentStatus: "paid" } },
            { $group: { _id: null, total: { $sum: "$amount" } } },
          ])
          .toArray(),
      ]);

      return res.json({
        role: "admin",
        stats: {
          totalUsers,
          totalVendors,
          totalCustomers,
          totalAdmins,
          totalPremiumVendors,
          totalProducts,
          pendingProducts,
          totalOrders,
          pendingOrders,
          completedOrders,
          cancelledOrders,
          premiumRevenue: premiumPayments?.[0]?.total ?? 0,
        },
      });
    }

    if (req.user.role === "vendor") {
      const vendorId = idVariants(userId);
      const user = await userCollection.findOne({ _id: userObjectId });

      const [
        totalProducts,
        approvedProducts,
        pendingProducts,
        rejectedProducts,
        totalOrders,
        pendingOrders,
        acceptedOrders,
        completedOrders,
        cancelledOrders,
        revenue,
      ] = await Promise.all([
        itemCollection.countDocuments({ vendorId: { $in: vendorId } }),
        itemCollection.countDocuments({
          vendorId: { $in: vendorId },
          status: "approved",
        }),
        itemCollection.countDocuments({
          vendorId: { $in: vendorId },
          status: "pending",
        }),
        itemCollection.countDocuments({
          vendorId: { $in: vendorId },
          status: "rejected",
        }),
        orderCollection.countDocuments({ vendorId: { $in: vendorId } }),
        orderCollection.countDocuments({
          vendorId: { $in: vendorId },
          status: "pending",
        }),
        orderCollection.countDocuments({
          vendorId: { $in: vendorId },
          status: "accepted",
        }),
        orderCollection.countDocuments({
          vendorId: { $in: vendorId },
          status: "completed",
        }),
        orderCollection.countDocuments({
          vendorId: { $in: vendorId },
          status: "cancelled",
        }),
        orderCollection
          .aggregate([
            {
              $match: {
                vendorId: { $in: vendorId },
                status: { $in: ["accepted", "completed"] },
              },
            },
            { $group: { _id: null, total: { $sum: "$totalAmount" } } },
          ])
          .toArray(),
      ]);

      return res.json({
        role: "vendor",
        premium: user?.premium === true,
        stats: {
          totalProducts,
          approvedProducts,
          pendingProducts,
          rejectedProducts,
          totalOrders,
          pendingOrders,
          acceptedOrders,
          completedOrders,
          cancelledOrders,
          revenue: revenue?.[0]?.total ?? 0,
        },
      });
    }

    const customerId = idVariants(userId);

    const [
      totalOrders,
      pendingOrders,
      acceptedOrders,
      completedOrders,
      cancelledOrders,
      spent,
      recentRows,
    ] = await Promise.all([
      orderCollection.countDocuments({ customerId: { $in: customerId } }),
      orderCollection.countDocuments({
        customerId: { $in: customerId },
        status: "pending",
      }),
      orderCollection.countDocuments({
        customerId: { $in: customerId },
        status: "accepted",
      }),
      orderCollection.countDocuments({
        customerId: { $in: customerId },
        status: "completed",
      }),
      orderCollection.countDocuments({
        customerId: { $in: customerId },
        status: { $in: ["cancelled", "rejected"] },
      }),
      orderCollection
        .aggregate([
          {
            $match: {
              customerId: { $in: customerId },
              status: { $in: ["accepted", "completed"] },
            },
          },
          { $group: { _id: null, total: { $sum: "$totalAmount" } } },
        ])
        .toArray(),
      orderCollection
        .aggregate([
          ...orderPipeline({ customerId: { $in: customerId } }),
          { $sort: { createdAt: -1, _id: -1 } },
          { $limit: 5 },
        ])
        .toArray(),
    ]);

    return res.json({
      role: "customer",
      stats: {
        totalOrders,
        pendingOrders,
        acceptedOrders,
        completedOrders,
        cancelledOrders,
        totalSpent: spent?.[0]?.total ?? 0,
      },
      recentOrders: recentRows.map(serializeOrder),
    });
  });

  // Vendors with Premium status and product/order statistics.
  app.get(
    "/api/admin/vendors",
    verifyJWT,
    requireRole("admin"),
    async (req, res) => {
      const search =
        typeof req.query.q === "string"
          ? req.query.q.trim().slice(0, 120)
          : "";

      const filter = { role: "vendor" };
      if (search) {
        const regex = { $regex: escapeRegex(search), $options: "i" };
        filter.$or = [{ name: regex }, { email: regex }, { businessName: regex }];
      }

      const vendors = await userCollection
        .find(filter, { projection: publicUserProjection() })
        .sort({ createdAt: -1, _id: -1 })
        .limit(500)
        .toArray();

      const vendorIds = vendors.map((vendor) => vendor._id);

      const [productCounts, orderCounts] = await Promise.all([
        itemCollection
          .aggregate([
            { $match: { vendorId: { $in: vendorIds } } },
            {
              $group: {
                _id: "$vendorId",
                total: { $sum: 1 },
                approved: {
                  $sum: { $cond: [{ $eq: ["$status", "approved"] }, 1, 0] },
                },
                pending: {
                  $sum: { $cond: [{ $eq: ["$status", "pending"] }, 1, 0] },
                },
              },
            },
          ])
          .toArray(),
        orderCollection
          .aggregate([
            { $match: { vendorId: { $in: vendorIds } } },
            { $group: { _id: "$vendorId", total: { $sum: 1 } } },
          ])
          .toArray(),
      ]);

      const productMap = new Map(
        productCounts.map((row) => [String(row._id), row])
      );
      const orderMap = new Map(
        orderCounts.map((row) => [String(row._id), row.total])
      );

      return res.json(
        vendors.map((vendor) => {
          const products = productMap.get(String(vendor._id));
          return {
            id: String(vendor._id),
            name: vendor.name ?? null,
            email: vendor.email ?? null,
            image: vendor.image ?? null,
            businessName: vendor.businessName ?? null,
            premium: vendor.premium === true,
            premiumActivatedAt: vendor.premiumActivatedAt ?? null,
            isBlocked: vendor.isBlocked === true,
            createdAt: vendor.createdAt ?? null,
            productCount: products?.total ?? 0,
            approvedProducts: products?.approved ?? 0,
            pendingProducts: products?.pending ?? 0,
            orderCount: orderMap.get(String(vendor._id)) ?? 0,
          };
        })
      );
    }
  );

  // Customers with a lightweight order summary.
  app.get(
    "/api/admin/customers",
    verifyJWT,
    requireRole("admin"),
    async (req, res) => {
      const search =
        typeof req.query.q === "string"
          ? req.query.q.trim().slice(0, 120)
          : "";

      const filter = {
        $or: [{ role: "customer" }, { role: { $exists: false } }],
      };
      if (search) {
        const regex = { $regex: escapeRegex(search), $options: "i" };
        filter.$and = [{ $or: [{ name: regex }, { email: regex }] }];
      }

      const customers = await userCollection
        .find(filter, { projection: publicUserProjection() })
        .sort({ createdAt: -1, _id: -1 })
        .limit(500)
        .toArray();

      const customerIds = customers.map((customer) => customer._id);
      const orderRows = await orderCollection
        .aggregate([
          { $match: { customerId: { $in: customerIds } } },
          {
            $group: {
              _id: "$customerId",
              orders: { $sum: 1 },
              spent: {
                $sum: {
                  $cond: [
                    { $in: ["$status", ["accepted", "completed"]] },
                    { $ifNull: ["$totalAmount", 0] },
                    0,
                  ],
                },
              },
            },
          },
        ])
        .toArray();

      const orderMap = new Map(orderRows.map((row) => [String(row._id), row]));

      return res.json(
        customers.map((customer) => {
          const summary = orderMap.get(String(customer._id));
          return {
            id: String(customer._id),
            name: customer.name ?? null,
            email: customer.email ?? null,
            image: customer.image ?? null,
            isBlocked: customer.isBlocked === true,
            createdAt: customer.createdAt ?? null,
            orderCount: summary?.orders ?? 0,
            totalSpent: summary?.spent ?? 0,
          };
        })
      );
    }
  );

  // All marketplace orders with search and status filters.
  app.get(
    "/api/admin/orders",
    verifyJWT,
    requireRole("admin"),
    async (req, res) => {
      const { page, limit, skip } = parsePagination(req.query, {
        defaultLimit: 25,
        maxLimit: 100,
      });

      const status =
        typeof req.query.status === "string"
          ? req.query.status.trim().toLowerCase()
          : "";
      const search =
        typeof req.query.q === "string"
          ? req.query.q.trim().slice(0, 120)
          : "";

      const match = {};
      if (status && status !== "all") {
        if (!ORDER_STATUSES.includes(status)) {
          return sendError(
            res,
            400,
            "Unknown order status filter.",
            "VALIDATION_ERROR"
          );
        }
        match.status = status;
      }

      const pipeline = [
        ...orderPipeline(match),
        ...(search
          ? [
              {
                $match: {
                  $or: [
                    { productName: { $regex: escapeRegex(search), $options: "i" } },
                    { customerName: { $regex: escapeRegex(search), $options: "i" } },
                    { customerEmail: { $regex: escapeRegex(search), $options: "i" } },
                    { vendorName: { $regex: escapeRegex(search), $options: "i" } },
                  ],
                },
              },
            ]
          : []),
        { $sort: { createdAt: -1, _id: -1 } },
        {
          $facet: {
            total: [{ $count: "count" }],
            rows: [{ $skip: skip }, { $limit: limit }],
          },
        },
      ];

      const [result] = await orderCollection.aggregate(pipeline).toArray();
      const total = result?.total?.[0]?.count ?? 0;
      const rows = result?.rows ?? [];

      return res.json({
        orders: rows.map(serializeOrder),
        total,
        page,
        limit,
        totalPages: Math.max(1, Math.ceil(total / limit)),
      });
    }
  );
}
