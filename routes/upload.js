import multer from "multer";

import { sendError } from "./helpers.js";

const MAX_IMAGE_BYTES = 5 * 1024 * 1024;
const ALLOWED_MIME_TYPES = new Set([
  "image/jpeg",
  "image/png",
  "image/webp",
  "image/gif",
]);

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_IMAGE_BYTES, files: 1 },
  fileFilter: (_req, file, callback) => {
    if (!ALLOWED_MIME_TYPES.has(file.mimetype)) {
      const error = new Error(
        "Unsupported image type. Please upload a JPG, PNG, WEBP or GIF image."
      );
      error.code = "INVALID_IMAGE_TYPE";
      callback(error);
      return;
    }
    callback(null, true);
  },
});

/**
 * POST /api/upload/image — uploads a profile/product image to ImgBB.
 * The API key is read from the server environment and never leaves the server.
 * Public because the sign-up form uploads the optional avatar before the
 * account exists.
 */
export function registerUploadRoutes(app) {
  app.post(
    "/api/upload/image",
    (req, res, next) => {
      upload.single("image")(req, res, (error) => {
        if (!error) {
          next();
          return;
        }

        if (error instanceof multer.MulterError) {
          if (error.code === "LIMIT_FILE_SIZE") {
            return sendError(
              res,
              413,
              "Image is too large. Maximum size is 5 MB.",
              "IMAGE_TOO_LARGE"
            );
          }
          return sendError(
            res,
            400,
            "Only one image file can be uploaded at a time.",
            "INVALID_UPLOAD"
          );
        }

        if (error.code === "INVALID_IMAGE_TYPE") {
          return sendError(res, 415, error.message, "INVALID_IMAGE_TYPE");
        }

        return sendError(
          res,
          400,
          "The image upload could not be processed.",
          "INVALID_UPLOAD"
        );
      });
    },
    async (req, res) => {
      const apiKey = process.env.IMGBB_API_KEY;

      if (!apiKey) {
        return sendError(
          res,
          503,
          "Image uploads are not configured on the server yet.",
          "UPLOAD_NOT_CONFIGURED"
        );
      }

      if (!req.file) {
        return sendError(
          res,
          400,
          "Please choose an image file to upload.",
          "IMAGE_REQUIRED"
        );
      }

      try {
        const form = new FormData();
        form.append(
          "image",
          new Blob([req.file.buffer], { type: req.file.mimetype }),
          req.file.originalname || "pizzahub-image"
        );

        const response = await fetch(
          `https://api.imgbb.com/1/upload?key=${encodeURIComponent(apiKey)}`,
          {
            method: "POST",
            body: form,
            signal: AbortSignal.timeout(20000),
          }
        );

        let payload = null;
        try {
          payload = await response.json();
        } catch {
          payload = null;
        }

        if (!response.ok || !payload?.success || !payload?.data) {
          const message =
            (typeof payload?.error?.message === "string" &&
              payload.error.message) ||
            "The image host rejected this upload. Please try another image.";

          return sendError(res, 502, message, "UPLOAD_FAILED");
        }

        const url =
          (typeof payload.data.url === "string" && payload.data.url) ||
          (typeof payload.data.display_url === "string" &&
            payload.data.display_url) ||
          "";

        if (!url) {
          return sendError(
            res,
            502,
            "The image host did not return an image URL.",
            "UPLOAD_FAILED"
          );
        }

        return res.status(201).json({
          url,
          displayUrl: payload.data.display_url ?? url,
          thumbnailUrl: payload.data.thumb?.url ?? url,
          deleteUrl: payload.data.delete_url ?? null,
        });
      } catch (error) {
        if (error?.name === "TimeoutError" || error?.name === "AbortError") {
          return sendError(
            res,
            504,
            "The image upload timed out. Please try again.",
            "UPLOAD_TIMEOUT"
          );
        }

        console.error("ImgBB upload failed:", error?.message ?? error);
        return sendError(
          res,
          502,
          "We couldn't reach the image host. Please try again.",
          "UPLOAD_FAILED"
        );
      }
    }
  );
}
