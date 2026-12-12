/**
 * Allows only the given roles through. Must run after verifyJWT.
 * Returns 403 when the authenticated user has the wrong role.
 */
export function requireRole(...roles) {
  const allowed = roles.flat();

  return function roleMiddleware(req, res, next) {
    if (!req.user) {
      return res
        .status(401)
        .json({ message: "Authentication required", code: "UNAUTHENTICATED" });
    }

    if (!allowed.includes(req.user.role)) {
      return res.status(403).json({
        message: "You do not have permission to perform this action",
        code: "FORBIDDEN",
      });
    }

    next();
  };
}
