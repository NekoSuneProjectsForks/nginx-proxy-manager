import twoFactor from "../../internal/2fa.js";
import TokenModel from "../../models/token.js";
import userModel from "../../models/user.js";
import errs from "../error.js";

// NPM_REQUIRE_2FA=admins  → admin users must have 2FA turned on to use the API
// NPM_REQUIRE_2FA=all     → every user must
// Unset/anything else     → off (default)
// Until they turn it on, those users can still log in, open their own profile and set up 2FA
// (the /tokens, /users and /schema routes aren't blocked), but every other API call is refused.
const policy = String(process.env.NPM_REQUIRE_2FA || "")
	.trim()
	.toLowerCase();

export const require2faPolicy = policy === "admins" || policy === "all" ? policy : null;

export default function () {
	return async (_req, res, next) => {
		if (!require2faPolicy || !res.locals.token) {
			return next();
		}
		try {
			const data = await TokenModel().load(res.locals.token);
			const userId = data?.attrs?.id;
			if (!userId || data?.scope?.[0] !== "user") {
				return next();
			}
			const user = await userModel.query().where("id", userId).andWhere("is_deleted", 0).first();
			if (!user) {
				return next();
			}
			const isAdmin = Array.isArray(user.roles) && user.roles.includes("admin");
			if (require2faPolicy === "admins" && !isAdmin) {
				return next();
			}
			if (await twoFactor.isEnabled(userId)) {
				return next();
			}
			const err = new errs.PermissionError();
			err.message =
				"Two-factor authentication is required on this server. Turn it on in your profile (Users → your account → 2FA) to continue.";
			return next(err);
		} catch {
			// Invalid/expired tokens are rejected later by the normal access checks
			return next();
		}
	};
}
