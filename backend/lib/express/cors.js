// Only the admin UI's own origin (and any listed in CORS_ALLOWED_ORIGINS, comma separated)
// may make credentialed cross-origin requests. Reflecting every Origin let any website
// read API responses with the user's session (CVE-2025-50579).
const extraOrigins = (process.env.CORS_ALLOWED_ORIGINS || "")
	.split(",")
	.map((o) => o.trim().replace(/\/+$/, ""))
	.filter(Boolean);

const isAllowed = (req, origin) => {
	if (extraOrigins.includes(origin)) {
		return true;
	}
	try {
		const host = req.headers["x-forwarded-host"] || req.headers.host;
		return !!host && new URL(origin).host === host;
	} catch {
		return false;
	}
};

export default (req, res, next) => {
	const origin = req.headers.origin;
	if (origin && isAllowed(req, origin)) {
		res.set({
			"Access-Control-Allow-Origin": origin,
			"Access-Control-Allow-Credentials": true,
			"Access-Control-Allow-Methods": "OPTIONS, GET, POST, PUT, DELETE",
			"Access-Control-Allow-Headers":
				"Content-Type, X-NPM-Client, Cache-Control, Pragma, Expires, Authorization, X-Dataset-Total, X-Dataset-Offset, X-Dataset-Limit",
			"Access-Control-Max-Age": 5 * 60,
			"Access-Control-Expose-Headers": "X-Dataset-Total, X-Dataset-Offset, X-Dataset-Limit",
			Vary: "Origin",
		});
	}
	next();
};
