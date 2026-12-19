// The admin UI keeps its login token in an HttpOnly cookie instead of localStorage, so a
// script injected into the page can't read and steal it (#5549). API clients that send
// `Authorization: Bearer ...` are unaffected.
//
// The UI marks its requests with the X-NPM-Client header. Cross-site pages can't send that
// header (CORS only allows the UI's own origin), so it also works as the CSRF check for
// cookie-authenticated requests, together with SameSite=Strict.

export const TOKEN_COOKIE = "npm_token";
export const PREV_TOKEN_COOKIE = "npm_token_prev";
export const CLIENT_HEADER = "x-npm-client";

export const readCookie = (req, name) => {
	const header = req.headers.cookie || "";
	for (const part of header.split(";")) {
		const idx = part.indexOf("=");
		if (idx > -1 && part.slice(0, idx).trim() === name) {
			try {
				return decodeURIComponent(part.slice(idx + 1).trim());
			} catch {
				return null;
			}
		}
	}
	return null;
};

export const isUiClient = (req) => req.headers[CLIENT_HEADER] === "1";

const isHttps = (req) =>
	req.secure || String(req.headers["x-forwarded-proto"] || "").split(",")[0].trim() === "https";

const cookieOptions = (req, expires) => ({
	httpOnly: true,
	sameSite: "strict",
	secure: isHttps(req),
	path: "/api",
	...(expires ? { expires: new Date(expires) } : {}),
});

export const setTokenCookie = (req, res, result, name = TOKEN_COOKIE) => {
	if (result?.token) {
		res.cookie(name, result.token, cookieOptions(req, result.expires));
	}
};

export const clearTokenCookie = (req, res, name = TOKEN_COOKIE) => {
	res.clearCookie(name, cookieOptions(req));
};

/**
 * For UI requests: put the token in the cookie and leave it out of the response body.
 * Other clients get the token in the body as before.
 */
export const sendToken = (req, res, result, name = TOKEN_COOKIE) => {
	if (isUiClient(req) && result?.token) {
		setTokenCookie(req, res, result, name);
		return res.status(200).send({ ...result, token: "" });
	}
	return res.status(200).send(result);
};
