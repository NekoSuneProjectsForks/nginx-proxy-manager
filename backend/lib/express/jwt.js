import { isUiClient, readCookie, TOKEN_COOKIE } from "./auth-cookie.js";

export default function () {
	return (req, res, next) => {
		if (req.headers.authorization) {
			const parts = req.headers.authorization.split(" ");

			if (parts && parts[0] === "Bearer" && parts[1]) {
				res.locals.token = parts[1];
			}
		} else if (isUiClient(req)) {
			// The admin UI's HttpOnly cookie. Only accepted with the UI header, which other
			// sites can't send, so a forged cross-site request isn't authenticated.
			const token = readCookie(req, TOKEN_COOKIE);
			if (token) {
				res.locals.token = token;
			}
		}

		next();
	};
}
