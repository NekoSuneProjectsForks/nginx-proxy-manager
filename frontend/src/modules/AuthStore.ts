import { getUnixTime, parseISO } from "date-fns";
import type { TokenResponse } from "src/api/backend";

export const TOKEN_KEY = "authentications";

export class AuthStore {
	// The login token itself lives in an HttpOnly cookie set by the API, so scripts can't read it.
	// Only each login's expiry is kept here, to know whether the UI is logged in.
	get tokens() {
		const t = localStorage.getItem(TOKEN_KEY);
		let tokens: TokenResponse[] = [];
		if (t !== null) {
			try {
				tokens = JSON.parse(t);
			} catch (e) {
				console.error("Failed to parse tokens from localStorage", e);
			}
		}
		// A legacy JWT has no matching HttpOnly cookie. Start on the login screen
		// immediately instead of treating its future expiry as a cookie session.
		if (!Array.isArray(tokens) || tokens.some((x) => x?.token || typeof x?.expires !== "string")) {
			this.clear();
			return [];
		}
		return tokens;
	}

	// Get last token from stack
	get token() {
		const t = this.tokens;
		if (t.length) {
			return t[t.length - 1];
		}
		return null;
	}

	// Get expires from last token
	get expires() {
		const t = this.token;
		if (t && typeof t.expires !== "undefined") {
			const expires = getUnixTime(parseISO(t.expires));
			if (expires && !Number.isNaN(expires)) {
				return expires;
			}
		}
		return null;
	}

	// Filter out invalid tokens and return true if we find one that is valid
	// hasActiveToken() {
	// 	const t = this.tokens;
	// 	return t.length > 0;
	// }
	// Start from the END of the stack and work backwards
	hasActiveToken() {
		const t = this.tokens;
		if (!t.length) {
			return false;
		}

		const now = Math.round(Date.now() / 1000);
		const oneMinuteBuffer = 60;
		for (let i = t.length - 1; i >= 0; i--) {
			const dte = getUnixTime(parseISO(t[i].expires));
			const valid = dte - oneMinuteBuffer > now;
			if (valid) {
				return true;
			}
			this.drop();
		}
		return false;
	}

	// Set a single token on the stack
	set({ expires }: TokenResponse) {
		localStorage.setItem(TOKEN_KEY, JSON.stringify([{ token: "", expires }]));
	}

	// Add a token to the END of the stack
	add({ expires }: TokenResponse) {
		const t = this.tokens;
		t.push({ token: "", expires });
		localStorage.setItem(TOKEN_KEY, JSON.stringify(t));
	}

	// Drop a token from the END of the stack
	drop() {
		const t = this.tokens;
		t.splice(-1, 1);
		localStorage.setItem(TOKEN_KEY, JSON.stringify(t));
	}

	clear() {
		localStorage.removeItem(TOKEN_KEY);
	}

	count() {
		return this.tokens.length;
	}
}

export default new AuthStore();
