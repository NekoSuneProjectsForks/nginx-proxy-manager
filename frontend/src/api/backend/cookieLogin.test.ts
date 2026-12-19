import AuthStore, { TOKEN_KEY } from "src/modules/AuthStore";
import { afterEach, expect, it, vi } from "vitest";
import { getToken, verify2FA } from "./getToken";

afterEach(() => {
	localStorage.clear();
	vi.unstubAllGlobals();
	vi.restoreAllMocks();
});

it("discards legacy sessions once and accepts a fresh cookie expiry", () => {
	const expires = new Date(Date.now() + 3600000).toISOString();
	localStorage.setItem(TOKEN_KEY, JSON.stringify([{ token: crypto.randomUUID(), expires }]));
	expect(AuthStore.hasActiveToken()).toBe(false);
	expect(localStorage.getItem(TOKEN_KEY)).toBeNull();
	AuthStore.set({ expires, token: "" });
	expect(AuthStore.hasActiveToken()).toBe(true);
});

it("marks login and 2FA requests and does not reload a logged-out UI on 401", async () => {
	const reload = vi.spyOn(window.location, "reload").mockImplementation(() => {});
	const request = vi.fn(async () => new Response(JSON.stringify({ error: { message: "invalid" } }), { status: 401 }));
	vi.stubGlobal("fetch", request);
	await expect(getToken("user", crypto.randomUUID())).rejects.toThrow("invalid");
	await expect(verify2FA(crypto.randomUUID(), "000000")).rejects.toThrow("invalid");
	for (const url of ["/api/tokens", "/api/tokens/2fa"]) {
		expect(request).toHaveBeenCalledWith(url, expect.objectContaining({
			headers: expect.objectContaining({ "X-NPM-Client": "1" }),
		}));
	}
	expect(reload).not.toHaveBeenCalled();
});
