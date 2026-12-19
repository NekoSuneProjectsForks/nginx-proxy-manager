import { expect, it, vi } from "vitest";
import { renewCertificate } from "./renewCertificate";

it("requests staging explicitly and leaves normal renewals unchanged", async () => {
	const request = vi.fn(async () => new Response("{}"));
	vi.stubGlobal("fetch", request);
	try {
		await renewCertificate(5, true);
		await renewCertificate(5);
		const post = expect.objectContaining({ method: "POST" });
		expect(request).toHaveBeenNthCalledWith(1, "/api/nginx/certificates/5/renew?dry_run=true", post);
		expect(request).toHaveBeenNthCalledWith(2, "/api/nginx/certificates/5/renew", post);
	} finally {
		vi.unstubAllGlobals();
	}
});
