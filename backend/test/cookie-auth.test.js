import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { test } from "node:test";
import { sendToken } from "../lib/express/auth-cookie.js";
import jwt from "../lib/express/jwt.js";

test("cookie authentication requires the UI header and Bearer takes precedence", () => {
	const token = randomUUID();
	const cookie = `npm_token=${token}`;
	const headers = { cookie, "x-npm-client": "1" };
	const authenticate = (headers) => {
		const res = { locals: {} };
		jwt()({ headers }, res, () => {});
		return res.locals.token;
	};
	assert.equal(authenticate({ cookie }), undefined);
	assert.equal(authenticate(headers), token);
	assert.equal(authenticate({ ...headers, cookie: "npm_token=%zz" }), undefined);
	const api = randomUUID();
	assert.equal(authenticate({ authorization: `Bearer ${api}` }), api);
	assert.equal(authenticate({ ...headers, authorization: `Bearer ${api}` }), api);
	const res = {
		status: () => res,
		send: (body) => body,
		cookie(name, value, options) {
			assert.equal(name, "npm_token");
			assert.equal(value, token);
			assert.deepEqual(options, { httpOnly: true, sameSite: "strict", secure: true, path: "/api" });
		},
	};
	assert.equal(sendToken({ headers, secure: true }, res, { token }).token, "");
	assert.equal(sendToken({ headers: {} }, res, { token }).token, token);
});
