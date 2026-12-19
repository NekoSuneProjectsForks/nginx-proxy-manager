import { execFile } from "node:child_process";
import { isValid, unsafeValueError } from "./nginx-values.js";

export const isApr1Hash = (value) => typeof value === "string" && /^\$apr1\$[./0-9A-Za-z]{1,8}\$[./0-9A-Za-z]{22}$/.test(value);

// OpenSSL reads lines and truncates long inputs. Fail closed instead of storing a
// hash for a different password. Keep cleartext out of argv and error logs.
export async function hashAccessPassword(password) {
	if (isApr1Hash(password)) return password;
	if (!password || /[\r\n\0]/.test(password) || Buffer.byteLength(password) > 256) {
		throw new Error("Unsupported access-list password. Check the length and line endings.");
	}
	return new Promise((resolve, reject) => {
		const child = execFile("openssl", ["passwd", "-apr1", "-stdin"], (err, stdout, stderr) => {
			const hash = stdout.trim();
			if (err || stderr.trim() || !isApr1Hash(hash)) {
				reject(new Error("Could not hash access-list password"));
			} else {
				resolve(hash);
			}
		});
		child.stdin.on("error", reject);
		child.stdin.end(password + "\n");
	});
}

export async function renderHtpasswd(items) {
	let contents = "";
	for (const { username, password } of items) {
		if (!password) continue;
		if (!isValid("accessUsername", username)) throw unsafeValueError("Invalid access-list username");
		contents += `${username}:${await hashAccessPassword(password)}\n`;
	}
	return contents;
}
