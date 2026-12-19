import { global as logger } from "../logger.js";

// Optional alerts, e.g. for failed certificate renewals.
// NPM_ALERT_WEBHOOK_URL: a Discord or Slack incoming-webhook URL (or anything that accepts
// a JSON POST). The body has both `content` (Discord) and `text` (Slack).
const webhookUrl = (() => {
	const raw = String(process.env.NPM_ALERT_WEBHOOK_URL || "").trim();
	if (!raw) {
		return null;
	}
	try {
		const u = new URL(raw);
		if (u.protocol !== "https:" && u.protocol !== "http:") {
			throw new Error("must be http(s)");
		}
		return u.toString();
	} catch (e) {
		logger.warn(`NPM_ALERT_WEBHOOK_URL is not a valid URL, alerts are off (${e.message})`);
		return null;
	}
})();

/**
 * Sends an alert to the configured webhook. Never throws.
 *
 * @param {String} message
 */
export const sendAlert = async (message) => {
	if (!webhookUrl) {
		return;
	}
	const text = `[Nginx Proxy Manager] ${message}`.slice(0, 1900);
	try {
		const res = await fetch(webhookUrl, {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify({ content: text, text }),
			signal: AbortSignal.timeout(10000),
		});
		if (!res.ok) {
			logger.warn(`Alert webhook returned HTTP ${res.status}`);
		}
	} catch (e) {
		logger.warn(`Alert webhook failed: ${e.message}`);
	}
};

export const alertsEnabled = () => !!webhookUrl;
