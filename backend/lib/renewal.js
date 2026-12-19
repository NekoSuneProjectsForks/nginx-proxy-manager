import error from "./error.js";

// The DNS credential file belongs to the entire operation, including time spent
// waiting for the global Certbot queue. Never let two callers share that file.
const active = new Set();
export async function withRenewalLock(certificateId, run) {
	const id = Number(certificateId);
	if (active.has(id)) throw new error.ValidationError("Certificate operation already running");
	active.add(id);
	try {
		return await run();
	} finally {
		active.delete(id);
	}
}

export function renewalMode(dryRun) {
	return dryRun ? "--dry-run" : "--force-renewal";
}

export function failedStatus(previous, attempt, err, nextAttempt) {
	return {
		last_attempt: attempt,
		last_success: previous?.last_success ?? null,
		last_error:
			err instanceof error.ValidationError ? err.message.slice(0, 1000) : "Renewal failed. Check server logs.",
		next_try: new Date(nextAttempt).toISOString(),
	};
}

const day = 86400000;

export function renewalSettings(env) {
	function bounded(value, max, fallback) {
		const n = Number(value);
		return Number.isInteger(n) && n > 0 && n <= max ? n : fallback;
	}
	return {
		intervalMs: bounded(env.NPM_RENEWAL_INTERVAL_MINUTES, 1440, 60) * 60000,
		leadDays: bounded(env.NPM_RENEWAL_BEFORE_DAYS, 90, 30),
	};
}

// A fixed 30-day window would force a new six-day certificate on every check.
export function renewalTime(fromMs, toMs, leadDays) {
	const lifetime = toMs - fromMs;
	const window = lifetime > 0 ? Math.min(leadDays * day, lifetime / 3) : leadDays * day;
	return new Date(toMs - window);
}
