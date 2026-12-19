import error from "./error.js";

// The DNS credential file belongs to the entire operation, including time spent
// waiting for the global Certbot queue. Never let two callers share that file.
const active = new Set();
export async function withRenewalLock(certificateId, run) {
	const id = Number(certificateId);
	if (active.has(id)) throw new error.ValidationError("Renewal or deletion already running for this certificate");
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
		last_error: err instanceof error.ValidationError ? err.message.slice(0, 1000) : "Renewal failed. Check server logs.",
		next_try: new Date(nextAttempt).toISOString(),
	};
}
