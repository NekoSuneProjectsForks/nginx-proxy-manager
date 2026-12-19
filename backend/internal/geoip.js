import { execFile } from "node:child_process";
import { geoip as logger } from "../logger.js";

// Keeps the MaxMind databases in /data/geoip current when a MaxMind account is configured.
// The download itself is done by /usr/bin/npm-geoip-update (also used at container start), which
// only downloads a database again when MaxMind has a newer one. nginx reloads updated files on
// its own (geoip2 auto_reload).
const UPDATE_SCRIPT = "/usr/bin/npm-geoip-update";

const internalGeoip = {
	interval_timeout: 1000 * 60 * 60 * 12, // MaxMind publishes GeoLite2 updates twice a week
	interval: null,
	running: false,

	/**
	 * @param   {Object} env
	 * @returns {Boolean}
	 */
	isConfigured: (env = process.env) =>
		Boolean(env.NPM_MAXMIND_ACCOUNT_ID || env.NPM_MAXMIND_LICENSE_KEY || env.NPM_MAXMIND_LICENSE_KEY__FILE),

	initTimer: () => {
		if (!internalGeoip.isConfigured()) {
			return false;
		}
		logger.info("MaxMind database update timer initialized");
		internalGeoip.interval = setInterval(internalGeoip.update, internalGeoip.interval_timeout);
		internalGeoip.interval.unref?.();
		return true;
	},

	/**
	 * @param   {String} [script]
	 * @returns {Promise<Boolean>} true when every database is current
	 */
	update: (script = UPDATE_SCRIPT) => {
		if (internalGeoip.running) {
			return Promise.resolve(false);
		}
		internalGeoip.running = true;
		return new Promise((resolve) => {
			// The script reads the credentials from the environment; nothing secret is passed here
			execFile(script, [], { timeout: 30 * 60 * 1000, env: process.env }, (err, stdout, stderr) => {
				internalGeoip.running = false;
				for (const line of `${stdout}`.split("\n").filter(Boolean)) {
					logger.info(line);
				}
				if (err) {
					for (const line of `${stderr}`.split("\n").filter(Boolean)) {
						logger.error(line);
					}
					logger.error("MaxMind database update failed; the current databases stay in use");
					return resolve(false);
				}
				resolve(true);
			});
		});
	},
};

export default internalGeoip;
