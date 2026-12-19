import { blocklistSources, updateBlocklists } from "../lib/blocklists.js";
import { blocklists as logger } from "../logger.js";
import internalNginx from "./nginx.js";

// Keeps the NPM_BLOCKLISTS address lists current. Container start uses the copies saved in
// /data/blocklists (47-protection.sh); this downloads fresh ones shortly after start and then
// every NPM_BLOCKLISTS_INTERVAL hours, and reloads nginx when the result changed.
const CACHE_DIR = "/data/blocklists";
const GEO_FILE = "/etc/nginx/conf.d/include/blocklist-geo.conf";

const internalBlocklists = {
	interval: null,
	running: false,

	/**
	 * @param   {Object} env
	 * @returns {Number} hours between downloads (1-168, default 6)
	 */
	intervalHours: (env = process.env) => {
		const hours = Number(env.NPM_BLOCKLISTS_INTERVAL || 6);
		return Number.isInteger(hours) && hours >= 1 && hours <= 168 ? hours : 6;
	},

	initTimer: () => {
		if (!String(process.env.NPM_BLOCKLISTS || "").trim()) {
			return false;
		}
		const hours = internalBlocklists.intervalHours();
		logger.info(`Blocklist update timer initialized (every ${hours}h)`);
		// Shortly after start, so a first install gets its lists without waiting hours
		setTimeout(() => internalBlocklists.update(), 15000).unref?.();
		internalBlocklists.interval = setInterval(internalBlocklists.update, hours * 60 * 60 * 1000);
		internalBlocklists.interval.unref?.();
		return true;
	},

	/**
	 * @returns {Promise<Boolean>} true when nginx has the current lists
	 */
	update: async (env = process.env, cacheDir = CACHE_DIR, geoFile = GEO_FILE, reload = internalNginx.reload) => {
		if (internalBlocklists.running) {
			return false;
		}
		internalBlocklists.running = true;
		try {
			const names = blocklistSources(env.NPM_BLOCKLISTS).map((l) => l.name);
			const result = await updateBlocklists(env, cacheDir, geoFile);
			for (const failure of result.failed) {
				logger.warn(`Download failed, keeping the previous copy: ${failure}`);
			}
			if (result.changed) {
				logger.info(`${result.entries} blocked networks from ${names.join(", ")}; reloading nginx`);
				await reload();
			}
			return result.failed.length === 0;
		} catch (err) {
			logger.error(`Blocklist update failed: ${err.message}`);
			return false;
		} finally {
			internalBlocklists.running = false;
		}
	},
};

export default internalBlocklists;
