import batchflow from "batchflow";
import dnsPlugins from "../certbot/dns-plugins.json" with { type: "json" };
import { certbot as logger } from "../logger.js";
import errs from "./error.js";
import utils from "./utils.js";

export const certbotPins = (installed) => {
	const core = /^(certbot|acme|cryptography|pyopenssl|josepy|cffi|zope(?:\..+)?|certbot-dns-cloudflare|cloudflare|pip-system-certs|tldextract|requests|urllib3|certifi|pycparser|pyyaml|pyrfc3339|configargparse|configobj|distro|parsedatetime)==/i;
	const pins = installed.split(/\r?\n/).filter((line) => core.test(line));
	for (const name of ["certbot", "acme", "cryptography", "pyopenssl", "josepy"]) {
		if (!pins.some((line) => line.toLowerCase().startsWith(`${name}==`))) {
			throw new Error(`Missing Certbot dependency: ${name}`);
		}
	}
	return pins;
};

/**
 * Installs a cerbot plugin given the key for the object from
 * ../certbot/dns-plugins.json
 *
 * @param   {string}  pluginKey
 * @returns {Object}
 */
const installPlugin = async (pluginKey) => {
	if (typeof dnsPlugins[pluginKey] === "undefined") {
		throw new errs.ItemNotFoundError(pluginKey);
	}

	const plugin = dnsPlugins[pluginKey];
	logger.start(`Installing ${pluginKey}...`);

	plugin.version = plugin.version.replace(/{{certbot-version}}/g, process.env.CERTBOT_VERSION);
	plugin.dependencies = plugin.dependencies.replace(/{{certbot-version}}/g, process.env.CERTBOT_VERSION);

	// SETUPTOOLS_USE_DISTUTILS=local uses setuptools' own bundled distutils.
	// "stdlib" breaks Python 3.13+ where distutils was removed from the standard library.
	let env = Object.assign({}, process.env, { SETUPTOOLS_USE_DISTUTILS: "local" });
	if (typeof plugin.env === "object") {
		env = Object.assign(env, plugin.env);
	}

	// Retain the exact versions shipped by the chosen base, including on the
	// upstream fallback. A provider install must not replace Certbot's crypto stack.
	const pip = "/opt/certbot/bin/pip";
	const installed = await utils.execFile(pip, ["list", "--format=freeze", "--disable-pip-version-check"], { env });
	const pins = certbotPins(installed);
	const requirement = plugin.package_name + plugin.version;
	if (pluginKey === "cloudflare" && pins.includes(requirement) && pins.includes(plugin.dependencies)) {
		logger.complete("Using bundled Cloudflare plugin");
		return;
	}
	const deps = plugin.dependencies.trim().split(/\s+/).filter(Boolean);
	const result = await utils.execFile(pip, ["install", "--no-cache-dir", ...pins, ...deps, requirement], { env });
	logger.complete(`Installed ${pluginKey}`);
	return result;
};

/**
 * @param {array} pluginKeys
 */
const installPlugins = async (pluginKeys) => {
	let hasErrors = false;

	return new Promise((resolve, reject) => {
		if (pluginKeys.length === 0) {
			resolve();
			return;
		}

		batchflow(pluginKeys)
			.sequential()
			.each((_i, pluginKey, next) => {
				installPlugin(pluginKey)
					.then(() => {
						next();
					})
					.catch((err) => {
						hasErrors = true;
						next(err);
					});
			})
			.error((err) => {
				logger.error(err.message);
			})
			.end(() => {
				if (hasErrors) {
					reject(new errs.CommandError("Some plugins failed to install. Please check the logs above", 1));
				} else {
					resolve();
				}
			});
	});
};

export { installPlugin, installPlugins };
