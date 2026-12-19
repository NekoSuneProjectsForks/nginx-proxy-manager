import { Model } from "objection";

// Quick-certificate requests carry DNS credentials in host.meta until issuance.
// Only the certificate row should retain them. Audit metadata can contain the
// original request, its nested meta and expanded certificate objects.
function withoutCredentials(value) {
	if (!value || typeof value !== "object") return value;
	if (Array.isArray(value)) return value.map(withoutCredentials);
	const result = { ...value };
	delete result.dns_provider_credentials;
	delete result.certificate_key;
	if (result.meta) result.meta = withoutCredentials(result.meta);
	if (result.certificate) result.certificate = withoutCredentials(result.certificate);
	return result;
}

export default class CredentialSafeModel extends Model {
	$parseDatabaseJson(json) {
		const row = super.$parseDatabaseJson(json);
		if (row.meta) row.meta = withoutCredentials(row.meta);
		return row;
	}

	$formatDatabaseJson(json) {
		// Copy before serialization so creation can still hand the original to Certbot.
		if (json.meta) json.meta = withoutCredentials(json.meta);
		return super.$formatDatabaseJson(json);
	}
}
