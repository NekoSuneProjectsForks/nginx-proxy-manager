import * as api from "./base";
import type { Certificate } from "./models";

export async function renewCertificate(id: number, dryRun = false): Promise<Certificate> {
	return await api.post({
		params: dryRun ? { dryRun: true } : undefined,
		url: `/nginx/certificates/${id}/renew`,
	});
}
