// Downloads a .tar.gz backup of this instance (admins only). Errors are thrown, not saved as a file.
export async function downloadBackup(): Promise<void> {
	const res = await fetch("/api/backup", { headers: { "X-NPM-Client": "1" } });
	if (!res.ok) {
		let message = `HTTP ${res.status}`;
		try {
			const payload = await res.json();
			message = payload?.error?.message || message;
		} catch {
			// not JSON
		}
		throw new Error(message);
	}
	const match = /filename="([^"]+)"/.exec(res.headers.get("Content-Disposition") || "");
	const blob = await res.blob();
	const url = window.URL.createObjectURL(blob);
	const a = document.createElement("a");
	a.href = url;
	a.download = match?.[1] || "npm-backup.tar.gz";
	document.body.appendChild(a);
	a.click();
	a.remove();
	setTimeout(() => window.URL.revokeObjectURL(url), 1000);
}
