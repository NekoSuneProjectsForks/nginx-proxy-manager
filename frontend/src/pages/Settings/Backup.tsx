import { useState } from "react";
import { Alert } from "react-bootstrap";
import { downloadBackup } from "src/api/backend";
import { Button } from "src/components";
import { T } from "src/locale";

export default function Backup() {
	const [busy, setBusy] = useState(false);
	const [error, setError] = useState<string | null>(null);

	const onDownload = async () => {
		setBusy(true);
		setError(null);
		try {
			await downloadBackup();
		} catch (e: any) {
			setError(e?.message || String(e));
		} finally {
			setBusy(false);
		}
	};

	return (
		<div className="card-body">
			<h2 className="mb-2">
				<T id="settings.backup" />
			</h2>
			<p className="text-secondary">
				<T id="settings.backup.description" />
			</p>
			{error ? <Alert variant="danger">{error}</Alert> : null}
			<Button className="btn-primary" onClick={onDownload} isLoading={busy} disabled={busy}>
				<T id="settings.backup.download" />
			</Button>
			<p className="text-secondary mt-3 mb-0">
				<small>
					<T id="settings.backup.restore-help" />
				</small>
			</p>
		</div>
	);
}
