import { useState } from "react";
import { T } from "src/locale";
import Backup from "./Backup";
import DefaultSite from "./DefaultSite";

export default function Layout() {
	// Taken from https://preview.tabler.io/settings.html
	// Refer to that when updating this content
	const [section, setSection] = useState<"default-site" | "backup">("default-site");

	return (
		<div className="card mt-4">
			<div className="card-status-top bg-teal" />
			<div className="card-table">
				<div className="card-header">
					<div className="row w-full">
						<h2 className="mt-1 mb-0">
							<T id="settings" />
						</h2>
					</div>
				</div>
				<div className="row g-0">
					<div className="col-12 col-md-3 border-end">
						<div className="card-body mt-0 pt-0">
							<div className="list-group list-group-transparent">
								<a
									href="#"
									className={`list-group-item list-group-item-action d-flex align-items-center ${section === "default-site" ? "active" : ""}`}
									onClick={(e) => {
										e.preventDefault();
										setSection("default-site");
									}}
								>
									<T id="settings.default-site" />
								</a>
								<a
									href="#"
									className={`list-group-item list-group-item-action d-flex align-items-center ${section === "backup" ? "active" : ""}`}
									onClick={(e) => {
										e.preventDefault();
										setSection("backup");
									}}
								>
									<T id="settings.backup" />
								</a>
							</div>
						</div>
					</div>
					<div className="col-12 col-md-9 d-flex flex-column">
						{section === "backup" ? <Backup /> : <DefaultSite />}
					</div>
				</div>
			</div>
		</div>
	);
}
