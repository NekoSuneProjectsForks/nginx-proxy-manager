import cn from "classnames";
import { T } from "src/locale";

interface Props {
	enabled: boolean;
	// From the host's meta: false when nginx rejected its config (it's not being served)
	nginxOnline?: boolean;
	nginxErr?: string | null;
}

// "online" only when the host is enabled AND nginx accepted its config. Before, the column
// just showed the enabled flag, so a host whose config failed still said "online".
export function NginxStatusFormatter({ enabled, nginxOnline, nginxErr }: Props) {
	if (!enabled) {
		return (
			<span className="status status-secondary">
				<span className="status-dot" />
				<T id="disabled" />
			</span>
		);
	}
	const ok = nginxOnline !== false;
	return (
		<span
			className={cn("status", ok ? "status-lime" : "status-red")}
			title={ok ? undefined : nginxErr || undefined}
		>
			<span className={cn("status-dot", ok && "status-dot-animated")} />
			<T id={ok ? "online" : "offline"} />
		</span>
	);
}
