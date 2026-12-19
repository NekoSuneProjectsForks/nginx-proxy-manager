import { fireEvent, render, waitFor } from "@testing-library/react";
import { Form, Formik } from "formik";
import { expect, it, vi } from "vitest";
import { SSLCertificateField } from "./SSLCertificateField";

const state = vi.hoisted(() => ({ isLoading: true, data: [] as { id: number; niceName: string }[] }));
vi.mock("src/hooks", () => ({ useCertificates: () => state }));
vi.mock("src/context", () => ({ useLocaleState: () => ({ locale: "en" }) }));
vi.mock("src/locale", () => ({
	T: () => null,
	intl: { formatMessage: ({ id }: { id: string }) => id },
}));
vi.mock("react-select", () => ({
	default: ({ value, onChange, options }: any) => (
		<select
			value={value?.value ?? ""}
			onChange={(e) => onChange(options.find((o: any) => String(o.value) === e.target.value))}
		>
			<option value="" />
			{options.map((o: any) => (
				<option value={o.value} key={o.value}>
					{o.label}
				</option>
			))}
		</select>
	),
}));

it("preserves an existing certificate across loading, missing options and a late list", async () => {
	const save = vi.fn();
	const form = () => (
		<Formik initialValues={{ certificateId: 7 }} onSubmit={save}>
			<Form>
				<SSLCertificateField required allowNew />
				<button type="submit">Save</button>
			</Form>
		</Formik>
	);
	const view = render(form());
	fireEvent.click(view.getByRole("button"));
	await waitFor(() => expect(save).toHaveBeenCalledWith({ certificateId: 7 }, expect.anything()));
	state.isLoading = false;
	view.rerender(form());
	expect(view.getByRole("combobox")).toHaveValue("");
	state.data = [{ id: 7, niceName: "example.org" }];
	view.rerender(form());
	expect(view.getByRole("combobox")).toHaveValue("7");
	view.unmount();
});

it("drops pending DNS credentials when switching back to an existing certificate", async () => {
	state.isLoading = false;
	state.data = [{ id: 7, niceName: "example.org" }];
	const save = vi.fn();
	const meta = {
		dnsChallenge: true,
		dnsProvider: "cloudflare",
		dnsProviderCredentials: crypto.randomUUID(),
		propagationSeconds: 0,
		keep: true,
	};
	const view = render(
		<Formik initialValues={{ certificateId: "new", meta }} onSubmit={save}>
			<Form>
				<SSLCertificateField allowNew />
				<button type="submit">Save</button>
			</Form>
		</Formik>,
	);
	fireEvent.change(view.getByRole("combobox"), { target: { value: "7" } });
	fireEvent.click(view.getByRole("button"));
	await waitFor(() =>
		expect(save).toHaveBeenCalledWith({ certificateId: 7, meta: { keep: true } }, expect.anything()),
	);
	view.unmount();
});
