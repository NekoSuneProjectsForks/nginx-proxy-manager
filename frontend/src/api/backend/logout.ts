import * as api from "./base";

// Clears the admin UI's HttpOnly login cookie (or returns to the admin's own login after "log in as user").
export async function logout(): Promise<{ restored: boolean }> {
	return await api.del({ url: "/tokens" });
}
