const key = "cyberguard.session";

export function setToken(token) {
  if (token) sessionStorage.setItem(key, token);
  else sessionStorage.removeItem(key);
}

export function hasToken() {
  return Boolean(sessionStorage.getItem(key));
}

export async function api(path, { method = "GET", data, download = false } = {}) {
  const headers = {};
  const token = sessionStorage.getItem(key);
  if (token) headers.Authorization = `Bearer ${token}`;
  if (data !== undefined) headers["Content-Type"] = "application/json";
  let response;
  try {
    response = await fetch(`/api${path}`, { method, headers, signal: AbortSignal.timeout(45000),
      body: data === undefined ? undefined : JSON.stringify(data) });
  } catch {
    document.dispatchEvent(new CustomEvent("service-connection", { detail: false }));
    throw new Error("CyberGuard could not be reached");
  }
  document.dispatchEvent(new CustomEvent("service-connection", { detail: true }));
  if (response.ok) return download ? response.blob() : response.json();
  const result = await response.json().catch(() => ({}));
  if (response.status === 401 && path !== "/auth/login") {
    setToken("");
    document.dispatchEvent(new Event("session-expired"));
  }
  throw new Error(typeof result.detail === "string" ? result.detail : `Request failed (${response.status})`);
}
