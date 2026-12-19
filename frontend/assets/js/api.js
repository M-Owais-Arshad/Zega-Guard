const key = "zega-guard.session";

export function setToken(token) {
  if (token) sessionStorage.setItem(key, token);
  else sessionStorage.removeItem(key);
}

export function hasToken() {
  return Boolean(sessionStorage.getItem(key));
}

export async function api(path, { method = "GET", data, download = false, signal } = {}) {
  const headers = {};
  const token = sessionStorage.getItem(key);
  if (token) headers.Authorization = `Bearer ${token}`;
  if (data !== undefined) headers["Content-Type"] = "application/json";
  const validSignal = signal instanceof AbortSignal ? signal : undefined;
  const timeout = AbortSignal.timeout(45000);
  const combined = validSignal && typeof AbortSignal.any === "function" ? AbortSignal.any([validSignal, timeout]) : (validSignal || timeout);
  let response;
  try {
    response = await fetch(`/api${path}`, { method, headers, signal: combined,
      body: data === undefined ? undefined : JSON.stringify(data) });
  } catch (err) {
    if (validSignal?.aborted) throw err;
    if (err?.name === "TimeoutError") {
      throw new Error("Request timed out — please retry");
    }
    document.dispatchEvent(new CustomEvent("service-connection", { detail: false }));
    throw new Error("Zega Guard could not be reached");
  }
  document.dispatchEvent(new CustomEvent("service-connection", { detail: true }));
  if (response.ok) {
    if (download) return response.blob();
    if (response.status === 204) return null;
    const text = await response.text();
    if (!text) return null;
    try {
      return JSON.parse(text);
    } catch {
      throw new Error("Unexpected response format from server");
    }
  }
  const result = await response.json().catch(() => ({}));
  if (response.status === 401 && path !== "/auth/login" && token && sessionStorage.getItem(key) === token) {
    setToken("");
    document.dispatchEvent(new Event("session-expired"));
  }
  throw new Error(typeof result.detail === "string" ? result.detail : `Request failed (${response.status})`);
}
