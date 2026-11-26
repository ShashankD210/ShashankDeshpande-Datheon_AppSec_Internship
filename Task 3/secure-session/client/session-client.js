// Browser-side helper. Note what is NOT here: no token handling at all.
// The browser attaches the HttpOnly cookies itself; this code only adds the CSRF header
// and transparently refreshes once when the short-lived access token has expired.

let refreshing = null; // single in-flight refresh shared by every concurrent caller in this tab

async function refreshOnce() {
  refreshing ??= fetch('/auth/refresh', {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'X-CSRF': '1' },
  })
    .then((r) => r.ok)
    .finally(() => {
      refreshing = null;
    });
  return refreshing;
}

export async function api(path, init = {}) {
  const send = () =>
    fetch(path, {
      ...init,
      credentials: 'same-origin',
      headers: { 'X-CSRF': '1', ...(init.headers ?? {}) },
    });

  let res = await send();
  if (res.status === 401 && (await refreshOnce())) res = await send(); // retry exactly once
  if (res.status === 401) window.dispatchEvent(new CustomEvent('session-expired')); // route to login UI
  return res;
}

export const login = (username, password) =>
  fetch('/auth/login', {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', 'X-CSRF': '1' },
    body: JSON.stringify({ username, password }),
  });

export const logout = () =>
  fetch('/auth/logout', { method: 'POST', credentials: 'same-origin', headers: { 'X-CSRF': '1' } });

// Cross-tab safety: if several tabs are open, serialise refreshes with the Web Locks API
// so only one tab spends the refresh token at a time.
export async function refreshAcrossTabs() {
  if (!navigator.locks) return refreshOnce();
  return navigator.locks.request('session-refresh', () => refreshOnce());
}
