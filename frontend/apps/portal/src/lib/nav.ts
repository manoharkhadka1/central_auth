/**
 * Full-page navigation to a same-origin path the server chose (the OIDC
 * decision point, a post-logout URL). Isolated so tests can observe it.
 */
export function hardNavigate(url: string): void {
  window.location.assign(url);
}
