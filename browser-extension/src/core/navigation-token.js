// A Continue action authorizes one exact URL once, scoped to one browser tab.
export class NavigationTokenStore {
  constructor(lifetimeMs = 30000) {
    this.lifetimeMs = lifetimeMs;
    this.tokens = new Map();
  }

  issue(tabId, url, now = Date.now()) {
    this.tokens.set(tabId, { url, expiresAt: now + this.lifetimeMs });
  }

  consume(tabId, url, now = Date.now()) {
    const token = this.tokens.get(tabId);
    if (!token || token.expiresAt < now || token.url !== url) return false;
    this.tokens.delete(tabId);
    return true;
  }

  clear(tabId) {
    this.tokens.delete(tabId);
  }
}
