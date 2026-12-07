# LinkGuard browser extension

LinkGuard is a plain JavaScript Manifest V3 extension for Chromium browsers. It checks top level HTTP(S) navigations against local threat lists and heuristics. Feed data and visited URLs stay on the device except when the user enables shortener expansion: in that mode LinkGuard sends the short URL to the shortening service in a credential-free `HEAD` request to obtain its redirect target.

## Navigation behavior

The service worker checks `webNavigation.onBeforeNavigate` events and redirects a flagged tab to the warning page. Manifest V3 does not provide a synchronous navigation block through `webNavigation`; synchronous `webRequestBlocking` is restricted to enterprise policy, and Declarative Net Request cannot hold or query these large hashed lists. As a result, this check is asynchronous and the destination may begin loading before a warning redirect completes. The worker keeps sorted hash arrays in memory for fast checks and reloads them after a worker restart or list update.

**Continue anyway** grants a one-time token for the exact URL in the warning tab. A matching navigation consumes the token. Blocklist matches are never suppressed by an allow decision.

## Install

1. Open `chrome://extensions` and enable **Developer mode**.
2. Choose **Load unpacked** and select this `browser-extension/` folder.
3. Pin LinkGuard to the toolbar. Options accepts an optional URLhaus Auth-Key.

The extension refreshes Phishing.Database and OpenPhish on install and every 12 hours. URLhaus is skipped until an Auth-Key is supplied. The bundled seed contains Phishing.Database hashes only; no OpenPhish data is bundled or redistributed. Downloads have size and entry-count limits and are checked for unexpectedly large shrinkage before replacing stored lists.

Safari requires an Xcode Safari Web Extension wrapper and is not supported by this folder alone.

## Development

Requires Node.js. There are no runtime npm dependencies.

```sh
node --test browser-extension/tests/
node browser-extension/tools/build-seed.mjs
```

The real-browser navigation check is a manual Playwright script (using `channel: 'chromium'`) and is excluded from `node --test`:

```sh
cd /path/to/a-directory-with-playwright-installed
node /path/to/LinkGuard/browser-extension/tests/e2e/navigation.e2e.mjs /path/to/LinkGuard/browser-extension
```

Or pass `PLAYWRIGHT_DIR` pointing to the directory where `playwright` is installed:

```sh
PLAYWRIGHT_DIR=/path/to/a-directory-with-playwright-installed node browser-extension/tests/e2e/navigation.e2e.mjs "$(pwd)/browser-extension"
```

`assets/public_suffix_list.dat` is copied from the macOS core resource (Mozilla Public License 2.0). Seed generation fetches Phishing.Database from its upstream MIT-licensed source.
