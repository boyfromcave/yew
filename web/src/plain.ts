// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

// Plain sentences for the few failures a first-time visitor of the page meets that the core can only
// describe in its own terms (the hosted fast-testnet acceptance run, beta3): another tab holding the
// wallet's storage, a server the page cannot reach, and the hosted build's fixed server and proving
// files. Pure functions, so each rule has a test (tests/plain.test.ts).

/** What the page shows when another tab or window holds this wallet's storage. */
export const OPEN_ELSEWHERE = "This wallet is open in another tab or window. Close it there, then reload.";

/** Whether a failure is the browser refusing the wallet's storage because another tab or window holds
 *  it: the storage keeps OPFS sync access handles open, and a browser gives each file to one holder. */
export function openElsewhere(message: string): boolean {
  return /NoModificationAllowedError|createSyncAccessHandle|Access Handles cannot be created/.test(message);
}

/** A server the browser could not reach at all (wrong address, server down, or one the page's policy
 *  does not let it connect to): one sentence instead of the transport's internal error text. Any
 *  other failure is returned as it is. */
export function unreachableServer(message: string, url: string): string {
  return /Failed to fetch|NetworkError when attempting to fetch|Load failed|fetch failed/.test(message)
    ? `Cannot reach the server at ${url}. Check the address.`
    : message;
}

/** A hosted build (VITE_DEFAULT_SERVER) talks to its one server: the page's policy allows no other. */
export function hostedServerText(server: string): string {
  return `This hosted wallet connects only to ${server}. To use another server, run the wallet yourself.`;
}

/** The contract's label in front of a core error ("network: …") is for the code: the user reads the
 *  sentence after it. */
export function withoutLabel(message: string): string {
  return message.replace(/^(?:busy|unsupported|network|store|gate|build|params|invalid|linking): /, "");
}

/** The core's words for a download the user stopped (yew-core `ParamsError::Cancelled`). */
export const PARAMS_CANCELLED = "The download was cancelled.";

/** A hosted build fetches the proving files from its own site only, so the core's advice to set a
 *  mirror in Settings (a field such a build does not show) is cut. */
export function hostedParamsText(message: string): string {
  return message.replace(", or enter a mirror under Source, in Settings.", ".");
}

export const MIRROR_FORM = "The mirror must be a web address that starts with https://, without a user name or password.";
/** The base URL, ending in `/`, of the mirror typed as `text`; "" for none (the page's own site). Only
 *  https, http on this computer, or a path on this site; anything else throws MIRROR_FORM, which
 *  repeats nothing of the text (it may hold a password). */
export function mirrorBase(text: string): string {
  const t = text.trim();
  if (!t) return "";
  const site = "https://this-site.invalid", path = t.startsWith("/");
  let u: URL;
  try { u = path ? new URL(t, site) : new URL(t); } catch { throw new Error(MIRROR_FORM); }
  const allowed = path ? u.origin === site && !t.startsWith("//")
    : /^https:\/\//i.test(t) || (/^http:\/\//i.test(t) && ["localhost", "127.0.0.1"].includes(u.hostname));
  if (!allowed || u.username || u.password || u.search || u.hash) throw new Error(MIRROR_FORM);
  const base = u.pathname.endsWith("/") ? u.pathname : `${u.pathname}/`;
  return path ? base : u.origin + base;
}

/** Where a download goes, for the screens: `sources` as the core gets them. */
export function downloadSource(sources: () => string[]): string {
  try {
    const [base] = sources();
    return !base ? "this site" : base.startsWith("/") ? `this site (${base})` : base;
  } catch { return "the mirror set in Settings (its address cannot be used)"; }
}

/** What the Source field says a mirror needs, beside the right files (README, "The Sapling proving files"). */
export const MIRROR_NEEDS = "A mirror must let web pages download from it (CORS), and this site's security policy (connect-src), set by whoever serves this wallet, must allow it.";
