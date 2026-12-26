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

export const MIRROR_FORM = "The mirror must be a web address that starts with https://, in plain letters, without a user name or password, spaces, \"?\", \"#\", \"\\\" or \"..\".";
/** The longest mirror address that is taken and kept. */
export const MIRROR_MAX = 2000;
/** The base URL, ending in `/`, of the mirror typed as `text`; "" for none (the page's own site). Only
 *  https, http on this computer, or a path on this site, and only an address the browser takes as it is
 *  written: one whose host or path it would change (another number form or script of the host, a user
 *  name, dot segments, backslashes, a second leading slash) could lead to a host the user does not see.
 *  Anything else throws MIRROR_FORM, which repeats nothing of the text (it may hold a password). */
export function mirrorBase(text: string): string {
  const t = text.trim();
  if (!t) return "";
  const m = t.length > MIRROR_MAX ? null : /^(?:(https?):\/\/([^/]+))?(\/.*)?$/i.exec(t);
  if (!m) throw new Error(MIRROR_FORM);
  const scheme = m[1]?.toLowerCase(), host = m[2]?.toLowerCase(), path = m[3] ?? "/";
  let u: URL;
  try { u = new URL(t, "https://this-site.invalid"); } catch { throw new Error(MIRROR_FORM); }
  const written = u.pathname === path && !/%(?:2f|5c)/i.test(path)
    && (!host || host.replace(scheme === "https" ? /:443$/ : /:80$/, "") === u.host);
  if (!written || (scheme === "http" && !["localhost", "127.0.0.1"].includes(u.hostname))) throw new Error(MIRROR_FORM);
  return (host ? u.origin : "") + (path.endsWith("/") ? path : `${path}/`);
}

/** Where a download goes, for the screens: `sources` as the core gets them, resolved as the browser
 *  resolves them on `page`, so that the site named is the one asked. */
export function downloadSource(sources: () => string[], page = location.href): string {
  try {
    const [base] = sources(), site = new URL(page).origin;
    if (!base) return `this site (${site})`;
    const u = new URL(base, page);
    return base.startsWith("/") && u.origin === site ? `this site (${u.href})` : u.href;
  } catch { return "the mirror set in Settings (its address cannot be used)"; }
}

/** What the Source field says a mirror needs, beside the right files (README, "The Sapling proving
 *  files"). The policy is the worker script's own: a page's <meta> policy does not reach a worker. */
export const MIRROR_NEEDS = "A mirror must let web pages download from it (CORS) and send the files itself, not redirect to another address. If the server of this wallet sends a security policy with the wallet's worker script, its connect-src must allow the mirror.";
