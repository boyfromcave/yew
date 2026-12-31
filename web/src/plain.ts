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

/** beta7: the fixed text of each refusal of a multisig or Bonsai call, by the node's error name: the message
 *  table of docs/address-types.md §7 (web/tests/multisig.test.ts compares the two; core/src/api.rs keeps the
 *  same table for the app). */
export const REFUSAL_TEXTS: [string, string][] = [
  ["pqmultisig-amount-mismatch", "A coin in this file is not what the chain says. Do not sign it."],
  ["pqmultisig-amounts-unknown", "The coins of this file could not be compared with the chain. Nothing was signed; try again when the server answers."],
  ["pqmultisig-signature-invalid", "A signature in this file does not verify. Ask that key holder to sign again."],
  ["pqmultisig-container-mismatch", "These files are of different payments."],
  ["pqmultisig-container-malformed", "This file is not a valid payment file."],
  ["pqmultisig-container-shape", "This payment file is not one this wallet can sign."],
  ["pqmultisig-container-version", "This payment file is of a version this wallet does not know."],
  ["pqmultisig-container-network", "This file is for another network."],
  ["pqmultisig-incomplete", "Not enough key holders have signed yet."],
  ["pqmultisig-expired", "This payment has expired. Make a new one."],
  ["pqmultisig-branch-changed", "A network upgrade made these signatures worthless. Make a new payment."],
  ["pqmultisig-no-key", "This wallet holds none of the keys of this shared address."],
  ["pqmultisig-unknown-policy", "This wallet does not follow that shared address. Join it with its account file first."],
  ["pqmultisig-not-active", "Shared addresses cannot be used on this network yet."],
  ["pqmultisig-duplicate-key", "The same key is listed twice."],
  ["pqmultisig-key-scheme", "Only FN-DSA-512 (sqf…) addresses can be keys of a shared address."],
  ["pqmultisig-key-invalid", "One of the keys is not a valid address for this network."],
  ["pqmultisig-n-out-of-range", "A shared address has 2 to 16 keys."],
  ["pqmultisig-k-out-of-range", "At least one key and at most every key must sign."],
  ["pqmultisig-k-not-relayable", "At most 5 key holders can be asked to sign."],
  ["pqmultisig-record-mismatch", "This account file is damaged or was changed."],
  ["pqmultisig-mining-reward", "A mining reward cannot be paid to a shared address."],
  ["pqmultisig-too-many-inputs", "This payment spends too many coins. Send a smaller amount."],
  ["pqmultisig-expirydelta-out-of-range", "The expiry must be 4 to 34,560 blocks."],
  ["pqbonsai-not-active", "Bonsai addresses cannot be used on this network yet."],
  ["pq-signature-limit", "This Bonsai key has no signatures left. Move its coins with another key."],
];

/** The fixed text for a core error `<kind>: <name>: …` (or `<name>: …`) whose name is in the table; else the
 *  message as it is. */
export function refusalText(message: string): string {
  if (message.includes("this post-quantum key may not sign")) return REFUSAL_TEXTS.find(([c]) => c === "pq-signature-limit")![1];
  for (const part of message.split(": ").slice(0, 2)) {
    const hit = REFUSAL_TEXTS.find(([c]) => c === part.trim());
    if (hit) return hit[1];
  }
  return message;
}

/** §2.3 wording. */
export const SHARED_SAVE_FIRST = "Save the account file. Your recovery phrase alone cannot restore this address.";
export const BONSAI_LABEL = "Bonsai (test networks only)";
export function sharedTitle(k: number, n: number): string { return `Shared address (${k} of ${n})`; }
export function sharedRule(k: number, n: number): string { return `${k} of the ${n} key holders must sign`; }

/** Shared addresses, how it works (the app's sharedSteps, yew #130). */
export const SHARED_INTRO = "Money that several people control together. No one can spend it alone.";
export const SHARED_STEPS = [
  "Each person uses their own device and their own wallet. No secret ever leaves a device: no recovery phrase, no private key.",
  "Everyone taps \"Show my key code\" and posts the code to the group. It is public: nobody can spend with it.",
  "Everyone adds all the codes and chooses how many must sign, for example 2 of 3. The same codes give the same address in every wallet. Or one person does it and sends the others the account file to join.",
  "Every wallet shows a check code. Compare it on a call, and count the keys: one per person. Same code, right count: it is the address you agreed on.",
  "To pay, one person makes the payment and signs it, then passes it on. When enough have signed, whoever holds it taps Send.",
];
export const SHARED_NO_SERVER = "You pass codes and files to each other yourselves, in any message app. They hold no secret, but anyone with the account file can see the balance.";
export const NO_KEY_REFUSAL = "This wallet holds none of the keys of this shared address.";
export const NO_KEY_HELP = "Your key code is not in this address. If you are meant to sign, do not use it and do not pay to it: ask the group to set it up again with your code.";
export const MY_KEY_NOTE = "Post this code to the group. It is public: nobody can spend with it, and it is not an address to pay to.";
export const CHECK_CODE_NOTE = "The same in the wallet of every key holder of this address. Compare all five groups.";
export const TEST_FIRST = "First time? Pay a small amount in and pay it out again before you send real money.";
