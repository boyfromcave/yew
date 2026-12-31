// YEW Web entry. The core (yew-web-core, WebAssembly) runs in a dedicated worker so proving and
// scanning never block the UI thread; this file wires the screens to the view-models and the
// view-models to the core, exactly as app/lib does for the Flutter shell. Nothing here
// constructs bytes. MockCore, for development and tests, runs only on the dev server (`?mock=1`)
// or in a build made with VITE_MOCK=1; every other build ignores `?mock` and does not contain it.
import "./style.css";
import type { Core } from "./core";
import { CoreClient, messageOf, serialized } from "./core";
import { clear, currentRoute, go, h, onRoute } from "./dom";
import * as keystore from "./keystore";
import { currentNetwork, mockMode, networkBanner, setNetwork } from "./prefixes";
import { renderOnboarding, renderUnlock } from "./screens/onboarding";
import { renderDetails, renderHome } from "./screens/home";
import { renderReceive } from "./screens/receive";
import { renderMove, renderSend } from "./screens/send";
import { renderHistory } from "./screens/history";
import { renderNetwork, renderNetworkSwitch, renderSettings } from "./screens/settings";
import { NetworkVm } from "./vm/network";
import { AutoLock } from "./vm/lock";
import { renderMultisig } from "./screens/multisig";
import { MultisigVm } from "./vm/multisig";
import { renderClaimable, renderMint, renderVault, renderYellowback } from "./screens/yellowback";
import { OnboardingVm } from "./vm/onboarding";
import { HomeVm } from "./vm/home";
import { ReceiveVm } from "./vm/receive";
import { SendVm } from "./vm/send";
import { FeaturesVm } from "./vm/features";
import { HistoryVm } from "./vm/history";
import { SettingsVm } from "./vm/settings";
import { YellowbackVm } from "./vm/yellowback";
import { defaultServerFor } from "./servers";
import { OPEN_ELSEWHERE, openElsewhere } from "./plain";

const app = document.getElementById("app")!;
/** The screens of the third tab (Yellowback / Vaults): left for Home when the tab goes away. */
const YB_ROUTES = ["yellowback", "mint", "vault", "claimable"];
const query = new URLSearchParams(location.search);
/** A build that may run the mock at all (a constant after the build: false removes the mock chunk). */
const mockBuild: boolean = import.meta.env.DEV || import.meta.env.VITE_MOCK === "1";
const useMock = mockBuild && mockMode({ dev: import.meta.env.DEV, flag: import.meta.env.VITE_MOCK }, location.search);
// The mock never touches the wallet's keystore: its (public) seed goes to a database of its own.
if (useMock) keystore.useDatabase("yew-mock");
/** The network the wallet is for (W2: regtest on the kind cluster; `VITE_NETWORK` for a build). */
const network = import.meta.env.VITE_NETWORK || "regtest";
/** A build served apart from its light-client server (the hosted fast-testnet wallet) names the
 *  server: `VITE_DEFAULT_SERVER`; vite.config.ts puts the same origin in the page's connect-src. */
const hostedServer: string = import.meta.env.VITE_DEFAULT_SERVER || "";
/** The server field's default: the mock's in mock mode, else the hosted build's server, else
 *  `servers.ts` (the fast testnet's server for a testnet build, the gateway's own origin over
 *  https, none in the dev loop). */
const defaultServer = !useMock && hostedServer ? hostedServer : defaultServerFor(network, location, useMock);
/** The hosted build's one server, or "": the server cannot be changed and the proving files come from
 *  this site only (SettingsVm gives the core no other source). */
const fixedServer = !useMock && hostedServer ? hostedServer : "";
/** `?params=<base URL>`: a mirror for the proving files (the test helper); the Settings field, for
 *  this visit: the wallet's own kept mirror stays. A hosted build ignores it (SettingsVm). */
const paramsSource = query.get("params") ?? "";

async function makeCore(): Promise<Core> {
  if (mockBuild && useMock) { const { MockCore } = await import("./mock"); return new MockCore({ delayMs: 50 }); }
  const c = new CoreClient(); await c.install_storage(); return c;
}

async function main() {
  // the banner follows the open wallet's network (Settings → Network switches it)
  let banner: HTMLElement | null = null;
  const showBanner = (n: string) => { const note = networkBanner(n); banner?.remove(); banner = note ? h("div", { class: "netbanner", role: "note" }, note) : null; if (banner) document.body.prepend(banner); };
  showBanner(network);
  app.textContent = "YEW — loading…";
  const core = serialized(await makeCore());
  /** The server's tip, one `GetLatestBlock`: the background sync runs only when it moved (beta4 item 6). */
  const tipProbe = (serverUrl: string, net: string) => () => core.latest_height(serverUrl, net);
  const version = (await core.status()).version;
  let meta = await keystore.walletMeta();
  let method = await keystore.unlockMethod();
  let open = false;

  const history = new HistoryVm(core), settings = new SettingsVm(core, keystore, paramsSource, network, !!fixedServer), yb = new YellowbackVm(core);
  // the parameter downloads (the reward card, the review cards) take the source Settings has (the page's own by default)
  const sources = () => settings.paramsSources();
  const ms = new MultisigVm(core);
  const fv = new FeaturesVm(core);
  const home = new HomeVm(core, sources), receive = new ReceiveVm(core);
  const features = () => fv.state.features, balances = () => home.state.balances;
  const send = new SendVm(core, "yec", undefined, sources, features, balances), move = new SendVm(core, "yec", undefined, sources, features, balances);
  let unsub: (() => void) | undefined;

  /** Lock (the top bar's button, Settings → Lock, auto-lock), as the app's lockAndReset: every screen and
   *  dialog closes first, then the keys are dropped (the core closes the wallet) and the unlock screen shows. */
  const autoLock = new AutoLock(() => { void lockNow(); });
  settings.onAutoLock = (sec) => { autoLock.seconds = sec; };
  document.addEventListener("visibilitychange", () => { if (document.hidden) autoLock.hidden(); else autoLock.visible(); });
  const lockNow = async () => {
    autoLock.arm(false);
    unsub?.(); unsub = undefined; clear(app);
    for (const d of document.querySelectorAll("dialog[open]")) (d as HTMLDialogElement).close();
    send.reset(); move.reset(); ms.set({ account: null, draft: null, signedHere: false, sentTxid: "", entry: "list", key: null, keys: [] }); yb.reset();
    await settings.lock();
    open = false; home.stopAutoSync(); receive.clear(); route();
  };
  const thirdTab = () => fv.yedArmed ? "Yellowback" : fv.vaultActive && yb.state.vaults.length > 0 ? "Vaults" : null;
  /** The bottom bar: drawn with the screen, and on its own when the third tab comes or goes (a sync), so the
   *  screen under the user (a form, a slider being dragged) is never drawn again for it. */
  let nav: HTMLElement | null = null, navRoute = "", shownThird: string | null = null;
  const link = (n: string, label: string) => h("a", { href: `#/${n}`, class: navRoute === n ? "active" : "" }, label);
  const drawNav = () => {
    // the third tab only where YED is armed ("Yellowback"), or where vaults are active and the wallet holds one ("Vaults")
    shownThird = thirdTab();
    const fresh = h("nav", null, link("home", "Home"), link("send", "Send"), link("receive", "Receive"), link("history", "History"), shownThird ? link("yellowback", shownThird) : null);
    nav?.replaceWith(fresh); nav = fresh; return fresh;
  };
  const shell = (name: string, body: HTMLElement) => {
    clear(app); navRoute = name; nav = null;
    app.append(h("header", { class: "top" }, h("h1", null, "YEW"), h("span", null, link("settings", "Settings"),
      h("button", { class: "secondary lock", "data-lock": "top", "aria-label": "Lock the wallet", title: "Lock", on: { click: () => { void lockNow(); } } }, "Lock"))), body, drawNav());
  };

  // Receive's addresses are asked for here, before the first sync takes the core: the core answers one
  // call at a time, and behind a sync an address took up to 15 s (beta3, the hosted acceptance run)
  const opened = async (to = "home") => { open = true; meta = await keystore.walletMeta(); setNetwork(meta?.network || network); showBanner(meta?.network || network); settings.restoreMirror(meta?.paramsMirror); settings.restoreAutoLock(meta?.autoLockSeconds); autoLock.arm(true); receive.clear(); fv.clear(); void receive.prime(); method = await keystore.unlockMethod(); await home.attach(); await home.load(); void ms.load(); void fv.load(); home.sync(); home.autoSync(meta ? tipProbe(meta.serverUrl, meta.network || network) : undefined); go(to); route(); };
  // a switch closes this network's wallet and opens the other's: what was read from the old one goes
  const netVm = new NetworkVm(core, keystore, (n) => defaultServerFor(n, location, useMock), async (ok) => {
    home.stopAutoSync(); send.reset(); move.reset(); ms.set({ account: null, draft: null, entry: "list", key: null, keys: [] }); yb.reset();
    if (!ok) { open = false; autoLock.arm(false); receive.clear(); route(); return; }
    // a failed switch stays on the switch screen, with the previous network open again and syncing
    await opened(netVm.state.error ? "switch" : "home");
  });
  // a sync can use up the shown public / post-quantum / YED address (the core moves to the next unused one)
  // the nav follows the features and the vaults (the third tab), so the shell is drawn again when they change
  home.onSynced(() => { yb.onSynced(); void receive.refreshRotating(); void ms.load(); void fv.load().then(() => yb.load()).then(() => {
    if (!open || !nav || thirdTab() === shownThird) return;
    // the third tab went away while its screen is open: back to Home
    if (thirdTab() === null && YB_ROUTES.includes(currentRoute().name)) { go("home"); return; }
    drawNav();
  }); });
  const unlockScreen = async (method: "prf" | "passphrase") => {
    clear(app); const body = h("div"); app.append(body);
    renderUnlock(body, method, async (u) => {
      const { seedWords, meta: m } = await keystore.unlockSeed(u);
      setNetwork(m.network || network);
      if (m.storeDir) await core.open_at(seedWords, m.birthday, m.serverUrl, m.network || network, m.storeDir);
      else await core.open(seedWords, m.birthday, m.serverUrl, m.network || network);
      await opened();
    }, async () => {
      const m = await keystore.walletMeta(); await keystore.forget();
      await core.forget(keystore.storeDirOf(m, network)).catch(() => {});
      location.reload();
    }, keystore.cancelPasskey);
  };
  const onboard = () => {
    clear(app); const body = h("div"); app.append(body);
    setNetwork(network);
    const vm = new OnboardingVm(core, keystore, defaultServer, network, !!fixedServer);
    renderOnboarding(body, vm);
    let done = false;
    vm.subscribe(() => { if (vm.state.step === "done" && !done) { done = true; opened(); } });
  };

  function route() {
    unsub?.(); unsub = undefined;
    // an exported private key leaves with the Settings screen (beta3 review): never redrawn on return
    settings.clearWif();
    if (!open) { if (useMock && currentRoute().name === "onboard") onboard(); else if (method) unlockScreen(method); else onboard(); return; }
    const r = currentRoute(); const body = h("div");
    shell(r.name, body);
    switch (r.name) {
      case "send": unsub = renderSend(body, send, () => home.state.behindNote); break;
      case "move": unsub = renderMove(body, move); break;
      case "receive": unsub = renderReceive(body, receive, () => ({ features: fv.state.features, bonsaiKeys: ms.state.bonsaiKeys, accounts: ms.state.accounts }), (d) => { const a = ms.subscribe(d), b = fv.subscribe(d); return () => { a(); b(); }; }); break;
      case "details": unsub = renderDetails(body, home, ms, fv); break;
      case "network": unsub = renderNetwork(body, fv); break;
      case "switch": if (fixedServer) { go("settings"); return; } unsub = renderNetworkSwitch(body, netVm, method ?? "passphrase", import.meta.env.DEV || useMock); break;
      case "multisig": unsub = renderMultisig(body, ms); break;
      case "history": unsub = renderHistory(body, history); break;
      case "settings": unsub = renderSettings(body, settings, meta, version, () => { void lockNow(); }, fixedServer); break;
      case "yellowback": unsub = renderYellowback(body, yb, home.state.balances?.termsRefused ? "" : home.state.balances?.yedCents ?? "0", fv.yedArmed); break;
      case "mint": unsub = renderMint(body, yb, () => home.state.balances); break;
      case "vault": unsub = renderVault(body, yb, r.arg); break;
      case "claimable": unsub = renderClaimable(body, yb); break;
      default: unsub = renderHome(body, home, ms, fv); home.load();
    }
  }
  onRoute(() => route());
}

// A second tab or window on the same wallet: the first one holds the storage, and this one says so
// plainly (never the storage's internal error); the first tab is not touched.
main().catch((e) => { const m = messageOf(e); app.textContent = openElsewhere(m) ? OPEN_ELSEWHERE : `failed: ${m}`; });
