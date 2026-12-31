import { mount } from "../dom";
import { clear, go, h, keepingFocus } from "../dom";
import { SettingsVm } from "../vm/settings";
import { trustParagraphsFor, trustTitle } from "../trust";
import { currentNetwork, localize } from "../prefixes";
import type { FeaturesVm } from "../vm/features";
import { networkRows } from "../vm/features";
import { MIRROR_NEEDS, hostedServerText } from "../plain";
import { buildCommit } from "../format";
import { downloadControls, errorCard, showDownload } from "../widgets";
import type { WalletMeta } from "../keystore";

/** `hosted`: the server of a hosted build (VITE_DEFAULT_SERVER), else "": such a build cannot change its
 *  server and takes the proving files from its own site only.
 *  `commit`: the yew commit of the build. */
export function renderSettings(root: HTMLElement, vm: SettingsVm, meta: WalletMeta | null, version: string, onLocked: () => void, hosted = "", commit: string | undefined = import.meta.env.VITE_BUILD_COMMIT) {
  let showTrust = false;
  const draw = () => keepingFocus(root, () => {
    clear(root);
    const s = vm.state;
    if (showTrust) { mount(root, h("h2", null, trustTitle), trustParagraphsFor(!!hosted).map((p) => h("p", { class: "trust" }, localize(p))), h("button", { on: { click: () => { showTrust = false; draw(); } } }, "Back")); return; }
    const wifAddr = h("input", { type: "text", placeholder: localize("one of your public addresses (s1… or yb…)"), spellcheck: false });
    const wifIn = h("input", { type: "password", placeholder: "WIF from YecWallet", autocomplete: "off" });
    const wifBday = h("input", { type: "number", min: 0, value: "0" });
    const mb = (s.params?.bytes ?? 0) / 1e6;
    const src = h("input", { type: "url", value: s.paramsSource, placeholder: "this site (/sapling-params/)", spellcheck: false, "aria-describedby": "mirror-needs", on: { input: () => (vm.state.paramsSource = src.value),
      // told in place: a redraw here would take the Fetch button from under the click that left the field
      change: async () => { from.textContent = vm.paramsFrom; wrong.textContent = await vm.saveMirror(); } } });   // no re-render per keystroke: the field would be rebuilt and lose all but its first character
    const from = h("span", { "data-params": "from" }, vm.paramsFrom), wrong = h("p", { class: "warn", role: "alert", "data-params": "mirror-wrong" });
    const build = h("p", { class: "small", "data-build": "commit" }, `yew commit ${buildCommit(commit)}`);
    build.style.overflowWrap = "anywhere"; // 40 characters: wider than a narrow phone
    mount(root, h("h2", null, "Settings"),
      h("div", { class: "card" }, h("h3", null, "Server"), h("p", { class: "wrap" }, meta ? `${meta.serverUrl} · ${meta.network} · birthday ${meta.birthday}` : "—"), h("p", { class: "small" }, hosted ? hostedServerText(hosted) : "Set at onboarding; to change it, forget this wallet and restore with the phrase.")),
      h("div", { class: "card" }, h("h3", null, "Private sending files"),
        h("p", { class: "wrap", tabindex: -1, "data-focus": "params-done" }, s.params === null ? "Checking…" : s.params.present ? `Ready (${mb.toFixed(1)} MB in the browser cache).` : ["Not fetched. Needed before any private send or shield; 52 MB, fetched once from ", from, " and kept only if the fingerprints built into YEW match."]),
        s.params && !s.params.present ? [
          s.fetching ? null :
          hosted ? h("p", { class: "small" }, "On this hosted wallet they come only from this site: it takes no mirror.")
            : [h("label", null, "Source (advanced: a mirror; the fingerprints are checked either way)"), src, wrong, h("p", { class: "small", id: "mirror-needs" }, MIRROR_NEEDS)],
          downloadControls("Fetch (52 MB)", s.fetching, () => vm.fetchParams(), () => vm.cancelDownload())] : null),
      h("div", { class: "card" }, h("h3", null, trustTitle), h("p", { class: "small" }, "The trust statement shown at setup."), h("button", { class: "secondary", on: { click: () => { showTrust = true; draw(); } } }, "Read")),
      h("div", { class: "card" }, h("h3", null, "Export private key"), h("p", { class: "small" }, "WIF for one public address (YecWallet, ycashd). Anyone with it can spend that address."), wifAddr,
        h("div", { class: "actions" }, h("button", { class: "secondary", on: { click: () => vm.exportWif(wifAddr.value) } }, "Export"), s.wif ? h("button", { class: "secondary", on: { click: () => vm.clearWif() } }, "Hide") : null),
        s.wif ? [h("p", { class: "small" }, `The private key for the address requested, ${s.wifFor}:`), h("code", { class: "addr" }, s.wif)] : null),
      h("div", { class: "card" }, h("h3", null, "Import private key"), h("p", { class: "small" }, "A WIF from YecWallet, outside the seed: the phrase will not restore it."), wifIn, h("label", null, "Birthday height"), wifBday,
        h("div", { class: "actions" }, h("button", { class: "secondary", on: { click: () => vm.importWif(wifIn.value, Number(wifBday.value)) } }, "Import"))),
      s.status ? h("p", { class: "small" }, s.status) : null, errorCard(s.error),
      h("div", { class: "card" }, h("h3", null, "This network"), h("p", { class: "small" }, "What the connected network supports, and from which block."),
        h("button", { class: "secondary", "data-go": "network", on: { click: () => go("network") } }, "Open")),
      h("div", { class: "card" }, h("h3", null, "About"), h("p", { class: "small" }, `yew-web-core ${version}`), build),
      h("div", { class: "actions" },
        h("button", { class: "secondary", on: { click: async () => { await vm.lock(); onLocked(); } } }, "Lock"),
        h("button", { class: "danger", on: { click: async () => { if (confirm("Forget this wallet? The seed is removed from this browser. Without your written recovery phrase the YEC and YED are lost.")) { await vm.forget(meta); go("home"); location.reload(); } } } }, "Forget this wallet")));
  });
  draw(); vm.loadParams(); return vm.watch(draw, () => showDownload(root, vm.state.fetching));
}

/** Settings › This network (network.dart, yew #122 P5): one row per feature with its state and height. */
export function renderNetwork(root: HTMLElement, fv: FeaturesVm) {
  const draw = () => {
    clear(root);
    const f = fv.state.features;
    mount(root, h("h2", null, "This network"),
      h("p", { class: "small", "data-network": "head" }, f ? `As of block ${f.nextHeight}, the next block` : "Not synced yet: sync to see what this network supports."),
      f ? h("div", { class: "card" }, networkRows(f, currentNetwork() === "mainnet").map((r) =>
        h("div", { class: "row", "data-network": r.key }, h("span", null, r.name), h("span", { class: r.active ? "" : "pending" }, r.state)))) : null,
      h("div", { class: "actions" }, h("button", { class: "secondary", on: { click: () => go("settings") } }, "Back")));
  };
  draw(); void fv.load(); return fv.subscribe(draw);
}
