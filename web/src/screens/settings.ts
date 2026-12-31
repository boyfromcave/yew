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
import { AUTO_LOCK_CHOICES } from "../vm/lock";
import { networkLabel } from "../prefixes";
import type { NetworkVm } from "../vm/network";
import { offeredNetworks } from "../vm/network";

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
      h("div", { class: "card", "data-settings": "network" }, h("h3", null, "Network"),
        h("p", null, networkLabel(meta?.network ?? currentNetwork())),
        hosted ? h("p", { class: "small" }, `This hosted wallet is for ${networkLabel(meta?.network ?? currentNetwork())} only: its page may reach its own server only.`)
          : [h("p", { class: "small" }, "Each network has its own wallet from the same recovery phrase."),
            h("button", { class: "secondary", "data-go": "switch", on: { click: () => go("switch") } }, "Switch network")]),
      h("div", { class: "card", "data-settings": "auto-lock" }, h("h3", null, "Auto-lock"),
        h("p", { class: "small" }, "Lock the wallet when this tab is hidden for:"),
        h("select", { "data-autolock": "", "aria-label": "Auto-lock", on: { change: (e: Event) => { void vm.setAutoLock(Number((e.target as HTMLSelectElement).value)); } } },
          AUTO_LOCK_CHOICES.map((c) => h("option", { value: String(c.seconds), selected: c.seconds === s.autoLockSeconds }, c.label)))),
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
        h("button", { class: "secondary", "data-lock": "settings", on: { click: () => onLocked() } }, "Lock"),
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

/** Settings › Network (network_switch.dart, yew #132): Mainnet / Testnet (Regtest in dev builds), one wallet
 *  per network from the same phrase; the switch asks for the passphrase or passkey that unlocks the seed. */
export function renderNetworkSwitch(root: HTMLElement, vm: NetworkVm, method: "prf" | "passphrase", dev: boolean) {
  const form = { server: "", birthday: "", pass: "" };
  const draw = () => keepingFocus(root, () => {
    clear(root);
    const s = vm.state, t = s.target;
    form.server = s.server; form.birthday = s.birthday;
    const field = (name: "server" | "birthday", attrs: Record<string, unknown>) => h("input", { ...attrs, "data-switch": name, value: form[name], on: { input: (e: Event) => vm.state[name] = (e.target as HTMLInputElement).value } });
    const pass = h("input", { type: "password", "data-switch": "passphrase", placeholder: "Passphrase", autocomplete: "current-password" });
    mount(root, h("h2", null, "Network"),
      h("p", null, "Each network has its own wallet from the same recovery phrase. Switching keeps the other network's wallet, server and sync as they are."),
      offeredNetworks(s.current, dev).map((n) => h("div", { class: `card row${n === t ? " on" : ""}`, "data-switch-network": n, on: { click: () => vm.choose(n) } },
        h("span", null, h("div", null, `${n === s.current ? "● " : "○ "}${networkLabel(n)}`),
          h("div", { class: "small" }, n === s.current ? "Open now" : s.profiles[n] ? `Opened before · ${s.profiles[n].serverUrl}` : "Not opened yet")))),
      t ? h("div", { class: "card", "data-switch": "form" },
        vm.firstTime ? [h("h3", null, `First time on ${networkLabel(t)}`),
          h("label", null, "Server"), field("server", { type: "url", spellcheck: false }),
          h("label", null, "Look for coins from block (optional)"), field("birthday", { inputmode: "numeric" }),
          h("p", { class: "small" }, "Leave empty to start from now. Enter an earlier block if this phrase already holds coins on this network.")] : null,
        method === "passphrase" ? [h("label", null, "Confirm with your passphrase"), pass] : h("p", { class: "small" }, "Confirm with your passkey."),
        h("button", { "data-switch": "go", disabled: s.busy, on: { click: () => { void vm.switchTo(method === "prf" ? { method: "prf" } : { method: "passphrase", passphrase: pass.value }); pass.value = ""; } } }, s.busy ? "Opening…" : `Open ${networkLabel(t)}`)) : null,
      s.progress ? h("p", { class: "small pending", "data-switch": "progress", role: "status" }, s.progress) : null,
      s.error ? h("p", { class: "warn", "data-switch": "error", role: "alert" }, s.error) : null,
      h("div", { class: "actions" }, h("button", { class: "secondary", disabled: s.busy, on: { click: () => go("settings") } }, "Back")));
  });
  draw(); void vm.load(); return vm.subscribe(draw);
}
