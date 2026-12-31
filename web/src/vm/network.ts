// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

// Settings → Network (the app's network_switch.dart, yew #132): Mainnet or Testnet (Regtest in dev builds
// or when it is the one open). Each network keeps its own wallet from the same recovery phrase: the core's
// store `yew/<network>`, its server, birthday and sync state. The seed stays in the keystore's one
// encrypted record: a switch asks for the passphrase or passkey, decrypts it, hands it to the core's open()
// and drops it, as unlock does. The first switch to a network asks for its server and a block to look for
// coins from; a failed switch reopens the previous network's wallet.
import type { Core } from "../core";
import { messageOf } from "../core";
import type { NetworkProfile, Unlock, WalletMeta } from "../keystore";
import { networkLabel } from "../prefixes";
import { Vm } from "./base";

export interface SwitchKeystore {
  unlockSeed(u: Unlock): Promise<{ seedWords: string; meta: WalletMeta }>;
  walletMeta(): Promise<WalletMeta | null>;
  updateMeta(patch: Partial<WalletMeta>): Promise<void>;
}

export interface NetworkState {
  /** The network open now. */
  current: string;
  /** The networks opened before (their profiles), by name. */
  profiles: Record<string, NetworkProfile>;
  /** The network chosen, not yet open. */
  target: string | null;
  /** First time on `target`: its server and the block to look for coins from ("" = from now). */
  server: string; birthday: string;
  busy: boolean; progress: string; error: string;
}

/** The networks offered: regtest only in a dev build or when it is the one open. */
export function offeredNetworks(current: string, dev: boolean): string[] {
  return ["mainnet", "testnet", ...(dev || current === "regtest" ? ["regtest"] : [])];
}

export class NetworkVm extends Vm<NetworkState> {
  /** `defaultServer`: the server field's default for a network (servers.ts). `switched(open)`: the core has a
   *  wallet open again (the new one, or after a failure the previous one) and the shell reopens its screens;
   *  `open` false: neither could be opened and the shell shows the unlock screen. */
  constructor(private core: Core, private keystore: SwitchKeystore, private defaultServer: (network: string) => string, private switched: (open: boolean) => Promise<void>) {
    super({ current: "", profiles: {}, target: null, server: "", birthday: "", busy: false, progress: "", error: "" });
  }

  async load() {
    const m = await this.keystore.walletMeta();
    this.set({ current: m?.network ?? "", profiles: { ...(m?.profiles ?? {}) }, target: null, progress: "", error: "" });
  }

  /** A network tapped: one opened before needs only the unlock; a new one its server and birthday too. */
  choose(n: string) {
    if (this.state.busy || n === this.state.current) { this.set({ target: null }); return; }
    this.set({ target: n, server: this.state.profiles[n] ? "" : this.defaultServer(n), birthday: "", error: "" });
  }
  get firstTime(): boolean { const t = this.state.target; return !!t && !this.state.profiles[t]; }

  /** Open `target` with the seed `unlock` decrypts. Returns whether the new network is open. */
  async switchTo(unlock: Unlock): Promise<boolean> {
    const to = this.state.target; if (!to || this.state.busy) return false;
    const saved = this.state.profiles[to];
    const server = saved ? saved.serverUrl : this.state.server.trim();
    const typed = this.state.birthday.trim();
    if (!server) { this.set({ error: "Enter a server." }); return false; }
    if (!saved && typed !== "" && !/^[0-9]+$/.test(typed)) { this.set({ error: "The block is a height: a whole number." }); return false; }
    this.set({ busy: true, error: "", progress: `Switching to ${networkLabel(to)}…` });
    let seed: string, from: WalletMeta;
    try { ({ seedWords: seed, meta: from } = await this.keystore.unlockSeed(unlock)); } catch (e) { this.set({ busy: false, progress: "", error: messageOf(e) }); return false; }
    try {
      // empty: start from now (the server's latest block, as for a new seed); an earlier block looks back
      const birthday = saved ? saved.birthday : typed !== "" ? Math.max(1, Number(typed)) : await this.core.latest_height(server, to);
      await this.core.close();
      if (saved?.storeDir) await this.core.open_at(seed, birthday, server, to, saved.storeDir);
      else await this.core.open(seed, birthday, server, to);
      const { [to]: _, ...rest } = this.state.profiles;
      const left: NetworkProfile = { serverUrl: from.serverUrl, birthday: from.birthday, ...(from.storeDir ? { storeDir: from.storeDir } : {}) };
      await this.keystore.updateMeta({ network: to, serverUrl: server, birthday, storeDir: saved?.storeDir, profiles: { ...rest, [from.network]: left } });
      seed = "";
      this.set({ current: to, profiles: { ...rest, [from.network]: left }, target: null, busy: false, progress: "" });
      await this.switched(true);
      return true;
    } catch (e) {
      const err = messageOf(e);
      // the previous network's wallet again, with its own server and store
      try {
        await this.core.close().catch(() => {});
        if (from.storeDir) await this.core.open_at(seed, from.birthday, from.serverUrl, from.network, from.storeDir);
        else await this.core.open(seed, from.birthday, from.serverUrl, from.network);
        seed = "";
        this.set({ busy: false, progress: "", error: err });
        await this.switched(true);
      } catch {
        seed = "";
        this.set({ busy: false, progress: "", error: err });
        await this.switched(false).catch(() => {});
      }
      return false;
    }
  }
}
