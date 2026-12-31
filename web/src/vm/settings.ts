// Settings (settings.dart): the server, the trust statement, the proving files (status + fetch
// with progress), export WIF, import WIF, lock (close), forget.
import type { Core, ParamsProgress, ParamsStatus } from "../core";
import { messageOf } from "../core";
import { Vm } from "./base";
import type { WalletMeta } from "../keystore";
import { storeDirOf } from "../keystore";
import { downloadSource, mirrorBase } from "../plain";
import { DEFAULT_AUTO_LOCK_SECONDS, autoLockSecondsOf } from "./lock";
import { type DownloadResult, STARTING, downloadParamsFiles } from "./params";
export interface SettingsState {
  params: ParamsStatus | null; fetching: ParamsProgress | null; wif: string; error: string; status: string;
  /** The address `wif` was asked for (the core answers the key only, so the screen labels it "the address requested"). */
  wifFor: string;
  /** The Source field as typed (`mirrorBase` checks it); "" = this page's own server, `/sapling-params/`. */
  paramsSource: string;
  /** Seconds hidden before the wallet locks itself (Settings → Auto-lock; 0 = at once). */
  autoLockSeconds: number;
}
export interface Forgettable { forget(): Promise<void>; updateMeta?(patch: Partial<WalletMeta>): Promise<void> }
export class SettingsVm extends Vm<SettingsState> {
  private wifSeq = 0;
  /** The mirror of the page's link (`?params=`): used on this visit, never kept unless the user edits it. */
  private link: string;
  /** `hosted`: a hosted build, which fetches the proving files from its own site only (no mirror). */
  constructor(private core: Core, private keystore: Forgettable, paramsSource = "", private network = "regtest", private hosted = false) {
    super({ params: null, fetching: null, wif: "", wifFor: "", error: "", status: "", paramsSource: hosted ? "" : paramsSource, autoLockSeconds: DEFAULT_AUTO_LOCK_SECONDS });
    this.link = hosted ? "" : paramsSource.trim();
  }
  /** `fresh`: whether the answer is still wanted; a stale call's error is dropped like its answer (beta3 review). */
  private async run(f: () => Promise<void>, fresh: () => boolean = () => true) {
    this.set({ error: "", status: "" });
    try { await f(); } catch (e) { if (fresh()) this.set({ error: messageOf(e) }); }
  }
  loadParams() { return this.run(async () => this.set({ params: await this.core.params_status() })); }
  /** The sources the proving files are fetched from: the Source field's, or none (the core's default). An
   *  address that cannot be used throws: the default is never asked in its place. */
  paramsSources = (): string[] => { const base = this.hosted ? "" : mirrorBase(this.state.paramsSource); return base ? [base] : []; };
  /** The address a download would use. */
  get paramsFrom(): string { return downloadSource(this.paramsSources); }
  /** Keep the Source field's mirror with the wallet, for the next visit; why it cannot be used, or "". */
  async saveMirror(): Promise<string> {
    if (this.hosted) return "";
    let paramsMirror: string;
    try { paramsMirror = mirrorBase(this.state.paramsSource); } catch (e) { return messageOf(e); }
    await this.keystore.updateMeta?.({ paramsMirror }).catch(() => {}); // this visit still has it
    return "";
  }
  /** On opening the wallet: the mirror it kept, unless the page was given one (`?params=`): that one is for
   *  this visit, and the kept one stays as it is. `kept`: as read from the browser's storage. */
  restoreMirror(kept?: unknown) {
    if (!this.hosted && !this.link) this.set({ paramsSource: typeof kept === "string" ? kept : "" });
  }
  /** Called with the new grace period when Auto-lock changes (main.ts: the AutoLock). */
  onAutoLock?: (seconds: number) => void;
  /** On opening the wallet: the kept grace period, else 1 minute. */
  restoreAutoLock(kept?: unknown) { const s = autoLockSecondsOf(kept); this.set({ autoLockSeconds: s }); this.onAutoLock?.(s); }
  async setAutoLock(seconds: number) {
    const s = autoLockSecondsOf(seconds);
    this.set({ autoLockSeconds: s }); this.onAutoLock?.(s);
    await this.keystore.updateMeta?.({ autoLockSeconds: s }).catch(() => {}); // this visit still has it
  }
  async fetchParams(): Promise<DownloadResult> {
    if (this.state.fetching) return "failed";
    this.set({ error: "", status: "", fetching: STARTING });
    if (this.state.paramsSource.trim() !== this.link) void this.saveMirror();
    const { result, error } = await downloadParamsFiles(this.core, this.paramsSources, this.hosted, (p) => this.setProgress({ fetching: p }));
    this.set({ fetching: null, error });
    if (result === "ready") await this.run(async () => this.set({ params: await this.core.params_status(), status: "Private sending files ready." }));
    return result;
  }
  cancelDownload() { void this.core.cancel_params().catch(() => {}); }
  /** The previous key leaves the screen at once; only the answer to the latest export is shown (beta3). */
  exportWif(address: string) {
    const a = address.trim(), n = ++this.wifSeq;
    this.set({ wif: "", wifFor: "" });
    return this.run(async () => { const wif = await this.core.export_wif(a); if (n === this.wifSeq) this.set({ wif, wifFor: a }); }, () => n === this.wifSeq);
  }
  /** Also on leaving Settings (main.ts route): a key never waits on screen for the user's return. */
  clearWif() { this.wifSeq++; if (this.state.wif || this.state.wifFor) this.set({ wif: "", wifFor: "" }); }
  importWif(wif: string, birthday: number) { return this.run(async () => { await this.core.import_wif(wif.trim(), birthday); this.set({ status: "Key imported; sync to see its coins." }); }); }
  /** Lock does not wait for a download: it ends it. */
  lock() { this.clearWif(); this.cancelDownload(); return this.run(() => this.core.close()); }
  /** Forget: the seed leaves the keystore first, then the core closes the wallet and deletes
   *  its store (`meta.storeDir`, else the network's default). */
  forget(meta: WalletMeta | null = null) {
    this.cancelDownload();
    return this.run(async () => { await this.core.close().catch(() => {}); await this.keystore.forget(); await this.core.forget(storeDirOf(meta, this.network)); });
  }
}
