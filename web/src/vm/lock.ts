// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

// Auto-lock (the app's AppState auto-lock, yew #132): once the page is hidden (another tab, the window
// minimised, the screen locked) and stays hidden past the grace period, the wallet locks as the Lock button
// does. A timer locks while away; the check on return covers a browser that paused the page's timers.

/** The grace periods offered in Settings → Auto-lock, seconds. */
export const AUTO_LOCK_CHOICES: { seconds: number; label: string }[] = [
  { seconds: 0, label: "Immediately" }, { seconds: 60, label: "1 minute" }, { seconds: 300, label: "5 minutes" }, { seconds: 900, label: "15 minutes" },
];
export const DEFAULT_AUTO_LOCK_SECONDS = 60;

/** A kept value, else the default: only a value Settings offers counts. */
export function autoLockSecondsOf(kept: unknown): number {
  return AUTO_LOCK_CHOICES.some((c) => c.seconds === kept) ? (kept as number) : DEFAULT_AUTO_LOCK_SECONDS;
}

export interface Clock { now(): number; setTimeout(f: () => void, ms: number): unknown; clearTimeout(t: unknown): void }
const realClock: Clock = { now: () => Date.now(), setTimeout: (f, ms) => setTimeout(f, ms), clearTimeout: (t) => clearTimeout(t as ReturnType<typeof setTimeout>) };

export class AutoLock {
  seconds = DEFAULT_AUTO_LOCK_SECONDS;
  private armed = false;
  private hiddenAt: number | null = null;
  private timer: unknown = null;
  constructor(private lock: () => void, private clock: Clock = realClock) {}

  /** On while a wallet is open; off once it is locked (nothing left to lock). */
  arm(on: boolean) { this.armed = on; if (!on) this.reset(); }

  /** The page was hidden. */
  hidden() {
    if (!this.armed || this.hiddenAt !== null) return;
    this.hiddenAt = this.clock.now();
    if (this.seconds === 0) { this.fire(); return; }
    this.timer = this.clock.setTimeout(() => this.fire(), this.seconds * 1000);
  }

  /** The page is shown again: locks if it was away for the grace period or longer. */
  visible() {
    const at = this.hiddenAt;
    if (this.timer !== null) { this.clock.clearTimeout(this.timer); this.timer = null; }
    this.hiddenAt = null;
    if (this.armed && at !== null && this.clock.now() - at >= this.seconds * 1000) this.fire();
  }

  private reset() { if (this.timer !== null) this.clock.clearTimeout(this.timer); this.timer = null; this.hiddenAt = null; }
  private fire() { this.reset(); if (!this.armed) return; this.armed = false; this.lock(); }
}
