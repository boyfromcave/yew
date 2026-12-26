// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

// The download of the private sending files, one for Send, Move, Settings and Home's reward card: the
// source Settings has, and the same words for each way it ends.
import type { Core, ParamsProgress } from "../core";
import { messageOf } from "../core";
import { PARAMS_CANCELLED, hostedParamsText, withoutLabel } from "../plain";

export type DownloadResult = "ready" | "cancelled" | "failed";
/** Shown from the press of the button to the core's first progress. */
export const STARTING: ParamsProgress = { name: "", bytesDone: 0, bytesTotal: 0 };

/** `hosted`: a hosted build, whose texts must not name the mirror field it does not show. */
export async function downloadParamsFiles(core: Core, sources: () => string[], hosted: boolean, onProgress: (p: ParamsProgress) => void): Promise<{ result: DownloadResult; error: string }> {
  try { await core.fetch_params(onProgress, sources()); return { result: "ready", error: "" }; }
  catch (e) {
    const text = withoutLabel(messageOf(e));
    return text === PARAMS_CANCELLED ? { result: "cancelled", error: "" } : { result: "failed", error: hosted ? hostedParamsText(text) : text };
  }
}
