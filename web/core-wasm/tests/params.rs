//! The private sending files' download in a real browser's worker (`sapling_params`, its `web`
//! module: `fetch`, the body's stream, the time limit, the cancel). The page's `fetch` is replaced
//! by answers written here, so it needs no server and no node. What an answer means is tested
//! natively (`core/src/sapling_params.rs`); here, that the browser's answers arrive as they are.
use wasm_bindgen_test::*;
use yew_core::sapling_params::{
    cancel_fetch, fetch, unreachable_text, ParamsError, SPEND, STALL_SECONDS,
};

wasm_bindgen_test_configure!(run_in_dedicated_worker);

const MIRROR: &str = "https://mirror.example/p/";

/// From here `fetch` answers `answer` (a JS expression of `url` and `signal`), and a time limit
/// runs a hundred times faster. The addresses asked and the limits set are recorded.
fn answers(answer: &str) {
    js_sys::eval(&format!(
        "self.realTimeout ??= self.setTimeout;
         self.asked = []; self.limits = [];
         self.setTimeout = (f, ms) => {{ limits.push(ms); return realTimeout.call(self, f, ms / 100); }};
         self.never = (signal) => new Promise((_, no) => signal.addEventListener('abort', () => no(new Error('JS TEXT'))));
         self.body = (signal, more) => new ReadableStream({{ start(c) {{
           c.enqueue(new Uint8Array(3)); more(c); signal.addEventListener('abort', () => c.error(new Error('JS TEXT'))); }} }});
         self.fetch = async (url, {{ signal }}) => {{ asked.push(url); return {answer}; }}; 0"
    ))
    .unwrap();
}

fn recorded(name: &str) -> String {
    js_sys::eval(&format!("self.{name}.join()"))
        .unwrap()
        .as_string()
        .unwrap()
}

/// The error of a download from the mirror, which is the only address asked.
async fn error() -> ParamsError {
    let e = fetch(&[MIRROR]).await.unwrap_err();
    assert_eq!(recorded("asked"), format!("{MIRROR}{}", SPEND.name));
    assert!(!e.to_string().contains("JS TEXT"), "{e}");
    e
}

#[wasm_bindgen_test]
async fn no_answer_an_http_error_and_a_wrong_file_are_told_apart() {
    answers("await Promise.reject(new TypeError('JS TEXT'))");
    let url = format!("{MIRROR}{}", SPEND.name);
    assert_eq!(error().await.to_string(), unreachable_text(&url));
    answers("new Response('not found', { status: 404 })");
    assert!(error().await.to_string().contains("(HTTP 404)"));
    answers("new Response('<!doctype html>')");
    assert!(error().await.to_string().contains("(15 bytes instead of"));
    answers("new Response(null)");
    assert!(error().await.to_string().contains("(0 bytes instead of"));
}

#[wasm_bindgen_test]
async fn a_broken_or_silent_transfer_is_interrupted() {
    answers("new Response(body(signal, (c) => c.error(new Error('JS TEXT'))))");
    assert!(matches!(error().await, ParamsError::Interrupted));
    // three bytes, then nothing: the time limit ends it
    answers("new Response(body(signal, () => {}))");
    assert!(matches!(error().await, ParamsError::Interrupted));
    let limits = recorded("limits");
    assert!(!limits.is_empty());
    for ms in limits.split(',') {
        assert_eq!(ms, (STALL_SECONDS * 1000).to_string());
    }
    // no answer at all
    answers("await never(signal)");
    assert!(matches!(error().await, ParamsError::Interrupted));
}

#[wasm_bindgen_test]
async fn a_cancel_ends_the_download() {
    for answer in [
        "await never(signal)",
        "new Response(body(signal, () => {}))",
    ] {
        answers(answer);
        wasm_bindgen_futures::spawn_local(async {
            let asked = js_sys::eval("new Promise((ok) => realTimeout.call(self, ok, 200))");
            let _ =
                wasm_bindgen_futures::JsFuture::from(js_sys::Promise::from(asked.unwrap())).await;
            cancel_fetch();
        });
        assert!(matches!(error().await, ParamsError::Cancelled));
    }
    // and leaves nothing behind for the next one
    answers("new Response('', { status: 500 })");
    assert!(error().await.to_string().contains("(HTTP 500)"));
}
