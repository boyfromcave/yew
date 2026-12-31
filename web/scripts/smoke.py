#!/usr/bin/env python3
"""Headless-Chrome smoke of the built shell. Plain WebDriver over HTTP (stdlib only) against a
running chromedriver.

  smoke.py <chromedriver-url> <page-url>                      the W1b walk on MockCore (?mock=1)
  smoke.py <chromedriver-url> <page-url> --kind <helper-url> [--server <grpc-web-url>] [--insecure]
      the W2 walk on the real core against a running cluster: onboarding (new seed) → home 0 →
      public funding (the helper's /fund_t) → a public send to the node (/address) → private
      funding (/fund) → history → the proving files from the helper (/params/, the page's
      ?params=) → move 0.4 YEC to private → a private send with a memo to the wallet's own new
      address → reload → unlock → the balances persist (OPFS) → the Yellowback screens (mint
      halted on kind, no vault, nothing claimable). With --mint (the cluster armed by ycash-infra's
      `make kind-personas-up`, K0c): 8 YEC more public funding → Mint $100.00 (the minimum) for 48
      blocks: estimate → the carrier (step 1, funded by the slider) → "Check the carrier" until the
      MINT is staged → slide → Minted → the vault row on the Yellowback screen → 1 YED to the node's
      YED address (the helper's /yed_address) → 1 YED back from the node (/fund_yed) → the redeem
      (early: the lock has not passed) → no open vault, 1 closed. --server is typed at the server step; without
      it the page's own default (its origin when served over https) is kept. --insecure accepts the
      gateway's self-signed certificate. Timings are printed at the end.
"""
import base64, json, os, re, sys, time, urllib.request

args = sys.argv[1:]
DRV, PAGE = args[0], args[1]
KIND = "--kind" in args
MINT = "--mint" in args
HELPER = args[args.index("--kind") + 1] if KIND else ""
SERVER = args[args.index("--server") + 1] if "--server" in args else ""
INSECURE = "--insecure" in args
PASS = "correct horse battery"

def req(method, path, body=None, timeout=60):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(DRV + path, data=data, method=method, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(r, timeout=timeout) as resp:
        return json.load(resp)["value"]

chrome_args = ["--headless=new", "--window-size=480,900"] + (["--ignore-certificate-errors"] if INSECURE else [])
sess = req("POST", "/session", {"capabilities": {"alwaysMatch": {"goog:chromeOptions": {"args": chrome_args}}}})["sessionId"]
S = f"/session/{sess}"
EL = "element-6066-11e4-a52e-4f735466cecf"

def body_text():
    return req("POST", S + "/execute/sync", {"script": "return document.body.innerText", "args": []})
def find(selector, using="css selector", timeout=10):
    end = time.time() + timeout
    while True:
        try:
            return req("POST", S + "/element", {"using": using, "value": selector})[EL]
        except Exception:
            if time.time() > end: raise SystemExit(f"no element {selector}; page:\n{body_text()}")
            time.sleep(0.2)
def click(xpath, timeout=10):
    for _ in range(3):  # a re-render between find and click makes the element stale: re-find
        try: return req("POST", S + f"/element/{find(xpath, 'xpath', timeout)}/click", {})
        except urllib.error.HTTPError: time.sleep(0.3)
    raise SystemExit(f"could not click {xpath}; page:\n{body_text()}")
def type_into(css, text, idx=0):
    for _ in range(3):  # a blur may re-render the screen between find and type: re-find
        try:
            els = req("POST", S + "/elements", {"using": "css selector", "value": css})
            el = els[idx][EL]
            req("POST", S + f"/element/{el}/clear", {}); req("POST", S + f"/element/{el}/value", {"text": text}); return
        except (urllib.error.HTTPError, IndexError):
            time.sleep(0.3)
    raise SystemExit(f"could not type into {css}[{idx}]; page:\n{body_text()}")
def text_of(css, timeout=10): return req("GET", S + f"/element/{find(css, timeout=timeout)}/text")
def wait_text(needle, timeout=10, absent=False, pred=None):
    end = time.time() + timeout; t = ""
    while time.time() < end:
        try:
            t = body_text()
            if pred(t) if pred else (needle in t) != absent: return t
        except Exception as e: t = f"(execute failed: {e})"
        time.sleep(0.2)
    raise SystemExit(f"'{needle}' {'still' if absent else 'not'} found after {timeout}s; page:\n{t}")
def slide(label):
    """The slider, driven to the end by script, is the only path to confirm()."""
    find("input.slide")
    req("POST", S + "/execute/sync", {"script": "const s=document.querySelector('input.slide'); s.value='100'; s.dispatchEvent(new Event('change'));", "args": []})
def helper(path):
    for i in range(5):  # the helper may still be binding its port when the walk starts
        try:
            with urllib.request.urlopen(HELPER + path, timeout=600) as r:
                return r.read().decode().strip()
        except urllib.error.URLError as e:
            if i == 4 or not isinstance(e.reason, ConnectionRefusedError): raise
            time.sleep(1)

def onboard(server):
    req("POST", S + "/url", {"url": PAGE})
    wait_text("Create a new wallet", 30)
    click("//button[text()='Create a new wallet']")
    wait_text("Your recovery phrase")
    words = [req("GET", S + f"/element/{e[EL]}/text") for e in req("POST", S + "/elements", {"using": "css selector", "value": "ol.seed li"})]
    assert len(words) in (12, 24), words
    click("//button[text()='I have written it down']")
    wait_text("Confirm your copy")
    inputs = req("POST", S + "/elements", {"using": "css selector", "value": "input[type=text]"})
    for i, el in enumerate(inputs):
        label = req("GET", S + f"/element/{el[EL]}/attribute/placeholder")
        n = int(label.split()[-1]); type_into("input[type=text]", words[n - 1], i)
    click("//button[text()='Continue']")
    wait_text("Server")
    if server: type_into("input[type=url]", server)
    click("//button[text()='Check server']")
    wait_text("Server ok · tip", 30)
    click("//button[text()='Continue']")
    wait_text("What YEW trusts")
    click("//input[@type='checkbox']"); click("//button[text()='Continue']")
    wait_text("Passphrase")
    type_into("input[type=password]", PASS, 0); type_into("input[type=password]", PASS, 1)
    click("//button[text()='Create wallet']")

def unlock():
    wait_text("Unlock", 30)
    type_into("input[type=password]", PASS, 0); click("//button[text()='Unlock']")

def shot(name):
    """Saves the page as $YEW_WEB_SHOTS-<name>.png when that prefix is set (the UX review's screenshots)."""
    prefix = os.environ.get("YEW_WEB_SHOTS")
    if not prefix: return
    with open(f"{prefix}-{name}.png", "wb") as f: f.write(base64.b64decode(req("GET", S + "/screenshot")))

def walk_mock():
    onboard("")
    # Home (yew #126): one total, Send and Receive, the places; no YED while it is not armed
    wait_text("Your balance"); wait_text("4.80000000 YEC"); wait_text("Quantum-safe"); wait_text("Up to date")
    assert "YED" not in body_text(), body_text()
    shot("home")
    # Receive (yew #121): the picker opens on the recommended type
    click("//button[@data-go='receive']"); wait_text("Recommended"); wait_text("Cheapest to spend")
    assert text_of("code.addr").startswith("rqf"), text_of("code.addr")
    shot("receive")
    click("//nav/a[text()='Send']")
    wait_text("Preview"); wait_text("Automatic: private, public, then post-quantum")
    type_into("input[type=text]", "smMockTransparentAddress000000000000", 0)
    type_into("input[inputmode=decimal]", "2", 0)
    click("//button[text()='Preview']")
    wait_text("your public balance")
    shot("send")
    slide("send")
    wait_text("Sent"); wait_text("Copy txid")
    # reload: the seed is at rest, the unlock screen asks for the passphrase
    req("POST", S + "/url", {"url": PAGE}); unlock()
    wait_text("Your balance")
    # yew #132: the top bar's Lock locks at once; Settings has Network and Auto-lock
    click("//header//button[@data-lock='top']"); unlock(); wait_text("Your balance")
    click("//header//a[text()='Settings']"); wait_text("Auto-lock"); wait_text("Switch network")
    assert "1 minute" in text_of("select[data-autolock]"), text_of("select[data-autolock]")
    shot("settings")
    # the switch: Testnet's first time (its block optional), the passphrase, then Home with the badge
    click("//button[text()='Switch network']"); wait_text("Not opened yet")
    click("//div[@data-switch-network='testnet']"); wait_text("Look for coins from block (optional)")
    type_into("input[data-switch=server]", "http://localhost:8080"); type_into("input[data-switch=passphrase]", PASS)
    click("//button[@data-switch='go']"); wait_text("Your balance", 30)
    assert text_of("[data-network-badge]") == "Testnet", body_text()
    shot("home-testnet")
    # yew #130: a shared address, the check code before the account file
    req("POST", S + "/execute/sync", {"script": "location.hash = '#/multisig'", "args": []})
    wait_text("How it works"); click("//div[@data-ms-choice='create']"); wait_text("New shared address")
    click("//button[@data-ms='add-my-key']")
    for k in ("rqf1MockOtherKeyOne000000000000000000000000000000000", "rqf1MockOtherKeyTwo000000000000000000000000000000000"):
        type_into("input[data-ms=entry]", k); click("//button[@data-ms='add-key']")
    wait_text("2 of the 3 key holders must sign"); click("//button[@data-ms='create']")
    wait_text("Check before you use it"); assert len(text_of("[data-ms=code]").split("-")) == 5, body_text()
    shot("check-code")
    print("smoke ok: onboarding → home → receive → send preview → confirm → unlock after reload → lock → settings → testnet → shared check code")

def walk_kind():
    timings = []
    t_all = time.time()
    def lap(what, t0): timings.append((what, time.time() - t0)); print(f"  {what}: {time.time() - t0:.1f}s", flush=True)
    def home(): click("//nav/a[text()='Home']")
    def sync_until(needle, timeout=180, absent=False, pred=None):
        """Press Sync until `needle` shows (or goes, with absent) — a block or more may be needed."""
        end = time.time() + timeout
        while time.time() < end:
            t = body_text()
            if pred(t) if pred else (needle in t) != absent: return
            if "Syncing…" not in t:
                try: click("//button[text()='Sync']", 2)
                except SystemExit: pass
            time.sleep(1.5)
        raise SystemExit(f"'{needle}' {'still' if absent else 'never'} on the home screen after {timeout}s; page:\n{body_text()}")
    def send_yec(to, amount, memo, paid_from):
        click("//nav/a[text()='Send']"); wait_text("Preview")
        # the asset toggle only where YED is armed (yew #122)
        req("POST", S + "/execute/sync", {"script": "const b = [...document.querySelectorAll('.seg button')].find((x) => x.textContent === 'YEC'); if (b) b.click();", "args": []})
        type_into("input[type=text]", to, 0)
        click("//h2[text()='Send']")  # blur: the recipient is checked, a memo field appears for ys1…
        if memo: wait_text("Message (")
        else: time.sleep(1)
        type_into("input[inputmode=decimal]", amount, 0)
        if memo: type_into("textarea", memo)
        click("//button[text()='Preview']")
        wait_text(paid_from, 60)
        t0 = time.time(); slide("send"); wait_text("Copy txid", 120); return t0

    t0 = time.time(); onboard(SERVER)
    wait_text("0.00000000 YEC", 60); lap("onboarding (new seed, open, first sync)", t0)
    # the addresses
    click("//nav/a[text()='Receive']"); click("//button[@data-receive-row='shielded']"); wait_text("Send YEC here privately")
    addr_z = text_of("code.addr"); assert addr_z.startswith("yregtestsapling1"), addr_z
    click("//button[@data-receive-row='transparent']"); wait_text("Your public Ycash address")
    # the heading flips before the address re-renders: poll the address itself
    for _ in range(50):
        addr_t = text_of("code.addr")
        if not addr_t.startswith("yregtestsapling1"): break
        time.sleep(0.2)
    assert addr_t.startswith("sm") or addr_t.startswith("s1") or addr_t.startswith("t"), addr_t
    print(f"  private {addr_z}\n  public  {addr_t}", flush=True)
    # public funding: 2 YEC
    t0 = time.time(); txid = helper(f"/fund_t?addr={addr_t}&zat=200000000"); print(f"  funded 2 YEC public in {txid}", flush=True)
    home(); sync_until("2.00000000 YEC"); lap("2 YEC public seen (helper answered → balance)", t0)
    # a public send to the node
    node_t = helper("/address")
    t0 = send_yec(node_t, "0.5", "", "your public balance"); lap("public send 0.5 YEC: confirm → Sent", t0)
    click("//button[text()='Done']")
    # private funding: 1.5 YEC
    t0 = time.time(); txid = helper(f"/fund?addr={addr_z}&zat=150000000"); print(f"  funded 1.5 YEC private in {txid}", flush=True)
    home(); sync_until("1.50000000 YEC"); lap("1.5 YEC private seen (helper answered → balance)", t0)
    # history
    click("//nav/a[text()='History']"); wait_text("received private YEC", 30); wait_text("sent YEC"); wait_text("received YEC")
    rows = req("POST", S + "/elements", {"using": "css selector", "value": "ul.list li"}); assert len(rows) >= 3, len(rows)
    print(f"  history: {len(rows)} rows", flush=True)
    # the proving files from the helper (the page's ?params= prefilled the Settings field)
    click("//header//a[text()='Settings']"); wait_text("Private sending files")
    wait_text("Not fetched"); t0 = time.time(); click("//button[starts-with(text(),'Fetch')]")
    wait_text("Ready (", 120); lap("fetch params (52 MB from the helper, verified, loaded)", t0)
    # move 0.4 YEC to private (a shield, proved in the worker)
    home(); click("//button[@data-go='move']"); wait_text("Move YEC")
    type_into("input[inputmode=decimal]", "0.4"); click("//button[text()='Preview']"); wait_text("your public balance", 60)
    t0 = time.time(); slide("move"); wait_text("Copy txid", 120); lap("move 0.4 YEC to private: confirm (prove + broadcast) → Moved", t0)
    click("//button[text()='Done']")
    # a private send with a memo to the wallet's own new address
    click("//nav/a[text()='Receive']"); click("//button[@data-receive-row='shielded']"); wait_text("Send YEC here privately"); click("//button[text()='New private address']")
    time.sleep(1); addr_z2 = text_of("code.addr"); assert addr_z2 != addr_z and addr_z2.startswith("yregtestsapling1"), addr_z2
    t0 = send_yec(addr_z2, "0.3", "hello from the web", "your private balance"); lap("private send 0.3 YEC z→z with a memo: confirm (prove + broadcast) → Sent", t0)
    click("//button[text()='Done']")
    # the memo on the pending row (once scanned as received by the same account the store drops
    # it: plan W1a finding 5, so it is checked now, not after the block)
    click("//nav/a[text()='History']"); wait_text("sent private YEC ✉", 30)
    click("//ul[@class='list']/li[1]"); detail = wait_text("txid")
    print("  memo shown on the pending row: " + ("yes" if "hello from the web" in detail else "NO (already scanned as received: W1a finding 5)"), flush=True)
    click("//button[text()='Back']")
    # wait for everything to be mined and the self-send credited (W1a finding 5: the private
    # total is lower by the sent amount until the scan sees the note as received, one sync
    # later), then remember the balances: private = 1.5 + 0.4 − the z→z fee (0.0001)
    t0 = time.time(); home(); sync_until("", 180, pred=lambda t: "pending" not in t and "1.8999" in t)
    before = body_text(); lap("everything mined and credited (no pending line)", t0)
    priv = [l for l in before.splitlines() if l.endswith("YEC")]
    print(f"  balances: {priv}", flush=True)
    # reload → unlock → the same balances from OPFS
    t0 = time.time(); req("POST", S + "/url", {"url": PAGE}); unlock()
    for line in priv: wait_text(line, 60)
    lap("reload → unlock → balances back", t0)
    # Yellowback: the tab only where YED is armed (yew #122); there no vault, nothing claimable, the mint gate
    if MINT or "Yellowback" in req("POST", S + "/execute/sync", {"script": "return document.querySelector('nav').innerText", "args": []}):
        click("//nav/a[text()='Yellowback']"); wait_text("No open vault"); wait_text("$0.00")
        # A closed gate reads as the node's reason ("halted …") or, since upgrade/vault's plain-language
        # halts, as core/src/build/terms.rs WAITING_FOR_PRICE on an unarmed cluster.
        closed = ("halted", "Waiting for a price")
        click("//button[text()='Mint']")
        gate = wait_text("Minting is open", 30) if MINT else wait_text(" or ".join(closed), 30, pred=lambda t: any(k in t for k in closed))
        print("  mint: " + next(l for l in gate.splitlines() if any(k in l for k in ("Minting is open",) + closed)), flush=True)
        click("//nav/a[text()='Yellowback']"); wait_text("No open vault"); click("//button[text()='Claimable']")
        # a shared cluster may hold other wallets' claimable vaults (an earlier --mint run's, left unredeemed)
        cl = wait_text("", 30, pred=lambda t: "Nothing is claimable right now." in t or " debt · " in t)
        print("  claimable: " + ("nothing" if "Nothing is claimable" in cl else f"{cl.count(' debt · ')} vault(s) of other wallets"), flush=True)
    if MINT: walk_mint(lap, home, sync_until, helper, addr_t)
    print(f"smoke ok (kind{', mint' if MINT else ''}, {PAGE}): {time.time() - t_all:.0f}s total")
    for what, secs in timings: print(f"  {secs:6.1f}s  {what}")

def walk_mint(lap, home, sync_until, helper, addr_t):
    """The YED walk on an ARMED cluster (ycash-infra K0c): mint the minimum, show the vault, send
    1 YED to the node and get it back, redeem. The collateral is public YEC: 6 YEC at the personas'
    $50 (300 % of $100, class A) plus the 0.5 YEC enforcement fee floor and the network fee."""
    def rows_of(t, labels):
        """A preview card's rows: innerText puts a label and its value on consecutive lines."""
        lines = t.splitlines(); out = []
        for i, l in enumerate(lines):
            if l.startswith(labels): out.append(l if ":" in l or i + 1 >= len(lines) else f"{l} {lines[i + 1]}")
        return " · ".join(out)
    def public_yec(t):
        # the home card: the private row, then the public row (innerText may keep the label on the line)
        amounts = [float(m.group(1)) for m in (re.fullmatch(r"(?:Public|Private)?\s*(\d+\.\d{8}) YEC", l.strip()) for l in t.splitlines()) if m]
        return amounts[-1] if len(amounts) >= 2 else 0.0
    t0 = time.time(); txid = helper(f"/fund_t?addr={addr_t}&zat=800000000"); print(f"  funded 8 YEC more public in {txid}", flush=True)
    home(); sync_until("", 180, pred=lambda t: public_yec(t) >= 8.0 and "pending" not in t); lap("8 YEC public seen (for the collateral)", t0)
    # the mint: $100.00 (MIN_MINT) for 48 blocks (class A); the estimate, the carrier, the MINT
    click("//nav/a[text()='Yellowback']"); wait_text("No open vault"); click("//button[text()='Mint']"); wait_text("Minting is open", 30)
    type_into("input[inputmode=decimal]", "100.00"); type_into("input[type=number]", "48")
    t0 = time.time(); click("//button[text()='Estimate']"); est = wait_text("Collateral to lock", 60)
    print("  estimate: " + rows_of(est, ("Collateral to lock", "Term class", "Enforcement fee", "Total from")), flush=True)
    m = re.search(r"Collateral to lock\n(\d+\.\d{8}) YEC", est); assert m, est
    collateral = m.group(1)   # the price walks (the personas' ±10 % band): 6 YEC at $50, class A
    click("//button[starts-with(text(),'Start')]"); wait_text("Step 1 of 2", 60)
    slide("fund"); wait_text("Step 2 of 2", 120); lap("mint: estimate → carrier funded (step 1 broadcast)", t0)
    # mint_finish stages the MINT once a sync has seen the carrier confirm: sync from Home, then
    # "Check the carrier" on the Mint screen (the vm keeps the mint across screens)
    t0 = time.time(); end = time.time() + 240
    while True:
        if time.time() > end: raise SystemExit(f"the MINT never became stageable; page:\n{body_text()}")
        home(); click("//button[text()='Sync']", 30); wait_text("Syncing…", 60, absent=True)
        click("//nav/a[text()='Yellowback']"); click("//button[text()='Mint']"); wait_text("Step 2 of 2", 30)
        if "Slide to mint" in body_text(): break
        try: click("//button[text()='Check the carrier']", 2)
        except SystemExit: pass
        time.sleep(2)
        if "Slide to mint" in body_text(): break
    slide("mint"); wait_text("MAIN_SENT", 60); lap("mint: carrier confirmed (after a sync) → MINT broadcast (MAIN_SENT)", t0)
    # DONE once a sync has seen the MINT confirm; "Check the carrier" re-reads the row
    t0 = time.time(); end = time.time() + 240
    while True:
        if time.time() > end: raise SystemExit(f"the mint never reached DONE; page:\n{body_text()}")
        home(); click("//button[text()='Sync']", 30); wait_text("Syncing…", 60, absent=True)
        click("//nav/a[text()='Yellowback']"); click("//button[text()='Mint']"); time.sleep(1)
        try: click("//button[text()='Check the carrier']", 2)
        except SystemExit: pass
        time.sleep(2)
        if "Minted $100.00" in body_text(): break
    minted = body_text(); lap("mint: MINT confirmed (after a sync) → Minted", t0)
    print("  " + next(l for l in minted.splitlines() if l.startswith("Minted")), flush=True)
    click("//button[text()='Done']")
    # the vault row
    row = wait_text(f"$100.00 · {collateral} YEC", 60)
    vault_lines = [l for l in row.splitlines() if "class A" in l or "$100.00 · " in l]
    print("  vault: " + " / ".join(vault_lines[:2]), flush=True)
    home(); sync_until("$100.00", 180, pred=lambda t: "$100.00" in t and "pending" not in t)
    # 1 YED to the node, 1 YED back (the redeem burns the whole debt)
    node_ye = helper("/yed_address")
    click("//nav/a[text()='Send']"); wait_text("Preview"); click("//div[@class='seg']/button[text()='YED']")
    type_into("input[type=text]", node_ye, 0); click("//h2[text()='Send']"); type_into("input[inputmode=decimal]", "1.00", 0)
    click("//button[text()='Preview']"); wait_text("Node verdict", 60)
    t0 = time.time(); slide("send"); wait_text("Copy txid", 120); lap("send 1 YED to the node: confirm → Sent", t0)
    click("//button[text()='Done']")
    home(); sync_until("$99.00", 180, pred=lambda t: "$99.00" in t and "pending" not in t)
    click("//nav/a[text()='Receive']"); click("//button[@data-receive-row='yed']"); wait_text("Send YED here")
    for _ in range(50):
        addr_ye = text_of("code.addr")
        if addr_ye.startswith("yr"): break
        time.sleep(0.2)
    assert addr_ye.startswith("yr"), addr_ye
    t0 = time.time(); txid = helper(f"/fund_yed?addr={addr_ye}&cents=100"); print(f"  the node sent 1 YED back in {txid}", flush=True)
    home(); sync_until("$100.00", 180, pred=lambda t: "$100.00" in t and "pending" not in t); lap("1 YED back from the node seen", t0)
    # the redeem (before the lock: early, with the class fee)
    click("//nav/a[text()='Yellowback']"); wait_text(f"$100.00 · {collateral} YEC"); click("//ul[@class='list']/li[1]"); wait_text(f"minted against {collateral} YEC")
    t0 = time.time(); click("//button[text()='Preview the redeem']"); pre = wait_text("YED burned", 60)
    print("  redeem: " + rows_of(pre, ("Redeem", "YED burned", "Collateral returned", "Enforcement fee", "Before the lock")), flush=True)
    slide("redeem"); wait_text("Vault redeemed", 120); lap("redeem: preview → confirm → Vault redeemed", t0)
    click("//button[text()='Done']")
    # the vault closes once a sync has seen the redeem confirm
    end = time.time() + 180
    while "No open vault" not in body_text():
        if time.time() > end: raise SystemExit(f"the vault never closed; page:\n{body_text()}")
        home(); click("//button[text()='Sync']", 30); wait_text("Syncing…", 60, absent=True); click("//nav/a[text()='Yellowback']"); time.sleep(1.5)
    wait_text("1 closed")
    home(); sync_until("$0.00", 180, pred=lambda t: "$0.00" in t and "pending" not in t)
    print("  after the redeem: " + " · ".join(l for l in body_text().splitlines() if l.endswith("YEC") or l.startswith("$")), flush=True)

try:
    walk_kind() if KIND else walk_mock()
finally:
    req("DELETE", S)
