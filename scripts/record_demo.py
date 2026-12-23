r"""Record the captioned backup demo (real browser session) and key screenshots.

Records the live Streamlit dashboard driving a clean local Hardhat state with
Playwright (system Microsoft Edge, channel="msedge"), injects a caption bar and
pointer halo purely for the recording, saves key PNG screenshots, and converts
the browser recording to H.264 MP4 with imageio-ffmpeg.

Usage (Hardhat node must already be running on http://127.0.0.1:8545):
    .\.venv\Scripts\python.exe scripts\reset_demo.py
    .\.venv\Scripts\python.exe scripts\record_demo.py

The script starts its own Streamlit server on a private port and stops it at
the end. The dashboard state is left fully attested (row 95145, restored).
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

import imageio_ffmpeg
from playwright.sync_api import Page, sync_playwright

ROOT = Path(__file__).resolve().parents[1]
OUT_DIR = ROOT / "docs" / "demo"
SHOT_DIR = OUT_DIR / "screenshots"
PORT = 8503
URL = f"http://127.0.0.1:{PORT}"
VIEWPORT = {"width": 1600, "height": 1000}

CAPTION_JS = r"""
() => {
  const style = document.createElement('style');
  style.textContent = `
    #avr-demo-caption {
      position: fixed; left: 50%; bottom: 22px; transform: translateX(-50%);
      max-width: 1280px; box-sizing: border-box;
      background: rgba(11, 31, 51, 0.94); color: #ffffff;
      border: 1px solid rgba(56, 189, 248, 0.65); border-left: 5px solid #38bdf8;
      border-radius: 12px; padding: 13px 22px 14px 22px;
      font-family: 'Segoe UI', Arial, sans-serif; font-size: 19px; line-height: 1.32;
      z-index: 2147483646; pointer-events: none; opacity: 0; transition: opacity .25s;
      box-shadow: 0 8px 28px rgba(0, 0, 0, .38);
    }
    #avr-demo-caption .avr-cap-step {
      font-size: 12.5px; font-weight: 700; letter-spacing: .09em;
      color: #7dd3fc; text-transform: uppercase; margin-bottom: 3px;
    }
    #avr-demo-caption .avr-cap-sub { color: #dbeafe; font-size: 16.5px; margin-top: 2px; }
    #avr-demo-cursor {
      position: fixed; left: -60px; top: -60px; width: 22px; height: 22px;
      margin: -11px 0 0 -11px; border-radius: 50%; background: #fbbf24;
      border: 2px solid #ffffff; box-shadow: 0 2px 10px rgba(0,0,0,.55);
      z-index: 2147483647; pointer-events: none; opacity: 0;
      transition: transform .07s ease, background .07s ease;
    }
    #avr-demo-cursor.down { transform: scale(0.72); background: #fb923c; }
  `;
  document.head.appendChild(style);

  const cap = document.createElement('div');
  cap.id = 'avr-demo-caption';
  cap.innerHTML = '<div class="avr-cap-step"></div><div class="avr-cap-text"></div><div class="avr-cap-sub"></div>';
  document.body.appendChild(cap);

  const cur = document.createElement('div');
  cur.id = 'avr-demo-cursor';
  document.body.appendChild(cur);

  document.addEventListener('mousemove', (e) => {
    cur.style.left = e.clientX + 'px';
    cur.style.top = e.clientY + 'px';
    cur.style.opacity = '1';
  }, true);
  document.addEventListener('mousedown', () => cur.classList.add('down'), true);
  document.addEventListener('mouseup', () => cur.classList.remove('down'), true);

  window.__avrCaption = (step, text, sub) => {
    cap.querySelector('.avr-cap-step').textContent = step || '';
    cap.querySelector('.avr-cap-text').textContent = text || '';
    const s = cap.querySelector('.avr-cap-sub');
    s.textContent = sub || '';
    s.style.display = sub ? 'block' : 'none';
    cap.style.opacity = '1';
  };
  window.__avrToggleOverlay = (show) => {
    cap.style.display = show ? 'block' : 'none';
    cur.style.display = show ? 'block' : 'none';
  };
}
"""


def log(msg: str) -> None:
    print(f"[record_demo] {msg}", flush=True)


class Recorder:
    def __init__(self, page: Page):
        self.page = page
        self.shot_idx = 0

    # ---- overlays / captions ----
    def caption(self, step: str, text: str, sub: str = "") -> None:
        self.page.evaluate("([s, t, u]) => window.__avrCaption(s, t, u)", [step, text, sub])

    def shot(self, name: str, full_page: bool = False) -> None:
        self.page.evaluate("() => window.__avrToggleOverlay(false)")
        self.page.wait_for_timeout(180)
        out = SHOT_DIR / f"{self.shot_idx:02d}_{name}.png"
        self.page.screenshot(path=str(out), full_page=full_page)
        self.shot_idx += 1
        self.page.evaluate("() => window.__avrToggleOverlay(true)")
        log(f"screenshot {out.name}")

    # ---- interaction helpers ----
    def pause(self, ms: int) -> None:
        self.page.wait_for_timeout(ms)

    def _wheel_to(self, delta: float) -> None:
        if abs(delta) < 25:
            return
        steps = max(1, min(10, int(abs(delta) / 110)))
        for _ in range(steps):
            self.page.mouse.wheel(0, delta / steps)
            self.pause(45)
        self.pause(140)

    def click(self, locator, *, wait_ms: int = 350, scroll: bool = True, force: bool = False) -> None:
        if scroll:
            locator.scroll_into_view_if_needed()
            self.pause(200)
            box = locator.bounding_box()
            if box:
                # Keep click targets in the middle of the viewport, clear of the caption bar.
                cy = box["y"] + box["height"] / 2
                self._wheel_to(cy - VIEWPORT["height"] * 0.46)
            self.pause(250)
        box = locator.bounding_box()
        if box:
            cx, cy = box["x"] + box["width"] / 2, box["y"] + box["height"] / 2
            self.page.mouse.move(cx, cy, steps=16)
            self.pause(wait_ms)
        locator.click(force=force, timeout=20000)

    def scroll_to(self, locator, *, wait_ms: int = 400, anchor: float = 0.22) -> None:
        """Smooth-ish scroll so the target sits near the top of the viewport."""
        locator.scroll_into_view_if_needed()
        self.pause(150)
        box = locator.bounding_box()
        if box:
            self._wheel_to(box["y"] - (VIEWPORT["height"] * anchor))
        self.pause(wait_ms)

    def ensure_tab(self, tab_substr: str) -> None:
        """Make sure a Streamlit tab is the selected one (tabs can reset on rerun)."""
        try:
            tab = self.page.get_by_role("tab", name=tab_substr)
            if tab.count() and tab.first.get_attribute("aria-selected") != "true":
                tab.first.click(timeout=2500)
                self.pause(180)
        except Exception:
            pass

    def wait_visible(self, locator, *, tab: str | None = None, timeout: int = 30000) -> None:
        deadline = time.time() + timeout / 1000.0
        last_exc: Exception | None = None
        while time.time() < deadline:
            try:
                if tab:
                    self.ensure_tab(tab)
                n = locator.count()
                for i in range(n):
                    if locator.nth(i).is_visible():
                        self.pause(300)
                        return
            except Exception as exc:  # DOM replaced during a rerun; retry
                last_exc = exc
            self.pause(180)
        raise TimeoutError(f"wait_visible timed out (tab={tab!r}, last_exc={last_exc!r})")

    def wait_text(self, text: str, *, timeout: int = 30000, exact: bool = False, tab: str | None = None) -> None:
        self.wait_visible(self.page.get_by_text(text, exact=exact), tab=tab, timeout=timeout)

    def wait_verification(self, passed: bool, *, timeout: int = 30000) -> None:
        label = "VERIFICATION PASSED" if passed else "VERIFICATION FAILED"
        self.wait_visible(self.page.locator("h3", has_text=label), tab="Audit", timeout=timeout)


def start_streamlit() -> subprocess.Popen:
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    cmd = [
        sys.executable, "-m", "streamlit", "run", "ui/streamlit_app.py",
        "--server.port", str(PORT),
        "--server.headless", "true",
        "--server.fileWatcherType", "none",
        "--browser.gatherUsageStats", "false",
    ]
    log("starting Streamlit on port %d" % PORT)
    proc = subprocess.Popen(cmd, cwd=str(ROOT), env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.time() + 60
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError("Streamlit exited early")
        try:
            with urllib.request.urlopen(f"{URL}/_stcore/health", timeout=2) as r:
                if r.status == 200 and r.read().decode().strip() == "ok":
                    log("Streamlit is healthy")
                    return proc
        except Exception:
            time.sleep(0.5)
    stop_process(proc)
    raise RuntimeError("Streamlit did not become healthy in time")


def stop_process(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    try:
        if os.name == "nt":
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True, timeout=20)
        else:
            proc.terminate()
    except Exception:
        pass
    try:
        proc.wait(timeout=10)
    except Exception:
        pass


def main() -> int:
    # Preconditions: clean state + healthy node.
    try:
        with urllib.request.urlopen(
            urllib.request.Request(
                "http://127.0.0.1:8545",
                data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []}).encode(),
                headers={"Content-Type": "application/json"},
            ),
            timeout=4,
        ) as r:
            info = json.loads(r.read().decode())
            if info.get("result") != "0x7a69":
                raise RuntimeError(f"unexpected chain id: {info}")
    except Exception as exc:
        print("Hardhat node is not reachable on http://127.0.0.1:8545:", exc)
        print("Start it with: cd chain && npx hardhat node, then run scripts/reset_demo.py first.")
        return 2

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    if SHOT_DIR.exists():
        shutil.rmtree(SHOT_DIR)
    SHOT_DIR.mkdir(parents=True, exist_ok=True)
    for stale in OUT_DIR.glob("AVR_backup_demo.*"):
        stale.unlink()

    proc = start_streamlit()
    tmp_video_dir = Path(tempfile.mkdtemp(prefix="avr_video_"))
    success = False
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(
                channel="msedge",
                headless=True,
                args=["--force-device-scale-factor=1", "--hide-scrollbars=false", "--disable-infobars"],
            )
            ctx = browser.new_context(
                viewport=VIEWPORT,
                screen=VIEWPORT,
                device_scale_factor=1,
                record_video_dir=str(tmp_video_dir),
                record_video_size=VIEWPORT,
                locale="en-GB",
            )
            page = ctx.new_page()
            page.set_default_timeout(30000)
            rec = Recorder(page)

            log("opening dashboard")
            page.goto(URL, wait_until="domcontentloaded")
            page.evaluate(CAPTION_JS)
            rec.wait_text("Select a held-out BODMAS test sample", timeout=60000)
            rec.wait_text("Local chain:", timeout=30000)
            rec.pause(1200)

            # ------------------------------------------------------------------
            # 1. Detect & attest
            # ------------------------------------------------------------------
            rec.caption(
                "1 · Detect & Attest (Tab 1)",
                "Held-out BODMAS sample: row 95145, malicious / autoit.",
                "Three CPU-only detectors score the 2,381 pre-extracted static features off-chain — no binary is used.",
            )
            rec.pause(5200)
            rec.scroll_to(page.get_by_text("Detector results (off-chain)").first, wait_ms=500)
            rec.pause(4200)
            rec.shot("detect_three_detectors")

            # Continue down to evidence / attest controls
            rec.scroll_to(page.get_by_text("Publish", exact=True).first, wait_ms=500)
            rec.caption(
                "1 · Detect & Attest (Tab 1)",
                "Click “Attest on local chain · 3 transactions”.",
                "Each detector account submits one attestation: verdict, confidence (bps), model ID and evidenceHash.",
            )
            rec.pause(3200)
            attest = page.get_by_role("button", name="Attest on local chain", exact=False)
            rec.click(attest)
            rec.wait_text("On-chain registry state", timeout=45000, tab="Detect")
            page.wait_for_selector(".verdict-banner.verdict-malicious", timeout=45000)
            rec.pause(600)

            rec.scroll_to(page.locator(".verdict-banner").first, wait_ms=600)
            rec.caption(
                "1 · Detect & Attest (Tab 1)",
                "Finalised: MALICIOUS · 2-of-3 quorum · 3 malicious / 0 benign votes.",
                "The contract set the outcome on the second matching attestation; the third is stored for audit only.",
            )
            rec.pause(6200)
            rec.shot("attested_onchain_verdict")

            rec.scroll_to(page.get_by_text("Transactions from this session").first, wait_ms=500)
            rec.caption(
                "1 · Detect & Attest (Tab 1)",
                "3 real Hardhat transactions — one per registered detector.",
                "The second transaction emits VerdictFinalized. Gas used and events come from the mined receipts.",
            )
            rec.pause(6200)
            rec.shot("attested_transactions")

            expander = page.get_by_text("Off-chain evidence files and hash commitments", exact=False).first
            rec.scroll_to(expander, wait_ms=400)
            rec.caption(
                "1 · Detect & Attest (Tab 1)",
                "Off-chain evidence is bound to the chain by keccak256 commitments.",
                "Exact canonical-JSON bytes are hashed; only the 32-byte hash is stored on-chain.",
            )
            rec.click(expander)
            details = page.locator(
                "details", has=page.locator("summary", has_text="Off-chain evidence files and hash commitments")
            ).first
            details.locator("xpath=self::*[@open]").wait_for(state="attached", timeout=20000)
            rec.wait_text("Verifier recomputes keccak256", timeout=20000, tab="Detect")
            rec.pause(500)
            rec.scroll_to(details, wait_ms=500)
            rec.pause(5200)
            rec.shot("evidence_hashes")

            verified = page.get_by_text("Verified: on-chain quorum state", exact=False).first
            rec.scroll_to(verified, wait_ms=500)
            rec.pause(4300)

            central_btn = page.get_by_role("button", name="Attest in centralized baseline", exact=False)
            rec.scroll_to(central_btn, wait_ms=500)
            rec.caption(
                "1 · Detect & Attest (Tab 1)",
                "Comparison: write the same detections to the centralized SQLite baseline.",
                "One trusted operator, no gas, no independent anchor.",
            )
            rec.pause(2800)
            rec.click(central_btn)
            rec.wait_text("Served verdict", timeout=45000, tab="Detect")
            rec.pause(700)
            rec.scroll_to(page.get_by_text("Served verdict").first, wait_ms=500)
            rec.pause(4200)
            rec.shot("centralized_attested")

            # ------------------------------------------------------------------
            # 2. Audit & tamper
            # ------------------------------------------------------------------
            rec.caption(
                "2 · Audit & Tamper (Tab 2)",
                "Verifier recomputes every evidence hash and compares against the chain.",
                "The same sample now passes all checks.",
            )
            rec.click(page.get_by_role("tab", name="2 · Audit & Tamper", exact=False))
            rec.wait_verification(True, timeout=45000)
            rec.pause(500)
            rec.scroll_to(page.locator("h3", has_text="VERIFICATION PASSED").first, wait_ms=500)
            rec.pause(5200)
            rec.shot("audit_passed")

            tamper_ev = page.get_by_role("button", name="Tamper evidence JSON", exact=False)
            rec.scroll_to(tamper_ev, wait_ms=500)
            rec.caption(
                "2 · Audit & Tamper (Tab 2)",
                "Tamper one off-chain evidence JSON file (flip a probability field).",
                "The on-chain attestation and verdict cannot be edited by this operation.",
            )
            rec.pause(3000)
            rec.click(tamper_ev)
            rec.wait_verification(False)
            rec.scroll_to(page.locator("h3", has_text="VERIFICATION FAILED").first, wait_ms=500)
            rec.pause(1000)
            rec.caption(
                "2 · Audit & Tamper (Tab 2)",
                "Caught: evidence_hash_mismatch. Verifier fails closed.",
                "Recomputed keccak256 of the edited file ≠ the evidenceHash the detector attested on-chain.",
            )
            rec.pause(3800)
            rec.shot("tampered_evidence_detected")

            restore = page.get_by_role("button", name="Restore off-chain files", exact=False)
            rec.click(restore)
            rec.wait_verification(True)
            rec.pause(500)
            rec.scroll_to(page.locator("h3", has_text="VERIFICATION PASSED").first, wait_ms=400)
            rec.caption(
                "2 · Audit & Tamper (Tab 2)",
                "Restored from local backup — verification passes again.",
                "The on-chain anchor never changed; the verifier recomputes and the restored bytes match.",
            )
            rec.pause(3200)

            tamper_sum = page.get_by_role("button", name="Tamper summary verdict", exact=False)
            rec.scroll_to(tamper_sum, wait_ms=500)
            rec.caption(
                "2 · Audit & Tamper (Tab 2)",
                "Now tamper the off-chain summary verdict (flip it 1 → 0).",
                "Only the mirror changes; the on-chain verdict is untouched.",
            )
            rec.pause(3000)
            rec.click(tamper_sum)
            rec.wait_verification(False)
            rec.pause(350)
            rec.caption(
                "2 · Audit & Tamper (Tab 2)",
                "Caught: offchain_summary_mismatch. Verifier fails closed.",
                "The chain still says malicious; the verifier refuses to trust the edited summary.",
            )
            rec.pause(4000)
            rec.shot("tampered_summary_detected")

            restore = page.get_by_role("button", name="Restore off-chain files", exact=False)
            rec.click(restore)
            rec.wait_verification(True)
            rec.pause(500)
            rec.scroll_to(page.locator("h3", has_text="VERIFICATION PASSED").first, wait_ms=400)
            rec.caption(
                "2 · Audit & Tamper (Tab 2)",
                "Restored — the off-chain summary agrees with the chain again.",
                "Verification passes; the authoritative verdict was never editable.",
            )
            rec.pause(3200)

            delete_btn = page.get_by_role("button", name="Delete evidence file", exact=False)
            rec.scroll_to(delete_btn, wait_ms=500)
            rec.caption(
                "2 · Audit & Tamper (Tab 2)",
                "Delete one off-chain evidence file.",
                "An availability failure cannot forge a verdict — but verification must fail closed.",
            )
            rec.pause(3000)
            rec.click(delete_btn)
            rec.wait_verification(False)
            rec.pause(350)
            rec.caption(
                "2 · Audit & Tamper (Tab 2)",
                "Caught: missing_evidence. The verifier does not pretend the evidence exists.",
                "The on-chain verdict still exists; restoring the file returns to a verified state.",
            )
            rec.pause(3000)
            rec.shot("deleted_evidence_detected")

            restore = page.get_by_role("button", name="Restore off-chain files", exact=False)
            rec.click(restore)
            rec.wait_verification(True)
            rec.pause(500)
            rec.scroll_to(page.locator("h3", has_text="VERIFICATION PASSED").first, wait_ms=400)
            rec.caption(
                "2 · Audit & Tamper (Tab 2)",
                "Restored — verification passes again; availability is back.",
                "Deletion did not forge anything; it only made the evidence temporarily unverifiable.",
            )
            rec.pause(2800)

            # Access-control probes
            probe_unauth = page.get_by_role("button", name="Attempt attestation from unregistered account", exact=False)
            rec.scroll_to(page.get_by_text("Contract access-control probes").first, wait_ms=500)
            rec.caption(
                "3 · Contract access-control probes",
                "An unregistered account calls attest(...) directly from the frontend.",
                "Only the three fixed detector addresses are accepted; there is no owner or admin function.",
            )
            rec.pause(3200)
            rec.click(probe_unauth)
            rec.wait_text("Rejected by contract as expected: Reverted: not detector", timeout=30000, tab="Audit")
            rec.pause(700)
            rec.scroll_to(page.get_by_text("Rejected by contract as expected: Reverted: not detector").first, wait_ms=500)
            rec.pause(4300)
            rec.shot("probe_unauthorized_reverts")

            probe_dup = page.get_by_role("button", name="Attempt duplicate attestation from a detector", exact=False)
            rec.caption(
                "3 · Contract access-control probes",
                "A registered detector tries to attest the same sample twice.",
                "The contract enforces exactly one attestation per detector per sample.",
            )
            rec.click(probe_dup)
            rec.wait_text("Rejected by contract as expected: Reverted: already attested", timeout=30000, tab="Audit")
            rec.pause(700)
            rec.scroll_to(
                page.get_by_text("Rejected by contract as expected: Reverted: already attested").first,
                wait_ms=500,
            )
            rec.pause(4300)
            rec.shot("probe_duplicate_reverts")

            # Centralized tamper
            tamper_central = page.get_by_role("button", name="Tamper centralized verdict", exact=False)
            rec.scroll_to(page.get_by_text("Centralized baseline comparison").first, wait_ms=500)
            rec.caption(
                "4 · Centralized baseline comparison",
                "The centralized operator silently flips its served verdict (1 → 0).",
                "Clients receive BENIGN with no error; only our external audit exposes the contradiction.",
            )
            rec.pause(3200)
            rec.click(tamper_central)
            rec.wait_text("contradicts its own stored attestation rows", timeout=30000, tab="Audit")
            rec.pause(700)
            rec.scroll_to(page.get_by_text("Baseline serves").first, wait_ms=500)
            rec.caption(
                "4 · Centralized baseline comparison",
                "Baseline now serves BENIGN, while its own attestation rows imply malicious.",
                "Tampered / inconsistent: YES. Only our external audit comparison exposes the contradiction.",
            )
            rec.pause(5200)
            rec.shot("centralized_tamper_undetected")

            restore_central = page.get_by_role("button", name="Restore centralized verdict", exact=False)
            rec.click(restore_central)
            rec.wait_text("currently agrees with its own rows", timeout=30000, tab="Audit")
            rec.pause(500)
            rec.pause(1800)
            rec.caption(
                "4 · Centralized baseline comparison",
                "Restored — the baseline agrees with its own rows again.",
                "Nothing in it detected or blocked the operator's silent edit; that is the gap AVR closes.",
            )
            rec.pause(2800)

            # ------------------------------------------------------------------
            # 5. Evaluation tab
            # ------------------------------------------------------------------
            rec.caption(
                "5 · Evaluation (Tab 3)",
                "Saved results: held-out detection metrics — read directly from experiments/results/.",
                "Honest headline: 2-of-3 quorum F1 0.9943 is below LightGBM F1 0.9969 on 26,888 test samples.",
            )
            rec.click(page.get_by_role("tab", name="3 · Evaluation", exact=False))
            rec.wait_text("Detection on held-out BODMAS test split", timeout=30000, tab="Evaluation")
            rec.scroll_to(page.get_by_text("Detection on held-out BODMAS test split").first, wait_ms=500, anchor=0.12)
            rec.pause(5800)
            rec.shot("evaluation_ml_metrics")

            rec.wait_text("Systems benchmark", timeout=20000, tab="Evaluation")
            rec.caption(
                "5 · Evaluation (Tab 3)",
                "Systems benchmark (N = 50 held-out samples): AVR on-chain vs centralized SQLite.",
                "Local Hardhat automine: 396,423 gas/sample; median time-to-verdict 31.2 ms vs 4.4 ms; 11.1 vs 125.7 samples/s.",
            )
            rec.scroll_to(page.get_by_text("Systems benchmark", exact=False).first, wait_ms=500, anchor=0.10)
            rec.pause(6200)
            rec.shot("evaluation_benchmark")

            rec.wait_text("Security and tamper-evidence checks", timeout=20000, tab="Evaluation")
            rec.caption(
                "5 · Evaluation (Tab 3)",
                "Security and tamper checks: 7/7 pass.",
                "T1–T7 cover unauthorised and duplicate writes, evidence/summary edits, deletion, a lying detector and a 1–1 split.",
            )
            rec.scroll_to(page.get_by_text("Security and tamper-evidence checks", exact=False).first, wait_ms=500, anchor=0.085)
            rec.pause(6300)
            rec.shot("evaluation_security_checks")

            rec.caption(
                "End of backup demo",
                "AVR — quorum-attested, evidence-anchored verdict registry.",
                "Full report, slides, live demo script and saved results JSON/CSV are in the submission package.",
            )
            rec.pause(5000)

            video = page.video
            log("closing browser context to finalise video")
            ctx.close()
            browser.close()
            webm_path = Path(video.path())
            log(f"Playwright video: {webm_path} ({webm_path.stat().st_size:,} bytes)")

        # Convert to H.264 MP4 (faststart, yuv420p, no audio); trim the blank startup segment.
        ffmpeg = imageio_ffmpeg.get_ffmpeg_exe()
        mp4_path = OUT_DIR / "AVR_backup_demo.mp4"
        trim_start = 0.0
        try:
            probe = subprocess.run(
                [ffmpeg, "-hide_banner", "-i", str(webm_path), "-vf", "select='gt(scene,0.04)',showinfo", "-f", "null", "-"],
                capture_output=True, text=True, timeout=180,
            )
            scenes = [float(v) for v in re.findall(r"pts_time:([0-9.]+)", probe.stderr)]
            if scenes:
                trim_start = max(0.0, min(scenes) - 0.5)
        except Exception as exc:
            log(f"scene probe skipped: {exc}")
        log(f"trimming blank startup: {trim_start:.2f} s")
        cmd = [
            ffmpeg, "-y", "-hide_banner", "-loglevel", "error",
            "-ss", f"{trim_start:.2f}", "-i", str(webm_path),
            "-c:v", "libx264", "-preset", "medium", "-crf", "22",
            "-pix_fmt", "yuv420p", "-movflags", "+faststart",
            "-r", "25", str(mp4_path),
        ]
        log("converting to MP4 with imageio-ffmpeg")
        subprocess.run(cmd, check=True)
        log(f"wrote {mp4_path.relative_to(ROOT)} ({mp4_path.stat().st_size:,} bytes)")
        success = True
    finally:
        stop_process(proc)
        shutil.rmtree(tmp_video_dir, ignore_errors=True)

    return 0 if success else 1


if __name__ == "__main__":
    raise SystemExit(main())
