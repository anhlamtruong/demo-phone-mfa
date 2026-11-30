"""QR code bridge: generate otpauth QR codes and verify AuthN8 imports.

Uses segno (pure-Python, zero-dependency QR encoder) if available,
otherwise falls back to the qrcode library. Both produce a PNG via PIL.
If neither is importable the module still loads — only _qr_to_base64_png
raises at call time, so tests that don't render QR images still pass.
"""

import base64
import io
import json
import time
from urllib.parse import quote, urlencode, urljoin
from urllib.request import Request, urlopen


def generate_otpauth_uri(issuer: str, account: str, secret: str,
                         digits: int = 6, period: int = 30,
                         algorithm: str = "sha1") -> str:
    label = f"{quote(issuer, safe='')}:{quote(account, safe='')}"
    params = urlencode({
        "secret": secret,
        "issuer": issuer,
        "digits": str(digits),
        "period": str(period),
        "algorithm": algorithm.upper(),
    })
    return f"otpauth://totp/{label}?{params}"


def _qr_to_base64_png(data: str, box_size: int = 10) -> str:
    """Render *data* as a QR-code PNG and return its base-64 encoding."""
    try:
        import segno
        buf = io.BytesIO()
        segno.make(data).save(buf, kind="png", scale=box_size, border=4)
        return base64.b64encode(buf.getvalue()).decode()
    except ImportError:
        pass
    try:
        import qrcode
        img = qrcode.make(data, box_size=box_size, border=4)
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        return base64.b64encode(buf.getvalue()).decode()
    except ImportError:
        pass
    raise ImportError(
        "QR generation requires either 'segno' or 'qrcode' — "
        "install one with: pip install segno"
    )


def generate_qr_html(uri: str, issuer: str, account: str) -> str:
    png_b64 = _qr_to_base64_png(uri)
    return f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Scan with AuthN8 — {issuer}</title>
<style>
  * {{ margin: 0; padding: 0; box-sizing: border-box; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
         background: #fff; display: flex; justify-content: center; align-items: center;
         min-height: 100vh; color: #1a1a1a; }}
  .card {{ text-align: center; padding: 40px; max-width: 520px; }}
  h1 {{ font-size: 24px; margin-bottom: 8px; }}
  .account {{ font-size: 16px; color: #666; margin-bottom: 24px; }}
  .qr {{ margin: 0 auto 24px; }}
  .qr img {{ width: 400px; height: 400px; image-rendering: pixelated; }}
  .instructions {{ text-align: left; background: #f5f5f5; border-radius: 8px;
                   padding: 16px 20px; font-size: 14px; line-height: 1.6; }}
  .instructions h2 {{ font-size: 15px; margin-bottom: 8px; }}
  .instructions ol {{ padding-left: 20px; }}
  .instructions li {{ margin-bottom: 4px; }}
  .divider {{ margin: 12px 0; border-top: 1px solid #ddd; }}
</style></head>
<body>
<div class="card">
  <h1>Scan with AuthN8</h1>
  <p class="account">{issuer} &mdash; {account}</p>
  <div class="qr"><img src="data:image/png;base64,{png_b64}" alt="QR code"></div>
  <div class="instructions">
    <h2>Option A — AuthN8 Chrome Extension</h2>
    <ol>
      <li>Click the AuthN8 extension icon in Chrome</li>
      <li>Select <strong>"Scan this page"</strong></li>
      <li>The account will appear in your AuthN8 dashboard</li>
    </ol>
    <div class="divider"></div>
    <h2>Option B — AuthN8 Mobile App</h2>
    <ol>
      <li>Open AuthN8 on your phone</li>
      <li>Tap <strong>+</strong> &rarr; <strong>Scan QR code</strong></li>
      <li>Point your camera at the QR code above</li>
    </ol>
  </div>
</div>
<div id="otpauth-uri" style="display:none">{uri}</div>
</body></html>"""


def show_qr_in_browser(page, issuer: str, account: str, secret: str,
                       digits: int = 6, period: int = 30,
                       algorithm: str = "sha1") -> str:
    uri = generate_otpauth_uri(issuer, account, secret, digits, period, algorithm)
    html = generate_qr_html(uri, issuer, account)
    page.set_content(html)
    page.wait_for_load_state("domcontentloaded")
    return uri


def verify_authn8_import(api_key: str, account_name: str,
                         timeout: int = 60, poll_interval: int = 5,
                         base_url: str = "https://api.authn8.com/api/v1") -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            req = Request(
                urljoin(base_url + "/", "accounts"),
                headers={"Authorization": f"Bearer {api_key}",
                         "Accept": "application/json"},
            )
            with urlopen(req, timeout=10) as resp:
                data = json.loads(resp.read())
            accounts = (data if isinstance(data, list)
                        else data.get("accounts", data.get("data", [])))
            for acct in accounts:
                name = acct.get("name", "")
                if (account_name.casefold() in name.casefold()
                        or name.casefold() in account_name.casefold()):
                    return True
        except Exception:
            pass
        if time.monotonic() + poll_interval > deadline:
            break
        time.sleep(poll_interval)
    return False
