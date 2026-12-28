import os
import sys
import re
import io
import time
import json
import html
import logging
import threading
import hashlib
from pathlib import Path
from urllib.parse import urlparse, urljoin
from collections import OrderedDict
from datetime import datetime

import telebot
import requests

# ============================================================
# CONFIG
# ============================================================
API_TOKEN = os.environ.get('TG_BOT_TOKEN', '8441169709:AAGakib7pC5og8i1OmeSrZYVWYzUhCFc3GQ')

ALLOWED_USERS = {6142661532}
for _u in os.environ.get('TG_ALLOWED_USERS', '').split(','):
    _u = _u.strip()
    if _u.isdigit():
        ALLOWED_USERS.add(int(_u))

# Rate limit: max requests per user per minute
RATE_LIMIT_PER_MIN = 20
_rate_log = {}          # user_id -> [timestamps]
_rate_lock = threading.Lock()

# Session cache per user (giữ cookies giữa các request)
_sessions = {}          # user_id -> requests.Session
_session_lock = threading.Lock()

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)
log = logging.getLogger('bot')

bot = telebot.TeleBot(API_TOKEN, parse_mode='HTML')

# ============================================================
# BROWSER HEADERS
# ============================================================
BROWSER_HEADERS = {
    'User-Agent': (
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) '
        'AppleWebKit/537.36 (KHTML, like Gecko) '
        'Chrome/131.0.0.0 Safari/537.36'
    ),
    'Accept': (
        'text/html,application/xhtml+xml,application/xml;q=0.9,'
        'image/avif,image/webp,image/apng,*/*;q=0.8,'
        'application/signed-exchange;v=b3;q=0.7'
    ),
    'Accept-Language': 'vi-VN,vi;q=0.9,en-US;q=0.8,en;q=0.7',
    'Accept-Encoding': 'gzip, deflate, br, zstd',
    'Sec-Ch-Ua': '"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"',
    'Sec-Ch-Ua-Mobile': '?0',
    'Sec-Ch-Ua-Platform': '"Windows"',
    'Sec-Fetch-Dest': 'document',
    'Sec-Fetch-Mode': 'navigate',
    'Sec-Fetch-Site': 'none',
    'Sec-Fetch-User': '?1',
    'Upgrade-Insecure-Requests': '1',
    'Cache-Control': 'max-age=0',
    'DNT': '1',
}


# ============================================================
# HELPERS
# ============================================================
def is_auth(msg):
    return msg.from_user.id in ALLOWED_USERS


def esc(s):
    return html.escape(s or '', quote=False)


def valid_url(u):
    if not u:
        return False
    try:
        p = urlparse(u)
        return p.scheme in ('http', 'https') and bool(p.netloc)
    except Exception:
        return False


def check_rate(user_id):
    """Return (allowed, remaining, wait_seconds)."""
    now = time.time()
    with _rate_lock:
        hits = _rate_log.setdefault(user_id, [])
        # drop > 60s
        hits[:] = [t for t in hits if now - t < 60]
        if len(hits) >= RATE_LIMIT_PER_MIN:
            wait = 60 - (now - hits[0]) + 1
            return False, 0, wait
        hits.append(now)
        return True, RATE_LIMIT_PER_MIN - len(hits), 0


def get_session(user_id):
    with _session_lock:
        s = _sessions.get(user_id)
        if s is None:
            s = requests.Session()
            s.headers.update(BROWSER_HEADERS)
            _sessions[user_id] = s
        return s


def reset_session(user_id):
    with _session_lock:
        old = _sessions.pop(user_id, None)
        if old:
            try:
                old.close()
            except Exception:
                pass


# ============================================================
# ANTI-BOT DETECTION
# ============================================================
def detect_protection(html_text, status, headers=None):
    """Return dict {protection: str, severity: low/med/high} or None."""
    if status == 403:
        return {'protection': 'HTTP 403 Forbidden (WAF block)', 'severity': 'high'}
    if status == 429:
        return {'protection': 'HTTP 429 Too Many Requests', 'severity': 'high'}
    if status == 503:
        return {'protection': 'HTTP 503 Service Unavailable (likely anti-bot)', 'severity': 'high'}

    low = (html_text or '').lower()

    # Cloudflare
    if 'just a moment' in low and 'cloudflare' in low:
        return {'protection': 'Cloudflare JS Challenge', 'severity': 'high'}
    if 'cf_chl_opt' in low or 'cf-browser-verification' in low:
        return {'protection': 'Cloudflare Challenge Platform', 'severity': 'high'}
    if 'attention required' in low and 'cloudflare' in low:
        return {'protection': 'Cloudflare Attention Required', 'severity': 'high'}

    # CAPTCHA walls
    if 'recaptcha/api' in low or 'g-recaptcha' in low:
        return {'protection': 'Google reCAPTCHA', 'severity': 'high'}
    if 'hcaptcha.com' in low:
        return {'protection': 'hCaptcha', 'severity': 'high'}
    if 'turnstile' in low and 'challenges.cloudflare.com' in low:
        return {'protection': 'Cloudflare Turnstile', 'severity': 'high'}

    # Others
    if 'ddos-guard' in low or 'ddosguard' in low:
        return {'protection': 'DDoS-Guard Challenge', 'severity': 'high'}
    if 'perimeterx' in low or 'px-captcha' in low:
        return {'protection': 'PerimeterX', 'severity': 'high'}
    if 'incapsula' in low or 'incap_ses' in low:
        return {'protection': 'Imperva Incapsula', 'severity': 'high'}
    if 'akamai' in low and 'reference #' in low:
        return {'protection': 'Akamai Bot Manager', 'severity': 'high'}

    return None


# ============================================================
# FETCH — 3 layers
# ============================================================
def fetch_layer1_requests(url, timeout=25, session=None):
    s = session or requests.Session()
    if not session:
        s.headers.update(BROWSER_HEADERS)
    r = s.get(url, timeout=timeout, allow_redirects=True)
    return r.status_code, r.text or '', dict(r.headers), r.url


def fetch_layer2_cloudscraper(url, timeout=40):
    try:
        import cloudscraper
    except ImportError:
        raise RuntimeError('cloudscraper not installed')
    s = cloudscraper.create_scraper(
        browser={'browser': 'chrome', 'platform': 'windows', 'mobile': False},
        delay=1,
    )
    s.headers.update(BROWSER_HEADERS)
    r = s.get(url, timeout=timeout)
    return r.status_code, r.text or '', dict(r.headers), r.url


def fetch_layer3_curl_cffi(url, timeout=25):
    try:
        from curl_cffi import requests as cffi_requests
    except ImportError:
        raise RuntimeError('curl_cffi not installed')
    r = cffi_requests.get(
        url,
        headers=BROWSER_HEADERS,
        timeout=timeout,
        impersonate='chrome131',
        allow_redirects=True,
    )
    return r.status_code, r.text or '', dict(r.headers), str(r.url)


def fetch_smart(url, timeout=25, user_id=None, session=None):
    """
    Try layers 1→2→3. Return:
      (status, body, headers, final_url, layer, error, tried)
    """
    layers = [
        ('requests', lambda: fetch_layer1_requests(url, timeout, session)),
        ('cloudscraper', lambda: fetch_layer2_cloudscraper(url, timeout)),
        ('curl_cffi', lambda: fetch_layer3_curl_cffi(url, timeout)),
    ]
    last = (0, '', {}, url, 'none', 'no layer succeeded', [])
    tried = []

    for name, fn in layers:
        try:
            t0 = time.time()
            status, body, hdrs, final = fn()
            dt = time.time() - t0
            prot = detect_protection(body, status, hdrs)
            tried.append({'layer': name, 'status': status, 'ms': int(dt*1000), 'prot': prot['protection'] if prot else None})

            if status == 200 and prot is None:
                return (status, body, hdrs, final, name, None, tried)

            last = (status, body, hdrs, final, name, (prot['protection'] if prot else f'status={status}'), tried)
            log.info('Layer %s: status=%s prot=%s ms=%d', name, status, prot, dt*1000)
        except RuntimeError as e:
            log.info('Layer %s skip: %s', name, e)
            tried.append({'layer': name, 'error': str(e)})
            last = (0, '', {}, url, name, str(e), tried)
        except Exception as e:
            log.warning('Layer %s error: %s', name, e)
            tried.append({'layer': name, 'error': str(e)})
            last = (0, '', {}, url, name, str(e), tried)

    return last


# ============================================================
# HTML PARSING
# ============================================================
def parse_metadata(html_text, base_url):
    """Extract title, meta, links, images, scripts."""
    import re as _re
    try:
        from bs4 import BeautifulSoup
        soup = BeautifulSoup(html_text, 'html.parser')
    except ImportError:
        # fallback regex-only
        return _parse_metadata_regex(html_text, base_url)

    out = {
        'title': '',
        'description': '',
        'og_title': '',
        'og_image': '',
        'favicon': '',
        'generator': '',
        'links': [],
        'images': [],
        'scripts': [],
        'forms': 0,
        'inline_js_kb': 0,
    }

    t = soup.find('title')
    if t:
        out['title'] = (t.get_text() or '').strip()

    for m in soup.find_all('meta'):
        name = (m.get('name') or m.get('property') or '').lower()
        content = m.get('content') or ''
        if name in ('description',):
            out['description'] = content
        elif name == 'og:title':
            out['og_title'] = content
        elif name == 'og:image':
            out['og_image'] = content
        elif name == 'generator':
            out['generator'] = content

    fav = soup.find('link', rel=lambda r: r and any(x in (r if isinstance(r, list) else [r]) for x in ['icon', 'shortcut']))
    if fav:
        out['favicon'] = fav.get('href', '')

    for a in soup.find_all('a', href=True)[:50]:
        out['links'].append({
            'href': urljoin(base_url, a.get('href')),
            'text': (a.get_text() or '').strip()[:100],
        })

    for img in soup.find_all('img', src=True)[:30]:
        out['images'].append({
            'src': urljoin(base_url, img.get('src')),
            'alt': (img.get('alt') or '')[:80],
        })

    for sc in soup.find_all('script'):
        if sc.get('src'):
            out['scripts'].append(urljoin(base_url, sc.get('src')))
        elif sc.string:
            out['inline_js_kb'] += len(sc.string) // 1024

    out['forms'] = len(soup.find_all('form'))
    return out


def _parse_metadata_regex(html_text, base_url):
    """Fallback nếu không có bs4."""
    out = {
        'title': '', 'description': '', 'og_title': '', 'og_image': '',
        'favicon': '', 'generator': '', 'links': [], 'images': [],
        'scripts': [], 'forms': 0, 'inline_js_kb': 0,
    }
    m = re.search(r'<title[^>]*>(.*?)</title>', html_text, re.I | re.S)
    if m:
        out['title'] = m.group(1).strip()[:200]
    m = re.search(r'<meta[^>]+name=["\']description["\'][^>]+content=["\']([^"\']*)', html_text, re.I)
    if m:
        out['description'] = m.group(1)[:300]
    out['forms'] = len(re.findall(r'<form\b', html_text, re.I))
    out['scripts'] = re.findall(r'<script[^>]+src=["\']([^"\']+)', html_text, re.I)[:30]
    out['images'] = [{'src': urljoin(base_url, u), 'alt': ''}
                     for u in re.findall(r'<img[^>]+src=["\']([^"\']+)', html_text, re.I)[:30]]
    return out


def render_metadata(md):
    """Format metadata as HTML for Telegram."""
    lines = ['<b>\U0001F4CB Metadata</b>']
    if md.get('title'):
        lines.append(f"<b>Title:</b> {esc(md['title'][:200])}")
    if md.get('description'):
        lines.append(f"<b>Desc:</b> {esc(md['description'][:250])}")
    if md.get('og_title'):
        lines.append(f"<b>OG Title:</b> {esc(md['og_title'][:200])}")
    if md.get('og_image'):
        lines.append(f"<b>OG Image:</b> <code>{esc(md['og_image'][:120])}</code>")
    if md.get('favicon'):
        lines.append(f"<b>Favicon:</b> <code>{esc(md['favicon'][:120])}</code>")
    if md.get('generator'):
        lines.append(f"<b>Generator:</b> {esc(md['generator'][:100])}")
    lines.append(f"<b>Links:</b> {len(md.get('links', []))} | <b>Images:</b> {len(md.get('images', []))} | <b>Forms:</b> {md.get('forms', 0)} | <b>Scripts:</b> {len(md.get('scripts', []))}")
    return '\n'.join(lines)


# ============================================================
# HANDLERS
# ============================================================
@bot.message_handler(commands=['start', 'help'])
def cmd_start(message):
    if not is_auth(message):
        bot.reply_to(message, "\u26D4 Kh\u00f4ng c\u00f3 quy\u1ec1n.")
        return

    parts = message.text.split(maxsplit=1)
    if len(parts) >= 2:
        url = parts[1].strip()
        if valid_url(url):
            threading.Thread(
                target=do_fetch, args=(message.chat.id, message.from_user.id, url, {}), daemon=True
            ).start()
        else:
            bot.reply_to(message, "\u274C URL kh\u00f4ng h\u1ee3p l\u1ec7. VD: https://example.com")
        return

    bot.reply_to(
        message,
        "\U0001F310 <b>Bot l\u1ea5y source website</b>\n\n"
        "<b>L\u1ec7nh:</b>\n"
        "\u2022 <code>/link &lt;url&gt;</code> \u2014 l\u1ea5y HTML \u0111\u1ea7y \u0111\u1ee7\n"
        "\u2022 <code>/meta &lt;url&gt;</code> \u2014 ch\u1ec9 metadata + links/images\n"
        "\u2022 <code>/head &lt;url&gt;</code> \u2014 ch\u1ec9 <code>&lt;head&gt;</code> + meta\n"
        "\u2022 <code>/text &lt;url&gt;</code> \u2014 ch\u1ec9 text thu\u1ea7n (b\u1ecf tag)\n"
        "\u2022 <code>/download &lt;url&gt; [filename]</code> \u2014 t\u1ea3i file b\u1ea5t k\u1ef3\n"
        "\u2022 <code>/post &lt;url&gt; &lt;json_data&gt;</code> \u2014 POST JSON\n"
        "\u2022 <code>/raw &lt;url&gt; [headers_json]</code> \u2014 GET k\u00e8m headers custom\n"
        "\u2022 <code>/reset</code> \u2014 xo\u00e1 session (cookies + cache)\n"
        "\u2022 <code>/status</code> \u2014 check layer + rate limit\n\n"
        "<b>Bypass:</b> 3 t\u1ea7ng requests \u2192 cloudscraper \u2192 curl_cffi\n"
        "<b>Rate limit:</b> 20 request/ph\u00fat\n\n"
        "D\u00e1n URL tr\u1ef1c ti\u1ebfp c\u0169ng ch\u1ea1y nh\u01b0 /link."
    )


@bot.message_handler(commands=['status'])
def cmd_status(message):
    if not is_auth(message):
        bot.reply_to(message, "\u26D4 Kh\u00f4ng c\u00f3 quy\u1ec1n.")
        return

    # Check layer availability
    layers = []
    try:
        import cloudscraper  # noqa
        layers.append('\u2705 cloudscraper')
    except ImportError:
        layers.append('\u274C cloudscraper')
    try:
        import curl_cffi  # noqa
        layers.append('\u2705 curl_cffi')
    except ImportError:
        layers.append('\u274C curl_cffi')
    try:
        import bs4  # noqa
        layers.append('\u2705 beautifulsoup4')
    except ImportError:
        layers.append('\u274C beautifulsoup4 (fallback regex)')

    # Rate status
    now = time.time()
    with _rate_lock:
        hits = _rate_log.get(message.from_user.id, [])
        recent = len([t for t in hits if now - t < 60])

    bot.reply_to(
        message,
        f"\U0001F4CA <b>Status</b>\n"
        f"Layers: {' | '.join(layers)}\n"
        f"Rate: <b>{recent}</b>/{RATE_LIMIT_PER_MIN} per ph\u00fat\n"
        f"Sessions: <b>{len(_sessions)}</b> user(s) \u0111ang gi\u1eef cookies"
    )


@bot.message_handler(commands=['reset'])
def cmd_reset(message):
    if not is_auth(message):
        bot.reply_to(message, "\u26D4 Kh\u00f4ng c\u00f3 quy\u1ec1n.")
        return
    reset_session(message.from_user.id)
    bot.reply_to(message, "\u2705 \u0110\u00e3 xo\u00e1 session (cookies + cache).")


@bot.message_handler(commands=['link', 'meta', 'head', 'text'])
def cmd_fetch(message):
    if not is_auth(message):
        bot.reply_to(message, "\u26D4 Kh\u00f4ng c\u00f3 quy\u1ec1n.")
        return

    parts = message.text.split(maxsplit=1)
    if len(parts) < 2:
        bot.reply_to(message, f"C\u00fa ph\u00e1p: {parts[0]} &lt;url&gt;")
        return

    url = parts[1].strip()
    if not valid_url(url):
        bot.reply_to(message, "\u274C URL kh\u00f4ng h\u1ee3p l\u1ec7.")
        return

    mode = parts[0].lstrip('/').lower()  # link | meta | head | text
    threading.Thread(
        target=do_fetch,
        args=(message.chat.id, message.from_user.id, url, {'mode': mode}),
        daemon=True
    ).start()


@bot.message_handler(commands=['download'])
def cmd_download(message):
    if not is_auth(message):
        bot.reply_to(message, "\u26D4 Kh\u00f4ng c\u00f3 quy\u1ec1n.")
        return

    parts = message.text.split(maxsplit=2)
    if len(parts) < 2:
        bot.reply_to(message, "C\u00fa ph\u00e1p: /download &lt;url&gt; [filename]")
        return

    url = parts[1].strip()
    filename = parts[2].strip() if len(parts) > 2 else None
    if not valid_url(url):
        bot.reply_to(message, "\u274C URL kh\u00f4ng h\u1ee3p l\u1ec7.")
        return

    threading.Thread(
        target=do_download, args=(message.chat.id, message.from_user.id, url, filename),
        daemon=True
    ).start()


@bot.message_handler(commands=['post'])
def cmd_post(message):
    if not is_auth(message):
        bot.reply_to(message, "\u26D4 Kh\u00f4ng c\u00f3 quy\u1ec1n.")
        return

    parts = message.text.split(maxsplit=2)
    if len(parts) < 3:
        bot.reply_to(message, "C\u00fa ph\u00e1p: /post &lt;url&gt; &lt;json_body&gt;\nVD: /post https://httpbin.org/post {\"a\":1}")
        return

    url = parts[1].strip()
    try:
        payload = json.loads(parts[2])
    except json.JSONDecodeError as e:
        bot.reply_to(message, f"\u274C JSON kh\u00f4ng h\u1ee3p l\u1ec7: {esc(str(e))}")
        return

    if not valid_url(url):
        bot.reply_to(message, "\u274C URL kh\u00f4ng h\u1ee3p l\u1ec7.")
        return

    threading.Thread(
        target=do_post,
        args=(message.chat.id, message.from_user.id, url, payload),
        daemon=True
    ).start()


@bot.message_handler(commands=['raw'])
def cmd_raw(message):
    if not is_auth(message):
        bot.reply_to(message, "\u26D4 Kh\u00f4ng c\u00f3 quy\u1ec1n.")
        return

    parts = message.text.split(maxsplit=2)
    if len(parts) < 2:
        bot.reply_to(message, "C\u00fa ph\u00e1p: /raw &lt;url&gt; [headers_json]")
        return

    url = parts[1].strip()
    custom = {}
    if len(parts) > 2:
        try:
            custom = json.loads(parts[2])
        except json.JSONDecodeError as e:
            bot.reply_to(message, f"\u274C headers JSON l\u1ed7i: {esc(str(e))}")
            return

    if not valid_url(url):
        bot.reply_to(message, "\u274C URL kh\u00f4ng h\u1ee3p l\u1ec7.")
        return

    threading.Thread(
        target=do_fetch,
        args=(message.chat.id, message.from_user.id, url, {'mode': 'raw', 'headers': custom}),
        daemon=True
    ).start()


# ============================================================
# WORKERS
# ============================================================
def do_fetch(chat_id, user_id, url, opts):
    mode = opts.get('mode', 'link')
    custom_headers = opts.get('headers')

    # rate limit
    allowed, remaining, wait = check_rate(user_id)
    if not allowed:
        bot.send_message(chat_id, f"\u23F3 Rate limit. Th\u1eed l\u1ea1i sau {wait:.0f}s.")
        return

    t0 = time.time()
    bot.send_message(chat_id, f"\U0001F50E \u0110ang l\u1ea5y: <code>{esc(url)}</code>\nMode: <b>{esc(mode)}</b>")

    session = get_session(user_id) if mode != 'raw' else None
    if session and custom_headers:
        # temporarily merge custom headers
        pass

    try:
        if mode == 'raw' and custom_headers:
            # Raw mode: bypass layers, use requests + custom headers only
            s = requests.Session()
            s.headers.update({**BROWSER_HEADERS, **custom_headers})
            r = s.get(url, timeout=25, allow_redirects=True)
            status, body, hdrs, final = r.status_code, r.text or '', dict(r.headers), r.url
            layer = 'requests-custom'
            err = None
            tried = [{'layer': layer, 'status': status}]
        else:
            status, body, hdrs, final, layer, err, tried = fetch_smart(url, timeout=25, user_id=user_id, session=session)
    except Exception as e:
        log.exception('fetch crashed')
        bot.send_message(chat_id, f"\u274C L\u1ed7i: {esc(str(e))}")
        return

    elapsed = time.time() - t0
    size = len(body.encode('utf-8', errors='ignore'))

    # Rate limit warning
    rate_note = ''
    if remaining < 5:
        rate_note = f"\n\u23F3 Rate c\u00f2n: {remaining}/{RATE_LIMIT_PER_MIN}"

    tried_txt = ' \u2192 '.join(
        f"{t.get('layer', '?')}" + (f"({t.get('status', 'err')})" if 'status' in t else '(skip)')
        for t in tried[:4]
    )

    if status != 200 or err:
        bot.send_message(chat_id,
            f"\u26A0\uFE0F <b>B\u1ecb ch\u1eb7n / l\u1ed7i</b>\n"
            f"URL: <code>{esc(url)}</code>\n"
            f"Final: <code>{esc(final[:120])}</code>\n"
            f"Layer: <b>{esc(layer)}</b>\n"
            f"Status: {status}\n"
            f"L\u00fd do: {esc(err or 'unknown')}\n"
            f"Tried: {esc(tried_txt)}\n"
            f"Size: {size}B | Time: {elapsed:.2f}s{rate_note}"
        )
        if body and size > 100:
            send_body(chat_id, body, final, suffix='.html')
        return

    # metadata
    try:
        md = parse_metadata(body, final)
    except Exception as e:
        md = {'error': str(e)}

    head = (
        f"\u2705 <b>OK</b>\n"
        f"URL: <code>{esc(url)}</code>\n"
        f"Final: <code>{esc(final[:120])}</code>\n"
        f"Layer: <b>{esc(layer)}</b> | Status: {status}\n"
        f"Size: {size}B | Time: {elapsed:.2f}s{rate_note}\n"
        f"Tried: {esc(tried_txt)}"
    )

    if mode == 'meta':
        bot.send_message(chat_id, head + '\n\n' + render_metadata(md))
        return

    if mode == 'head':
        m = re.search(r'<head[^>]*>(.*?)</head>', body, re.I | re.S)
        head_html = m.group(1) if m else body[:5000]
        bot.send_message(chat_id, head + '\n\n' + render_metadata(md))
        send_body(chat_id, head_html, final, suffix='.head.html')
        return

    if mode == 'text':
        try:
            from bs4 import BeautifulSoup
            soup = BeautifulSoup(body, 'html.parser')
            for tag in soup(['script', 'style', 'noscript']):
                tag.decompose()
            text = soup.get_text('\n', strip=True)
        except ImportError:
            text = re.sub(r'<[^>]+>', '', body)
        text = re.sub(r'\n{3,}', '\n\n', text).strip()
        bot.send_message(chat_id, head)
        if text:
            send_as_file(chat_id, text, final, suffix='.txt')
        else:
            bot.send_message(chat_id, '(\u0111\u1ecdc \u0111\u01b0\u1ee3c 0 k\u00fd t\u1ef1 text)')
        return

    # default: link (full HTML)
    bot.send_message(chat_id, head + '\n\n' + render_metadata(md))
    send_body(chat_id, body, final, suffix='.html')


def do_download(chat_id, user_id, url, filename):
    allowed, remaining, wait = check_rate(user_id)
    if not allowed:
        bot.send_message(chat_id, f"\u23F3 Rate limit. Th\u1eed l\u1ea1i sau {wait:.0f}s.")
        return

    t0 = time.time()
    bot.send_message(chat_id, f"\U0001F4E5 \u0110ang t\u1ea3i: <code>{esc(url)}</code>")

    try:
        # use curl_cffi nếu có để giả browser stream
        try:
            from curl_cffi import requests as cffi
            r = cffi.get(url, headers=BROWSER_HEADERS, timeout=60, impersonate='chrome131', stream=True)
        except ImportError:
            r = requests.get(url, headers=BROWSER_HEADERS, timeout=60, stream=True)

        total = int(r.headers.get('Content-Length', 0) or 0)
        chunks = []
        got = 0
        last_upd = time.time()
        for chunk in r.iter_content(65536):
            if chunk:
                chunks.append(chunk)
                got += len(chunk)
                # 5MB cap to avoid Telegram reject
                if got > 50 * 1024 * 1024:
                    bot.send_message(chat_id, "\u26A0\uFE0F File >50MB, d\u1eebng (Telegram max 50MB)")
                    return
                if time.time() - last_upd > 5 and total > 0:
                    bot.send_message(chat_id, f"\U0001F4E5 {got}/{total} bytes...")
                    last_upd = time.time()

        data = b''.join(chunks)
        elapsed = time.time() - t0

        # detect filename
        if not filename:
            cd = r.headers.get('Content-Disposition', '')
            m = re.search(r'filename="?([^";]+)"?', cd)
            if m:
                filename = m.group(1)
            else:
                filename = Path(urlparse(url).path).name or 'download.bin'

        # sanitize
        filename = re.sub(r'[^\w.\-]', '_', filename)[:100]

        bio = io.BytesIO(data)
        bio.name = filename
        bot.send_document(chat_id, bio,
            caption=f"\u2705 <code>{esc(filename)}</code>\n{len(data)} bytes | {elapsed:.2f}s")
    except Exception as e:
        log.exception('download crashed')
        bot.send_message(chat_id, f"\u274C T\u1ea3i th\u1ea5t b\u1ea1i: {esc(str(e))}")


def do_post(chat_id, user_id, url, payload):
    allowed, remaining, wait = check_rate(user_id)
    if not allowed:
        bot.send_message(chat_id, f"\u23F3 Rate limit. Th\u1eed l\u1ea1i sau {wait:.0f}s.")
        return

    t0 = time.time()
    bot.send_message(chat_id, f"\U0001F4E4 POST \u2192 <code>{esc(url)}</code>")

    try:
        s = get_session(user_id)
        r = s.post(url, json=payload, timeout=30, allow_redirects=True)
        elapsed = time.time() - t0
        body = r.text or ''
        size = len(body.encode('utf-8', errors='ignore'))

        bot.send_message(chat_id,
            f"\u2705 <b>POST OK</b>\n"
            f"Status: {r.status_code}\n"
            f"Final: <code>{esc(r.url[:120])}</code>\n"
            f"Size: {size}B | Time: {elapsed:.2f}s"
        )
        if size > 0:
            send_body(chat_id, body, r.url, suffix='.json.txt' if 'json' in (r.headers.get('content-type', '').lower()) else '.html')
    except Exception as e:
        log.exception('post crashed')
        bot.send_message(chat_id, f"\u274C POST th\u1ea5t b\u1ea1i: {esc(str(e))}")


def send_body(chat_id, body, url, suffix='.html'):
    size = len(body.encode('utf-8', errors='ignore'))
    if size <= 3500:
        try:
            bot.send_message(chat_id, f"<pre>{esc(body[:3500])}</pre>")
            return
        except Exception as e:
            log.warning('text send fail: %s', e)
    send_as_file(chat_id, body, url, suffix)


def send_as_file(chat_id, body, url, suffix):
    try:
        domain = urlparse(url).netloc.replace('.', '_') or 'page'
        filename = f"{domain}_{int(time.time())}{suffix}"
        bio = io.BytesIO(body.encode('utf-8', errors='ignore'))
        bio.name = filename
        bot.send_document(chat_id, bio,
            caption=f"\U0001F4C4 <code>{esc(filename)}</code> ({len(body)} chars)")
    except Exception as e:
        log.exception('send file fail')
        bot.send_message(chat_id, f"\u274C G\u1eedi file th\u1ea5t b\u1ea1i: {esc(str(e))}")


@bot.message_handler(func=lambda m: True)
def handle_other(message):
    if not is_auth(message):
        return
    if not message.text:
        return
    text = message.text.strip()
    if valid_url(text):
        threading.Thread(
            target=do_fetch,
            args=(message.chat.id, message.from_user.id, text, {'mode': 'link'}),
            daemon=True
        ).start()
    else:
        bot.reply_to(message, "G\u1eedi URL ho\u1eb7c <code>/link &lt;url&gt;</code>. /help xem l\u1ec7nh.")


# ============================================================
# MAIN
# ============================================================
if __name__ == '__main__':
    if not API_TOKEN or API_TOKEN == 'PUT_TOKEN_HERE':
        print('ERROR: ch\u01b0a c\u00f3 API_TOKEN', file=sys.stderr)
        sys.exit(1)

    print('Bot starting')
    print('  Whitelist:', sorted(ALLOWED_USERS))

    for mod, label in [
        ('cloudscraper', 'cloudscraper'),
        ('curl_cffi', 'curl_cffi'),
        ('bs4', 'beautifulsoup4'),
    ]:
        try:
            __import__(mod)
            print(f'  {label}: YES')
        except ImportError:
            print(f'  {label}: no (pip install {label})')

    bot.polling(non_stop=True, timeout=30)
