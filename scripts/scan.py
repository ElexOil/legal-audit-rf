#!/usr/bin/env python3
"""Сканер сигналов юр-аудита сайта РФ (152-ФЗ), версия 2.

Использование:
  python scan.py [путь_к_проекту] [https://сайт] [--json out.json] [--max-pages 12]

Проверяет по файлам и формам: трекеры, формы сбора персональных данных
(чекбокс согласия именно в этой форме, не предзаполнен, действие не по http),
ссылки Meta, юр-страницы и реквизиты. По живому URL: заголовки ответа,
срок TLS-сертификата, обход страниц политики, оферты и возврата.
Только стандартная библиотека Python.

Уровни:
  critical - сильный сигнал нарушения, код выхода 1
  warning  - сигнал, который проверяется глазами
Гейтинг трекеров до согласия сканер не проверяет: это делает браузер.
"""
import argparse
import datetime
import glob
import json
import os
import re
import socket
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

TRACKERS = {
    "Google Analytics (gtag/GA4)": r"gtag\(|googletagmanager\.com|G-[A-Z0-9]{6,}|UA-\d+",
    "Яндекс.Метрика": r"mc\.yandex\.ru|ym\(\d|metrika|yandex\.ru/metrika",
    "Яндекс.Метрика Вебвизор": r"webvisor\s*:\s*true",
    "VK Pixel/Top.Mail": r"vk\.com/rtrg|top-fwz1|tmr\.js|mail\.ru/counter",
    "Facebook/Meta Pixel": r"connect\.facebook\.net|fbq\(",
    "Google Fonts (трансгранично)": r"fonts\.googleapis\.com|fonts\.gstatic\.com",
    "Telegram (внешний сервис)": r"telegram\.org|t\.me/|api\.telegram\.org",
}

LEGAL = {
    "Политика конфиденциальности": r"политик\w* конфиденциальн|privacy|politika|policy",
    "Согласие на обработку ПД": r"согласи\w* на обработк|обработк\w* персональн",
    "Cookie-баннер/упоминание": r"cookie|куки",
    "Реквизиты: ИНН": r"ИНН.{0,3}\b\d{10}\b|\b\d{10}\b.{0,20}ИНН",
    "Реквизиты: ОГРН": r"ОГРН|ogrn",
    "Локализация/хранение в РФ": r"территории Российской Федерации|хран\w*.{0,30}РФ|локализац",
    "Трансграничная передача": r"трансгранич",
    "Дата редакции политики": r"редакци\w* от|обновлен\w* от|вступает в силу",
    "Публичная оферта (ГК 437)": r"оферт",
    "Правила возврата товара (ЗОЗПП 26.1)": r"возврат\w* товар|правил\w* возврат|отказ\w* от товар|26\.1",
}

META = {
    "Ссылка на Facebook (Meta запрещена в РФ)": r"facebook\.com|fb\.com|fb\.me|\bfb\.watch",
    "Ссылка на Instagram (Meta запрещена в РФ)": r"instagram\.com|instagr\.am|\big\.me",
}

SECRETS = {
    "Похожий на ключ секрет в коде": r"(api[_-]?key|secret|token|password)\s*[:=]\s*['\"][A-Za-z0-9_\-\.]{16,}['\"]",
}

PD_FIELD_NAME = re.compile(r"phone|tel|email|mail|fio|name|address|adres|delivery", re.I)
CONSENT_WORDS = re.compile(r"соглас|персонал|политик|оферт|услови|обработк", re.I)
LEGAL_HREF = re.compile(r"politic|privacy|consent|soglas|cookie|oferta|оферт|соглас|возврат|return", re.I)
FORM_RE = re.compile(r"<form\b[^>]*>.*?</form\s*>", re.I | re.S)
FORM_OPEN_RE = re.compile(r"<form\b([^>]*)>", re.I)
INPUT_RE = re.compile(r"<input\b([^>]*)>", re.I)
TEXTAREA_RE = re.compile(r"<(?:textarea|select)\b([^>]*)>", re.I)
HREF_RE = re.compile(r"href\s*=\s*\"([^\"]*)\"|href\s*=\s*'([^']*)'", re.I)
TAG_RE = re.compile(r"<[^>]+>")
ATTR_RE = re.compile(r"([\w\-:]+)(?:\s*=\s*(\"[^\"]*\"|'[^']*'|[^\s>]+))?")


def line_of(text, pos):
    return text.count("\n", 0, pos) + 1


def parse_attrs(raw):
    attrs = {}
    names = []
    for match in ATTR_RE.finditer(raw):
        key = match.group(1).lower()
        names.append(key)
        value = match.group(2) or ""
        if len(value) >= 2 and value[0] in "\"'":
            value = value[1:-1]
        attrs[key] = value
    attrs["__names__"] = names
    return attrs


def issue(store, level, code, message, norm, file=None, line=None):
    store.append({"level": level, "code": code, "message": message, "norm": norm, "file": file, "line": line})


def check_form_block(block, form_attrs, text, start, rel, store, forms_log=None):
    line = line_of(text, start)
    action = form_attrs.get("action", "")
    fields = []
    checkboxes = []
    for match in INPUT_RE.finditer(block):
        attrs = parse_attrs(match.group(1))
        itype = attrs.get("type", "text").lower()
        name = attrs.get("name", "") or attrs.get("id", "")
        if itype == "checkbox":
            around = block[max(0, match.start() - 200): match.end() + 200]
            around_text = TAG_RE.sub(" ", around)
            consentish = bool(CONSENT_WORDS.search(name) or CONSENT_WORDS.search(around_text))
            checkboxes.append({
                "name": name,
                "checked": "checked" in attrs["__names__"],
                "consentish": consentish,
                "line": line_of(text, start + match.start()),
            })
            continue
        if itype in ("tel", "email") or PD_FIELD_NAME.search(name):
            fields.append({"name": name, "type": itype, "line": line_of(text, start + match.start())})
    for match in TEXTAREA_RE.finditer(block):
        attrs = parse_attrs(match.group(1))
        name = attrs.get("name", "") or attrs.get("id", "")
        if PD_FIELD_NAME.search(name):
            fields.append({"name": name, "type": "field", "line": line_of(text, start + match.start())})

    if action.lower().startswith("http://"):
        issue(store, "critical", "FORM_HTTP",
              f"Форма с ПД отправляется по http:// ({action})", "152-ФЗ ст. 18.1, безопасность передачи",
              rel, line)

    if forms_log is not None:
        forms_log.append({
            "file": rel,
            "line": line,
            "action": action,
            "pd_fields": sorted({f["name"] for f in fields}),
            "checkboxes": len(checkboxes),
            "consentish": sum(1 for box in checkboxes if box["consentish"]),
        })

    if not fields:
        return

    consent_boxes = [box for box in checkboxes if box["consentish"]]
    if not checkboxes:
        issue(store, "critical", "PD_FORM_NO_CONSENT",
              f"Форма собирает ПД ({', '.join(sorted({f['name'] for f in fields}))}), чекбокса согласия в форме нет",
              "152-ФЗ ст. 9, чек-лист п.2", rel, line)
    elif not consent_boxes:
        issue(store, "warning", "PD_FORM_CONSENT_UNCLEAR",
              "В форме с ПД есть чекбокс, но рядом нет слов про согласие/политику. Проверь глазами, что это именно согласие",
              "152-ФЗ ст. 9", rel, line)

    for box in checkboxes:
        if box["checked"] and box["consentish"]:
            issue(store, "critical", "CONSENT_PRECHECKED",
                  f"Чекбокс согласия предзаполнен (checked): {box['name'] or 'без имени'}",
                  "152-ФЗ ст. 9, чек-лист п.2", rel, box["line"])
        elif box["checked"]:
            issue(store, "warning", "CHECKBOX_PRECHECKED",
                  f"Предзаполненный чекбокс: {box['name'] or 'без имени'}", "проверить глазами", rel, box["line"])

    hrefs = [a or b for a, b in HREF_RE.findall(block)]
    if not any(LEGAL_HREF.search(href) for href in hrefs):
        issue(store, "warning", "FORM_NO_LEGAL_LINK",
              "В форме с ПД нет ссылки на политику или согласие. Ссылка может стоять рядом на странице, проверь глазами",
              "152-ФЗ ст. 9, чек-лист п.2", rel, line)


def scan_text(text, rel, store, signals):
    for label, pattern in TRACKERS.items():
        for match in list(re.finditer(pattern, text, re.I))[:2]:
            signals.setdefault("trackers", []).append(
                {"name": label, "file": rel, "line": line_of(text, match.start())})
    for label, pattern in META.items():
        match = re.search(pattern, text, re.I)
        if match:
            issue(store, "critical", "META_LINK", label, "Meta запрещена в РФ, чек-лист п.13",
                  rel, line_of(text, match.start()))
    for label, pattern in SECRETS.items():
        match = re.search(pattern, text, re.I)
        if match:
            issue(store, "warning", "SECRET_LIKE", label, "утечки ключей в клиентском коде",
                  rel, line_of(text, match.start()))
    for match in FORM_RE.finditer(text):
        block = match.group(0)
        open_match = FORM_OPEN_RE.match(block)
        attrs = parse_attrs(open_match.group(1)) if open_match else {}
        check_form_block(block, attrs, text, match.start(), rel, store, signals.setdefault("forms", []))


def scan_legal(text, rel, signals):
    legal = signals.setdefault("legal", {})
    for label, pattern in LEGAL.items():
        if label in legal:
            continue
        match = re.search(pattern, text, re.I)
        if match:
            legal[label] = {"file": rel, "line": line_of(text, match.start())}


def collect_files(root):
    files = []
    for ext in ("*.html", "*.htm", "*.js", "*.mjs", "*.php"):
        files += glob.glob(os.path.join(root, "**", ext), recursive=True)
    result = []
    for path in files:
        parts = path.replace("\\", "/").split("/")
        if ".git" in parts or "node_modules" in parts or "vendor" in parts:
            continue
        if parts[-1].endswith(".min.js"):
            continue
        result.append(path)
    return sorted(result)


def read_text(path):
    try:
        with open(path, encoding="utf-8", errors="ignore") as handle:
            return handle.read()
    except OSError:
        return ""


def fetch(url, timeout=20):
    request = urllib.request.Request(url, headers={"User-Agent": "legal-audit-rf/2"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        body = response.read().decode("utf-8", "ignore")
        return body, response.geturl(), dict(response.headers.items())


def tls_days_left(host):
    context = ssl.create_default_context()
    with socket.create_connection((host, 443), timeout=10) as sock:
        with context.wrap_socket(sock, server_hostname=host) as secure:
            cert = secure.getpeercert()
    not_after = cert.get("notAfter")
    if not not_after:
        return None
    expiry = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    return (expiry - now).days


def page_kind(url, text):
    path = urllib.parse.urlparse(url).path.lower()
    title_match = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
    h1_match = re.search(r"<h1[^>]*>(.*?)</h1>", text, re.I | re.S)
    heading = ""
    if title_match:
        heading += TAG_RE.sub(" ", title_match.group(1)) + " "
    if h1_match:
        heading += TAG_RE.sub(" ", h1_match.group(1)) + " "
    blob = (path + " " + heading).lower()
    if re.search(r"возврат|return|refund", blob):
        return "return"
    if re.search(r"оферт|oferta|договор", blob):
        return "oferta"
    if re.search(r"политик|privacy|cookie", blob):
        return "policy"
    return None


def scan_url(url, max_pages, store, report):
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or ""
    scheme = "https" if url.lower().startswith("https") else "http"
    report["scheme"] = scheme

    if scheme == "http":
        issue(store, "critical", "SITE_HTTP", "Сайт доступен по http://, ПД по http недопустимы",
              "152-ФЗ, безопасность передачи", url, None)

    try:
        days = tls_days_left(host) if scheme == "https" else None
        report["tls_days_left"] = days
        if days is not None and days < 14:
            issue(store, "warning", "TLS_EXPIRING", f"TLS-сертификат истекает через {days} дн",
                  "доступность и доверие", url, None)
    except Exception as error:
        issue(store, "warning", "TLS_CHECK_FAILED", f"Не удалось проверить TLS: {error}", "проверить глазами", url, None)

    visited = []
    queue = [(url, 0)]
    seen = set()
    report["pages"] = []
    live_legal_holder = {"legal": {}}
    low = {}

    while queue and len(visited) < max_pages:
        current, depth = queue.pop(0)
        canonical = current.rstrip("/") or current
        if canonical in seen:
            continue
        seen.add(canonical)
        try:
            body, final_url, headers = fetch(current)
        except Exception as error:
            issue(store, "warning", "FETCH_FAILED", f"Не открылась страница {current}: {error}",
                  "проверить доступность", current, None)
            continue
        visited.append(final_url)
        kind = page_kind(final_url, body)
        report["pages"].append({"url": final_url, "kind": kind, "bytes": len(body)})

        if depth == 0:
            report["headers"] = headers
            low = {k.lower(): v for k, v in headers.items()}
            for header, code in (("strict-transport-security", "NO_HSTS"),
                                 ("content-security-policy", "NO_CSP"),
                                 ("x-content-type-options", "NO_XCTO")):
                if header not in low:
                    issue(store, "warning", code, f"Нет заголовка {header}", "security-заголовки",
                          final_url, None)
            if "server" in low:
                issue(store, "warning", "SERVER_DISCLOSED", f"Сервер раскрыт: {low['server']}",
                      "security-заголовки", final_url, None)

        signals = {}
        scan_text(body, final_url, store, signals)
        for hit in signals.get("trackers", []):
            issue(store, "warning", "TRACKER_LIVE", f"Трекер на живой странице: {hit['name']}",
                  "152-ФЗ ст. 9, чек-лист п.3", final_url, hit["line"])
        scan_legal(body, final_url, live_legal_holder)

        if depth < 2:
            hrefs = [a or b for a, b in HREF_RE.findall(body)]
            scored = []
            for href in hrefs:
                if not href or href.startswith(("#", "javascript:", "mailto:", "tel:")):
                    continue
                if re.search(r"['\"<>\s{}]", href):
                    continue
                absolute = urllib.parse.urljoin(final_url, href)
                parsed_link = urllib.parse.urlparse(absolute)
                if parsed_link.hostname != host or parsed_link.scheme not in ("http", "https"):
                    continue
                link_path = parsed_link.path.lower()
                if link_path.endswith((".css", ".js", ".png", ".jpg", ".jpeg", ".svg", ".webp",
                                       ".ico", ".woff", ".woff2", ".json", ".xml", ".txt", ".pdf", ".gz")):
                    continue
                if "/assets/" in link_path or "/static/" in link_path:
                    continue
                clean = absolute.split("#")[0]
                if clean.rstrip("/") in seen:
                    continue
                score = 0
                if LEGAL_HREF.search(clean):
                    score += 10
                if re.search(r"возврат|return|оферт|продав", clean, re.I):
                    score += 5
                scored.append((-score, clean))
            for _, absolute in sorted(scored):
                if absolute.rstrip("/") not in seen:
                    queue.append((absolute, depth + 1))

    report["legal_live"] = live_legal_holder.get("legal", {})
    report["pages_visited"] = len(visited)
    kinds = {page["kind"] for page in report["pages"] if page["kind"]}
    report["page_kinds_found"] = sorted(kinds)
    return report


def print_report(report, store):
    print(f"# Сигналы юр-аудита: {report['target']}")
    print(f"Файлов просканировано: {report['files_scanned']}")
    forms = report["signals"].get("forms", [])
    pd_forms = [form for form in forms if form["pd_fields"]]
    print(f"Форм найдено: {len(forms)}, с персональными данными: {len(pd_forms)}")
    for form in pd_forms[:20]:
        mark = "согласие есть" if form["consentish"] else "согласия НЕТ"
        print(f"  {form['file']}:{form['line']} поля: {', '.join(form['pd_fields'])} - {mark}")
    trackers = report["signals"].get("trackers", [])
    if trackers:
        print("\n## Трекеры / аналитика")
        seen_names = set()
        for hit in trackers:
            if hit["name"] in seen_names:
                continue
            seen_names.add(hit["name"])
            print(f"  {hit['name']} - {hit['file']}:{hit['line']}")
    legal = report["signals"].get("legal", {})
    print("\n## Юр-страницы и реквизиты (найдено в коде)")
    for label in LEGAL:
        hit = legal.get(label)
        mark = "НАЙДЕНО" if hit else "   нет "
        where = f" {hit['file']}:{hit['line']}" if hit else ""
        print(f"  [{mark}] {label}{where}")
    if report.get("url"):
        url_report = report["url"]
        print(f"\n## Живой URL: {url_report.get('target', '')}")
        print(f"  Протокол: {url_report.get('scheme')}, страниц посещено: {url_report.get('pages_visited')}")
        if url_report.get("tls_days_left") is not None:
            print(f"  TLS: осталось {url_report['tls_days_left']} дн")
        print(f"  Найденные типы страниц: {', '.join(url_report.get('page_kinds_found', [])) or 'нет'}")
        live_legal = url_report.get("legal_live", {})
        if live_legal:
            print("  Юр-маркеры на живых страницах: " + ", ".join(sorted(live_legal)))
    critical = [item for item in store if item["level"] == "critical"]
    warnings = [item for item in store if item["level"] == "warning"]
    grouped = {}
    for item in critical + warnings:
        if item["code"] in ("META_LINK", "TRACKER_LIVE"):
            key = (item["level"], item["code"], item["message"])
            grouped.setdefault(key, []).append(item)
        else:
            grouped.setdefault((item["level"], item["code"], item["message"], item["file"], item["line"]), []).append(item)
    display = []
    for key, items in grouped.items():
        display.append((items[0], len(items), items[:3]))
    display.sort(key=lambda row: 0 if row[0]["level"] == "critical" else 1)
    print(f"\n## Критично: {sum(1 for row in display if row[0]['level'] == 'critical')}, предупреждений: {sum(1 for row in display if row[0]['level'] == 'warning')} (сгруппировано, сырые сигналы в JSON)")
    for item, count, samples in display:
        where = ", ".join(f"{s['file']}:{s['line']}" for s in samples if s["file"])
        suffix = f" x{count}: {where}" if count > 1 else (f" [{item['file']}:{item['line']}]" if item["file"] else "")
        ticket = "" if item["level"] == "critical" else " [warning]"
        print(f"  x{item['code']}{ticket} {item['message']} ({item['norm']}){suffix}")
    print("\nРучные проверки сканер не заменяет: гейтинг трекеров до согласия, реальность политики, отправка уведомлений в РКН.")
    print("Интерпретируй сигналы по чек-листу SKILL.md и собери отчёт.")


def main():
    parser = argparse.ArgumentParser(description="Сканер сигналов юр-аудита РФ")
    parser.add_argument("path", nargs="?", default=".")
    parser.add_argument("url", nargs="?")
    parser.add_argument("--json", dest="json_out")
    parser.add_argument("--max-pages", type=int, default=12)
    args = parser.parse_args()

    store = []
    signals = {"trackers": [], "legal": {}}
    files = collect_files(args.path)
    for path in files:
        rel = os.path.relpath(path, args.path)
        text = read_text(path)
        scan_text(text, rel, store, signals)
        scan_legal(text, rel, signals)

    report = {
        "target": os.path.abspath(args.path),
        "files_scanned": len(files),
        "signals": signals,
        "issues": store,
    }
    if args.url:
        report["url"] = scan_url(args.url, args.max_pages, store, {})
        report["url"]["target"] = args.url

    print_report(report, store)

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as handle:
            json.dump(report, handle, ensure_ascii=False, indent=2)

    sys.exit(1 if any(item["level"] == "critical" for item in store) else 0)


if __name__ == "__main__":
    main()
