from __future__ import annotations

import argparse
import ipaddress
import json
import re
import socket
import sys
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

import requests
import whois
from bs4 import BeautifulSoup


USER_AGENT = "PublicSiteSafetyReview/1.0"
SUSPICIOUS_PHRASES = (
    "urgente",
    "confirme sua conta",
    "confirme seus dados",
    "atualize seus dados",
    "conta bloqueada",
    "taxa de liberação",
    "pague agora",
    "pix para liberar",
    "ganhe grátis",
    "últimas unidades",
    "oferta limitada",
    "prêmio exclusivo",
    "senha do banco",
    "código de verificação",
)
REDIRECT_CODES = {301, 302, 303, 307, 308}
SECURITY_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
)


class ScanError(Exception):
    pass


def normalize_url(value: str) -> str:
    raw = value.strip()
    if not raw:
        raise ValueError("Informe uma URL ou domínio.")
    if "://" not in raw:
        raw = "https://" + raw

    parsed = urlparse(raw)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("Somente URLs HTTP e HTTPS são aceitas.")
    if not parsed.hostname:
        raise ValueError("A URL não contém um domínio válido.")
    if parsed.username or parsed.password:
        raise ValueError("URLs com usuário ou senha embutidos não são aceitas.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("A porta da URL é inválida.") from exc
    if port not in (None, 80, 443):
        raise ValueError("Por segurança, só são aceitas as portas 80 e 443.")

    path = parsed.path or "/"
    return parsed._replace(
        scheme=parsed.scheme.lower(),
        netloc=parsed.netloc.lower(),
        path=path,
        fragment="",
    ).geturl()


def resolve_public_host(hostname: str) -> list[str]:
    try:
        literal = ipaddress.ip_address(hostname)
        addresses = [literal]
    except ValueError:
        try:
            raw = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise ScanError(f"Falha de DNS para {hostname}: {exc}") from exc
        addresses = []
        for item in raw:
            try:
                addresses.append(ipaddress.ip_address(item[4][0]))
            except ValueError:
                continue

    unique = sorted(set(addresses), key=lambda ip: (ip.version, str(ip)))
    if not unique:
        raise ScanError(f"Nenhum endereço IP foi encontrado para {hostname}.")

    blocked = [
        ip for ip in unique
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified
    ]
    if blocked:
        raise ScanError(
            "A URL resolve para um endereço não público; a consulta foi bloqueada."
        )
    return [str(ip) for ip in unique]


def domain_creation_age(hostname: str) -> tuple[int | None, str | None]:
    try:
        record = whois.whois(hostname)
        created = record.creation_date
        if isinstance(created, list):
            dates = [item for item in created if isinstance(item, datetime)]
            created = min(dates) if dates else None
        if not isinstance(created, datetime):
            return None, "Data de criação não disponível no WHOIS."
        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        age = (datetime.now(timezone.utc) - created.astimezone(timezone.utc)).days
        if age < 0:
            return None, "WHOIS retornou uma data futura."
        return age, None
    except Exception as exc:
        return None, f"WHOIS indisponível: {exc}"


def fetch_page(
    start_url: str,
    timeout: float,
    max_redirects: int,
    max_bytes: int,
) -> dict:
    session = requests.Session()
    session.headers.update(
        {
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/xhtml+xml",
        }
    )
    current = start_url
    redirects = []
    response = None

    try:
        for _ in range(max_redirects + 1):
            current = normalize_url(current)
            parsed = urlparse(current)
            resolved_ips = resolve_public_host(parsed.hostname or "")
            response = session.get(
                current,
                timeout=timeout,
                allow_redirects=False,
                stream=True,
            )
            status = response.status_code

            if status not in REDIRECT_CODES:
                chunks = []
                size = 0
                truncated = False
                for chunk in response.iter_content(chunk_size=16384):
                    if not chunk:
                        continue
                    remaining = max_bytes - size
                    if remaining <= 0:
                        truncated = True
                        break
                    chunks.append(chunk[:remaining])
                    size += min(len(chunk), remaining)
                    if len(chunk) > remaining:
                        truncated = True
                        break
                body = b"".join(chunks)
                headers = {key.lower(): value for key, value in response.headers.items()}
                return {
                    "requested_url": start_url,
                    "final_url": current,
                    "status_code": status,
                    "redirects": redirects,
                    "resolved_ips": resolved_ips,
                    "headers": headers,
                    "body": body,
                    "truncated": truncated,
                }

            location = response.headers.get("Location")
            response.close()
            response = None
            if not location:
                raise ScanError(f"Redirecionamento HTTP {status} sem cabeçalho Location.")
            destination = normalize_url(urljoin(current, location))
            redirects.append({"from": current, "to": destination, "status": status})
            current = destination

        raise ScanError(f"A URL excedeu o limite de {max_redirects} redirecionamentos.")
    except requests.exceptions.SSLError as exc:
        raise ScanError(f"Falha na validação TLS/HTTPS: {exc}") from exc
    except requests.RequestException as exc:
        raise ScanError(f"Falha ao acessar a página: {exc}") from exc
    finally:
        if response is not None:
            response.close()
        session.close()


def analyze_html(body: bytes, base_url: str) -> dict:
    soup = BeautifulSoup(body, "html.parser")
    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()

    text = soup.get_text(" ", strip=True).lower()
    title_tag = soup.find("title")
    title = title_tag.get_text(" ", strip=True) if title_tag else ""
    phrases = [phrase for phrase in SUSPICIOUS_PHRASES if phrase in text]

    forms = soup.find_all("form")
    external_forms = []
    insecure_password_forms = []
    page_host = (urlparse(base_url).hostname or "").lower()

    for form in forms:
        action = urljoin(base_url, form.get("action") or base_url)
        action_parsed = urlparse(action)
        action_host = (action_parsed.hostname or "").lower()
        if action_host and action_host != page_host:
            external_forms.append(action)
        has_password = bool(form.find("input", attrs={"type": re.compile("^password$", re.I)}))
        if has_password and (urlparse(base_url).scheme != "https" or action_parsed.scheme != "https"):
            insecure_password_forms.append(action)

    resource_hosts = set()
    for tag, attr in (("script", "src"), ("img", "src"), ("iframe", "src"), ("link", "href")):
        for element in soup.find_all(tag):
            value = element.get(attr)
            if value:
                host = urlparse(urljoin(base_url, value)).hostname
                if host and host.lower() != page_host:
                    resource_hosts.add(host.lower())

    return {
        "title": title,
        "text_length": len(text),
        "suspicious_phrases": phrases,
        "forms_count": len(forms),
        "external_form_actions": external_forms,
        "insecure_password_forms": insecure_password_forms,
        "external_resource_hosts": sorted(resource_hosts),
    }


def score_report(
    url: str,
    age_days: int | None,
    page: dict,
    content: dict,
) -> tuple[int, list[dict]]:
    score = 0
    signals = []
    parsed = urlparse(url)
    host = parsed.hostname or ""

    def add(points: int, code: str, detail: str) -> None:
        nonlocal score
        score += points
        signals.append({"code": code, "points": points, "detail": detail})

    if parsed.scheme != "https":
        add(3, "sem_https", "A URL inicial usa HTTP sem TLS.")
    if re.search(r"(^|\.)xn--", host):
        add(2, "dominio_punycode", "O domínio contém rótulo Punycode; confira se há caracteres visualmente parecidos.")
    try:
        ipaddress.ip_address(host)
        add(4, "host_ip_literal", "A URL usa um endereço IP em vez de um nome de domínio.")
    except ValueError:
        pass
    if len(page["redirects"]) >= 3:
        add(2, "muitos_redirecionamentos", f"A página passou por {len(page['redirects'])} redirecionamentos.")
    if age_days is not None:
        if age_days < 30:
            add(4, "dominio_muito_novo", f"O domínio tem cerca de {age_days} dias.")
        elif age_days < 180:
            add(2, "dominio_novo", f"O domínio tem cerca de {age_days} dias.")
    if content["insecure_password_forms"]:
        add(6, "senha_sem_https", "Há formulário de senha sem HTTPS ponta a ponta.")
    if content["external_form_actions"]:
        add(3, "formulario_externo", "Um formulário envia dados para outro domínio.")
    if content["suspicious_phrases"]:
        points = min(3, len(content["suspicious_phrases"]))
        add(points, "frases_de_pressao", "O texto contém frases de urgência, pagamento ou promessa suspeita.")
    if len(content["external_resource_hosts"]) > 15:
        add(1, "muitos_recursos_externos", "A página carrega recursos de muitos domínios externos.")

    return min(score, 100), signals


def scan_url(
    value: str,
    timeout: float = 10,
    max_redirects: int = 5,
    max_bytes: int = 1_000_000,
    skip_whois: bool = False,
) -> dict:
    start_url = normalize_url(value)
    host = urlparse(start_url).hostname or ""
    ips = resolve_public_host(host)
    age_days, whois_note = (None, "WHOIS desativado.") if skip_whois else domain_creation_age(host)

    page = fetch_page(start_url, timeout, max_redirects, max_bytes)
    content = analyze_html(page.pop("body"), page["final_url"])
    score, signals = score_report(start_url, age_days, page, content)

    if score >= 8:
        level = "alto"
    elif score >= 4:
        level = "moderado"
    else:
        level = "baixo"

    missing_headers = [name for name in SECURITY_HEADERS if name not in page["headers"]]
    notes = [
        "O score é heurístico. Ele não confirma que um site é fraudulento ou legítimo.",
        "HTTPS protege a conexão, mas não comprova a legitimidade do site.",
        "A análise não executa scripts da página e não envia formulários.",
    ]
    if whois_note:
        notes.append(whois_note)
    if page["truncated"]:
        notes.append(f"O HTML foi limitado a {max_bytes} bytes.")
    if missing_headers:
        notes.append("Cabeçalhos de segurança ausentes: " + ", ".join(missing_headers))

    return {
        "url": start_url,
        "final_url": page["final_url"],
        "status_code": page["status_code"],
        "checked_at_utc": datetime.now(timezone.utc).isoformat(),
        "resolved_ips": ips,
        "redirects": page["redirects"],
        "domain_age_days": age_days,
        "page": content,
        "risk_score": score,
        "risk_level": level,
        "signals": signals,
        "notes": notes,
    }


def print_report(report: dict) -> None:
    print(f"\nAnálise defensiva: {report['url']}")
    print(f"URL final: {report['final_url']}")
    print(f"HTTP: {report['status_code']}")
    print(f"Score heurístico: {report['risk_score']}/100 ({report['risk_level'].upper()})")

    if report["domain_age_days"] is None:
        print("Idade do domínio: indisponível")
    else:
        print(f"Idade do domínio: {report['domain_age_days']} dias")

    page = report["page"]
    if page["title"]:
        print(f"Título: {page['title']}")
    if page["suspicious_phrases"]:
        print("Frases de atenção: " + ", ".join(page["suspicious_phrases"]))
    print(f"Formulários: {page['forms_count']}")
    print(f"Formulários que enviam a outro domínio: {len(page['external_form_actions'])}")
    print(f"Formulários de senha sem HTTPS: {len(page['insecure_password_forms'])}")

    print("\nSinais:")
    if report["signals"]:
        for signal in report["signals"]:
            print(f"- +{signal['points']} {signal['detail']}")
    else:
        print("- Nenhum dos sinais heurísticos configurados foi encontrado.")

    print("\nLimitações:")
    for note in report["notes"]:
        print(f"- {note}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Revisão passiva de indicadores de segurança de um site público."
    )
    parser.add_argument("url", help="URL ou domínio público para analisar.")
    parser.add_argument("--json", dest="json_path", help="Salva o relatório em JSON.")
    parser.add_argument("--timeout", type=float, default=10)
    parser.add_argument("--max-redirects", type=int, default=5)
    parser.add_argument("--max-bytes", type=int, default=1_000_000)
    parser.add_argument("--no-whois", action="store_true", help="Pula a consulta WHOIS.")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    try:
        report = scan_url(
            args.url,
            timeout=args.timeout,
            max_redirects=args.max_redirects,
            max_bytes=args.max_bytes,
            skip_whois=args.no_whois,
        )
    except (ValueError, ScanError) as exc:
        print(f"Não foi possível analisar a URL: {exc}", file=sys.stderr)
        return 2

    print_report(report)
    if args.json_path:
        with open(args.json_path, "w", encoding="utf-8") as output:
            json.dump(report, output, ensure_ascii=False, indent=2)
        print(f"\nRelatório JSON salvo em: {args.json_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

