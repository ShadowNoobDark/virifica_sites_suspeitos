from __future__ import annotations

import argparse
import json
import re
import sys

import requests

# Lista inicial de exemplos conhecidos; não é exaustiva e pode ficar desatualizada.
DOMINIOS_DESCARTAVEIS = {
    "10minutemail.com",
    "guerrillamail.com",
    "mailinator.com",
    "temp-mail.org",
    "throwawaymail.com",
    "yopmail.com",
}

EMAIL_RE = re.compile(r"^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$")


def consultar_dns(nome: str, tipo: str, timeout: float) -> list[dict]:
    url = "https://dns.google/resolve"
    response = requests.get(
        url,
        params={"name": nome, "type": tipo},
        headers={"Accept": "application/dns-json"},
        timeout=timeout,
    )
    response.raise_for_status()
    payload = response.json()
    return payload.get("Answer", []) if payload.get("Status") == 0 else []


def verificar_email(email: str, timeout: float = 8) -> dict:
    email = email.strip()
    resultado = {
        "email": email,
        "status": "inconclusivo",
        "sinais": [],
        "limites": [
            "A análise não confirma que a caixa postal existe, recebe mensagens ou pertence a uma pessoa.",
            "Não são feitas conexões SMTP nem enviados e-mails.",
        ],
    }

    if not EMAIL_RE.fullmatch(email):
        resultado["status"] = "formato_invalido"
        resultado["sinais"].append("O endereço não passou pela validação básica de formato.")
        return resultado

    _, domain = email.rsplit("@", 1)
    domain = domain.rstrip(".").lower()
    resultado["dominio"] = domain
    try:
        domain.encode("idna")
    except UnicodeError:
        resultado["status"] = "formato_invalido"
        resultado["sinais"].append("O domínio não pôde ser normalizado como nome internacionalizado.")
        return resultado

    if domain in DOMINIOS_DESCARTAVEIS:
        resultado["sinais"].append("O domínio consta na pequena lista local de provedores descartáveis.")
        resultado["dominio_descartavel"] = True
    else:
        resultado["dominio_descartavel"] = False

    try:
        mx_records = consultar_dns(domain, "MX", timeout)
        resultado["mx_encontrado"] = bool(mx_records)
        resultado["mx"] = [record.get("data", "") for record in mx_records]
        has_null_mx = any(record.get("data", "").strip() == "." for record in mx_records)
        if has_null_mx:
            resultado["aceita_email_indicado_por_dns"] = False
            resultado["sinais"].append("O domínio publica Null MX e declara que não recebe e-mail.")
        elif not mx_records:
            # Sem MX, o SMTP pode inferir entrega pelos registros A/AAAA.
            a_records = consultar_dns(domain, "A", timeout)
            aaaa_records = consultar_dns(domain, "AAAA", timeout)
            implicit_mx = bool(a_records or aaaa_records)
            resultado["aceita_email_indicado_por_dns"] = implicit_mx
            if not implicit_mx:
                resultado["sinais"].append("Não foi encontrado MX nem endereço A/AAAA para entrega de e-mail.")
            else:
                resultado["sinais"].append("Sem MX explícito; DNS permite apenas uma inferência de entrega, não confirmação.")
        else:
            resultado["aceita_email_indicado_por_dns"] = True
    except (requests.RequestException, ValueError) as exc:
        resultado["mx_encontrado"] = None
        resultado["aceita_email_indicado_por_dns"] = None
        resultado["sinais"].append(f"Consulta DNS indisponível: {exc}")

    if resultado["dominio_descartavel"]:
        resultado["status"] = "suspeito_descartavel"
    elif resultado["aceita_email_indicado_por_dns"] is False:
        resultado["status"] = "dominio_sem_email_detectavel"
    elif resultado["mx_encontrado"] or resultado["aceita_email_indicado_por_dns"]:
        resultado["status"] = "dominio_com_dns_de_email"
        resultado["sinais"].append("DNS sugere capacidade de receber e-mail; isso não valida a caixa postal.")
    return resultado


def main() -> int:
    parser = argparse.ArgumentParser(description="Triagem passiva de endereço de e-mail por formato e DNS.")
    parser.add_argument("email", nargs="?", help="Endereço para analisar")
    parser.add_argument("--json", dest="json_path", help="Salvar resultado em JSON")
    parser.add_argument("--timeout", type=float, default=8, help="Timeout da consulta DNS em segundos")
    args = parser.parse_args()
    email = args.email or input("E-mail para analisar: ")
    result = verificar_email(email, args.timeout)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    if args.json_path:
        with open(args.json_path, "w", encoding="utf-8") as output:
            json.dump(result, output, ensure_ascii=False, indent=2)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

