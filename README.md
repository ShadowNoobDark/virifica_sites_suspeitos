# Verificador defensivo de sites suspeitos

Análise passiva de uma URL pública. O script examina HTTPS/TLS, redirecionamentos, DNS, idade WHOIS quando disponível, cabeçalhos de segurança, formulários, recursos externos e frases associadas a pressão ou pagamento.

O resultado é uma lista de sinais heurísticos, não um veredito. Um domínio novo, uma oferta ou um cabeçalho ausente não provam fraude; HTTPS também não prova legitimidade. O programa não executa JavaScript, não envia formulários e bloqueia destinos que resolvem para IPs privados ou locais.

## Requisitos

- Python 3.10 ou superior
- Acesso à internet
- requests, beautifulsoup4 e python-whois

## Instalação no PowerShell

~~~powershell
cd "C:\Users\darkn\OneDrive\Documentos\New project 2\site_suspeito_checker"
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
~~~

## Uso

~~~powershell
python .\site_suspeito_checker.py https://exemplo.com
~~~

Pular WHOIS:

~~~powershell
python .\site_suspeito_checker.py exemplo.com --no-whois
~~~

Salvar o relatório:

~~~powershell
python .\site_suspeito_checker.py exemplo.com --json relatorio.json
~~~

A página é consultada com timeout e limite de tamanho. Redirecionamentos são acompanhados um a um e cada destino é validado antes da próxima consulta.

## Publicação no GitHub

Crie um repositório vazio e, nesta pasta, execute:

~~~powershell
git init
git add .
git commit -m "Adiciona verificador defensivo de sites"
git branch -M main
git remote add origin https://github.com/SEU-USUARIO/SEU-REPOSITORIO.git
git push -u origin main
~~~

Troque a URL pela do seu repositório. Não foi incluída uma licença.

## Triagem de e-mail

O arquivo `email_risk_checker.py` faz uma checagem passiva do formato, de uma pequena lista local de domínios descartáveis e dos registros DNS ligados à entrega de e-mail. Exemplo:

~~~powershell
python .\email_risk_checker.py pessoa@exemplo.com
python .\email_risk_checker.py pessoa@exemplo.com --json resultado.json
~~~

A ferramenta não verifica a existência da caixa postal, não identifica quem controla o endereço e não envia mensagens. A lista de domínios descartáveis é apenas um ponto de partida e precisa ser mantida pelo usuário. Um domínio com MX pode ainda ser usado para um endereço falso ou inexistente.
