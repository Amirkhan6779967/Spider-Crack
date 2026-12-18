# Spider-Crack 1.2.0 — Lab Edition

CLI for public web metadata and a synchronized mathematical classroom exercise. No attack traffic, no firewall exemptions, no remote host shutdown. The server changes only its own isolated `/lab/demo` response to HTTP 503.

## Установка в Kali Linux

Содержимое этой папки (`github`) можно разместить в отдельном GitHub-репозитории. Не публикуйте папку `hosting`, базы данных, конфигурацию с ключами или файлы из `~/.config/spider-crack`.

```sh
sudo apt update
sudo apt install git python3 python3-venv
# Если папка уже скачана из архива, клонировать репозиторий не нужно.
git clone https://github.com/Amirkhan6779967/Spider-Crack.git
cd Spider-Crack/client
bash install.sh
export PATH="$HOME/.local/bin:$PATH"
spider-crack -h
```

Python 3.11+ required. The installer creates a staged, user-owned virtual environment and atomically switches the CLI symlink after checks. Do not run it with sudo. Previous environments remain available for manual rollback. `bash uninstall.sh` removes the program but preserves the identity and configuration. Review any repository updates yourself before running `bash update.sh`.

## Подключение к серверу

1. Разверните сервер из папки `hosting`, используя её README. Согласуйте имя учебной цели с владельцем. Оно служит только меткой, не сетевым адресом для симуляции.
2. Настройте адрес управляющего API. Для локального испытания используйте `http://127.0.0.1:8000`, для удалённого — HTTPS с действующим TLS-сертификатом.
3. Создайте публичный файл идентификатора и передайте его администратору по доверенному каналу.

```sh
spider-crack --configure https://buhdlc.fun
spider-crack --register spider-crack-public.json
spider-crack --scid
# После того, как администратор зарегистрирует публичный ключ:
spider-crack --connection -vv
```

Run --configure again on existing installations to update the saved API origin. No administrator key is shipped in the client. The local identity private key is stored with mode 0600 in `~/.config/spider-crack/identity.json`. Do not share it. One installation keeps one SCID; each started exercise receives a separate SID.

## Команды OSINT

| Flag | Data |
|---|---|
| `-sD` | Domain/address resolution |
| `-sI` | IP information and RDAP registry data |
| `-sW` | RDAP records |
| `-sN` | DNS records |
| `-sS` | Verified TLS leaf certificate |
| `-sH` | HTTPS headers and cookie security attributes |
| `-sB` | Public historical certificate-transparency names (no probing) |
| `-sV` | Technology hints from observed headers |
| `-sP` | DNS-based service hints, no port scan |
| `-sC` | CDN hints |
| `-sF` | WAF hints, not proof |
| `-sM` | MX, SPF, DMARC |
| `-sX` | Security headers |
| `-sK` | HTTP status for robots.txt and sitemap.xml |
| `-A` | All 14 implemented modules |

```sh
spider-crack -sN -sS example.com -v
spider-crack -A example.com -vv -oA report
```

`-T0`–`-T5` select sequential module timing profiles; they do not enable attack traffic. `-oN`, `-oJ`, `-oX`, `-oH` export TXT, JSON, XML and HTML respectively. `-oA prefix` creates all four files. `--dkim-selector SELECTOR` with `-sM` or `-A` queries one explicitly supplied selector. DNS responses include source, TTL (where available) and status. Exit codes: 0 = completed, 2 = failure/invalid CLI arguments, 3 = partial scan, 130 = interrupted. `-v` shows module stages; `-vv` adds details; `-d` enables exception diagnostics. All CLI output is plain English text, no emoji or emotional messages. Network providers may be unavailable or rate-limited; results are never fabricated. Do not run public metadata checks on resources outside your authorization when local rules require consent.

## Учебная симуляция

После того как владелец активирует упражнение, откройте отдельные терминалы и используйте команды, например:

```sh
spider-crack -dH buhdlc.fun -vv
spider-crack -dT buhdlc.fun -vv
spider-crack -dU buhdlc.fun -vv
spider-crack -dL buhdlc.fun -vv
spider-crack -dM buhdlc.fun -vv
```

Flags `-dH`, `-dS`, `-dT`, `-dU`, `-dL`, `-dM`, `-dA` are **labels for mathematical simulations**, not attack methods. The server computes 100 virtual requests/s per contributing session, up to 5 sessions / 500 virtual requests/s. More sessions wait on standby. The threshold is 120,000. Five sessions active from the start reach it in 240 seconds. The separate demo page returns actual HTTP 503 for five minutes. No existing site, process, network interface or firewall is changed.

`-dStatus`, `-dInfo`, `--connection`, `--server-status`, `--verify`, `--sync` read lab status. `-dStop SID` stops your own session; Ctrl+C stops the current session. `-dMethods` lists labels. `--offline` shows the last cached status, not live data. `--doctor` validates local configuration and identity without network access. Cached status is tagged with its control origin, identity and timestamp. Old untagged caches must be refreshed with `-dStatus`. If connectivity is lost, the session lease expires after 16 seconds; run the original command again after reconnecting. No backdated virtual requests are counted.

## Проверка

```sh
python3 -m venv .venv
.venv/bin/pip install '.[test]'
.venv/bin/python -m pytest -q
```

## Известные ограничения

This is a working lab edition, not an audited production release. Uses signed HTTPS polling, not WSS. Method flags share one mathematical model; no independent packet models. The three requested modules for IP geolocation, reputation, and corporate email discovery are not implemented. Full certificate chain, redirect chain and advanced HTML charts are not implemented. Known-selector DKIM is supported. No shell completion, remote admin actions, or auto-reconnect are provided. Live public provider requests, installation on actual Kali, public TLS deployment and external VPS deployment have not been tested in the build environment. Client 1.2.0 retains the original signed HTTPS protocol for local testing. Cloudflare mode requires the matching upgraded hosting component; see CLOUDFLARE_SETUP.md. CLIENT_REVIEW.md describes the historical 1.1.0 review. See hosting README for scope and test results.

## Обновление с 1.0.0

Замените файлы клиента в репозитории этой версией, проверьте изменения и выполните `bash update.sh`. Сервер менять не требуется. Ключ SCID сохраняется. При ошибке прав проверьте, что каталог конфигурации принадлежит вашему пользователю (режим 0700), а `identity.json` и `config.json` имеют режим 0600. Не удаляйте приватный ключ без необходимости: новый ключ потребует регистрации владельцем.

```sh
spider-crack -V
spider-crack --doctor
spider-crack --connection -vv
```

`--timeout` указывает тайм-аут сетевой операции, не строгий лимит всей команды. Запросы DNS и публичных провайдеров могут занять дополнительное время. Во время симуляции сетевой тайм-аут ограничивается 5 секундами для согласования с арендой сессии. Сессия не создаётся повторно автоматически при неоднозначном результате запуска.

## Cloudflare Access

See [CLOUDFLARE_SETUP.md](CLOUDFLARE_SETUP.md) for service credential configuration.
