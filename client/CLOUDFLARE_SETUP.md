# Cloudflare Service Auth — клиент

Владелец должен настроить отдельный Control API и Access Service Auth, как описано в `hosting/CLOUDFLARE_SETUP.md` в полном архиве. Cloudflare Service Auth не отключает WAF, Anti-DDoS или лимиты запросов. Только математическая симуляция отдельной учебной страницы.

```sh
spider-crack --configure https://control.example.com
spider-crack --register spider-crack-public.json
spider-crack --configure-cloudflare
spider-crack --doctor
spider-crack --connection -vv
```

Замените hostname на собственный. Отправьте владельцу только публичный файл SCID; дождитесь регистрации ключа и привязки Client ID. Введите service token в интерактивном терминале (секрет скрыт). Не вставляйте секрет в аргументы команд, репозиторий, отчёты или сообщения. Файл хранится в `~/.config/spider-crack/cloudflare.json` с mode 0600; не копируйте его на другие установки. Credentials действуют только для настроенного origin, никогда не передаются OSINT-модулям. При смене адреса перенастройте credentials. Для удаления: `spider-crack --clear-cloudflare`. Для отзыва на сервере обратитесь к владельцу.

Клиент не повторяет запросы и не следует перенаправлениям при блокировке или challenge. Успешная авторизация Cloudflare отображается только если сервер подтвердил проверку Access JWT. Локальная диагностика не доказывает сетевую доступность. Ошибки 403/429/503 приводят к остановке операции. Сохраняются существующие SCID и ключ Ed25519.

Документация Cloudflare: https://developers.cloudflare.com/cloudflare-one/access-controls/service-credentials/service-tokens/
