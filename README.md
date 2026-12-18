# Spider-Crack

[Python-клиент 1.2.0 и документация](client/README.md) находятся в папке client. Скрипты Node.js в корне относятся к отдельной версии симулятора.

Для установки клиента на Kali Linux нужен Python 3.11+ с venv. Из корня репозитория выполните без sudo

```sh
cd client
bash install.sh
export PATH="$HOME/.local/bin:$PATH"
spider-crack -h
```

Новая установка использует https://buhdlc.fun для учебного API. Для смены адреса существующей установки выполните `spider-crack --configure https://buhdlc.fun`. Сервер разворачивается отдельно.
