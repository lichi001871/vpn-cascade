# Каскад VPN

Клиенты подключаются к **входному узлу** через AmneziaVPN по протоколу **AmneziaWG 3.1**. На входном узле трафик раскладывается по правилам:

- **напрямую** — уходит в интернет с адреса входного узла;
- **через выходной узел** — шифруется (VLESS+Reality или Hysteria2) и уходит через выбранный VPS;
- **блокировать**.

Выходов может быть несколько, у каждого правила свой. Мониторы проверяют сервисы и при блокировке сами переключают правило на выход.

```
клиент ──AWG 3.1──► awg0 ─► dnsmasq кладёт IP доменов в nft-наборы
                            ├─ прочее ──────────────► NAT ─► интернет (IP входа)
                            ├─ набор выхода N ─TPROXY─► sing-box ─VLESS/Hy2─► выход N ─► интернет
                            └─ блок ─► drop
```

## Установка

### Входной узел (Ubuntu 24.04 или Debian 12, KVM)

```bash
curl -fsSL https://github.com/lichi001871/vpn-cascade/releases/latest/download/install.sh | sudo bash -s -- entry
```

В конце скрипт выведет адрес панели (`https://IP:8443/p-xxxx/`), логин и пароль. С ключом `--json` то же самое будет одной строкой JSON. Пароль можно передать через `--admin-password-stdin`.

Пакет приложения по умолчанию скачивается из последнего релиза на GitHub. Другой источник можно указать через `--release-url URL` или `--from-dir DIR`.

Скрипт идемпотентный: повторный запуск обновляет узел до последнего релиза и не трогает данные.

### Выходной узел

В панели: «Выходные узлы» → «Добавить выход». Панель покажет одноразовую команду, её нужно выполнить на новом VPS:

```bash
curl -fsSL https://github.com/lichi001871/vpn-cascade/releases/latest/download/install.sh | sudo bash -s -- exit --join <токен>
```

Выход сам регистрируется на входе: TLS панели проверяется по отпечатку ключа из токена. Затем выход раз в минуту отправляет сигнал «жив».

### Сборка пакета

```bash
deploy/build-release.sh        # → dist/cascade-<версия>.tar.gz, dist/cascade.tar.gz и dist/install.sh
```

Файлы прикрепляются к новому релизу на GitHub. Ссылки `releases/latest/download/…` всегда ведут на последний релиз. Для своего хостинга адрес `install.sh` меняется в панели в разделе «Настройки», и из него собирается команда установки выхода.

## Клиенты

Нужен AmneziaVPN **5.0.1.5 или новее**: начиная с этой версии клиент поддерживает AWG 3.1. Панель выдаёт:

- **ключ `vpn://`** — формат самого Amnezia, контейнер `amnezia-awg2`, `protocol_version` 3.1;
- **файл `.conf` и QR-код** — открываются и в AmneziaVPN, и в AmneziaWG.

Параметры AWG 3.1 генерируются по образцу клиента Amnezia:

| Параметры | Значения |
|---|---|
| H1–H4 | 1–4 |
| HeaderProtectionKey | включён |
| S1–S4 | случайные, ≥ 12 |
| RandomTrailers, DisableCookies | on |
| Таймеры | по умолчанию |
| MTU | 1280 |

После смены общих параметров (S1–S4, H1–H4, HeaderProtectionKey, RandomTrailers) все клиентские конфиги нужно выдать заново.

## Автоматизация

- **CLI на узле.** Все команды неинтерактивные, `--json` ставится перед командой, код возврата 0 означает успех:
  ```bash
  cd /opt/cascade/backend && set -a && . /etc/cascade/cascade.env && set +a
  /opt/cascade/.venv/bin/python -m cascade.cli --json client-add phone
  /opt/cascade/.venv/bin/python -m cascade.cli --json exit-add NL --transport vless_reality
  /opt/cascade/.venv/bin/python -m cascade.cli --json apply
  ```
- **HTTP API.** Принимает заголовок `Authorization: Bearer <токен>`. Токен показан в панели на странице «Настройки» → «Доступ». Те же действия, что и в панели: `/api/clients`, `/api/exits`, `/api/rules`, `/api/monitors`, `/api/apply`, `/api/backup`.

## Файлы на входном узле

| Путь | Что |
|---|---|
| `/opt/cascade` | приложение |
| `/var/lib/cascade` | база SQLite, TLS панели |
| `/etc/cascade/cascade.env` | порт, секретный путь панели |
| `/etc/amnezia/amneziawg/awg0.conf` | генерируется |
| `/etc/cascade/cascade.nft` | генерируется |
| `/etc/dnsmasq.d/cascade.conf` | генерируется |
| `/etc/sing-box/config.json` | генерируется |

Перед применением каждый файл проверяется (`nft -c`, `sing-box check`, `dnsmasq --test`). Предыдущая версия сохраняется в `/var/lib/cascade/prev/`, и при ошибке перезапуска делается откат. Рядом с самими файлами копии не кладутся: dnsmasq читает все файлы из `/etc/dnsmasq.d`.

## Разработка

```bash
python -m venv .venv && .venv/Scripts/pip install -r backend/requirements.txt pytest
cd backend && ../.venv/Scripts/python -m pytest
cd frontend && npm install && npm run dev      # прокси /api → 127.0.0.1:8443
CASCADE_DATA_DIR=./tmp CASCADE_DRY_RUN=1 python -m cascade.cli serve   # конфиги только пишутся в tmp/render
```

## Что дальше

- Группы выходов с автоматическим переключением (sing-box urltest) как цель правила.
- DNS через выход для доменов, которые туда направлены, чтобы ответы соответствовали географии выхода.
- AmneziaWG как транспорт между входом и выходом.
- Статистика трафика по клиентам (`awg show dump`).
- TOTP для входа в панель.
- Обновление узлов из панели.
