# Изменения в WirePilot

Для интерфейса нужны Node.js 24, npm и современный браузер. Для нативной части установи стабильный Rust и инструменты своей платформы по [инструкции](desktop/BUILD.md). У ядра и приложения Tauri отдельные манифесты и lock-файлы. Выполняй команды из корня проекта.

## Локальная проверка

```sh
npm --prefix desktop ci --ignore-scripts --no-audit --no-fund
npm --prefix desktop test
cargo fmt --all -- --check
cargo fmt --manifest-path desktop/src-tauri/Cargo.toml -- --check
cargo test --locked
cargo test --locked --features desktop
cargo test --locked --manifest-path desktop/src-tauri/Cargo.toml
```

Браузерные тесты открывают локальную HTML-страницу в одноразовом контексте Playwright без сети. По умолчанию нужен Microsoft Edge. Для установленного Chrome задай `WIREPILOT_BROWSER=chrome`. Тесты Tauri требуют собранного `desktop/dist`, который создаёт команда npm выше. На macOS можно использовать `bash desktop/check-macos.sh --setup`.

Если у тебя есть проверенное транспортное ядро, укажи абсолютный путь к нему через `WIREPILOT_CORE`. Следующие проверки передают синтетические конфигурации в команду `check`, без запуска прокси.

```sh
cargo test --locked --features desktop pinned_desktop_dns_schema -- --ignored
```

На Windows дополнительно выполни

```sh
cargo test --locked --manifest-path desktop/src-tauri/Cargo.toml pinned_sing_box_schema_check -- --ignored
```

Для реальных подключений нужна отдельная тестовая система. Сравни путь выбранного приложения и контрольной программы, проверь поведение после отключения. В описании изменения укажи ОС, сценарий, результаты и непроверенные случаи.

## Что отправлять на ревью

- Для примеров подходят домены `.test`, `.invalid` и зарезервированные адреса документации, например `192.0.2.1` и `2001:db8::1`. Создавай тестовые данные с нуля.
- Снимки интерфейса делай в автономном демо без настоящих профилей. Проверь видимые данные и метаданные файла. При намеренном изменении изображения обнови его SHA-256 в [проверке индекса](tools/check-public.mjs).
- Храни сборки в `artifacts/`. Не добавляй профили, резервные копии приложений, сертификаты, локальные скрипты развёртывания, логи и бинарники. Для сообщения об уязвимости смотри [SECURITY.md](SECURITY.md).
- Перед коммитом проверь автора Git, добавь файлы поимённо и просмотри изменения. Перед отправкой ветки проверь историю с [Gitleaks](https://github.com/gitleaks/gitleaks) версии 8. Сканеры помогают найти подозрительные места, но не распознают все личные названия и данные внутри изображений.

```sh
git diff --cached
git diff --cached --check
node tools/check-public.mjs
gitleaks git --staged --redact
gitleaks git --log-opts=--all --redact
```
