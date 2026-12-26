# Сборка WirePilot

Выполняй команды из корня репозитория. Сборка создаёт локальный комплект без установки. В репозитории нет готовых движков, DLL, драйверов и установщиков. MIT относится к собственному коду WirePilot. У [сторонних компонентов](../THIRD_PARTY.md) свои условия. Перед передачей бинарников отдельно проверь лицензии, исходники зависимостей с применёнными изменениями и уведомления о правах.

Для обеих платформ нужны Git, Rust stable, Node.js 24 и npm 11 в `PATH`. Пакеты Cargo в корне и `desktop/src-tauri` используют разные lock-файлы. Интерфейс можно собрать отдельно на любой платформе с Node.js и npm.

```sh
npm --prefix desktop ci --ignore-scripts --no-audit --no-fund
npm --prefix desktop run build
```

Демо откроется из `desktop/dist-preview/WirePilot.html`. В нём нет доступа к системным настройкам. Для готового приложения нужны менеджер, транспортное ядро и компоненты выбранной ОС.

## Транспортное ядро для обеих платформ

[Build-Core.ps1](core/Build-Core.ps1) выполняется в PowerShell 7 на Windows x64. Нужны системные `tar.exe` и `curl.exe`. Выбери цель, которую собираешь. Для macOS используется кросс-компиляция на Windows.

```powershell
.\desktop\core\Build-Core.ps1 -Target windows-amd64 -Fetch
.\desktop\core\Build-Core.ps1 -Target darwin-arm64 -Fetch
```

С `-Fetch` скрипт может загрузить Go 1.26.12, исходники [hiddify-core v4.1.0](https://github.com/hiddify/hiddify-core/tree/v4.1.0), [hiddify-sing-box](https://github.com/hiddify/hiddify-sing-box/tree/0a02b7729f6a211436bb8bdcd8696c283eb27767), [wireguard-go](https://github.com/hiddify/wireguard-go/tree/b12022450359150cfb54790bc7316dee899e2336) и зависимости Go. Он сверяет архивы, применяет изменения мониторинга и тайм-аутов, проверяет изменённые файлы, выполняет локальные тесты и сравнивает SHA-256 результата с манифестом в [core](core). Готовый обычный sing-box для этой сборки не подходит.

- Результаты лежат в `artifacts/core-windows-amd64/sing-box.exe` и `artifacts/core-darwin-arm64/sing-box`. В этих же каталогах остаются исходники и инструменты сборки. В комплект входит только исполняемый файл ядра.
- Без `-Fetch` используется кэш `artifacts/core-cache`. Состав зависимостей различается по целям. При первом запуске каждой цели может потребоваться сеть.
- Для повторной сборки выбери новый каталог. Параметры `-Cache` и `-Destination` принимают абсолютные пути.

## Windows x64

Нужны Rust для `x86_64-pc-windows-msvc`, инструменты сборки Visual Studio для C++ и Windows SDK. Для запуска используется WebView2. Выполни команды сборки интерфейса выше и загрузи зависимости обоих пакетов Cargo.

```powershell
cargo fetch --locked --target x86_64-pc-windows-msvc
cargo fetch --locked --target x86_64-pc-windows-msvc --manifest-path desktop/src-tauri/Cargo.toml
```

Кроме ядра для Windows подготовь два каталога. Установщики можно распаковать через 7-Zip, без запуска.

1. В `artifacts/deps/ProxyBridge-4.4.0` помести `ProxyBridgeCore.dll`, `WinDivert.dll` и `WinDivert64.sys` из [ProxyBridge 4.4.0 для Windows](https://github.com/InterceptSuite/ProxyBridge/releases/tag/v4.4.0_Windows). [Манифест](bridge-windows.sha256) фиксирует все три файла.
2. В `artifacts/deps/OpenConnect-9.21` собери 16 файлов по [манифесту](openconnect/windows-amd64.sha256). Возьми `openconnect.exe` и DLL верхнего уровня из [OpenConnect 9.21 MinGW64/GnuTLS](https://gitlab.com/openconnect/openconnect/-/jobs/artifacts/v9.21/raw/openconnect-installer-MinGW64-GnuTLS.exe?job=persist-windows-builds-for-tagged-releases). Замени четыре DLL из пакетов Fedora 44 ниже. Внутри RPM они лежат в `usr/x86_64-w64-mingw32/sys-root/mingw/bin`. Сценарий подключения сборщик добавляет из репозитория.

| Пакет MinGW64 | Файлы |
|---|---|
| [gnutls-3.8.14-1.fc44](https://dl.fedoraproject.org/pub/fedora/linux/updates/44/Everything/x86_64/Packages/m/mingw64-gnutls-3.8.14-1.fc44.noarch.rpm) | `libgnutls-30.dll` |
| [nettle-3.10.2-2.fc44](https://dl.fedoraproject.org/pub/fedora/linux/releases/44/Everything/x86_64/os/Packages/m/mingw64-nettle-3.10.2-2.fc44.noarch.rpm) | `libnettle-8.dll`, `libhogweed-6.dll` |
| [winpthreads-13.0.0-4.fc44](https://dl.fedoraproject.org/pub/fedora/linux/updates/44/Everything/x86_64/Packages/m/mingw64-winpthreads-13.0.0-4.fc44.noarch.rpm) | `libwinpthread-1.dll` |

Затем запусти [сборщик Windows](Build-Windows.ps1). Каталог назначения должен быть новым.

```powershell
.\desktop\Build-Windows.ps1 -Destination (Join-Path $PWD 'artifacts\WirePilot-windows-amd64')
```

Скрипт работает с локальными зависимостями, собирает менеджер и перехватчик, встраивает их хеши в приложение и копирует проверенные файлы в комплект. Оставь `WirePilot.exe` и каталог `bin` вместе. Рядом будут лицензия, уведомления и `SHA256SUMS.txt`. Сборка без подписи издателя. Параметр `-BuildRoot` заменяет `artifacts`, `-Media` заменяет `<BuildRoot>\deps`. Указывай абсолютные пути.

## macOS arm64

Нужны Apple Silicon, Rust для `aarch64-apple-darwin`, Command Line Tools со Swift, `pkg-config` в `PATH` и Git-репозиторий с коммитом. Целевая версия macOS для приложения — 13.0. Используй физический путь без пробелов для сборки OpenConnect. Вместо `artifacts` можно задать абсолютный `WIREPILOT_BUILD_ROOT` на все шаги.

1. Перенеси собранный для Darwin файл `sing-box` в `artifacts/core-darwin-arm64/sing-box` на Mac.
2. Выполни проверку с `--setup` для загрузки зависимостей npm и Cargo. Повторный запуск без флага использует локальный кэш. Для браузерных тестов укажи `WIREPILOT_BROWSER=chrome` при установленном Chrome.
3. Собери OpenConnect и приложение. Выполняй упаковку на том же коммите с неизменёнными исходниками.

```bash
bash desktop/check-macos.sh --setup
bash desktop/openconnect/build-macos.sh --fetch
bash desktop/build-macos.sh
bash desktop/openconnect/package-macos.sh
```

[Сборщик OpenConnect](openconnect/build-macos.sh) скачивает исходники OpenConnect 9.21 и OpenSSL 3.5.10 только с `--fetch`. Архивы и бинарник остаются в `artifacts/oc`. [Упаковка](openconnect/package-macos.sh) проверяет хеш CLI. Версия SDK и компилятора может повлиять на результат. При несовпадении разбери различия до изменения манифестов или контрольных сумм.

[Сборщик приложения](build-macos.sh) создаёт `WirePilot.app` и `WirePilot.zip` в `artifacts/tmp/WirePilot-<версия>-<коммит>`. Для явного прокси достаточно приложения. Для перехвата дополнительно нужен отдельно установленный [ProxyBridge 4.3.0](https://github.com/InterceptSuite/ProxyBridge/releases/tag/v4.3.0_Macos) в `/Applications`.

Готовый комплект появится в `artifacts/WirePilot-<версия>`. Проверь его командой `shasum -a 256 -c SHA256SUMS.txt` из этого каталога. Установщик `WirePilotVPN.pkg` нужен для OpenConnect. Помощник проверяет CDHash приложения. Обновляй и откатывай приложение и пакет вместе после завершения VPN-сессии. Подпись приложения ad hoc, установщик без подписи издателя, нотарификация не выполняется.
