import { type Message, numbered, t } from './i18n.ts'
import { useCallback, useEffect, useRef, useState } from 'react'
import { invoke } from '@tauri-apps/api/core'
import type {
  Application,
  Cisco,
  Config,
  Entry,
  Environment,
  Mode,
  Provider,
  Rule,
  ServerNode,
  VpnClient,
  VpnProfileChange,
} from './model'
import {
  application,
  checkedOrder,
  configKey,
  legacyKeys,
  BASE_PORT,
  PROVIDER_REVIEW,
  decodePlan,
  validPublicPort,
  ordered,
  availableProviders,
  examples,
  initial,
  moveRule,
  ruleError,
  restore,
  liveRuleCommand,
} from './model'

import {
  hasNode,
  requireOk,
  startListener,
  initialChoices,
  checkRoute,
  binding,
  sameEndpoint,
  sameBinding,
  ProbeWindow,
  PriorityRecovery,
  PROBE_INTERVAL,
  CONFIRM_INTERVAL,
  RECOVERY_INTERVAL,
  type Binding,
  type Reply,
} from './routing'

const messages: Record<string, Message> = {
  mac_bridge_unavailable:
    'Для правил по приложениям нужен ProxyBridge 4.3.0 в папке «Программы». Проверь версию и перезапусти WirePilot.',
  mac_bridge_start:
    'ProxyBridge не подтвердил запуск. Проверь, разрешено ли его сетевое расширение в системных настройках macOS, и повтори попытку.',
  mac_bridge_offline:
    'ProxyBridge остановился. Возможен прямой выход. Останови перехват перед повторным запуском.',
  mac_bridge_stop:
    'ProxyBridge не подтвердил остановку. Проверь состояние расширения в настройках сети macOS.',
  mac_rules_active: 'Не удалось перезапустить ProxyBridge для изменения правил.',
  mac_path:
    'Выбери полный путь к приложению или исполняемому файлу без ссылок, масок, запятых и точек с запятой.',
  proxybridge_running:
    'Перехват занят ProxyBridge, Proxifier или другим процессом. Если соединения позволяют, закрой другой перехватчик и повтори попытку.',
  admin_required: 'Для перехвата заверши WirePilot через трей и запусти его от имени администратора.',
  firewall_failed: 'Windows не подтвердила настройку брандмауэра для перехвата.',
  bundle_invalid:
    'Не удалось проверить компоненты WirePilot. Распакуй весь архив в новую папку и запусти приложение оттуда.',
  core_unavailable:
    'Не удалось открыть компонент подключения. Проверь, что архив WirePilot распакован полностью.',
  unexpected_core:
    'Файлы подключения не соответствуют этой версии WirePilot. Распакуй весь архив в новую папку.',
  missing_source: 'Сервер недоступен. Обнови подписку или повтори импорт провайдера.',
  active_source: 'Выбери другого провайдера или поставь этого на паузу.',
  no_proxy_rules: 'Включи хотя бы одно правило «Через прокси».',
  unsupported_path: 'Для перехвата выбери путь или имя EXE из символов ASCII.',
  bridge_unavailable: 'Перехватчик не отвечает. Состояние правил неизвестно.',
  bridge_start_failed: 'Не удалось запустить процесс перехвата.',
  relay_port_busy: 'Один из портов перехвата занят. Проверь TCP 34010 и UDP 34011.',
  relay_tcp_busy: 'Другой процесс слушает TCP-порт 34010. Для перехвата нужен свободный порт.',
  relay_tcp_active: 'TCP-порт 34010 используется активным соединением. Повтори попытку после его закрытия.',
  relay_tcp_unknown: 'Windows не удалось определить владельца TCP-порта 34010. Повтори проверку.',
  relay_tcp_orphan:
    'На порту 34010 осталось соединение предыдущего процесса. Повтори проверку через несколько секунд.',
  relay_tcp_draining: 'Windows освобождает TCP-порт 34010. Повтори попытку через несколько секунд.',
  relay_udp_busy: 'Другой процесс занял UDP-порт 34011. Для перехвата нужен свободный порт.',
  relay_tcp_not_ready: 'Перехватчик не открыл TCP-порт 34010 вовремя.',
  relay_udp_not_ready: 'Перехватчик не открыл UDP-порт 34011 вовремя.',
  relay_unavailable: 'Не удалось запустить локальный ретранслятор. Проверь порты 34010 и 34011.',
  relay_check_failed: 'Windows не подтвердила состояние ретранслятора. Проверь порты 34010 и 34011.',
  routes_changed: 'Маршруты системы изменились. Останови перехват и примени правила заново.',
  routes_unavailable: 'Не удалось прочитать маршруты. Проверь сетевые адаптеры.',
  unsupported_cisco_routes: 'Не удалось исключить рабочие маршруты VPN. Перехват недоступен.',
  ingress_unavailable: 'Не удалось закрыть доступ к ретранслятору из сети. Перехват недоступен.',
  unsupported_destination: 'Этот адрес или порт нельзя направить через прокси.',
  routing_conflict: 'Обнаружен конфликт маршрутизации. Проверь рабочий VPN и другие программы перехвата.',
  settings_changed: 'Сетевые настройки изменились. Проверь состояние перехвата.',
  probe_unavailable: 'Не удалось запустить проверку HTTPS. Проверь компоненты WirePilot.',
  ports_unavailable: 'Не удалось проверить свободные порты. Повтори попытку.',
  bridge_rebind_failed: 'После смены сервера перехватчик не подтвердил подключение к новому процессу прокси.',
  provider_paused: 'Провайдер на паузе. Возобнови его в порядке подключения.',
  rule_add_failed: 'Перехватчик не смог добавить правило.',
  rule_toggle_failed: 'Перехватчик не подтвердил переключение правила.',
  rule_move_failed: 'Перехватчик не подтвердил новый порядок правил.',
  proxy_add_failed: 'Перехватчик не смог подключить локальный прокси.',
  unexpected_order: 'Порядок правил в перехватчике отличается от сохранённого.',
  state_mismatch: 'Состояние перехватчика отличается от сохранённых настроек.',
  worker_rejected: 'Процесс перехвата отклонил команду.',
  worker_start: 'Не удалось запустить процесс перехвата.',
  worker_pipe: 'Потеряна связь с процессом перехвата.',
  worker_status: 'Не удалось проверить состояние процесса перехвата.',
  worker_stop_timeout: 'Процесс перехвата не подтвердил остановку вовремя.',
  worker_timeout: 'Процесс перехвата не ответил вовремя.',
  replace_rolled_back: 'Переключение не удалось. Восстановлен прежний провайдер.',
  check_timeout: 'Истекло время проверки настроек сервера. Повтори попытку.',
  config_rejected: 'Настройки сервера не прошли проверку. Выбери другой сервер или обнови подписку.',
  spawn_failed: 'Не удалось запустить процесс. Проверь комплект WirePilot.',
  stop_failed: 'Не удалось остановить предыдущий процесс прокси. Проверь состояние подключения.',
  stop_timeout: 'Предыдущий процесс не подтвердил остановку вовремя. Проверь состояние подключения.',
  start_timeout: 'Истекло время запуска подключения. Повтори попытку.',
  start_failed: 'Не удалось запустить подключение. Проверь настройки сервера и комплект WirePilot.',
  pipe_failed: 'Не удалось передать команду ядру. Проверь состояние сессии.',
  process_error: 'Не удалось определить состояние процесса прокси.',
  invalid_report: 'Ответ ядра не соответствует ожидаемому состоянию сессии.',
  rollback_failed: 'Не удалось восстановить прокси. Заверши сессию.',
  invalid_link: 'Проверь ссылку или конфигурацию. Параметры должны быть полными.',
  invalid_qr: 'Выбери PNG с одним чётким QR-кодом. Максимальный размер — 2048 × 2048 пикселей и 2 МБ.',
  protected_link:
    'Ссылка защищена приложением. Запроси у провайдера обычную HTTPS-подписку или открытый ключ сервера.',
  vpn_profile: 'Для OpenVPN нужен отдельный клиент.',
  wireguard_peer:
    'Выбери конфигурацию с одним разделом [Peer]. Для нескольких серверов можно открыть ZIP с отдельными файлами .conf.',
  wireguard_option:
    'Профиль содержит команды или параметры, которые WirePilot не применяет. Выбери клиентский экспорт для WireGuard или AmneziaWG.',
  wireguard_invalid:
    'Проверь ключи, адреса, Endpoint и AllowedIPs в клиентской конфигурации WireGuard или AmneziaWG.',
  amnezia_export:
    'Нужен клиентский экспорт AmneziaVPN с настройками сервера. Подойдут также файлы WireGuard или AmneziaWG. Не передавай доступ к управлению сервером.',
  invalid_archive:
    'Выбери ZIP с клиентскими файлами .conf без пароля. До 128 записей, до 128 КБ на профиль и до 2 МБ после распаковки.',
  provider_notice:
    'Вместо рабочих серверов пришло уведомление. Проверь лимит устройств и срок подписки в кабинете провайдера.',
  external_providers:
    'Список содержит внешние источники. Добавь HTTPS-ссылку на подписку отдельно или выбери файл с серверами.',
  v2rayn: 'Часть записей v2rayN пропущена или есть дополнительные подписки без кэша. Проверь список.',
  clash_verge: 'Некоторые профили Clash Verge Rev недоступны. Попробуй экспорт YAML.',
  unsupported_link: 'Не удалось распознать формат или протокол провайдера.',
  unsupported_reality_options:
    'Эти параметры REALITY не поддерживаются (spiderX или дополнительная проверка ключа). Запроси совместимую конфигурацию у провайдера.',
  unsupported_port_range:
    'Hysteria2 с переключением портов не поддерживается. Запроси у провайдера конфигурацию с одним портом.',
  unsupported_chain:
    'В конфигурации есть цепочка прокси или балансировщик. Запроси отдельные серверы, чтобы сохранить нужный выход.',
  subscription_dns: 'Не удалось получить публичный адрес сервера подписки. Проверь DNS и адрес ссылки.',
  subscription_connect: 'Не удалось подключиться к серверу подписки. Проверь адрес и порт.',
  subscription_timeout:
    'Истекло время ожидания ответа от сервера подписки. Попробуй позже или из другой сети.',
  subscription_tls:
    'Не удалось установить защищённое соединение с сервером подписки. Проверь адрес и сертификат у провайдера.',
  subscription_denied: 'Сервер отклонил запрос. Проверь у провайдера доступ к подписке и лимит устройств.',
  subscription_missing: 'Подписка по этой ссылке не найдена. Запроси новую ссылку у провайдера.',
  subscription_http: 'Сервер подписки вернул ошибку HTTP. Попробуй позже.',
  subscription_rate_limit: 'Слишком много запросов к подписке (HTTP 429). Подожди перед повторной загрузкой.',
  subscription_server: 'Ошибка на стороне сервера подписки (HTTP 5xx). Попробуй позже.',
  subscription_redirect: 'Сервер перенаправляет запрос. Вставь прямую HTTPS-ссылку на подписку.',
  subscription_large: 'Ответ сервера подписки превышает допустимый размер.',
  subscription_html: 'Сервер вернул веб-страницу. Скопируй у провайдера прямую ссылку на подписку.',
  subscription_empty: 'Сервер вернул пустую подписку. Проверь доступ у провайдера.',
  separate_subscriptions: 'Добавляй HTTPS-подписки по одной, отдельно от ссылок на серверы.',
  plain_vless_review: 'Для VLESS без TLS нужно отдельное подтверждение. Добавь ссылку как нового провайдера.',
  device_id_failed:
    'Не удалось прочитать или сохранить ID устройства. Проверь доступ к папке данных WirePilot.',
  subscription_hwid_required:
    'Провайдер требует HWID. Добавь HTTPS-ссылку отдельно и подтверди отправку ID устройства.',
  subscription_device_rejected:
    'Провайдер не принял ID устройства WirePilot. Уточни условия доступа у провайдера.',
  subscription_device_limit:
    'Достигнут лимит устройств. Удали неиспользуемое устройство в кабинете провайдера или обратись в поддержку.',
  subscription_failed: 'Не удалось загрузить подписку. Проверь ссылку и доступ к провайдеру.',
  publish_failed: 'Не удалось открыть локальный прокси. Проверь доступность порта.',
  source_missing: 'Источник изменился или удалён. Повтори поиск.',
  missing_nodes: 'В источнике нет доступных серверов. Прежняя версия сохранена.',
  source_scan_failed: 'Не удалось прочитать записи приложений.',
  hiddify_db: 'Не удалось прочитать базу Hiddify. Закрой клиент и повтори поиск.',
  hiddify_cache: 'Кэш Hiddify недоступен. Найденные ссылки можно импортировать.',
  v2rayu: 'Не удалось прочитать записи V2rayU.',
  clipboard_unavailable: 'Буфер недоступен. Вставь ссылку в поле вручную.',
  vault_failed: 'Не удалось прочитать, сохранить или удалить данные провайдера.',
  storage_failed: 'Не удалось записать план. Проверь локальное хранилище.',
  connections_unavailable: 'Не удалось получить список соединений.',
  traffic_unavailable: 'Не удалось очистить статистику трафика.',
  unsupported_platform: 'Эта функция недоступна на текущей платформе.',
  session_unavailable: 'Проверь, что комплект WirePilot распакован полностью.',
  session_busy: 'Дождись завершения текущей операции.',
  session_timeout: 'Ядро не ответило вовремя. Проверь состояние сессии.',
  session_offline: 'Связь с процессом потеряна. Применённые правила не подтверждены.',
  bridge_active: 'Операцию блокирует активный перехват. Проверь состояние сессии.',
  bridge_offline: 'Контроллер не запущен.',
  profile_offline: 'Выбери провайдера и дождись проверки подключения.',
  unknown_profile: 'Один из выходов недоступен. Проверь назначение правил.',
  missing_executable: 'Файл приложения не найден. Проверь путь.',
  worker_offline: 'Процесс перехвата остановился.',
  guard_offline: 'Фильтр защиты остановлен. Возможен прямой выход.',
  guard_open_failed: 'Защитный фильтр не запустился. Возможен прямой выход.',
  too_many_rules: 'Превышен лимит в 128 правил. TCP и UDP учитываются отдельно. Сократи список.',
  no_rules: 'Включи хотя бы одно правило «Через прокси».',
  mismatch: 'Ответ ядра отличается от плана. Проверь состояние подключения и правил.',
  rules_rolled_back: 'Новые правила не применены. Восстановлены предыдущие правила.',
  rules_failed: 'После обновления правил перехват не подтверждён. Новые правила не сохранены.',
  invalid_rule: 'Проверь путь к приложению и выход.',
  port_in_use: 'Порт занят. Освободи его или укажи другой порт.',
  cisco_busy: 'Cisco уже меняет состояние. Дождись завершения.',
  cisco_gui_active:
    'Управляй подключением в Cisco или выйди из приложения Cisco и повтори попытку. Службу оставь включённой.',
  cisco_failed: 'Подключение не подтверждено. Проверь Cisco Secure Client.',
  cisco_state_unknown: 'Не удалось подтвердить состояние туннеля Cisco.',
  cisco_timeout: 'Cisco не ответила вовремя. Статус обновится автоматически.',
  cisco_interaction: 'Открой Cisco Secure Client. Понадобится подтверждение.',
  cisco_unavailable: 'Проверь установку Cisco Secure Client и сохранённое подключение.',
  oc_profile:
    'Укажи DNS-имя без протокола, порта и пути. В группе допустимы латинские буквы, цифры, точка, дефис и подчёркивание.',
  oc_certificate:
    'Сертификат не найден, изменился или недоступен. Проверь личные сертификаты и сохрани настройки заново.',
  oc_cancelled: 'Выбор сертификата отменён. Настройки не изменились.',
  oc_ambiguous: 'Подходят несколько сертификатов. Не удалось однозначно выбрать сертификат для входа.',
  oc_interaction: 'Шлюз запросил дополнительное подтверждение. Подключись через Cisco Secure Client.',
  oc_keychain:
    'Нет доступа к профилю OpenConnect. Разблокируй Связку ключей и разреши WirePilot прочитать настройки.',
  oc_storage: 'Не удалось прочитать или сохранить настройки OpenConnect для этой учётной записи.',
  oc_missing: 'Сначала настрой подключение OpenConnect.',
  oc_import: 'Не удалось перенести настройки. Проверь последнее подключение в Cisco Secure Client.',
  oc_helper:
    'Для OpenConnect установи полный пакет WirePilot (.pkg) и открой WirePilot из папки «Программы».',
  oc_unavailable:
    'Не удалось проверить компоненты OpenConnect. Распакуй весь комплект WirePilot в новую папку.',
  oc_busy: 'Дождись завершения операции OpenConnect.',
  oc_conflict: 'Другой VPN уже подключён или имя сетевого адаптера занято. Проверь активные подключения.',
  oc_dns: 'DNS не смог определить адрес VPN-шлюза. Проверь имя шлюза и настройки DNS.',
  oc_tcp: 'Не удалось установить TCP-соединение с VPN-шлюзом на порту 443.',
  oc_reset: 'Соединение с VPN-шлюзом оборвалось.',
  oc_gateway_timeout: 'Истекло время ожидания при проверке VPN-шлюза.',
  oc_tls: 'Не удалось установить защищённое соединение с VPN-шлюзом. Ошибка согласования TLS.',
  oc_cert_name: 'Имя VPN-шлюза не совпадает с именем в его сертификате. Проверь адрес шлюза.',
  oc_cert_time: 'Сертификат в цепочке VPN-шлюза просрочен или ещё не действует. Проверь часы компьютера.',
  oc_cert_chain: 'Проверка цепочки сертификатов VPN-шлюза не пройдена. Обратись к администратору VPN.',
  oc_cert_revoked: 'Сертификат в цепочке VPN-шлюза отозван. Обратись к администратору VPN.',
  oc_cert_revocation: 'Не удалось проверить, отозван ли сертификат VPN-шлюза. Проверь доступ к сети.',
  oc_trust: 'Не удалось подтвердить сертификат шлюза. Проверь имя шлюза, системное время и цепочку доверия.',
  oc_failed: 'Не удалось подключиться через OpenConnect. Проверь доступ к шлюзу, группу и сертификат.',
  oc_timeout: 'OpenConnect не ответил вовремя. Проверь состояние подключения.',
  oc_routes: 'Не удалось подтвердить раздельные маршруты и DNS рабочего VPN.',
  oc_stopped: 'OpenConnect неожиданно завершился. Проверь сеть и подключись заново.',
  oc_admin: 'Для OpenConnect заверши WirePilot через трей и запусти его от имени администратора.',
  startup_offline: 'Сеть пока недоступна. Когда появится связь, подключись вручную.',
  process_list_unavailable: 'Список процессов недоступен.',
  processes_unavailable: 'Список процессов недоступен.',
  probe_failed: 'Не удалось подтвердить соединение через прокси.',
  probe_dns: 'Не удалось разрешить имя при проверке HTTPS.',
  engine_probe_failed: 'Ядро не смогло подтвердить доступность сервера.',
  held: 'Передача через сервер приостановлена до успешной проверки.',
  candidate_busy: 'Пара ключей WireGuard уже используется. Выбери другой сервер.',
  relay_tcp_dead:
    'TCP-порт 34010 остался занят после завершения процесса. Повтори попытку через несколько секунд.',
  relay_tcp_denied: 'Windows не разрешила открыть TCP-порт 34010.',
  engine_mismatch: 'Запущен компонент другой версии. Проверь комплект WirePilot.',
  candidate_dns: 'DNS не смог определить адрес нового сервера.',
  candidate_timeout: 'Новый сервер не ответил вовремя.',
  candidate_failed: 'Новый сервер не прошёл проверку HTTPS.',
  candidate_rejected: 'Новый сервер отклонил проверочный запрос.',
  probe_busy: 'Тестовый порт занят. Освободи его и повтори проверку.',
  probe_mismatch: 'Ответ не соответствует тестовому запросу.',
  probe_rejected: 'Прокси отклонил проверочное соединение.',
  probe_timeout: 'Время проверки маршрута истекло.',
  invalid_port: 'Укажи порт от 1024 до 65535, кроме 34010 и 34011.',
  port_busy: 'Порт уже занят. Попробуй включить прокси ещё раз.',
  invalid_profile: 'Проверь провайдера и выбранный сервер.',
}
export const vpnInterceptionWarning: Message =
  'ProxyBridge или другой перехватчик может помешать подключению к VPN. Проверь правила для powershell.exe и openconnect.exe.'

function errorCode(error: unknown) {
  const code = error instanceof Error ? error.message : String(error)
  return Object.hasOwn(messages, code) ? code : 'unknown'
}
export function problem(error: unknown) {
  const code = errorCode(error)
  if (code.startsWith('candidate_')) return t(messages[code]) + (' ' + t('Сервер не изменён.'))
  return messages[code]
    ? t(messages[code])
    : t('Не удалось выполнить действие. Проверь состояние компонентов.')
}

type Fault = { cause: string; detail?: string }
const hasProxyRules = (c: Config) => c.rules.some((r) => r.enabled && r.target === 'proxy')

function fromActive(plan: Config, id: number, retryAll = false) {
  const queue = availableProviders(plan)
  const index = queue.findIndex((p) => p.id === id)
  if (index < 0) throw Error(plan.providers.find((p) => p.id === id)?.paused ? 'provider_paused' : 'mismatch')
  // Once the normal backup list is exhausted, a previously failed
  // higher-priority route may be the only one that has recovered.
  const remaining = queue.slice(index)
  return retryAll ? remaining.concat(queue.slice(0, index)) : remaining
}

function publicPort(report: Reply, plan: Config) {
  const port = requireOk(report).public_port
  if (port !== undefined && (port !== plan.port || !validPublicPort(port))) throw Error('mismatch')
  return port
}
async function choose(reserved: number[]) {
  const port = await invoke<number>('choose_port', { reserved, requested: null })
  if (!validPublicPort(port) || port < BASE_PORT) throw Error('ports_unavailable')
  return port
}
const demoCisco = (connected: boolean): Cisco => ({
  installed: true,
  connected,
  dns: connected,
  routes: connected ? 14 : 0,
})

const clientKey = 'wirepilot.vpn.client'
function preferredClient(): VpnClient | undefined {
  try {
    const saved = localStorage.getItem(clientKey)
    if (saved === 'openconnect' || saved === 'cisco') return saved
  } catch {
    // The saved preference is optional. Never switch a live tunnel.
  }
}
function selectedClient(status: Cisco | null, preference?: VpnClient): VpnClient {
  // An existing tunnel owns its toggle, regardless of the saved preference.
  if (!status?.openconnect) return 'cisco'
  if (status.openconnect.running) return 'openconnect'
  if (status.connected) return 'cisco'
  if (!status.installed) return 'openconnect'
  return preference ?? (status.openconnect.configured ? 'openconnect' : 'cisco')
}

function loadPlan(mode: Mode, mac: boolean) {
  try {
    const [v2, v1] = legacyKeys(mode)
    const saved = localStorage.getItem(configKey(mode))
    const earlier = saved === null ? (localStorage.getItem(v2) ?? localStorage.getItem(v1)) : null
    return {
      ...decodePlan(mode, saved ?? earlier, mac),
      migrated: earlier !== null,
      ok: true,
    }
  } catch {
    return { plan: initial(mode), ok: false, migrated: false, retiredSelector: false, retiredVpnRules: false }
  }
}

export function usePilot(mode: Mode, env: Environment) {
  const mac = mode === 'monitor' && env.platform === 'macos'
  const hasInterception = !mac || env.interception === true
  const supportsOpenConnect = !mac || env.vpn === true
  const hasVpn = supportsOpenConnect || env.cisco
  const hasLogin = !mac || env.login === true
  const hasConnections = !mac || env.connections === true
  const canIntercept = mac ? hasInterception : !!env.admin
  const canOpenConnect = mac ? env.vpn === true : !!env.admin
  const [start] = useState(() => loadPlan(mode, mac))
  const [visible, setVisible] = useState(() => !document.hidden)
  const shown = useRef(true)
  const desktop = mode === 'monitor' && env.native && env.live === true
  const [config, setConfig] = useState(() =>
    desktop && !start.plan.providers.length
      ? { ...start.plan, providersReviewedVersion: PROVIDER_REVIEW }
      : start.plan,
  )
  const reviewPending =
    desktop && !!config.providers.length && config.providersReviewedVersion !== PROVIDER_REVIEW
  const proxyEnabled = config.proxyEnabled ?? true
  const autoReturn = config.autoReturn !== false
  const recovery = useRef(new PriorityRecovery())
  // The macOS CLI configures a third-party network extension. Require
  // explicit agreement before starting it for the first time.
  const interceptionEnabled = hasInterception && (config.interceptionEnabled ?? !mac)
  const [published, setPublished] = useState<number>()
  const [proxyProblem, setProxyProblem] = useState('')
  const [migrated, setMigrated] = useState(start.migrated)
  const [saved, setSaved] = useState(start.ok)
  const [live, setLive] = useState<Binding | undefined>(() =>
    mode === 'demo' && start.plan.auto && start.plan.route.length
      ? { id: start.plan.route[0], port: BASE_PORT }
      : undefined,
  )
  const [candidate, setCandidate] = useState<number | null>(mode === 'demo' ? BASE_PORT : null)
  const [delay, setDelay] = useState<number | null>()
  const [confirming, setConfirming] = useState(false)
  const [routeProblem, setRouteProblem] = useState('')
  const [suspended, setSuspended] = useState(false)
  const [dnsFallback, setDnsFallback] = useState(false)
  const [rejected, setRejected] = useState<{
    live: Binding
    provider: string
    selected: number
    reason: string
  }>()
  const port = desktop ? (config.port ?? 0) : (live?.port ?? candidate ?? 0)
  const queue = availableProviders(config)
  const current = live ? config.providers.find((x) => x.id === live.id) : queue[0]
  const pausedLive = desktop && !!live && !!current?.paused
  const allPaused = desktop && config.route.length > 0 && !queue.length
  const [cisco, setCisco] = useState<Cisco | null>(mode === 'demo' ? demoCisco(start.plan.ciscoAuto) : null)
  const [events, setEvents] = useState<Entry[]>(() => [
    {
      time: Date.now(),
      message: mode === 'demo' ? t('Открыта демонстрационная сессия') : t('Интерфейс запущен'),
      error: false,
    },
  ])
  const [toast, setToast] = useState<Entry | null>(null)
  const [busy, setBusy] = useState('')
  const [bridge, setBridge] = useState<'off' | 'active' | 'fault'>('off')
  const [fault, setFault] = useState<Fault>()
  const commandFailure = useRef<string | undefined>(undefined)
  const recordFault = useCallback((error: unknown) => {
    setConfirming(false)
    recovery.current.reset()
    const observed = errorCode(error)
    const command = commandFailure.current
    // Keep the initiating operation visible while status calls report only
    // a dead worker. Retain a more specific follow-up, such as a busy port.
    setFault((previous) => {
      const cause = previous?.cause ?? command ?? observed
      if (
        previous?.detail === observed ||
        previous?.detail === 'guard_offline' ||
        (!!previous?.detail && ['worker_offline', 'worker_status', 'worker_rejected'].includes(observed)) ||
        observed === cause ||
        observed === 'bridge_unavailable' ||
        observed === 'unknown'
      )
        return previous ?? { cause }
      return { cause, detail: observed }
    })
    setBridge('fault')
  }, [])
  const [bridgeProblem, setBridgeProblem] = useState('')
  const [conflict, setConflict] = useState(!!env.conflict)
  const [vpnAction, setVpnAction] = useState<'connect' | 'disconnect' | 'settings'>()
  const [startupProblem, setStartupProblem] = useState('')
  const [waitingForNetwork, setWaitingForNetwork] = useState(false)
  const skipStartup = useRef(false)
  // Keep the worker off after a failed VPN login. A later proxy probe or
  // rule change must not prevent the user from retrying the VPN manually.
  const holdInterception = useRef(false)
  const ciscoBusy = !!vpnAction
  const [preference, setPreference] = useState(() => (desktop ? preferredClient() : undefined))
  const [revision, setRevision] = useState(0)
  const locked = useRef(false)
  const generation = useRef(0)
  const macVpnRead = useRef<Promise<Cisco | null> | null>(null)
  const online =
    !!live &&
    !suspended &&
    !pausedLive &&
    bridge !== 'fault' &&
    (mode === 'demo' ? delay !== null : typeof delay === 'number')
  const editingLocked = desktop ? bridge === 'fault' : bridge !== 'off'
  const rulesLocked = editingLocked || (mac && bridge === 'active' && !online)
  const [confirmRestart, setConfirmRestart] = useState<(accepted: boolean) => void>()
  const native = mode !== 'demo'
  const canRun = !native || (desktop && env.core)
  const canCisco = !native || (desktop && env.cisco)
  const oc = desktop && supportsOpenConnect ? cisco?.openconnect : undefined
  const vpnClient = desktop && supportsOpenConnect ? selectedClient(cisco, preference) : 'cisco'
  const vpnActive = !!(oc?.running || cisco?.connected)
  const vpnConflict = !mac && bridge === 'off' && (oc?.conflict ?? conflict)
  const vpnWarning =
    vpnConflict &&
    vpnClient === 'openconnect' &&
    !vpnActive &&
    oc?.configured &&
    oc.available &&
    canOpenConnect
      ? t(vpnInterceptionWarning)
      : ''
  function chooseVpn(client: VpnClient) {
    setPreference(client)
    try {
      localStorage.setItem(clientKey, client)
    } catch {
      // Gateway, group and certificate selection are stored natively.
    }
  }
  const activeSource = (id: number) => desktop && live?.id === id
  const needsSource = desktop && !!current && !hasNode(current)
  // A guard pinned to a vanished tunnel must not be reattached to a
  // different adapter. Let the user explicitly release it before redialing.
  const routeFault =
    desktop &&
    bridge === 'fault' &&
    ((mac && hasInterception) ||
      [fault?.cause, fault?.detail].some(
        (code) =>
          code === 'routes_changed' ||
          code === 'unsupported_cisco_routes' ||
          (code === 'worker_offline' && oc?.error && !oc.running),
      ))
  const canRecover =
    desktop &&
    !mac &&
    !routeFault &&
    !reviewPending &&
    !!fault &&
    !!live &&
    !!current &&
    !pausedLive &&
    env.core &&
    canIntercept &&
    interceptionEnabled &&
    hasProxyRules(config) &&
    ![fault.cause, fault.detail].some(
      (code) =>
        code &&
        ['mismatch', 'state_mismatch', 'guard_offline', 'guard_open_failed', 'bridge_offline'].includes(code),
    )
  const canApply =
    !busy &&
    !ciscoBusy &&
    env.core &&
    !suspended &&
    !reviewPending &&
    !pausedLive &&
    bridge === 'off' &&
    desktop &&
    canIntercept &&
    hasNode(current) &&
    hasProxyRules(config)

  // Serialize reads with writes. A visibility event or periodic poll must not
  // compete with replace/sync_rules for the native controller's session lock.
  const pending = useRef(Promise.resolve())
  const checks = useRef(new ProbeWindow())
  const autoDns = useRef(false)
  const trackDelivery = useCallback((report: Reply) => {
    if (report.suspended) {
      setConfirming(false)
      recovery.current.interrupt()
    }
    autoDns.current = report.auto_dns === true
    setSuspended(report.suspended === true)
    setDnsFallback(report.dns_fallback === true)
  }, [])
  const send = useCallback(
    (command: object) => {
      const reply = pending.current.then(async () => {
        const op = 'op' in command ? command.op : undefined
        const measuring = op === 'probe' || op === 'observe'
        try {
          const report = await invoke<Reply>('core_request', { command })
          if (
            desktop &&
            report.ok &&
            (op === 'replace' || measuring || op === 'start' || op === 'quit' || op === 'stop')
          ) {
            trackDelivery(report)
            if (op === 'replace' && report.latency_ms !== undefined) checks.current.checked()
            if (op === 'stop' || op === 'quit') setRejected(undefined)
          }
          return report
        } finally {
          if (measuring) checks.current.checked()
        }
      })
      pending.current = reply.then(
        () => {},
        () => {},
      )
      return reply
    },
    [desktop, trackDelivery],
  )
  const lastPlan = useRef(config)
  const savedPlan = useRef(config)
  const lastLive = useRef(live)
  lastLive.current = live

  const notify = useCallback((message: string, error = false, toast = true) => {
    const row = { time: Date.now(), message, error }
    setEvents((prev) => [row, ...prev].slice(0, 100))
    if (toast) setToast(row)
  }, [])
  useEffect(() => {
    if (!toast) return
    const id = setTimeout(() => setToast(null), toast.error ? 6500 : 3000)
    return () => clearTimeout(id)
  }, [toast])
  const persist = (next: Config, requireStorage = false) => {
    try {
      localStorage.setItem(configKey(mode), JSON.stringify(next))
      savedPlan.current = next
      // Only retire old references once v3 is durable.
      for (const key of legacyKeys(mode)) {
        try {
          localStorage.removeItem(key)
        } catch {
          /* v3 already committed */
        }
      }
      setMigrated(false)
      setSaved(true)
    } catch {
      setSaved(false)
      if (requireStorage) throw Error('storage_failed')
    }
  }
  const commit = (next: Config, requireStorage = false) => {
    persist(next, requireStorage)
    const previous = lastPlan.current
    if (
      previous.providers !== next.providers ||
      previous.route !== next.route ||
      previous.autoReturn !== next.autoReturn
    ) {
      recovery.current.reset()
    }
    lastPlan.current = next
    setConfig(next)
  }
  function setAutoReturn(enabled: boolean) {
    if (locked.current || lastPlan.current !== config) return
    try {
      commit({ ...config, autoReturn: enabled }, true)
    } catch (e) {
      notify(problem(e), true)
    }
  }
  function setAutoConnect(enabled: true | undefined) {
    if (!desktop || locked.current) return
    try {
      commit({ ...config, autoConnect: enabled }, true)
    } catch (e) {
      notify(problem(e), true)
    }
  }
  const updateCisco = useCallback(async () => {
    // macOS may deliver both a native show and a WebKit visibility event.
    // Concurrent status reads contend for the same native VPN lock. A busy
    // result would clear the status and unmount the profile dialog mid-edit.
    if (!native || !hasVpn || ciscoBusy || macVpnRead.current) return
    const id = ++generation.current
    const read = invoke<Cisco>('cisco_status').catch(() => null)
    if (mac) macVpnRead.current = read
    const state = await read
    if (mac) macVpnRead.current = null
    if (id === generation.current) setCisco(state)
  }, [native, hasVpn, ciscoBusy, mac])

  const readBridge = useCallback(
    (reply: Reply, plan: Config, activePort?: number) => {
      if (reply.error === 'not_started') {
        setBridge('off')
        return
      }
      const confirmed = mac ? reply.external === true && reply.guarded === false : reply.guarded
      const healthy = reply.ok && confirmed && reply.worker_pid && checkedOrder(plan, reply, activePort)
      setBridge(healthy ? 'active' : 'fault')
      if (healthy) setConflict(false)
      if (!healthy) throw Error(reply.error ?? 'mismatch')
    },
    [mac],
  )
  const version = useRef(0)
  const polling = useRef(0)
  const [unhealthy, markUnhealthy] = useState(0)
  const poll = useCallback(async () => {
    const seq = ++polling.current
    const fresh = () => seq === polling.current && !locked.current && revision === version.current
    if (!fresh()) return
    void updateCisco()
    try {
      let active: Binding | undefined
      if (desktop && env.core) {
        const report = await send({ op: 'status' })
        if (!fresh()) return
        active = binding(report, ordered(config))
        setPublished(publicPort(report, config))
        trackDelivery(report)
        if (!sameBinding(live, active)) {
          setConfirming(false)
          setLive(active)
          setDelay(undefined)
        }
        if (hasInterception) {
          const bridgeStatus = await send({ op: 'bridge_status' })
          if (!fresh()) return
          if (bridge !== 'off' && bridgeStatus.error === 'not_started')
            throw Error(mac ? 'mac_bridge_offline' : 'guard_offline')
          readBridge(bridgeStatus, config, active?.port)
        } else setBridge('off')
        if (checks.current.observe(report) && active) markUnhealthy((count) => count + 1)
        commandFailure.current = undefined
        setFault(undefined)
      }
      if (!desktop && !active) {
        const found = await choose([]).catch(() => 0)
        if (fresh()) setCandidate(found)
      }
    } catch (e) {
      if (fresh()) recordFault(e)
    }
  }, [
    desktop,
    bridge,
    env.core,
    hasInterception,
    revision,
    config,
    live?.port,
    live?.id,
    live?.source,
    live?.selected,
    live?.secureDns,
    live?.systemDns,
    trackDelivery,
    updateCisco,
    readBridge,
    recordFault,
    send,
  ])
  const booted = useRef(false)
  const previousCisco = useRef<boolean | undefined>(undefined)

  async function waitForNetwork() {
    const deadline = Date.now() + 20000
    try {
      while (Date.now() < deadline && !skipStartup.current) {
        // Windows may launch the desktop before DHCP. An unavailable hint
        // does not prevent the real clients from trying their own checks.
        if (await invoke<boolean>('startup_network_ready').catch(() => true)) return !skipStartup.current
        setWaitingForNetwork(true)
        await new Promise((resolve) => setTimeout(resolve, 750))
      }
      if (!skipStartup.current) setStartupProblem(problem('startup_offline'))
      return false
    } finally {
      setWaitingForNetwork(false)
    }
  }

  async function startVpn() {
    const remember = (state: Cisco) => {
      previousCisco.current = state.connected
      setCisco(state)
      return state
    }
    // We already own perform()'s session lock. Do not nest a manual toggle.
    generation.current++
    const read = async () => remember(await invoke<Cisco>('cisco_status'))
    const initial = await read()
    if (initial.ciscoError) throw Error(initial.ciscoError)
    if (initial.connected) return
    if (mac && preference === 'openconnect' && (!supportsOpenConnect || !initial.openconnect))
      throw Error('oc_helper')
    if (mac && preference === 'cisco' && (!env.cisco || !initial.installed)) throw Error('cisco_unavailable')
    const oc = supportsOpenConnect ? initial.openconnect : undefined
    if (oc?.running) throw Error(oc.error ?? 'oc_routes')
    const open = supportsOpenConnect && selectedClient(initial, preference) === 'openconnect'
    if (open) {
      if (!oc?.configured) return
      if (!oc.available) throw Error(mac ? 'oc_helper' : 'oc_unavailable')
      if (!canOpenConnect) throw Error(mac ? 'oc_helper' : 'oc_admin')
    } else if (!initial.installed || !env.cisco) return
    setVpnAction('connect')
    try {
      const state = await invoke<Cisco>(open ? 'openconnect_set' : 'cisco_set', { enabled: true })
      remember({ openconnect: oc, ...state })
      if (!state.connected || (open && !state.openconnect?.running))
        throw Error(open ? 'oc_failed' : 'cisco_state_unknown')
    } catch (error) {
      // Secure Client may be processing its own logon policy. Observe only,
      // without sending a second request or accepting interactive prompts.
      if (!open && ['cisco_gui_active', 'cisco_state_unknown'].includes(errorCode(error))) {
        for (let i = 0; i < 8; i++) {
          await new Promise((resolve) => setTimeout(resolve, 1000))
          if ((await read()).connected) return
        }
      }
      throw error
    } finally {
      setVpnAction(undefined)
    }
  }

  useEffect(() => {
    if (!desktop || booted.current || !start.ok) return
    booted.current = true
    void perform('startup', async () => {
      let plan = config
      let prepared = env.core
      if (config.port === undefined) {
        try {
          const chosen = await choose([])
          plan = { ...config, port: chosen, proxyEnabled, ...(hasInterception && { interceptionEnabled }) }
          commit(plan, true)
        } catch (e) {
          prepared = false
          notify(problem(e), true)
        }
      } else if (start.retiredSelector || start.retiredVpnRules) {
        commit(plan)
      }
      if (prepared) {
        const status = await send({ op: 'status' })
        const active = binding(status, ordered(plan))
        setPublished(publicPort(status, plan))
        if (hasInterception) {
          const state = await send({ op: 'bridge_status' })
          readBridge(state, plan, active?.port)
          if (state.error !== 'not_started') return
        }
        if (active) return
      }
      if (env.startup === false || plan.autoConnect === false) return
      const startingProxy =
        prepared &&
        !reviewPending &&
        hasNode(availableProviders(plan)[0]) &&
        (proxyEnabled || (interceptionEnabled && hasProxyRules(plan)))
      if (env.startup && hasLogin && (plan.autoConnect || startingProxy) && !(await waitForNetwork())) return
      if (plan.autoConnect) {
        try {
          if (hasVpn) await startVpn()
          else if (mac && preference)
            throw Error(preference === 'openconnect' ? 'oc_helper' : 'cisco_unavailable')
        } catch (e) {
          holdInterception.current = true
          const reason =
            t('Рабочий VPN не подключён.') +
            ' ' +
            problem(mac && errorCode(e) === 'oc_unavailable' ? 'oc_helper' : e)
          setStartupProblem(reason)
          notify(reason, true, false)
        }
      }
      if (prepared && !reviewPending) await connect(plan)
    })
  }, [desktop])
  useEffect(() => {
    if (!native) return
    // macOS may hide the native window without a WebKit visibility event.
    // Suspend UI refreshes completely while hidden. The independent 120 s
    // route check below remains active. Windows also needs status refreshes
    // while minimized to track changes to the corporate exclusion list.
    const refresh = visible || (!mac && desktop && !!live)
    if (refresh) void poll()
    const timer =
      refresh && (!mac || live || hasVpn || bridge !== 'off')
        ? setInterval(() => void poll(), 8000)
        : undefined
    const show = (event: Event) => {
      if (event instanceof CustomEvent && event.type === 'wirepilot-visibility')
        shown.current = event.detail === true
      const next = shown.current && !document.hidden
      if (next === visible && next) void poll()
      else setVisible(next)
    }
    if (mac) window.addEventListener('wirepilot-visibility', show)
    document.addEventListener('visibilitychange', show)
    return () => {
      clearInterval(timer)
      window.removeEventListener('wirepilot-visibility', show)
      document.removeEventListener('visibilitychange', show)
    }
  }, [native, poll, desktop, live, mac, hasVpn, bridge, visible])
  const actionError = useRef<unknown>(undefined)
  function commandProblem(error: unknown) {
    return mac && errorCode(error) === 'proxybridge_running'
      ? t('Если ProxyBridge запущен отдельно, заверши его и повтори попытку. WirePilot запустит его сам.')
      : problem(error)
  }
  async function perform(id: string, action: () => Promise<void>) {
    if (locked.current) return false
    actionError.current = undefined
    locked.current = true
    version.current++
    setBusy(id)
    try {
      await action()
      return true
    } catch (e) {
      actionError.current = e
      const message = commandProblem(e)
      if (desktop && (id === 'apply' || (bridge === 'active' && id === 'rules'))) {
        commandFailure.current = errorCode(e)
        setBridgeProblem(message)
      }
      if (desktop && id === 'recover') recordFault(e)
      if (desktop && id === 'proxy') setProxyProblem(message)
      notify(
        id === 'pause' && lastPlan.current === config ? t('Пауза не сохранена.') + ' ' + message : message,
        true,
        !(desktop && id === 'route' && errorCode(e).startsWith('candidate_')),
      )
      return false
    } finally {
      locked.current = false
      setBusy('')
      setRevision(version.current)
    }
  }
  async function verify(
    list: Provider[],
    active: Binding,
    plan?: Config,
    intent: 'normal' | 'silent' | 'return' | 'observe' = 'normal',
  ) {
    let save = plan
    let acknowledged: Binding | undefined
    try {
      const result = await checkRoute(
        send,
        // Recovery can promote only the exact endpoint that passed its
        // consecutive trials. Rollback and relay repair also use fixed nodes.
        intent === 'return' || intent === 'observe' ? list : list.flatMap(initialChoices),
        active,
        (confirmed) => {
          // Keep the plan and PID-backed assignment together even when the
          // actual path check fails. Never present an untested change as live.
          acknowledged = confirmed
          if (save) {
            commit(save)
            save = undefined
          }
          // A failed attempt to return to the primary can rebind the same
          // reserve we started with. Publish each confirmed binding in order.
          setLive(confirmed)
          if (!sameBinding(confirmed, active)) {
            setRejected(undefined)
            setDelay(undefined)
          }
        },
        plan ? 'edit' : intent === 'observe' ? 'observe' : 'check',
      )
      const { live: confirmed, ms } = result
      if (ms === null) recovery.current.interrupt()
      if (intent === 'observe' && ms === null) {
        // Keep serving the existing route and release the UI lock between
        // attempts. Only the confirmation round is allowed to try backups.
        setConfirming(true)
        return result
      }
      // The final replace can reject a candidate that just went offline.
      // In that case the active route is still healthy and untouched.
      if (intent === 'return' && !acknowledged) return result
      setConfirming(false)
      setDelay(ms)
      const reason =
        ms === null ? [result.probeFailure, result.failure].filter(Boolean).map(problem).join(' ') : ''
      setRouteProblem(reason)
      const provider = list.find((x) => x.id === confirmed.id)
      const name = provider?.title
      if (ms !== null && provider?.initialAlternatives) {
        const selected = confirmed.selected ?? provider.selected
        const country = selected === 0 ? provider.country : provider.initialAlternatives[selected - 1]
        const current = lastPlan.current
        const updated = { ...provider, selected, country, initialAlternatives: undefined }
        commit({ ...current, providers: current.providers.map((p) => (p.id === updated.id ? updated : p)) })
        if (selected !== 0)
          notify(
            name +
              ' · ' +
              t('Выбран доступный сервер') +
              ' ' +
              numbered(selected + 1) +
              ' · HTTPS ' +
              ms +
              ' ' +
              t('мс'),
          )
      }
      const silent = intent === 'silent' || intent === 'observe'
      if (ms === null) {
        if (!silent || delay !== null)
          notify(reason || t('Проверка не прошла. Резервных провайдеров больше нет.'), true)
      } else if (
        (!provider?.initialAlternatives || !confirmed.selected) &&
        (!silent || confirmed.id !== active.id)
      )
        notify(name + (' ' + t('· HTTPS через прокси за') + ' ') + ms + (' ' + t('мс')))
      if (desktop && !plan && ms !== null && confirmed.id !== active.id) {
        const recovered = intent === 'return'
        recovery.current.switched(active.id, confirmed.id, recovered)
        // A denied or unavailable notification must never undo a confirmed switch.
        void invoke('notify_route_change', { recovered }).catch(() => {})
      }
      return result
    } catch (e) {
      recovery.current.interrupt()
      const code = e instanceof Error ? e.message : e
      if (desktop && plan && !acknowledged && list[0] && errorCode(e).startsWith('candidate_')) {
        setRejected({
          live: active,
          provider: list[0].title,
          selected: list[0].selected,
          reason: t(messages[errorCode(e)]),
        })
      } else if (desktop && code === 'replace_rolled_back') {
        // Rollback can change the worker PID and clears the native HTTPS
        // confirmation. Recheck only the restored provider, never the draft.
        const previous = acknowledged ?? active
        const provider = lastPlan.current.providers.find((p) => p.id === previous.id)
        setDelay(undefined)
        if (provider && !provider.paused) {
          const restored = await checkRoute(send, [provider], previous).catch(() => undefined)
          setDelay(restored?.ms)
        }
      } else if (desktop && code === 'bridge_rebind_failed') {
        // A server can be bound even though the relay failed to acknowledge
        // its PID. Preserve the matching source in the vault, without
        // advertising a working route until both sides are confirmed.
        setDelay(undefined)
        recordFault(e)
        if (save && list.length) {
          const confirmed = await send({ op: 'status' })
            .then((report) => binding(report, [list[0]]))
            .catch(() => undefined)
          if (confirmed?.port === active.port) {
            commit(save)
            setLive(confirmed)
          }
        }
      } else if (acknowledged) {
        setConfirming(false)
        if (delay !== null) setDelay(undefined)
        // macOS stops polling status while the window is hidden. A failed
        // measurement can have detached a dead engine even if stopping its
        // manager also failed, so read the actual delivery state now.
        const report = await send({ op: 'status' }).catch(() => undefined)
        if (report?.ok && report.suspended && sameBinding(binding(report, list), acknowledged)) {
          trackDelivery(report)
          setRouteProblem(problem(e))
        }
      }
      throw e
    }
  }

  function requested(plan: Config, manual = false) {
    return {
      proxy: plan.proxyEnabled !== false && !published && !!plan.port,
      intercept:
        !holdInterception.current &&
        (plan.interceptionEnabled ?? !mac) &&
        bridge === 'off' &&
        canIntercept &&
        (!conflict || manual) &&
        hasProxyRules(plan),
    }
  }

  async function publish(port: number) {
    const reply = requireOk(await send({ op: 'publish', port }))
    if (reply.public_port !== port) throw Error('mismatch')
    setPublished(port)
    setProxyProblem('')
  }

  async function enable(plan: Config, active: Binding, manual = false) {
    const outputs = requested(plan, manual)
    // An occupied public port must not disable a working application relay.
    if (outputs.proxy && plan.port) {
      try {
        await publish(plan.port)
      } catch (e) {
        setProxyProblem(problem(e))
        notify(problem(e), true)
      }
    }
    if (outputs.intercept) await applyRules(plan, active)
  }

  async function applyRules(plan: Config, active: Binding) {
    try {
      readBridge(requireOk(await send(liveRuleCommand(plan))), plan, active.port)
      setBridgeProblem('')
      return true
    } catch (e) {
      commandFailure.current = errorCode(e)
      const message = commandProblem(e)
      setBridgeProblem(message)
      notify(message, true)
      return false
    }
  }

  async function releaseRules() {
    requireOk(await send({ op: 'release' }))
    commandFailure.current = undefined
    setFault(undefined)
    setBridge('off')
    setBridgeProblem('')
  }

  async function connect(plan: Config, manual = false) {
    if (
      !desktop ||
      plan.providersReviewedVersion !== PROVIDER_REVIEW ||
      !env.core ||
      bridge === 'fault' ||
      ciscoBusy ||
      pausedLive ||
      (live && suspended)
    )
      return
    const outputs = requested(plan, manual)
    const list = availableProviders(plan)
    if ((!outputs.proxy && !outputs.intercept) || !hasNode(list[0])) return
    let active = live
    if (!active) {
      active = await startListener(send, choose, list[0], plan.port ? [plan.port] : [])
      setLive(active)
      setDelay(undefined)
    }
    if (!online) {
      const checked = await verify(fromActive(plan, active.id), active, undefined, 'silent')
      if (checked.ms === null) return
      active = checked.live
    }
    await enable(plan, active, manual)
  }

  async function stopEngine() {
    if (!live) return
    const report = requireOk(await send({ op: 'stop', port: live.port }))
    if (report.listeners?.length || report.public_port !== undefined) throw Error('mismatch')
    setLive(undefined)
    setConfirming(false)
    setPublished(undefined)
    setDelay(undefined)
  }

  // Compatibility with a deliberately closed port in an older plan.
  async function openPort() {
    if (!desktop || ciscoBusy || bridge === 'fault') return
    await perform('proxy', async () => {
      const plan = { ...config, proxyEnabled: true }
      commit(plan, true)
      setProxyProblem('')
      await connect(plan)
    })
  }

  async function setPort(port: number) {
    if (!desktop || locked.current || ciscoBusy || bridge === 'fault') throw Error('session_busy')
    if (!validPublicPort(port)) throw Error('invalid_port')
    if (port === live?.port) throw Error('port_in_use')
    const plan = { ...config, port }
    const ok = await perform('port', async () => {
      if (published) {
        if (published === port) return
        await publish(port)
        try {
          commit(plan, true)
        } catch (e) {
          await publish(published)
          throw e
        }
      } else {
        const chosen = await invoke<number>('choose_port', { reserved: [], requested: port })
        if (chosen !== port) throw Error('port_in_use')
        commit(plan, true)
        setProxyProblem('')
        await connect(plan)
      }
    })
    if (!ok) throw actionError.current ?? Error('session_busy')
  }

  async function apply(intent: 'apply' | 'release' = 'apply') {
    if (intent === 'release' ? !routeFault : !canApply) return
    await perform('apply', async () => {
      const enabled = intent === 'apply'
      if (!enabled) await releaseRules()
      holdInterception.current = false
      const plan = { ...config, interceptionEnabled: enabled }
      commit(plan)
      setBridgeProblem('')
      if (enabled) await connect(plan, true)
      else if (!published) await stopEngine()
    })
  }

  async function toggleProxy() {
    if (desktop) return
    if (!canRun || ciscoBusy || editingLocked || (!live && (!current || needsSource))) return
    await perform('proxy', async () => {
      if (live) {
        setLive(undefined)
        setDelay(undefined)
        notify(t('Прокси выключен'))
      } else {
        setLive({ id: config.route[0], port: BASE_PORT })
        setDelay(undefined)
        notify(t('Прокси включён в демо'))
      }
    })
  }
  useEffect(() => {
    // A VPN transition can invalidate the resolver in a healthy, running
    // engine. Only check auto-resolved hostnames on an actual transition.
    // Never start a paused provider or touch a literal IP for this.
    if (!desktop || ciscoBusy || busy || cisco?.connected === undefined) return
    const changed = previousCisco.current !== undefined && previousCisco.current !== cisco.connected
    previousCisco.current = cisco.connected
    if (changed) {
      setConfirming(false)
      recovery.current.reset()
    }
    if (changed && cisco.connected && holdInterception.current && bridge === 'off') {
      holdInterception.current = false
      setStartupProblem('')
      if (vpnConflict) setConflict(true)
      else if (canApply && interceptionEnabled && live) {
        // The VPN status can clear a startup conflict. Allow the same retry as
        // the Apply button. Windows checks for another interceptor again.
        void perform('apply', () => connect(config, true))
        return
      }
    }
    if (changed && online && !suspended && autoDns.current) void probe('signal')
  }, [desktop, cisco?.connected, ciscoBusy, busy, online, suspended, bridge])
  useEffect(() => {
    const policy = recovery.current
    return () => policy.reset()
  }, [desktop, !!live, reviewPending])
  async function probe(trigger: 'manual' | 'periodic' | 'signal' | 'confirm' | 'retry' = 'manual') {
    if (!desktop || !live || ciscoBusy || bridge === 'fault' || pausedLive || reviewPending) return
    const expected = version.current + 1
    let healthy = false
    const success = await perform('probe', async () => {
      const retry = suspended || delay === null
      const observe = !retry && (trigger === 'periodic' || trigger === 'signal')
      const result = await verify(
        fromActive(config, live.id, retry),
        live,
        undefined,
        observe ? 'observe' : trigger === 'manual' ? 'normal' : 'silent',
      )
      healthy = result.ms !== null && sameBinding(result.live, live)
      if (result.ms !== null && (trigger === 'manual' || retry)) await enable(config, result.live)
    })
    if (success && healthy && trigger === 'periodic' && autoReturn) {
      // Isolated tests neither own the session lock nor delay user actions.
      // Discard their observations if another operation took precedence.
      const current = () =>
        !locked.current &&
        expected === version.current &&
        lastPlan.current === config &&
        sameBinding(lastLive.current, live)
      const next = await recovery.current.next(
        queue,
        live,
        (args) => invoke<{ method: string; ms: number }>('probe_candidate', args),
        current,
      )
      if (next && current()) {
        await perform('probe', async () => {
          await verify([next], live, undefined, 'return')
        })
      }
    }
    return success
  }
  useEffect(() => {
    // Transport errors can also be server-specific. Only a separate, failed
    // HTTPS check may trigger failover, never a socket error on its own.
    if (unhealthy && desktop && online && !busy && !ciscoBusy && !confirming) void probe('signal')
  }, [unhealthy])
  useEffect(() => {
    if (!desktop || !live || pausedLive || reviewPending || bridge === 'fault' || busy || ciscoBusy) return
    const retry = suspended || delay === null
    const trigger = retry ? 'retry' : confirming ? 'confirm' : 'periodic'
    const interval = retry ? RECOVERY_INTERVAL : confirming ? CONFIRM_INTERVAL : PROBE_INTERVAL
    let cancelled = false
    const timer = setInterval(() => {
      if (!cancelled && lastPlan.current === config && sameBinding(lastLive.current, live))
        void probe(trigger)
    }, interval)
    return () => {
      cancelled = true
      clearInterval(timer)
    }
  }, [
    desktop,
    live,
    config,
    busy,
    ciscoBusy,
    bridge,
    delay,
    pausedLive,
    reviewPending,
    suspended,
    confirming,
  ])

  function changeRoute(route: number[], restart = false) {
    if (bridge === 'fault' || ciscoBusy || !route.length) return
    return perform('route', async () => {
      const next = { ...config, route }
      restore(mode, JSON.stringify(next), mac)
      const choices = availableProviders(next)
      if (live && !choices.length) throw Error('provider_paused')
      const resume = live && !pausedLive && !suspended && delay === null && choices.length > queue.length
      const firstChanged = choices[0]?.id !== queue[0]?.id
      const switchNow = live && (restart || resume || firstChanged || !route.includes(live.id))
      if (switchNow && desktop) {
        const result = await verify(resume ? fromActive(next, live.id) : choices, live, next)
        if (result.ms !== null) await enable(next, result.live)
        return
      }
      commit(next, true)
      if (desktop && !live && firstChanged) {
        await connect(next)
        return
      }
      if (switchNow) {
        const id = resume ? route[route.length - 1] : route[0]
        setLive({ id, port: BASE_PORT })
        setDelay(undefined)
        if (resume) {
          notify(t('В демо подключён новый резерв ·') + ' ' + choices[choices.length - 1].title)
          return
        }
      }
      notify(
        switchNow || firstChanged
          ? t('Основной провайдер ·') + ' ' + choices[0].title
          : t('Порядок резервов сохранён'),
      )
    })
  }
  function demoFailure() {
    if (mode !== 'demo' || !live || locked.current) return
    const next = ordered(config)[config.route.indexOf(live.id) + 1]
    if (next) {
      setLive({ ...live, id: next.id })
      notify(t('Сбой в демо. Выбран резерв ·') + ' ' + next.title)
    } else {
      setDelay(null)
      notify(t('В демо закончились резервы. Прямой выход не выбран.'), true)
    }
  }
  function ensureEditable() {
    // Import and editing dialogs can finish after a background failover.
    const active = lastLive.current
    if (editingLocked || locked.current || lastPlan.current !== config || !sameBinding(active, live))
      throw Error('session_busy')
  }
  function saveProviders(providers: Provider[], first?: number) {
    ensureEditable()
    if (desktop && live) {
      const connected = providers.find((r) => r.id === live.id)
      if (!connected || !sameEndpoint(live, connected)) throw Error('active_source')
    }
    const route =
      config.route.length || config.providers.length
        ? config.route
        : providers.length
          ? [first ?? providers[0].id]
          : []
    const next = {
      ...config,
      providers,
      route,
      ...(desktop && !config.providers.length ? { providersReviewedVersion: PROVIDER_REVIEW } : {}),
    }
    restore(mode, JSON.stringify(next), mac)
    commit(next, true)
    if (desktop && !live && !hasNode(current) && hasNode(availableProviders(next)[0]))
      void perform('startup', () => connect(next))
  }

  async function replaceProvider(next: Provider) {
    ensureEditable()
    const old = config.providers.find((p) => p.id === next.id)
    if (!desktop || !old || !hasNode(next)) throw Error('invalid_profile')
    if (old.paused && live?.id === next.id) throw Error('provider_paused')
    // A live edit targets the exact server the user reviewed.
    if (live?.id === next.id) next = { ...next, initialAlternatives: undefined }
    const providers = config.providers.map((p) => (p.id === next.id ? next : p))
    if (!live || live.id !== next.id || sameEndpoint(live, next)) {
      saveProviders(providers)
      return true
    }
    const plan = { ...config, providers }
    restore(mode, JSON.stringify(plan), mac)
    const result = await perform('route', async () => {
      // Check storage without exposing an unconfirmed candidate on restart.
      // verify commits the draft only after the backend confirms its binding.
      persist(config, true)
      const checked = await verify(fromActive(plan, next.id), live, plan)
      // Initial startup can have a private listener without either output
      // when the provider hostname failed to resolve.
      if (checked.ms !== null && delay === null) await enable(plan, checked.live)
    })
    if (!result && lastPlan.current !== plan) throw actionError.current ?? Error('session_busy')
    if (savedPlan.current !== plan) {
      notify(
        t('Сервер переключён только на эту сессию. Не удалось сохранить выбор для следующего запуска.'),
        true,
      )
      return false
    }
    return true
  }
  function changeProvider(p: Provider) {
    const old = config.providers.find((r) => r.id === p.id)
    saveProviders(old ? config.providers.map((r) => (r.id === p.id ? p : r)) : [...config.providers, p])
    notify(old ? t('Настройки провайдера сохранены') : t('Провайдер добавлен'))
  }
  function selectNode(p: Provider, node: ServerNode) {
    ensureEditable()
    const providers = config.providers.map((x) =>
      x.id === p.id
        ? { ...x, initialAlternatives: undefined, selected: node.index, country: node.country ?? 'local' }
        : x,
    )
    if (desktop && live) {
      if (node.index === p.selected && !p.initialAlternatives) return
      const plan = { ...config, providers }
      restore(mode, JSON.stringify(plan), mac)
      if (live.id === p.id) {
        const queue = fromActive(plan, live.id)
        return perform('route', async () => {
          const result = await verify(queue, live, plan)
          if (result.ms !== null) await enable(plan, result.live)
        })
      }
      commit(plan, true)
    } else saveProviders(providers)
    notify(t('Сервер выбран ·') + ' ' + p.title)
  }
  async function removeProvider(id: number) {
    const p = config.providers.find((r) => r.id === id)
    if (activeSource(id)) throw Error('active_source')
    ensureEditable()
    if (!p) throw Error('invalid_profile')
    const route = config.route.filter((i) => i !== id)
    const plan = { ...config, providers: config.providers.filter((r) => r.id !== id), route }
    commit(plan, true)
    if (p.sourceId) {
      try {
        await invoke('remove_source', { id: p.sourceId })
      } catch (e) {
        if (lastPlan.current === plan) commit(config)
        throw e
      }
    }
    if (live?.id === id) {
      setLive(route.length ? { ...live, id: route[0] } : undefined)
      setDelay(undefined)
    }
    notify(t('Провайдер удалён. Правила приложений сохранены.'))
  }
  async function updateRules(next: Rule[], message: string, cmd?: object) {
    if (rulesLocked && (mac || !cmd || bridge === 'fault')) return false
    if (
      next.length > 64 ||
      next.some((r) => ruleError(r, next, mode, mac)) ||
      next.some((r) => r.target !== 'proxy' && r.target !== 'direct') ||
      new Set(next.map((r) => r.id)).size !== next.length
    ) {
      notify(t('Не удалось сохранить набор правил. Проверь дубликаты и лимит в 64 правила.'), true)
      return false
    }
    const plan = { ...config, rules: next }
    let cancelled = false
    const saved = await perform('rules', async () => {
      // An older ProxyBridge may be the source of the import. Keep editing
      // available and require explicit consent after a compatible install.
      if (!hasInterception) {
        commit({ ...plan, interceptionEnabled: false }, true)
        notify(message)
        return
      }
      const idle = desktop && bridge === 'active' && !hasProxyRules(plan)
      const restart = mac && bridge === 'active' && !idle
      if (restart) {
        const accepted = await new Promise<boolean>((resolve) =>
          setConfirmRestart(() => (ok: boolean) => {
            setConfirmRestart(undefined)
            resolve(ok)
          }),
        )
        if (!accepted) {
          cancelled = true
          return
        }
      }
      if (idle || restart) {
        await releaseRules()
      } else if (bridge === 'active') {
        const command = cmd ?? liveRuleCommand(plan, 'sync_rules')
        readBridge(requireOk(await send(command)), plan, live?.port)
        setBridgeProblem('')
      }
      commit(plan)
      notify(message)
      try {
        if (idle && !published) await stopEngine()
        if (restart && live) await applyRules(plan, live)
        if (desktop && bridge === 'off' && !hasProxyRules(config) && hasProxyRules(plan)) await connect(plan)
      } catch (e) {
        // A saved rule must not be added twice after a failed connection.
        setBridgeProblem(problem(e))
        notify(problem(e), true)
      }
    })
    return saved && !cancelled
  }
  const toggleRule = (r: Rule) =>
    updateRules(
      config.rules.map((item) => (item.id === r.id ? { ...r, enabled: !r.enabled } : item)),
      application(r.path).name + (r.enabled ? ' ' + t('· Правило выключено') : ' ' + t('· Правило включено')),
      { op: 'toggle', id: r.id, enabled: !r.enabled },
    )
  const move = (r: Rule, to: number) =>
    updateRules(moveRule(config.rules, r.id, to), t('Приоритет изменён'), {
      op: 'move',
      id: r.id,
      position: to + 1,
    })
  const saveRule = (r: Rule) =>
    updateRules(
      config.rules.some((i) => i.id === r.id)
        ? config.rules.map((i) => (i.id === r.id ? r : i))
        : [...config.rules, r],
      t('Правило сохранено'),
    )
  const saveRules = (rows: Rule[], edited?: Rule) => {
    const current = edited ? config.rules.map((r) => (r.id === edited.id ? edited : r)) : config.rules
    return updateRules(
      [...current, ...rows],
      rows.length > 1 || edited ? t('Правила сохранены') : t('Правило сохранено'),
    )
  }
  const removeRule = (r: Rule) =>
    updateRules(
      config.rules.filter((i) => i.id !== r.id),
      t('Правило удалено'),
    )
  async function closeSession() {
    requireOk(await send({ op: 'quit' }))
    setBridge('off')
    commandFailure.current = undefined
    setFault(undefined)
    setLive(undefined)
    setConfirming(false)
    setPublished(undefined)
    setProxyProblem('')
    setDelay(undefined)
    setBridgeProblem('')
  }
  function endSession() {
    if (!desktop) return
    return perform('quit', async () => {
      await closeSession()
      notify(t('Сессия завершена'))
    })
  }
  function recover() {
    if (!canRecover || ciscoBusy || !live || !current) return
    return perform('recover', async () => {
      const report = await send({ op: 'status' })
      const active = binding(report, [current])
      if (!active || active.port !== live.port || publicPort(report, config) !== published)
        throw Error('mismatch')
      // Reattach the worker under the existing guard. Never release the
      // guard, change the route or try another provider during this action.
      readBridge(requireOk(await send({ op: 'recover' })), config, active.port)
      commandFailure.current = undefined
      setFault(undefined)
      setBridgeProblem('')
      if (report.suspended) {
        notify(t('Перехват восстановлен. Передача через сервер остаётся на паузе.'))
        return
      }
      setDelay(undefined)
      const checked = await checkRoute(send, [current], active).catch(() => undefined)
      setDelay(checked?.ms)
      setRouteProblem(checked?.ms === null && checked.failure ? problem(checked.failure) : '')
      if (checked?.ms) notify(t('Перехват восстановлен. HTTPS через текущий сервер работает.'))
      else notify(t('Перехват восстановлен. Подключение по HTTPS не подтверждено.'), true)
    })
  }
  function retryConnection() {
    if (!desktop || live || ciscoBusy || bridge !== 'off') return
    return perform('startup', () => connect(config))
  }
  const requestedNow = requested(config)
  const willConnect = !!(env.core && hasNode(current) && (requestedNow.proxy || requestedNow.intercept))
  function confirmProviders() {
    if (!reviewPending || live || ciscoBusy || bridge !== 'off') return
    return perform('startup', async () => {
      const next = { ...config, providersReviewedVersion: PROVIDER_REVIEW }
      commit(next, true)
      if (willConnect) await connect(next)
      else notify(t('Выбор провайдеров сохранён'))
    })
  }
  function setPaused(item: Provider, end = false) {
    if (!desktop || ciscoBusy || locked.current) return
    return perform('pause', async () => {
      if (!config.providers.includes(item)) throw Error('settings_changed')
      const paused = !item.paused
      const next = {
        ...config,
        providers: config.providers.map((p) => (p.id === item.id ? { ...p, paused } : p)),
      }
      const remaining = availableProviders(next)
      const switching = paused && live && live.id === item.id
      const stop = !!switching && (bridge === 'fault' || !remaining.length)
      if (stop !== end) throw Error('settings_changed')
      // Only show a pause after the current server is no longer in use.
      if (switching) {
        if (stop) await closeSession()
        else {
          const checked = await verify(remaining, live, next)
          if (checked.ms !== null) await enable(next, checked.live)
          return
        }
      }
      commit(next, true)
      if (!paused && !live && config.route.includes(item.id) && !queue.length) {
        await connect(next)
      }
      notify(item.title + (paused ? ' ' + t('· Пауза сохранена') : ' ' + t('· Пауза снята')))
    })
  }
  async function vpnRequest(action: 'connect' | 'disconnect' | 'settings', request: () => Promise<Cisco>) {
    if (ciscoBusy || locked.current) throw Error('session_busy')
    setConfirming(false)
    recovery.current.reset()
    locked.current = true
    polling.current++
    generation.current++
    setVpnAction(action)
    try {
      // Wait for earlier reads before taking the core or VPN lock. The
      // generation above prevents them from overwriting the action result.
      await pending.current
      if (macVpnRead.current) await macVpnRead.current
      const state = await request()
      // cisco_set returns only the legacy adapter fields until the next poll.
      setCisco({ openconnect: oc, ...state })
      return state
    } finally {
      locked.current = false
      setVpnAction(undefined)
    }
  }
  async function saveVpn(change: VpnProfileChange) {
    if (!oc || oc.running) throw Error('oc_busy')
    const state = await vpnRequest('settings', () =>
      change.kind === 'configure'
        ? invoke<Cisco>('openconnect_configure', {
            host: change.host.trim(),
            group: change.group.trim(),
          })
        : invoke<Cisco>(change.kind === 'import' ? 'openconnect_import' : 'openconnect_forget'),
    )
    if (state.openconnect?.configured !== (change.kind !== 'forget')) throw Error('oc_storage')
    if (change.kind !== 'forget') chooseVpn('openconnect')
    notify(
      change.kind === 'forget' ? t('Настройки OpenConnect удалены') : t('Настройки OpenConnect сохранены'),
    )
  }
  async function toggleVpn(client: VpnClient, enabled: boolean) {
    if (desktop && (bridge === 'fault' || (bridge === 'active' && !online))) throw Error('bridge_active')
    if (client !== vpnClient || !cisco) throw Error('settings_changed')
    const open = client === 'openconnect'
    if (open && (!oc || (enabled && (!oc.configured || !oc.available || !canOpenConnect))))
      throw Error('settings_changed')
    if (!open && (!canCisco || !cisco.installed)) throw Error('cisco_unavailable')
    if (enabled === vpnActive) return
    let restored = true
    try {
      await vpnRequest(enabled ? 'connect' : 'disconnect', async () => {
        // Release only after the user confirms the VPN change. Neither a
        // failed release nor an unhealthy guard may proceed to the VPN call.
        const restart = desktop && bridge === 'active'
        if (restart) await releaseRules()
        let resume = false
        try {
          const state = desktop
            ? await invoke<Cisco>(open ? 'openconnect_set' : 'cisco_set', { enabled })
            : demoCisco(enabled)
          if (open) {
            if (state.openconnect?.running !== enabled || (enabled && !state.connected))
              throw Error(state.openconnect?.error ?? 'oc_failed')
          } else if (state.connected !== enabled || state.openconnect?.running)
            throw Error('cisco_state_unknown')
          // Use the snapshot from this attempt even if the last status poll
          // still saw the interceptor that blocked VPN startup.
          const blocked = state.openconnect?.conflict ?? vpnConflict
          if (blocked && holdInterception.current) setConflict(true)
          resume = !blocked
          return state
        } finally {
          if (
            live &&
            (restart || (resume && holdInterception.current && canApply && online && interceptionEnabled))
          ) {
            restored = await applyRules(config, live)
          }
        }
      })
      holdInterception.current = false
      setStartupProblem('')
      const message =
        (open ? t('Туннель OpenConnect') : t('Туннель Cisco')) +
        ' ' +
        (enabled ? t('подключён') : t('отключён'))
      notify(restored ? message : message + t('. Правила не применены. Возможен прямой выход.'), !restored)
    } catch (e) {
      notify(problem(mac && errorCode(e) === 'oc_unavailable' ? 'oc_helper' : e), true, false)
      throw e
    }
  }
  function reset() {
    if (mode !== 'demo') return
    const defaults = initial(mode)
    commit(defaults)
    setLive({ id: defaults.route[0], port: BASE_PORT })
    setDelay(undefined)
    setCisco(demoCisco(true))
    notify(t('Демо-данные восстановлены'))
  }
  const apps = useCallback(
    async () => (mode === 'demo' ? examples : invoke<Application[]>('processes')),
    [mode],
  )
  return {
    config,
    mac,
    visible,
    hasInterception,
    hasConnections,
    hasLogin,
    hasVpn,
    canIntercept,
    canOpenConnect,
    vpnWarning,
    oc,
    setAutoConnect,
    autoReturn,
    setAutoReturn,
    waitingForNetwork,
    skipAutoConnect: () => {
      skipStartup.current = true
    },
    startupProblem,
    dismissStartupProblem: () => setStartupProblem(''),
    reviewPending,
    willConnect,
    confirmProviders,
    current,
    queue,
    pausedLive,
    allPaused,
    setPaused,
    recover,
    canRecover,
    routeFault,
    retryConnection,
    port,
    published,
    setPort,
    openPort,
    confirmRestart,
    heldForVpn: holdInterception.current,
    conflict,
    proxyEnabled,
    interceptionEnabled,
    proxyProblem,
    candidate,
    online,
    confirming,
    live,
    delay,
    routeProblem,
    suspended,
    dnsFallback,
    rejected: rejected && sameBinding(live, rejected.live) ? rejected : undefined,
    dismissRejection: () => setRejected(undefined),
    changeRoute,
    demoFailure,
    migrated,
    retiredVpnRules: start.retiredVpnRules,
    cisco,
    events,
    busy,
    ciscoBusy,
    vpnAction,
    vpnActive,
    vpnClient,
    chooseVpn,
    saveVpn,
    bridge,
    fault,
    saved,
    toast,
    notify,
    mode,
    env,
    probe,
    editingLocked,
    rulesLocked,
    desktop,
    canApply,
    bridgeProblem,
    activeSource,
    needsSource,
    canRun,
    canCisco,
    commit,
    reset,
    endSession,
    apply,
    apps,
    move,
    saveRule,
    saveRules,
    saveProviders,
    replaceProvider,
    selectNode,
    removeRule,
    toggleRule,
    changeProvider,
    removeProvider,
    toggleProxy,
    toggleVpn,
    clearEvents: () => setEvents([]),
    dismiss: () => setToast(null),
  }
}
export type Pilot = ReturnType<typeof usePilot>
