# Декларативный интерфейс модуля V1

## Решение и цепочка доверия

```mermaid
flowchart LR
  A[UI JSON в signed inventory XPKG] --> B[Ed25519 + SHA-256 + строгая схема]
  B --> C[Неизменяемый catalog package_id]
  C --> D[Install Plan с digest UI и diff]
  D --> E[Approved installation + healthy runtime]
  E --> F[Discovery по компании и пользователю]
  F --> G[Скомпилированный Angular renderer]
  G --> H[Gateway с повторной RBAC и UI revision]
```

Необязательный ресурс `payload/resources/module-ui-v1.json` входит в уже существующий подписанный inventory. Старые пакеты без него работают как прежде. Он ограничен 65 536 байтами и каноническим JSON. Подписывать его отдельно нельзя. Core отвергает неизвестные поля, повторяющиеся JSON-ключи, неподдерживаемые версии и некорректные ссылки. PostgreSQL хранит проверенную декларацию по неизменяемому `package_id`; миграция `0015_module_ui` добавляет таблицу, ограничение размера и запрет UPDATE/DELETE/TRUNCATE. Корневой manifest и предыдущие ревизии Alembic не изменены.

Обязательные поля: `schema_version: 1`, `module_id`, `namespace`, `package_version`, `ui: {"type":"declarative-v1"}`, `groups`, `navigation`, `pages`. Название — `{ "ru": "...", "en": "..." }`, только обычный текст, до 80 символов. Язык EN выбирается для `en*`, иначе RU. ID страниц и пунктов — ASCII `^[a-z][a-z0-9-]{0,62}$`; имя группы принадлежит namespace пакета. Встроенные расширяемые группы: `infrastructure`, `modules`. `administration`, identity и login зарезервированы. `group: null` означает отдельный пункт без заголовка. Отсутствие navigation не создаёт кнопку; страница без пункта доступна только при прямом разрешённом запросе. Нет UI — нет записи в UI catalog.

Лимиты V1: 12 групп, 48 пунктов, 48 страниц, 16 колонок на таблицу/карточку, 24 поля формы, 8 действий на страницу, 24 варианта select; 128 активных установок на запрос discovery, 100 строк ответа, 256 КиБ ответа в Web. Порядок ограничен 100–900; сортировка `(zone, order, id)` не зависит от порядка установки. Рекурсия, произвольные пути, URL, CSS, SVG, JS и HTML запрещены.

Страницы: `table`, `details`, `form`. Таблица и карточка указывают `source` — ID подписанной API operation с тем же permission. Таблица ожидает `{items: [...]}`, карточка `{item: {...}}`; при наличии `company_id` он должен совпадать с текущей компанией. `details` получает проверенный `id` из URL, передаёт `{id}` в подписанную операцию. Форма содержит текст, textarea, число, checkbox и select; её действие указывает подписанную operation. Разрешение действия обязано точно совпадать с разрешением operation. Core фильтрует действия по RBAC. Действие `confirmation: required` открывает штатный Spartan Alert Dialog. Автоматического повтора записи нет.

Ограничение V1: API contract сейчас задаёт лимит JSON, но не полноценную JSON Schema ответа. Web дополнительно проверяет размер, число строк, примитивные значения, опасные ключи и company ID. Это не заменяет business validation в модуле; для более богатого typed schema нужен следующий совместимый контракт.

## API

Необязательный `slots` (до 8) позволяет добавлять только link в platform-owned `core.module-workspace.actions`. Его `page` и `permission` должны указывать разрешённую страницу того же пакета; Web выводит ссылку внутри рабочей области модулей. Это не доступ к DOM/DI хоста.

`GET /api/v1/companies/{company_id}/ui/navigation` — доступные модули, группы, пункты и разрешённые страницы. `GET /api/v1/companies/{company_id}/ui/modules/{module_id}/pages/{page_id}` — авторизованная страница, включая скрытую. Оба ответа `Cache-Control: no-store`; каждый запрос заново проверяет human identity, membership, effective permissions, trust, установку и runtime. Ревизия — SHA-256 от package/API/UI digests и installation/runtime generations. При вызове Gateway из декларативного Web передаётся `X-Xarionix-UI-Revision`; несовпадение даёт 409 `module_ui_revision_changed`. Старые Gateway-клиенты без заголовка продолжают использовать прежнюю политику.
