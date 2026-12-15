# Проверка Sprint 6C.1

## Исходное состояние и фактические результаты

Исходные HEAD до изменений: Core `9247f5ecbb8d36abf74c56888a48e580b0f916d4`, Web `7cfcdcbfdbf550dfcb228660e5bde7e4f3498304`. Изменения оставлены в рабочих деревьях без commit, push и развёртывания. ERP не изменялся.

На 14 декабря 2026 года выполнены:

| Проверка | Результат |
| --- | --- |
| Core `make test` | 993 passed, 122 deselected; coverage 70.76% при действующем пороге 70% |
| Core Ruff check/format и MyPy `app` | Успешно, формат проверен для 202 файлов, MyPy для 93 файлов |
| Core Bandit и pip-audit обоих lock-файлов | Успешно, известных уязвимостей в проверенных зависимостях не найдено |
| Disposable Core/PostgreSQL/Keycloak catalog/privilege integration | 18 passed |
| Native rootless Gateway E2E | 1 passed; настоящий подписанный OCI runtime, ошибки транспорта, отзыв права и восстановление |
| Native rootless stateful E2E | 2 passed за 933.57 с; PostgreSQL и SQLite, изоляция компаний, upgrade, backup/restore, rollback, disable/uninstall |
| Web `npm test -- --watch=false` | 797 passed |
| Web `npm run console:test` | 133 passed |
| Web typecheck, lint, security, bundle check, production build | Успешно; сохранилось предупреждение о размере initial bundle 752.42 KiB |
| Браузерный E2E на disposable Core/PostgreSQL/Keycloak и native rootless runtime | 1 passed за 473.50 с: signed unknown business package, read/write, две компании, restart, UI update/rollback, отзыв права, built-in `infrastructure` с работающим create/read и API-only через Gateway без навигации. SHA Web `151918dedc4297a0d10c2b55b09c009df917c38e2f92ed9688ba02071dbc6aed` до и после |
| Обычный браузерный Console/ERP E2E | 7 сценариев, 0 failures, 1 ожидаемый skip отдельного native UI теста; проверены PKCE/OTP, Core RBAC, XPKG и единая сессия с реальной ERP-картой |

GitLab CI после изменений не запускался: без commit/push новый Core ref не существует. Gitleaks и Trivy не установлены локально; их CI-gates остаются обязательными и не объявляются пройденными. Настоящий браузерный тест использует тестовый Keycloak, PostgreSQL и отдельный rootless Docker с cgroup v2; после завершения в нём ноль контейнеров. Системный Docker и рабочие volumes не очищались. JUnit доказательства: Core `reports/sprint-6c1-stateful.xml`, `reports/sprint-6c1-gateway.xml`; Web `reports/console-module-ui-e2e.xml`, `reports/console-e2e.xml`.

## Границы изменений

Подписанный ресурс `payload/resources/module-ui-v1.json` проходит существующую проверку `.xpkg` и Ed25519. Новая миграция `0015_module_ui` хранит неизменяемую декларацию, привязанную к конкретному package ID и SHA-256. Core выдаёт навигацию и страницы только для доверенного пакета, включённой установки, свежего здорового runtime и полномочий текущего пользователя в выбранной компании. Каждая бизнес-операция повторно проверяется существующим Gateway. Ресурс UI не исполняется на сервере и не содержит JavaScript.

Для установки UI пакета план включения требует OCI runtime. Неподходящий runtime получает блокировку `module_ui_requires_oci_runtime`. План утверждения показывает состав добавленных, изменённых и удалённых страниц, групп, навигации и слотов. Ревизия UI учитывает пакет, API, UI, поколение установки и runtime.

Web использует один скомпилированный маршрут `/modules/:moduleId/pages/:pageId`. Компилированный код не знает ID новых примеров. Ответ Core дополнительно проверяется в браузере с ограничениями на строки, строки таблицы, поля и ссылки. При смене компании, отзыве полномочий или ошибке повторной проверки прежний UI очищается. Формы и таблицы строятся из штатных контролов Spartan NG.

```mermaid
flowchart LR
  P[Подписанный пакет] --> V[Проверка Core]
  V --> I[Установка и утверждение]
  I --> R[Здоровый runtime]
  R --> D[Discovery компании и пользователя]
  D --> W[Общий Web]
  W --> G[Module API Gateway]
  G --> B[Изолированный бизнес-модуль]
```

## Команды проверки

```bash
cd xarionix-core
make test
.venv/bin/ruff check app scripts tests migrations sdk
.venv/bin/ruff format --check app scripts tests migrations sdk
.venv/bin/mypy app
XARIONIX_RUN_DOCKER_TESTS=1 .venv/bin/python -m pytest -q tests/integration/test_module_ui_catalog.py tests/integration/test_module_db_privileges.py
```

Для native E2E переменная `XARIONIX_RUNTIME_ENGINE_SOCKET` должна указывать на выделенный rootless Docker с cgroup v2 и пустым набором контейнеров. Тест создаёт только одноразовые ресурсы, привязанные к его installation и host. Используются `XARIONIX_RUN_DOCKER_TESTS=1 XARIONIX_RUN_STATEFUL_TESTS=1`. Браузерный сценарий Web запускается через `scripts/console_integration.py --module-ui --runtime-socket <сокет>` после сборки единого приложения. Он использует отдельный одноразовый стек Core, Keycloak и PostgreSQL.

При публикации изменений отдельно проверьте GitLab CI после закрепления нового immutable Core SHA в `CONSOLE_CORE_REF`. До коммита и запуска pipeline нельзя считать этот этап проверенным на GitLab.
