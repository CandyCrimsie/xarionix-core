# Приёмка Sprint 6D

Текущий статус — **финальная приёмка не завершена**. Во время native регрессии оборвался SSH-туннель к выделенному rootless-движку. NetBird восстановил соединение. Актуальная ревизия агента всё ещё требует native проверки. Публикация кандидата согласована отдельно. Результаты CI и итоговой приёмки к этой публикации не относятся.

| Репозиторий | Исходная ревизия | Проверяемые изменения |
| --- | --- | --- |
| Core | `f9eaa92103bbe349be4355c8f6bc501e30f0dde2` | Локальный diff |
| Web | `3562652213ef8d5f442e72de20b794b167274006` | Локальный diff |
| ERP | `52541b209c1605b4f53458bdf5a4691a6ebbcdd2` | Регрессионный стенд |
| Deploy | Локальный каталог | Обновление существующего init/render/up |

[ADR](sprint-6d-adr.md) описывает trust boundary, координацию и порядок авторизации. База Core остаётся на миграции `0016_module_custom_ui`. Транзакции обработки бизнес-данных принадлежат PostgreSQL установки модуля. Временный Valkey хранит ограниченные запросы, результаты, хеши handles и состояния с TTL.

| Событие | До claim | После claim |
| --- | --- | --- |
| Deadline или отключение клиента | Отменяется ожидающий запрос | Возможен commit. Результат неизвестен |
| Смена сессии агента | Старая выдача отклоняется | Старая корреляция закрывается |
| Изменение прав или ревизии | Авторизация запрещает исполнение | Авторизация запрещает выдачу ответа |
| Потеря coordination | Новые запросы получают отказ | Старый запрос не восстанавливается. Нужна проверка данных |
| SIGKILL worker | Cleanup по TTL | Работа могла завершиться в модуле. Финальная audit-запись может отсутствовать |

Глобальные лимиты записей и сессий применяются атомарно в общей authority. Одноразовые подтверждения в Custom UI связывают тело, операцию, ID запроса и lease фрейма. После перезапуска координации браузер должен открыть страницу заново. Приложение не повторяет запись автоматически.

## Измерения

Управляющий стек работал в Docker Desktop. Runtime — выделенный rootless Linux, Docker 29.9.1, cgroup v2, 4 vCPU, около 8 GiB. Доступ к runtime через SSH Unix-socket добавлял к времени измерения сетевые задержки. Baseline собран из архива исходного Core SHA с добавлением только benchmark fixture.

| Операция | Успехи baseline | p50, мс | p95, мс | p99, мс |
| --- | ---: | ---: | ---: | ---: |
| `status-read` | 30/30 | 5233 | 6732 | 7182 |
| PostgreSQL `items-read` | 29/30 | 5251 | 6826 | 7846 |
| PostgreSQL `items-create` | 14/30 | 5993 | 7452 | 7674 |

Перцентили рассчитаны среди успешных операций. Для чтения зафиксирован один `gateway_session_lost`. В серии записи произошли 504 и отказы права. Последующие серии нагрузки получили 403. В teardown зафиксирована потеря соединения с runtime engine. Эти серии не дают валидного сравнения throughput. Успешные чтения дают ориентир задержки в данной топологии. p99 диагностический при малой выборке. Эти цифры относятся к указанному тестовому контуру.

В кандидате сохранён one-shot IPC. Для подключённого runtime убран повторный Docker inspect того же контейнера. Проверки rootless engine, exact generation, конфигурации, cgroup, образа и подписи остаются на каждом вызове. Дедлайн пересчитывается перед Docker-вызовами и передачей IPC. Повторное выполнение после claim отсутствует. Создание reusable bridge требует отдельных измерений и проверки lifecycle.

В браузерном прогоне с двумя процессами снята промежуточная выборка. Для 17 операций медиана admission составила 1 мс, а ожидание до claim — 98 мс. Медиана повторной авторизации на втором процессе составила 55 мс на 33 проверках. По аудит-событиям одноразового стенда медиана HTTP для 10 чтений составила 4032 мс, для пяти записей — 3271 мс. Это другая нагрузка относительно baseline. Замеры доступны в `reports/sprint-6d-browser-stage-timing.json` и `reports/sprint-6d-browser-api-timing.json`.

В повторном API замере `status-read` дал 30/30 успешных вызовов, p50 4211 мс, p95 4899 мс и p99 5190 мс. Для `items-read` прошло 30/30, p50 4119 мс, p95 5165 мс и p99 5368 мс. В этом контуре p95 снизился примерно на 27% и 24% соответственно. Цель p95 ниже 2 с пока не достигнута. В сравнении участвуют разный стек координации и разные безопасные ревизии базового образа. Снижение нельзя приписать одной правке Docker inspect.

В серии записи на первом кандидате прошло 27/30 вызовов. Медиана — 4213 мс, p95 — 5132 мс, p99 — 5853 мс. Три вызова получили `gateway_session_lost`. Под нагрузкой 1 клиент дал 32/32 и 0,252 успешной операции/с. При 2 клиентах прошло 28/32 и 0,295 операции/с. При 4, 8 и 16 клиентах два запроса из каждого набора прошли, а 30 отклонены глобальным лимитом установки с 429. Прогоны хранятся в `reports/gateway-benchmark-before.json` и `reports/gateway-benchmark-after.json`.

Плановая ротация первого кандидата открывала новый UUID с оставшимся сроком прежнего токена. Это могло уничтожить ожидающие запросы и повториться несколько раз до обновления токена. В текущем коде агент получает свежий OIDC-токен и продлевает тот же UUID через `renew_session_id`. Сервер сохраняет queue, accepted claim и poll sequence. Новая сессия после аварии по-прежнему получает новый UUID. Замер записи выше сделан до этой правки. Сравнение post-fix write latency и проверка на реальной долгой записи остаются в native gate.

## Проверки

| Команда или сценарий | Наблюдение |
| --- | --- |
| Core `make lint typecheck test` | 1036 passed, 126 deselected, 71,31% на последнем unit-прогоне |
| Managed Core/Keycloak/PostgreSQL и Valkey | 19 passed за 107,52 с. Core Compose использовал два workers |
| Полный managed integration | 120 passed, 4 skipped, 1 failed. Тест PostgreSQL ролей проверял readiness экземпляра без настроенного Valkey. После подключения к disposable Valkey он прошёл отдельно за 66,72 с. Четыре пропуска принадлежат отдельным native suites |
| Реальный CAS, ACL, TTL, broker restart | Успешно на одноразовом Valkey |
| Реальный Keycloak и Gateway renewal | 3 проверки вместе с Valkey и отдельными OS-процессами прошли за 71,75 с на последнем кандидате. Продление сохраняет UUID и sequence, отозванная identity получает 403 |
| Разные OS процессы | Разные PID подтверждены. Проведены offer/claim/result, отзыв grant, гибель процесса и запрет повторной выдачи. Источник разрешений изолирован тестовой подстановкой. Реальный SQL/OIDC проверяется отдельным managed stack и native E2E |
| Deploy `pytest` | 17 passed. Подтверждены private network, стабильная генерация ACL и отсутствие паролей в Compose |
| Deploy init/up/doctor | Одноразовый Core/Web стенд с двумя Core workers. PostgreSQL, Keycloak, Web и coordination перешли в READY. Профиль ERP проверен отдельно в browser E2E |
| Compose | Core dev, managed и external прошли. В Deploy отдельно проверены Core/Web, optional ERP и внешний Core |
| Bandit, pip-audit, Gitleaks | Локальные проверки прошли |
| Производственный образ Core amd64 | Сборка, non-root/read-only smoke и Trivy HIGH/CRITICAL прошли после обновления Alpine base |
| Образы runtime и Valkey | Все восемь проверок Trivy HIGH/CRITICAL amd64 и smoke образов прошли |
| Native browser | 1 passed с разными PID 11650 и 13873. Read/write двух компаний, restart, upgrade/rollback, отзыв доступа. Хеш Web до и после установки — `f7d52f37b4f2da567f65fc3e05b8735dbc0df885a8ccc5e7f55a55af2377660d`. Этот прогон начался перед заменой базового слоя Core на Alpine 3.25 |
| Web dependencies | Vite обновлён до 7.3.8 в Angular 21. Полный и production аудит high/critical прошли. [Advisory](https://github.com/advisories/GHSA-p4f5-76q4-ffq7) |
| Web typecheck, unit, сборка и browser integration | 803 Web и 139 Console tests. Шесть сценариев с настоящими Core, Keycloak и ERP прошли. Native scenario выполняется отдельно. Angular выдаёт предупреждение о размере initial bundle |

## Воспроизведение

Для чистого Core используйте `make install-dev`, `make dev-config`, `make dev-up`. Повторный `make dev-config` добавляет недостающие coordination secrets в старую конфигурацию. DB credentials сохраняются. В dev Core доступен на `http://localhost:8000`, Keycloak на `http://localhost:8090`. Укажите `XARIONIX_CORE_WORKERS=2` в dev env для запуска двух workers на том же backend. `XARIONIX_DB_CONNECTION_BUDGET` делится между процессами. Локальные ingress и asset limits также делятся. Статус readiness теперь учитывает Valkey.

Для единой оболочки используйте `./xarionix init`, `./xarionix up`, `./xarionix doctor` из существующего `xarionix-deploy`. Development Web по умолчанию открывается на `http://localhost:4200`. Управляющий Keycloak настраивается через PKCE и OTP. Для установки примера следуйте `xarionix-web/docs/custom-ui-development.md`. Выдайте права бизнес-операций отдельно двум компаниям и создайте отдельную запись в каждой. При переключении компании список должен показывать только её запись.

```sh
# Core, из его каталога
make lint typecheck test
make compose-check
make integration-test
XARIONIX_RUN_DOCKER_TESTS=1 .venv/bin/python -m pytest -vv tests/integration/test_coordination*.py
XARIONIX_RUN_DOCKER_TESTS=1 XARIONIX_RUN_STATEFUL_TESTS=1 \
XARIONIX_RUNTIME_ENGINE_SOCKET="${RUNTIME_SOCKET:?}" XARIONIX_GATEWAY_BENCHMARK=after \
.venv/bin/python -m pytest -vv tests/integration/test_stateful_runtime_e2e.py -k postgresql
```

Benchmark сохраняет `reports/gateway-benchmark-after.json`. Для baseline используйте архив исходного Core SHA с теми же двумя файлами fixture и режимом `before`. Измеряйте из привязанного к тому же сетевому пути контроллера. Допустимые тестовые отчёты содержат только статистику, безопасные коды и JUnit.

```sh
# Web, из его каталога. Сначала соберите проверяемую версию хоста
npm ci
npm run build
PY=../xarionix-core/.venv/bin/python
"$PY" scripts/console_integration.py --core ../xarionix-core --erp ../xarionix-erp
"$PY" scripts/console_integration.py --core ../xarionix-core --module-ui \
  --runtime-socket "${RUNTIME_SOCKET:?}"
```

Для native release gate зафиксируйте Core/Web/ERP SHA, проверьте чистоту checkout, соберите Web, затем запустите вторую команду на отдельном пустом rootless engine. Сохраните `reports/console-module-ui-e2e.xml` и выведенный SHA-256 Web до/после установки. Подтвердите операции двух компаний, restart, upgrade/rollback, отзыв прав, disable и отзыв издателя. Этот запуск относится к доверенному release контуру. Обычный Web job оставляет native scenario пропущенным, при этом обязательные browser bridge и ordinary integration выполняются в своём Docker executor. Перенос checkout на существующий trusted shell Runner не нужен.

Для повторяемой приёмки чистых ревизий используйте `scripts/console-release-gate.sh` из Web.
Задайте `XARIONIX_RELEASE_CORE_REF`, `XARIONIX_RELEASE_WEB_REF` и `XARIONIX_RELEASE_ERP_REF`
точным проверенным commit SHA, а `XARIONIX_RUNTIME_ENGINE_SOCKET` — приватным сокетом
выделенного native engine. Скрипт проверяет исходники до и после сценария, пересобирает
Web и сохраняет refs и фактический JUnit. Для проверки локального diff используйте
отдельный `--web-dist`; такой результат не считается проверкой опубликованной ревизии.


## Остаток приёмки

- Повторить Gateway fault/stress, runtime, PostgreSQL и SQLite native suites после восстановления доступа к выделенному движку. Последняя попытка Gateway завершилась тайм-аутом API и потерей SSH-соединения при teardown. Для безопасного возобновления проверить и при необходимости удалить только ресурсы прерванной одноразовой установки из её локального test journal.
- Повторить `console-release-gate.sh` на финальных ревизиях. Полный двухпроцессный browser сценарий прошёл до последней правки renewal и обновления Core base image.
- При публикации кандидата использовать точный SHA Core в `CONSOLE_CORE_REF`. Итог нового GitLab CI фиксируется после фактического запуска. У локального каталога Deploy нет git remote. Исходники ERP не менялись.

## Обновление и остаточные риски

Обновляйте Core, оба агента и конфигурацию в окне без новых бизнес-запросов. Дождитесь окончания коротких активных операций и проверьте их исходы. Для standalone production установщик добавляет новые credentials с прежним подтверждением замены dotenv и резервной копией. Для Deploy render формирует coordinator и сохраняет ранее выданные credentials. Core/ERP базы и module epochs остаются на месте. Для отката верните согласованную предыдущую конфигурацию и образы. Старую volatile очередь восстанавливать не следует.

Valkey не использует persistent volume. На хосте требуется обычная защита памяти, swap и дампов. Гарантия ограничена одной принятой корреляцией claim в пределах действующей сессии. Этого недостаточно для exactly-once бизнес-транзакций. Несколько процессов работают с одним CAS в рамках одного хоста. Автоматический failover БД и HA не входят в этот режим. Проверки выпуска образов выполнялись для amd64. Для aarch64 на момент проверки Alpine ещё выдавал sqlite-libs 3.54.1-r0. ARM64 сборка и smoke прошли. ARM64 Trivy остаётся блокирующим из-за уязвимых системных пакетов в доступном образе. Trivy указал CVE-2026-124747 для BusyBox/ssl_client и CVE-2026-119586 для SQLite. Пять зеркал Alpine v3.25 aarch64 отдают те же ревизии без исправлений. Отчёт сохранён в `reports/sprint-6d-trivy-core-arm64.json`. Исполняемый frontend издателя остаётся внутри описанной в 6C.2 границы доверия.
