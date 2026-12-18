# Sprint 6D: общая временная authority

Статус — реализация проверяется на одноразовых стендах. Исходные checkout:
Core `f9eaa92103bbe349be4355c8f6bc501e30f0dde2`, Web
`3562652213ef8d5f442e72de20b794b167274006`, ERP
`52541b209c1605b4f53458bdf5a4691a6ebbcdd2`. Deploy — существующий локальный
каталог без Git. Пользовательские файлы не заменяются.

## Наблюдение

`Relay` использует словари, Future и Event одного процесса. `Frames` хранит
локальные лимиты, подтверждение и replay set. `Verdict.guard` — замыкание на
объект Frame. Увеличение числа workers не является допустимым исправлением.
Agent выполняет fixed one-shot exec; business path получает устаревающий residual
budget и использует общий HTTP timeout 120 с. Плановый renewal может заменять
сессию при активном запросе. Эти наблюдения подтверждены чтением текущих файлов.

## Решение

Один выделенный Valkey 9.2.2, без RDB/AOF и persistent volume, private network,
noeviction, лимит памяти, отдельный ACL пользователя Core и отдельная namespace
у каждой установки платформы. Redis-compatible Python client с явным RESP2 и
выключенными автоматическими повторами mutations. Подробности поведения сверены
с [ACL](https://valkey.io/docs/topics/acl/),
[persistence](https://valkey.io/docs/topics/persistence/) и
[security](https://valkey.io/docs/topics/security/).

PostgreSQL остаётся источником пользователей, RBAC, доверия и immutable catalog.
В нём нет очереди бизнес-тел. Valkey содержит только ограниченные временные
transport records и frame descriptors. JWT, credentials и callback-объекты туда
не передаются. Session/grant/confirmation secrets индексируются по SHA-256.
В Core используются типизированные descriptors и восстановление проверки по
актуальному каталогу. Ни pickle, ни сериализации замыканий.

Переходы выполняет фиксированный набор Lua scripts. Полномочия из PostgreSQL
проверяются вне скрипта/распределённого lock; после проверки выполняется финальный
CAS переход по session/request/fence/deadline. Скрипты принимают закрытые данные,
не код из HTTP. Все записи имеют TTL, индексы ограничены и очищаются при обращении.
Ожидание результата — ограниченный polling одного request key, без удержания SQL
transaction. PUB/SUB не является условием корректности. При недоступности Valkey
нет fallback к памяти worker. После потери coordination старые запросы не
восстанавливаются и не выполняются повторно.

```mermaid
sequenceDiagram
  participant H as Web
  participant A as Core worker A
  participant B as Core worker B
  participant P as PostgreSQL Core
  participant V as Valkey transient
  participant G as Gateway Agent
  participant M as Runtime + module PostgreSQL
  H->>A: launch/invoke с human OIDC
  A->>P: identity, RBAC, catalog, generation
  A->>V: atomic admission + bounded request
  G->>B: poll/claim с отдельным machine OIDC
  B->>V: reserve request/fence
  B->>P: повторная авторизация
  B->>V: finalize claim при живой session/frame
  B-->>G: accepted
  G->>M: fixed isolated IPC
  M-->>G: JSON result
  G->>B: result
  B->>P: повторная авторизация
  B->>V: publish exact correlation
  A->>V: collect result
  A->>P: проверка перед выдачей
  A-->>H: проверенный ответ
```

## Отказы и границы

До принятого claim cancellation/expiry означает «не начато». После claim timeout,
worker/agent/broker loss означает возможный unknown outcome. Не утверждаем факт
rollback или exactly-once для PostgreSQL транзакции модуля. Повторного исполнения
из потерянной очереди нет. Старый session UUID не становится новым fence.
После broker restart нужны новые agent/frame sessions и явное действие пользователя.

Сохраняются global caps: 64 pending, 8/host, 2/installation, 4/actor; 256 frames,
8/actor; 60/minute actor-company-module, 3 busy/actor, 1/frame, 256 replay IDs,
384 asset reads. Локальные ingress/asset/DB pools имеют отдельный aggregate budget
для числа workers. Поддерживаем несколько процессов одного Core container с общей
CAS, не multi-host HA. Настройка двух workers включается только после реальных
процессных тестов. Обновление предполагает drain и coordinated restart, не zero downtime.

Секреты и business data могут быть доступны привилегированному оператору хоста в
RAM/swap/crash dumps; отсутствие RDB/AOF не решает эту угрозу. Core ACL не позволяет
SAVE/CONFIG/DEBUG/MONITOR. Production host должен ограничивать swap/core dumps.
Shared coordinator недоступен агентам, ERP, Web и runtime. Rootless isolation,
separate asset site, opaque iframe и существующий token boundary сохраняются.

## Измерения и выбор IPC

Baseline снят на отдельном native rootless Linux (4 vCPU, около 8 GiB,
cgroup v2), управляющий стек — Docker Desktop. SSH Unix-socket forwarding входит
в измеряемую latency. Новый optional benchmark fixture выполняет 30 warm no-op,
read и create, затем нагрузки 1/2/4/8/16. Записи не повторяются автоматически;
после benchmark disposable installation проходит обычный retention/uninstall.
Результаты записаны в `reports/gateway-benchmark-before.json`. Отказы в исходном прогоне отделены от успешных замеров в отчёте приёмки.

Сначала измеряем и сохраняем one-shot path. Решение о reusable bridge принимается
по эффекту и сложности lifecycle. Нельзя кешировать user/company authority или
проверку отозванного asset grant; нельзя выигрывать время удалением integrity checks.

## Приёмка

Обязательны real Valkey, разные OS PID для стадий, отрицательные races/restart/
deadline tests и native PostgreSQL. Отдельный native browser gate использует exact
final refs и digest, без переноса Web checkout на доверенный shell Runner.
На старые отчёты 6C.2 как доказательство новой реализации не ссылаемся.
