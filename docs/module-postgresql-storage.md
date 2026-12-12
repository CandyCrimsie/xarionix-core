# Постоянные данные модулей в PostgreSQL

Профиль `module-api-postgres-v1` выбирается явно в Deployment Plan. Подписанные `module-sdk-v1.json` содержат `storage.engine=postgresql`; пакет SQLite не получает это право автоматически. Approval digest включает профиль, installation, generation, epoch, версию схемы и миграции. Core хранит только метаданные allocation с неизменяемым engine. Alembic `0014_module_postgresql` добавляет колонку и сохраняет существующие protected-catalog guards. Старые ревизии не изменяются.

V1 использует отдельный PostgreSQL sidecar для каждой installation/epoch. Это сознательная альтернатива общему кластеру: и процесс модуля, и PostgreSQL работают с `NetworkMode=none`, без TCP listener. Read-only named volume содержит только UNIX socket. Второй read-only volume содержит единственный app credential. Core/ERP/Keycloak volumes и SQL credentials сюда не подключаются. Имена БД, ролей и volumes вычисляются из проверенных UUID доверенным агентом; manifest не задаёт пути и имена.

```mermaid
flowchart LR
  Core[Подписанный пакет и approved plan] --> Agent[Deployment Agent]
  Agent --> DB[PostgreSQL installation и epoch]
  Agent --> Helper[Временный migration helper]
  Runtime[Модуль UID 10001 network none] --> Socket[Read-only UNIX socket volume]
  Socket --> DB
  Helper --> DB
  Runtime --> App[Read-only app credential]
```

Образ PostgreSQL собирается из проверенного базового digest по `deploy/module-postgresql/Dockerfile`. Сборка применяет исправления дистрибутива и удаляет вспомогательный `gosu`, который не нужен при запуске от UID 70. После сканирования доверенный оператор загружает готовый образ и указывает `XARIONIX_DEPLOYMENT_POSTGRES_IMAGE` в окружении агента. Допустим точный локальный image ID или OCI-ссылка по digest. Профиль проверяет digest, UID и метку назначения. Без указанного образа provisioning завершается отказом. Пакет модуля не выбирает этот образ.

Контейнер БД имеет UID 70, read-only rootfs, dropped capabilities, no-new-privileges, private IPC/cgroup namespace, 512 МиБ RAM, CPU 1 и 128 PID. Агент проверяет фактические cgroup values перед provisioning. Runtime сохраняет существующие лимиты stateful-профиля.

SDK: `from xarionix_sdk.postgresql import PostgresStorage`. `PostgresStorage.from_runtime()` читает фиксированный файл с проверкой UID, mode 0600, типа regular file, отсутствия symlink и ограничения размера. `async with storage.transaction(ctx) as connection:` проверяет installation/generation и устанавливает transaction-local company context. Все бизнес-запросы должны фильтровать `company_id`; GUC сам по себе не является RLS. Лимит одновременных соединений — 4, максимум 8; connect/statement/lock/idle timeouts ограничены. Соединения закрываются после транзакции, секреты не включаются в ошибки.

Stop/restart не удаляют данные. Upgrade использует тот же epoch, восстановление создаёт новый. Uninstall и deprovision сохраняют бизнес-данные; физическое удаление не реализовано. Данный профиль не является HA-кластером. Ограничение размера dump — 64 МиБ; оно не является дисковой квотой PostgreSQL. Оператор обязан контролировать диск rootless host. Общий внешний кластер и HA не входят в V1.
