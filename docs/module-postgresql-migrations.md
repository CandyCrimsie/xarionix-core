# Миграции PostgreSQL-модуля

SQL находится в закреплённом OCI image модуля; hashes, версии и совместимый диапазон входят в signed SDK metadata. Core не импортирует Python модуля, не выполняет его SQL и не передаёт доступ к своей БД. Deployment Agent запускает фиксированный `/app/migrate.py` во временном контейнере с тем же verified image digest и ресурсной политикой. Helper получает DDL credential, socket собственной БД и точную installation configuration.

SDK берёт installation advisory lock, проверяет непрерывную историю версий и hashes, expected schema version и наличие approval для обновления. Все шаги и запись истории выполняются одной PostgreSQL-транзакцией. Runtime не активируется при ошибке миграции или несовместимом schema range. Перед обновлением существующей схемы требуется проверенный backup. После миграции app-role лишается DML к таблице истории.

```mermaid
sequenceDiagram
  participant Core
  participant Agent
  participant DB
  participant Helper
  Core->>Agent: Approved exact package и storage binding
  Agent->>DB: Остановить writer, pg_dump
  Agent->>Helper: Signed image, DDL credential, expected schema
  Helper->>DB: Lock, BEGIN, migrations, history, COMMIT
  Agent->>DB: Проверить schema version
  Agent-->>Core: Readiness и activation либо отказ
```

Runtime rollback допускается только при совместимой уже существующей схеме. Возврат образа не откатывает SQL. Для несовместимого rollback нужен отдельный approved restore в новый epoch. Старый epoch сохраняется.
