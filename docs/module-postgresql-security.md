# Границы безопасности PostgreSQL-модуля

Provisioning identity существует только в приватном состоянии Deployment Agent и контейнере PostgreSQL конкретной installation/epoch. Это cluster administrator только собственного sidecar. App-role имеет LOGIN, DML своей БД и connection limit 8; не имеет SUPERUSER, CREATEDB, CREATEROLE, REPLICATION, BYPASSRLS и DDL ownership. PUBLIC CONNECT отключён также для postgres/template1. DDL-role получает собственную БД и передаётся только временному migration helper. Таблица истории схемы доступна app-role только на чтение.

Агент проверяет engine ID, installation/epoch labels, local volume driver, отсутствие driver options, точные read-only mounts и isolation policy. Подмена volume или credential прекращает операцию. В runtime отсутствуют Docker socket, Core credentials, human JWT и ключи издателя. PostgreSQL не слушает TCP; UNIX socket другого модуля отсутствует в mount namespace. Поэтому имя соседней БД не даёт доступа к другому sidecar.

Ограничение доверия: оператор rootless daemon и учётная запись агента могут читать управляемые ими данные. Это не защита от компрометации управляющего host. Секреты находятся в файлах mode 0600 под каталогами mode 0700. Docker inspect не публикуется в diagnostics. Ошибки Docker нормализуются в ограниченные коды без исходного response body.

Изоляция компаний внутри одной installation обеспечивается signed module implementation. Hello Business берёт company UUID только из проверенного Gateway context и использует параметризованные запросы. SDK не может выдать себе Core permissions. Снятие прав, отзыв publisher и неверная generation по-прежнему проверяются до dispatch в Core.

См. [хранилище](module-postgresql-storage.md), [миграции](module-postgresql-migrations.md), [backup](module-postgresql-backup.md). Фактические результаты атак и native E2E фиксируются в отчёте Sprint 6C.0, отдельно от unit-тестов.

Образ для SQL sidecar строится отдельно и проходит Trivy вместе с образами агента и модуля. Используется non-root сборка без вспомогательного бинарника `gosu` из исходного upstream image. Одной метки образа недостаточно для доверия. Агент принимает exact digest только из приватной operator configuration, а администратор отвечает за проверку происхождения и security gate до загрузки. Смена утверждённого образа БД требует отдельного обслуживания. Остановите writer, сделайте проверенный backup и сохраните том перед любыми действиями с существующим контейнером.
