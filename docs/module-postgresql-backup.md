# Backup и restore PostgreSQL-модуля

Используются существующие Core storage plans, MFA approval и Deployment Agent. Writer останавливается. Агент выполняет `pg_dump -Fc` собственной БД; проверяет ограниченный Docker archive с единственным regular file без extraction на host. Dump хранится в приватном agent storage вне Core PostgreSQL. Metadata связывает installation, epoch, backup UUID, package version, schema version, размер и SHA-256. API и audit получают только metadata.

Restore требует остановленного writer, проверенного hash и той же installation. Агент создаёт новый epoch с новыми database/app/DDL identity и credentials. `pg_restore --no-owner --no-acl --single-transaction --exit-on-error` восстанавливает под новой DDL-role, затем проверяются schema и readiness. Старый epoch и backup остаются доступными для восстановления. Restore не перезаписывает активную БД.

```mermaid
flowchart LR
  Old[Остановленная installation epoch A] --> Dump[Consistent pg_dump]
  Dump --> Metadata[Hash и приватный backup]
  Metadata --> Validate[Проверка binding и integrity]
  Validate --> New[Новая БД epoch B]
  New --> Ready[Schema и readiness]
  Ready --> Activate[Approved activation]
```

Копия только Core DB не содержит module business data. Для disaster recovery сохраняйте приватное состояние агента, его dumps и credentials в защищённом хранилище администратора. Потеря agent credentials не обходится автоматическим сбросом паролей существующей БД. Общий workspace `backup` сохраняет Core/Keycloak/ERP и CAS; module backups выполняются отдельно через approved plans.

Для плановой смены credential используйте backup и утверждённый restore в новый epoch. Новый epoch получает новые роли и пароли. После проверки чтения и переключения доверенный оператор старой БД может запретить вход предыдущим app/DDL ролям через `ALTER ROLE … NOLOGIN`. Сначала подтвердите остановку старого writer и наличие проверенного backup. Эта операция сохраняет БД и ownership объектов. Автоматической смены пароля рабочего epoch через Web API нет.
