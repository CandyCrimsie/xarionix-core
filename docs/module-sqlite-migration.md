# Hello Business: SQLite V1 → PostgreSQL V1

SQLite-профиль и данные существующих установок сохраняются. `compose up` не меняет engine. Колонка engine allocation неизменяема: перенос выполняется в отдельную installation Hello Business PostgreSQL с новым signed package, разрешениями и явно утверждённым deployment plan. Это перенос данных, а не незаметная подмена БД старого allocation.

1. Через Core остановите SQLite writer, создайте штатный SDK backup и сохраните его metadata, SHA-256 и installation UUID. Оригинальный volume оставьте на месте.
2. Проверьте Hello schema 1. Схема 2 и произвольные пользовательские таблицы в V1 намеренно отвергаются.
3. На доверенном operator host выполните `python -m scripts.hello_sqlite_migration export --source-installation UUID --backup-id UUID --backup-directory PRIVATE_DIR --file PRIVATE_EXPORT --confirm-stopped-writers`. Инструмент читает только consistent backup, проверяет owner/mode, installation, schema, SQLite integrity и hash. Экспорт содержит бизнес-данные и должен оставаться приватным.
4. Создайте новую PostgreSQL installation обычным Install Plan и Deployment Plan. Проверьте schema 1, остановите writer. Импорт выполняется доверенным оператором внутри изолированного module host boundary с app credential **новой** installation, её UNIX socket и приватным экспортом. Не выдавайте инструменту Core DB credentials. Используйте action `import`, `--source-installation`, `--target-installation`, `--file` и `--confirm-stopped-writers`. Фиксированные пути credential/socket совпадают с runtime profile.
5. Импорт требует пустую целевую таблицу и выполняется одной транзакцией с exclusive table lock. Проверяются UUID, request IDs, уникальность, размер имён, лимит каждой компании, число записей по company UUID и точное содержимое всех строк. При несовпадении транзакция откатывается.
6. Проверьте чтение под пользователями каждой компании через Gateway, затем отдельно подтвердите активацию новой installation. Старые SQLite package/volume/backup сохраняются. Новые namespace permissions не переносятся автоматически.

Этот operator workflow не является endpoint Gateway и не предоставляет новую административную команду модулю. Автоматизированный Core migration plan между двумя installations и UI переноса в этот спринт не добавлены. Выполнение команды само по себе не подтверждает Core approval и не переключает runtime. Оператор отвечает за остановку обоих writers и отдельный approved switch; процедура не обещает атомарное переключение двух installations.

```mermaid
flowchart LR
  SQLite[Остановленная SQLite installation] --> Backup[SDK backup и hash]
  Backup --> Export[Проверенный приватный экспорт]
  Export --> Import[Транзакция новой PostgreSQL installation]
  Import --> Check[Counts, rows, company isolation]
  Check --> Approval[Отдельная проверка и approved activation]
  SQLite --> Retain[Сохранённый исходный volume]
```
