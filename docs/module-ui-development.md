# Разработка декларативного UI

Рабочий пример: `examples/modules/hello-business-postgresql/module-ui-v1.json`. Он объявляет пункт в `modules`, собственную группу `hello_pg.business`, отдельный пункт без заголовка и скрытую карточку записи. `module-api-v1.json` объявляет операции чтения, создания и детального чтения. `hello.py` сохраняет данные в PostgreSQL установки и разделяет их по `ctx.company_id`.

Перед упаковкой проверьте декларации:

```bash
uv run python -m scripts.xpkg validate-ui \
  --manifest examples/modules/hello-business-postgresql/manifest.json \
  --api-contract examples/modules/hello-business-postgresql/module-api-v1.json \
  --ui-contract examples/modules/hello-business-postgresql/module-ui-v1.json
```

CLI принимает template manifest с пустым inventory, поскольку `xpkg pack` заполняет его точными хешами файлов. UI JSON должен быть каноническим. Дальше используйте существующие [инструкции упаковки и подписи](module-runtime-development.md) и штатный trusted installer; UI сам по себе не активируется при импорте. Разрешения компании выдаются обычной RBAC-процедурой. После установки, развёртывания и включения Web обнаруживает новый раздел без новой сборки Angular. Пример сборки disposable package для E2E содержится в `tests/stateful_helpers.py`; он подставляет версию пакета до подписи.

Для нового модуля замените namespace, module ID, тексты и operations в signed API/UI contracts. `group: "infrastructure"` добавляет пункт в разрешённую платформенную группу, `group: "your_namespace.workspace"` создаёт собственную, `group: null` оставляет пункт без заголовка. Страница без navigation entry — скрытая. Пакет без UI ресурса остаётся API-only. Полный произвольный frontend не поддерживается.

## Воспроизводимый пример

В отдельном тестовом окружении с Docker, Core и Web можно собрать три варианта без изменения Angular:

```bash
cd xarionix-core
make install-dev
demo_dir="$(mktemp -d)"
chmod 700 "$demo_dir"
.venv/bin/python -m scripts.xpkg keygen \
  --private-key "$demo_dir/ui-signing.key" \
  --public-key "$demo_dir/ui-signing.pub"
.venv/bin/python -m scripts.module_ui_demo \
  --demo infrastructure --publisher demo-publisher --suffix network01 \
  --version 1.1.0 --platform linux/amd64 \
  --signing-key "$demo_dir/ui-signing.key" --key-id demo-key \
  --output "$demo_dir/infrastructure-ui"
.venv/bin/python -m scripts.module_ui_demo \
  --demo business --publisher demo-publisher --suffix business01 \
  --version 1.1.0 --platform linux/amd64 \
  --signing-key "$demo_dir/ui-signing.key" --key-id demo-key \
  --output "$demo_dir/business-ui"
.venv/bin/python -m scripts.module_ui_demo \
  --demo api-only --publisher demo-publisher --suffix service01 \
  --version 1.1.0 --platform linux/amd64 \
  --signing-key "$demo_dir/ui-signing.key" --key-id demo-key \
  --output "$demo_dir/api-only"
```

Каждый output path должен быть новым и приватным. `runtime.xpkg` и метаданные лежат в соответствующем каталоге. Реальный издатель регистрируется Platform Admin в Core, его public key и разрешённые namespaces утверждаются отдельно. Через единый Web `/admin/modules/packages` загрузите пакет, создайте install plan, проверьте UI diff и digest, утвердите и примените его доверенным executor. Затем через существующие deployment host/plan создайте OCI runtime, дождитесь healthy, включите installation и назначьте компании нужные permission keys через RBAC. Пункты появятся после discovery без пересборки Web. `infrastructure` дополняет существующую группу, `business` создаёт собственную и самостоятельный пункт, `api-only` отвечает через Gateway без Sidebar. Для локального общего стенда используйте фактические команды соседнего `xarionix-deploy`: `./xarionix init`, `./xarionix up`, `./xarionix doctor`. Они не заменяют утверждение модуля и настройку отдельного Deployment Agent.

Проверяемое изменение UI: соберите новую версию с теми же module ID/namespace и `--version 1.1.1`, снова подпишите, выполните отдельные update plan и runtime upgrade, затем enable. Ревизия и страницы меняются; старый Web bundle остаётся прежним. Rollback тоже состоит из отдельного утверждённого плана, runtime rollback и повторной проверки совместимости данных. Операция формы с прежней UI revision получает 409. Произвольные компоненты Angular, scripts и доступ к host DOM V1 не предоставляет.
