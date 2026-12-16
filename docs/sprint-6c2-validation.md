# Проверка 6C.2

Исходные версии Core d201c770d3bbcd0a13402fae7f5f617e78391d10, Web 2ffe9e79485372c9228d1da00f70cb41bfbae977, ERP 52541b209c1605b4f53458bdf5a4691a6ebbcdd2. В Core остались прежние XPKG, SDK, Gateway и проверка манифеста. В Web сохранены единая оболочка и декларативный renderer.

```mermaid
sequenceDiagram
    participant H as Web
    participant C as Core
    participant I as Изолированный iframe
    participant G as Gateway и агент
    participant M as Модуль и PostgreSQL
    H->>C: OIDC, компания, страница, ревизия
    C-->>H: Сессия и отдельный адрес входа
    H->>I: Загрузка с сайта ресурсов
    I->>C: GET с временным правом только на файлы
    C-->>I: Подписанные байты, CSP
    H<<->>I: Проверка окна, nonce и передача порта
    I->>H: Операция из списка и JSON
    opt Изменение данных
        H->>C: После подтверждения запросить одноразовое доказательство
    end
    H->>C: Выполнить операцию от имени пользователя
    C->>G: Повторная авторизация
    G->>M: Контекст компании без JWT
    M-->>G: Результат
    G-->>C: Ответ текущего поколения
    C-->>H: Проверенный ответ
    H-->>I: Только результат через порт
```

## Воспроизведение

Требуются соседние checkout, установленная .venv Core, Docker, Node и Chromium Playwright. Не запускайте на рабочих БД. RUNTIME_SOCKET указывает на выделенный rootless Docker с cgroup v2, отличный от Docker управляющего стека.

```sh
# из xarionix-core
make lint typecheck test
make integration-test
make security
.venv/bin/python -m scripts.ci secrets
make docker-build docker-scan IMAGE=xarionix-core:custom-ui-check
cd ../xarionix-web
npm ci
npm run web:typecheck
npm test -- --watch=false
npm run console:typecheck
npm run console:lint
npm run console:test
npm run console:security
npm run build
npm run console:build
npm run console:bundle-check
node scripts/custom-ui-isolation.mjs
node scripts/custom-bridge-browser.mjs
PY=../xarionix-core/.venv/bin/python
"$PY" scripts/validate_web_nginx.py
"$PY" scripts/console_contract.py --core ../xarionix-core --check
"$PY" scripts/console_integration.py --core ../xarionix-core --erp ../xarionix-erp
"$PY" scripts/console_integration.py --core ../xarionix-core --module-ui --runtime-socket "${RUNTIME_SOCKET:?}"
```

Обычная browser integration и отдельный native запуск используют разные сценарии Playwright. Первый проверяет OIDC, ERP и администрирование. Второй строит XPKG после расчёта хеша Web и проверяет бизнес-данные. Не запускайте одновременно из одной рабочей копии из-за общего пути JUnit. Не публикуйте HAR, адреса с grant или содержимое временного стенда. Для ручной подписи и установки см. Web docs/custom-ui-development.md.

В CI Web обе проверки изоляции обязательны в scripts/console-ci-inner.sh. В Core проверки каталога выполняются в managed-stack, а тесты полномочий фрейма входят в pytest. Нативный браузерный сценарий выполняется отдельно. Регистрация runtime-rootless предназначена для доверенного кода Core, переносить на неё Web нельзя.

## Локальная приёмка 16.12.2026

| Контур | Наблюдение |
| --- | --- |
| Core | Ruff, форматирование, MyPy и 1021 тест прошли. Покрытие 70,93% при пороге 70%. |
| PostgreSQL и Keycloak | make integration-test завершился за 987,52 с. 119 passed, 4 skipped. Проверены миграции, права на каталог и оба варианта пакета. |
| Сеансы | Проверены ограничения запросов, подмена контекста, подтверждение и отказ после закрытия при claim и при возврате результата. |
| Безопасность | Bandit, pip-audit, Gitleaks и Trivy HIGH/CRITICAL прошли. Образ стартует без root с read-only rootfs. |
| Браузер | Отдельный штатный запуск прошёл 6 сценариев, включая PKCE, OTP, ERP и права администратора. Карта проверена при DPR 1/2 и в двух темах. |
| Native Custom UI | Реальный Chromium и отдельный rootless Linux. За 493,533 с пройдены запись из двух компаний, чтение после restart, upgrade, ограничение операций новой версии, rollback, API-only, отзыв права. SHA-256 дерева Web до и после установки 3dc985fd669ee4731f2888625e1d8142a79a76543a6ede37b0191ecc975154d2. Это конкретная промежуточная сборка до последних правок Web. |
| Установка | 16 локальных тестов конфигурации, docker compose config -q, nginx -t и HTTPS с временным сертификатом. Проверены HSTS, выдача шрифта и worker карты на основном сайте, отказ API на сайте ресурсов. |

Четыре пропуска относятся к отдельным заданиям runtime, gateway, stateful PostgreSQL и SQLite. Их нельзя засчитывать по результату browser E2E. Воспроизведение из Core на свободном одноразовом движке, последовательно с браузером

```sh
export XARIONIX_RUNTIME_ENGINE_SOCKET="${RUNTIME_SOCKET:?}"
XARIONIX_RUN_DOCKER_TESTS=1 XARIONIX_RUN_RUNTIME_TESTS=1 .venv/bin/python -m pytest -vv tests/integration/test_runtime_e2e.py
make gateway-integration-test
make stateful-integration-test
```

Контрольный замер Docker на выделенном движке при трёх установках показал 164,2 МБ для 12 томов, 580,2 МБ для образов и 449,2 МБ кеша сборки. На управляющем движке два тома PostgreSQL до загрузки пакетов занимали 71,74 и 51,18 МБ. Это снимки тёплого стенда. Размер холодного DinD нужно измерять в изолированном задании CI. Не складывайте разделяемые слои и кеш для расчёта квоты.

Результаты локальных команд не подтверждают статус GitLab. В раннем native прогоне зафиксирован однократный отказ HTTP без сохранённого статуса. Повторный запуск прошёл без ослабления проверок. В отчёт Playwright добавлены код ответа и номера вызывающих строк.
