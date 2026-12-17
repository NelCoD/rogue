# Приёмка Rogue

Проверки отделены от приложения Observer. Запускайте команды из корня репозитория.

## Быстрые проверки

```powershell
python -B -m unittest discover -s tests
python -B -m unittest discover -s server -p test_provision.py
python -B -m unittest discover -s observer/tests
python -B observer/trial.py self-test
go -C journal test ./...
go -C client/core test ./...
go -C client/sshtransport test -mod=readonly ./...
go -C client/betty/service test ./...
go -C server/control test ./...
go -C server/admin test ./...
go -C server/go test ./...
```

[Тесты инструментов приёмки](test_acceptance.py) выполняются без сети и Docker. [Проверки поставки](test_distribution.py) сверяют версии MSI и Flutter, теги шлюза в инструкции, настройки SSH и явный состав архива исходников. Тест упаковки использует синтетические файлы. Полная проверка [ротации сертификатов](../server/test_provision.py) требует Unix и OpenSSL. В Windows тесты отказов моделируют символическую ссылку.

Перед проверкой Observer установите [его зависимости](../observer/README.md#сборка). Служба Betty проверяется на Windows. Для всех системных тестов шлюза запустите последнюю команду на Linux. На Windows она проверяет пакет контроля доступа и разбор ключей в `betty-ssh-keys`. Сборка клиента описана в [руководстве Betty](../client/betty/README.md).

Модуль [SSH](../client/sshtransport/README.md) проверяется локально на loopback. Отдельные [испытания SSH на стенде](ssh_lab/README.md) в быстрые проверки не входят.

## Изолированные проверки

Для первого запуска подготовьте два локальных образа с Python и сетевыми инструментами. Нужны Docker Desktop с Linux, Go из go.mod, Python 3.11+ и доступные модули Go. Подготовка образов требует сети. Сами проверки используют только локальные образы, внутренние сети, временные ключи и TUN в контейнерах. Убедитесь, что тестовые сети 10.245.0.0/16, 10.246.0.0/16, 10.230.248.0/24 и 93.184.216.192/28 свободны. Последняя существует только внутри изолированного моста.

```powershell
$env:DOCKER_CONTEXT = 'desktop-linux'
$env:GOWORK = 'off'
docker build -t rogue-gateway-dev:current -f tests/Dockerfile.tools tests
"FROM rogue-gateway-dev:current`nRUN apk add --no-cache openssl" | docker build -t rogue-win-pki:c64665a -f - tests
$image = 'rogue-gateway-dev:go-qa'
python tests/gateway_image.py --base rogue-gateway-dev:current --tag $image
New-Item -ItemType Directory -Force state | Out-Null
python tests/vps_server/gateway.py --image $image --pki-image rogue-win-pki:c64665a
python tests/acceptance/flows_qa.py --gateway $image --output state/flows-qa.json
python tests/acceptance/run.py --gateway $image --network loss --seconds 60 --output state/speed-loss.json
```

Используйте новые имена отчётов. Проверка шлюза включает допуск, замену и отзыв сертификатов. Проверка потоков охватывает нагрузку до 256 TCP, UDP при заполнении, запрет назначений, DNS, FIN, RST, отмену и журнал шлюза. Для проверки поставки VPS с постоянным томом журналов предусмотрен параметр `--vps-probe-image`.

Профили скорости измеряют проверенный двусторонний TCP одновременно с UDP. `clean` не добавляет задержку, `delay` добавляет 20 мс в каждую сторону, `loss` добавляет ещё 1% потерь в каждом направлении. Для сравнения версий повторите один и тот же профиль с той же длительностью от 5 до 600 секунд. Сценарий проверяет маршрут TUN до нагрузки и недоступность ресурса после остановки шлюза.

В отчёте `trial.metrics` учитывайте границы каждого измерения.

- `tcp_first_ms` измеряет время от начала подключения до проверки ответа с адресом и случайной меткой. `tcp_first_block_ms` включает также получение и проверку первого блока 64 КиБ. Затем начинается общее окно нагрузки.
- `tcp_mbps` и `upload_mbps` отражают объём данных, проверенных получателем в окне нагрузки. Для отдачи учитываются целые блоки. Без подтверждения от принимающей стороны проверка завершается ошибкой.
- `cpu_ms_mib` делит сумму процессорного времени двух узлов на объём скачивания в МиБ для сопоставимости со старыми отчётами. Для нагрузки в обе стороны используйте `duplex_cpu_ms_mib`, где знаменатель учитывает также отдачу.
- `loaded_udp_p95_ms` учитывает ответы за время до одной секунды включительно. `udp_missed_1s` объединяет запоздалые и отсутствующие ответы. Сравнивайте его с `udp_sent`.

## Отзыв активного устройства

[Стенд](revocation/run.py) проверяет по очереди обычное соединение с TLS и соединение через OpenSSH. Нужны локальный Docker с Linux amd64, Python 3.11+, Go 1.27.4 с уже загруженными зависимостями и свободные сети `10.245.9.0/24` и `192.0.2.0/28`. Для шлюза нужны TUN, nftables, conntrack и `NET_ADMIN` в его контейнере. Если образ `rogue-gateway-dev:current` уже подготовлен, пропустите первую сборку. Для установки пакетов при сборке образов нужна сеть.

```powershell
$env:DOCKER_CONTEXT = 'desktop-linux'
docker build -t rogue-gateway-dev:current -f tests/Dockerfile.tools tests
docker build -t rogue-revocation:qa -f tests/revocation/Dockerfile tests/revocation
python -B tests/revocation/run.py --output state/revocation.json
```

Для отдельного прогона укажите `--mode tls` или `--mode ssh`. Без `--output` результаты выводятся только в терминал. Укажите новое имя файла для каждого отчёта. JSON записывается только при успехе всех выбранных сценариев и завершении очистки.

Стенд собирает программы из рабочего дерева с `GOPROXY=off`. Для каждого транспорта создаёт две внутренние сети Docker без публикации портов, собственную панель и временные ключи. Для SSH применяет [настройки учётной записи](../server/control/02-betty-tunnel.conf) и штатную программу `betty-ssh-keys`. Клиенты работают в отдельных процессах с независимыми ключами и стеками gVisor. Приложение Windows, рабочие VPS и системные маршруты компьютера в испытании не участвуют.

1. Два устройства регистрируются по одной ссылке. Третье получает отказ по лимиту. Оба активных клиента сверяют ответы на прежнем TCP-соединении, UDP и DNS.
2. Панель отзывает первое устройство. Проверяются завершение его туннеля, исчезновение TUN и записей conntrack, закрытие TCP на принимающей стороне и наличие перехода к правилам `from_peer` в nftables. Второй клиент должен продолжать обмен по всем трём протоколам без ошибок и переподключения.
3. Прежний сертификат не позволяет обновить маршруты. Повторный вход должен отклонить шлюз или сам OpenSSH в зависимости от транспорта. Старая ссылка не действует с прежним и новым ключом. По новой ссылке третье устройство занимает освобождённый слот. Повторно проверяются отказ первому и работа обоих оставшихся клиентов.

Время `stopped_after_ack_ms` измеряется от получения ответа панели до обнаружения остановки клиента. В `cleanup_confirmed_after_ack_ms` входит также опрос состояния Linux через Docker. Интервал обновления реестра шлюза — 5 секунд. Предел ожидания очистки на стенде — 12 секунд. Эти измерения зависят от фазы опроса и задержек стенда.

## Windows и Observer

[Инструкция по установке гостевой Windows и приёмке MSI](acceptance/windows/README.md) включает проверку восстановления после отказов. Тесты WFP и DNS находятся также в [службе Betty](../client/betty/service/service_qa_windows_test.go). Проверку выхода трафика по двум сетевым картам и сценарии сна выполняйте на гостевой машине. Для внешнего контроля доступны команды `capture begin ИМЯ` и `capture end ИМЯ` в [утилите управления VM](acceptance/windows/lab.py). Полные трассы содержат данные пакетов тестовой сети.

Для совместной проверки Betty и сенсора нужны подготовленная чистая VM, актуальный образ Go, MSI, зависимости [сборки Observer](../observer/README.md) и новый файл результата.

```powershell
python observer/build.py --guest
python tests/acceptance/windows_qa.py --gateway $image --betty dist/betty-x64.msi --observer state/observer-build/guest_sensor.exe --output state/observer-qa.json
```

Тестовый процесс включается только внутри ROGUE-QA. Обе карты гостя наблюдают обмен с тестовым шлюзом 10.245.3.2. Проверяются не менее 512 КиБ в каждую сторону, отсутствие зарегистрированных пропусков, сбор метаданных и задержка установления TCP. В поставку Observer этот процесс не входит.
