# Сервер Rogue VPN для Linux VPS

**Для тестового периода используйте [Compose](compose.yaml) и [Betty для Windows](../client/betty/README.md) с HTTP/2 `flows`.** [Образ VPS](Dockerfile.vps) запускает Go-шлюз на Alpine. По умолчанию работает существующий профиль владельца с IPv4 и mTLS 1.3 на 4433/TCP. Для одновременных подключений включите [панель и регистрацию устройств](control/README.md). Зарезервируйте для этого режима сеть `10.253.240.0/22`.

Сборка и хранение журналов проверены на локальном Linux-стенде Docker. Установка на чистый VPS и испытание через интернет ещё предстоят. [События и метрики](go/README.md#журнал-шлюза) · [Выгрузка для анализа](#4-выгрузить-журналы-для-анализа)

### Подключение через IPv4-ретранслятор

На Debian 13 можно назначить каждому входному TCP-порту свой шлюз. В `ROGUE_UPSTREAM` укажите адрес и порт, например `192.0.2.10:4433`. Для числового IPv6 утилита `systemd-socket-proxyd` в Debian 13 принимает адрес без квадратных скобок, например `2001:db8::10:4433`. Для ретранслятора без IPv6 нужен доступный IPv4-вход на каждом шлюзе. Пример для двух шлюзов с демонстрационными адресами (команды из каталога `server/`):

```sh
install -d -m 0755 /etc/rogue-relay
install -m 0644 relay/rogue-relay@.socket relay/rogue-relay@.service /etc/systemd/system/
printf '%s\n' 'ROGUE_UPSTREAM=192.0.2.10:4433' > /etc/rogue-relay/4433.conf
printf '%s\n' 'ROGUE_UPSTREAM=192.0.2.20:4433' > /etc/rogue-relay/4434.conf
systemctl daemon-reload
systemctl enable --now rogue-relay@4433.socket rogue-relay@4434.socket
```

Для каждого выхода скопируйте его профиль, задайте IPv4 ретранслятора в `endpoint` и входной порт в `port`. Сохраните `server_name`, CA и учётные данные устройства для соответствующего шлюза. TLS завершается на шлюзе. После смены назначения перезапустите соответствующий экземпляр службы, например `systemctl restart rogue-relay@4434.service`.

#### BBR на выбранном входном порту

На Debian 13 можно включить BBR для отправки к клиентам одного порта. Параметр [TCPCongestion](https://manpages.debian.org/trixie/systemd/systemd.socket.5.en.html) задаётся на слушающем сокете. Настройки исходящих соединений к шлюзу и системный алгоритм TCP сохраняются. Пример для порта 4434 из каталога `server/` перед первым запуском сокета.

```sh
modprobe tcp_bbr
cat /proc/sys/net/ipv4/tcp_available_congestion_control
install -D -m 0644 relay/50-bbr.conf /etc/systemd/system/rogue-relay@4434.socket.d/50-bbr.conf
systemctl daemon-reload
systemctl show rogue-relay@4434.socket -p TCPCongestion
```

Проверьте наличие `bbr` в списке ядра. Для уже работающего экземпляра перечитывание конфигурации само по себе не заменяет открытый сокет. При плановой остановке без клиентов перезапустите `rogue-relay@4434.socket`, затем проверьте `ss -tin 'sport = :4434'` после нового подключения. Для возврата к системному алгоритму уберите только этот файл из каталога дополнений, повторите `daemon-reload` и перезапустите сокет в период простоя.

#### Полный профиль TCP для одного порта

Дополнение [60-tcp-profile.conf](relay/60-tcp-profile.conf) заменяет только обработчик выбранного экземпляра `systemd-socket-proxyd` на [relay-v1](go/cmd/rogue-relay/main_linux.go). Сокет systemd, адрес назначения из `ROGUE_UPSTREAM`, `DynamicUser=yes` и сквозной TLS сохраняются. У процесса нет дополнительных привилегий. Каждый новый входящий поток получает свой исходящий TCP к числовому адресу шлюза. Лимит составляет 256 одновременных пар, тайм-аут подключения к шлюзу — 15 секунд.

| Параметр | Сторона клиента | Сторона шлюза |
|---|---|---|
| TCP_CONGESTION | bbr | bbr |
| TCP_NODELAY | 1 | 1 |
| TCP_NOTSENT_LOWAT | 32 КиБ | 32 КиБ |
| TCP_WINDOW_CLAMP | Однократно 512 КиБ при достижении 384 КиБ | Управляет ядро |

Проверка окна запускается при подключении к шлюзу и повторяется каждые 250 мс до первого достижения порога. Малые окна сохраняются. После установки 512 КиБ Linux может изменить значение. Ошибки настройки сокетов попадают в журнал службы, передача при этом продолжается.

Сборка из `server/` для Linux amd64 на машине с Go из [go.mod](go/go.mod). Комплект исходников VPS включает код обработчика. Тесты доступны в репозитории и требуют Linux с BBR для непривилегированных процессов.

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go -C go build -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w" -o ../relay-v1 ./cmd/rogue-relay
sha256sum relay-v1
# На Linux с исходниками тестов
go -C go test -count=1 ./cmd/rogue-relay
```

Для установки на Debian 13 сначала настройте сокет и `50-bbr.conf` выше. В списке `tcp_allowed_congestion_control` должен быть `bbr`. Передайте проверенный бинарный файл и дополнение на ретранслятор. Следующий пример рассчитан на первую установку обработчика на порт 4434 при отключённых клиентах. Если проверка `ss` показывает соединения, отложите переключение до освобождения порта.

```sh
cat /proc/sys/net/ipv4/tcp_allowed_congestion_control
ss -Hnt state established 'sport = :4434'
install -D -m 0555 relay-v1 /usr/local/lib/rogue-relay/relay-v1
install -D -m 0644 relay/60-tcp-profile.conf /etc/systemd/system/rogue-relay@4434.service.d/60-tcp-profile.conf
systemctl daemon-reload
systemd-analyze verify rogue-relay@4434.service
systemctl restart rogue-relay@4434.service
systemctl show rogue-relay@4434.service -p ActiveState -p ExecStart -p DynamicUser -p NRestarts
```

После подключения проверьте `ss -tinp '( sport = :4434 or dport = :4433 )'` и `journalctl -u rogue-relay@4434.service -n 20`. Убедитесь в наличии BBR на обоих участках и отсутствии ошибок профиля. При включённом `rogue-relay@4434.socket` профиль действует и после перезагрузки. Чтобы вернуться к штатному обработчику при отключённых клиентах, уберите только `60-tcp-profile.conf` из каталога дополнений, повторите `systemctl daemon-reload` и `systemctl restart rogue-relay@4434.service`. Настройка BBR в `50-bbr.conf` при этом сохранится.

#### Существующая установка с одним IPv6-шлюзом

Клиент подключается по IPv4 к ретранслятору на TCP-порт 4433. Ретранслятор передаёт поток на фиксированный IPv6-адрес шлюза. TLS завершается на шлюзе, который проверяет сертификат устройства. Ключи остаются у клиента и на шлюзе.

На VPS шлюза установите `ROGUE_BIND_IP=[2001:db8::10]` в `server/.env`, заменив адрес в скобках на его публичный IPv6. Примените конфигурацию Compose и разрешите входящий TCP на выбранный порт. Внутренний шлюз обслуживает IPv4, поэтому для публикации IPv6 на IPv4-сети Docker нужен включённый `userland-proxy`. Если для Docker настроен отдельный исходящий IPv4, проверьте, что этот адрес по-прежнему выделен VPS.

На ретрансляторе с Debian 13 задайте реальный адрес шлюза и установите модули systemd из каталога `server/`:

```sh
printf '%s\n' 'ROGUE_UPSTREAM_IPV6=2001:db8::10' > /etc/rogue-relay.conf
install -m 0644 relay/rogue-relay.socket relay/rogue-relay.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now rogue-relay.socket
```

Для маршрута нужен входящий TCP-порт 4433 по IPv4 на ретрансляторе и исходящий TCP к IPv6 шлюза. Для другого порта назначения добавьте `ROGUE_UPSTREAM_PORT` в тот же файл. После изменения адреса или порта назначения перезапустите `rogue-relay.service`. В копии профиля Windows замените только `endpoint` на IPv4 ретранслятора и при необходимости `port` на его входной порт. Сохраните `server_name` из исходного профиля для проверки сертификата шлюза.

## 1. Подготовить пакет и ключи

Готовый пакет исходников называется `rogue-vpn-server-go.tar.gz`. Чтобы создать его заново из корня репозитория, укажите свободное имя файла.

```sh
python3 server/package_vps.py dist/rogue-vpn-server-go.tar.gz
```

Архив включает каталоги `server/` и `journal/`, шаблон `.env.example` и утилиту PKI. Ключи, настройки `.env` и журналы в пакет не входят. В Windows для сборки пакета подходит `python` вместо `python3`.

На компьютере администратора с Linux или WSL, Python 3 и OpenSSL 3 перейдите в `server/` репозитория или распакованного пакета. Если уже есть действующая PKI, используйте её. Для новой установки замените `vpn.example.org` DNS-именем или IPv4-адресом, который клиент будет проверять в сертификате.

```sh
python3 provision.py init "$HOME/rogue-pki" vpn.example.org
```

На VPS отправляются только четыре файла из `runtime/`. Храните `authority/` с ключом CA у администратора в защищённой резервной копии. Передайте файлы `peer/` на устройство по защищённому каналу и [импортируйте профиль в Betty](../client/betty/README.md#перенос-профиля).

## 2. Установить на VPS

Потребуются Linux с rootful Docker Engine, Compose v2 с поддержкой `--wait`, устройство `/dev/net/tun`, IPv4 forwarding, nftables, conntrack и masquerade в ядре. Нужна обычная bridge-сеть с исходящим IPv4 и свободная подсеть туннеля `10.253.240.0/30`. Образы Go и Alpine закреплены по digest. При сборке Docker скачивает их, модули Go и пакеты Alpine. Устанавливать Go на хосте не требуется.

На машине администратора из каталога с архивом выполните команды для **первой установки**. Подставьте свой SSH-адрес.

```sh
ssh root@vpn.example.org 'install -d -m 0755 /opt/rogue-vpn && install -d -m 0700 /etc/rogue-vpn/runtime'
scp rogue-vpn-server-go.tar.gz root@vpn.example.org:/opt/rogue-vpn/
(cd "$HOME/rogue-pki/runtime" && scp server.crt server.key ca.crt peer.sha256 root@vpn.example.org:/etc/rogue-vpn/runtime/)
```

На VPS выполните от root следующие команды. Сохраните структуру каталогов, поскольку контекст сборки включает и `journal/`.

```sh
cd /opt/rogue-vpn
tar -xzf rogue-vpn-server-go.tar.gz --strip-components=1
cd server
test -c /dev/net/tun
chown root:root /etc/rogue-vpn/runtime /etc/rogue-vpn/runtime/*
chmod 700 /etc/rogue-vpn/runtime
chmod 600 /etc/rogue-vpn/runtime/*
cp -n .env.example .env
vi .env
```

В `ROGUE_BLOCKED_NETWORKS` перечислите через запятую все публичные IPv4-адреса VPS в виде `адрес/32`, включая внешний адрес при NAT, и служебные сети провайдера с публичной адресацией. Шлюз дополнительно блокирует частные, link-local и зарезервированные диапазоны, адреса интерфейсов и шлюзы по умолчанию. Оставьте `ROGUE_LOG_LEVEL=INFO` для тестового периода.

Разрешите входящий TCP на выбранном `ROGUE_PORT` в сетевом экране провайдера. По умолчанию Docker публикует порт на всех IPv4-интерфейсах. Для привязки к одному интерфейсу задайте его локальный адрес в `ROGUE_BIND_IP`. [Публикация портов Docker](https://docs.docker.com/engine/network/port-publishing/) · [Фильтрация трафика](https://docs.docker.com/engine/network/packet-filtering-firewalls/)

```sh
docker compose up -d --build --wait --wait-timeout 90
docker compose ps
docker compose logs --tail 30 gateway
docker compose exec -T gateway tail -n 3 /var/log/rogue/gateway.jsonl
```

Ожидаются статус `healthy`, строка `listening http2 flows` в консоли и запись `server_started` в JSONL. Проверка здоровья следит за слушающим сокетом. Проверьте журнал отдельно, поскольку при недоступности хранилища шлюз продолжает работу и выводит `journal_unavailable` в stderr. Для проверки реального сеанса подключите клиент, откройте сайт и штатно отключитесь. Сверьте `session_id` в событиях клиента и шлюза.

## 3. Эксплуатация

| Операция | Действия |
| --- | --- |
| Отозвать доступ | У администратора выполнить `python3 provision.py revoke "$HOME/rogue-pki"`, перенести обновлённый `runtime/peer.sha256` на VPS и выполнить `docker compose restart gateway`. Перезапуск обрывает активный сеанс. Пустой файл запрещает все подключения. |
| Заменить устройство или его ключ | Выполнить `python3 provision.py rotate "$HOME/rogue-pki"`, передать устройству файлы из текущего `peer/`, перенести новый `runtime/peer.sha256` на VPS и перезапустить сервис. |
| Продлить сертификат сервера | До истечения годового срока выполнить `python3 provision.py renew-server "$HOME/rogue-pki" vpn.example.org`, перенести `runtime/server.crt` на VPS и перезапустить сервис. Ключ сервера сохраняется. Сертификат устройства также действует год, его обновляет `rotate`. |
| Остановить и убрать сервер | Из `/opt/rogue-vpn/server` выполнить `docker compose down`. Для запуска с теми же ключами выполнить `docker compose up -d --wait`. |

После обновления файлов проверьте `docker compose ps` и журнал. При `permission denied` проверьте владельца каталога и права на `server.key`. При ошибках `TUNSETIFF`, `nft` или `conntrack` проверьте устройство TUN, поддержку ядра и разрешение `NET_ADMIN` в контейнере VPS. Для исходящего соединения ресурс видит адрес выхода VPS после обоих этапов NAT.

### Хранение и проверка

Compose монтирует именованный том `gateway-logs` в `/var/log/rogue`. По умолчанию имя в Docker — `rogue-vps_gateway-logs`. Каталог принадлежит root и имеет режим `0700`, файлы — `0600`. Пользователи с доступом к Docker также могут прочитать данные. Корневая файловая система контейнера и каталог ключей доступны только для чтения.

У каждого компонента один текущий JSONL и до трёх архивов с номерами от `.1` (новейший) до `.3` (старейший). Предел — 5 МиБ на файл, всего до 20 МиБ на сторону. Шлюз хранит записи до 30 суток, Betty — до семи суток. При высокой нагрузке лимит размера может сработать раньше. Копируйте нужные данные до ротации и до удаления клиента.

`docker compose restart gateway`, `docker compose up -d --force-recreate gateway` и обычный `docker compose down` сохраняют том. Перезапуск прерывает активный сеанс. После правки `.env` примените `docker compose up -d --wait`. Сохраняйте имя проекта `rogue-vps`, иначе Compose подключит другой том. **Команда `docker compose down -v` удаляет журналы.** Удаление тома, очистка неиспользуемых томов и потеря диска VPS также могут уничтожить историю.

Проверить размер и права можно из `/opt/rogue-vpn/server`.

```sh
docker compose exec -T gateway ls -ld /var/log/rogue
docker compose exec -T gateway ls -l /var/log/rogue
```

## 4. Выгрузить журналы для анализа

Штатно отключите VPN и дождитесь завершения сеанса. Оставьте контейнер запущенным. Так в выгрузке будут итоговые события обеих сторон. Если сбор данных нужен во время сбоя, укажите в отчёте, что сеанс ещё продолжается. При ротации во время копирования повторите выгрузку.

**Сервер.** На VPS от root в `/opt/rogue-vpn/server` выполните следующий блок. `-T` сохраняет двоичный поток архива. Команда создаёт файл с правами `0600`, выводит список и путь к нему. В него входят только `gateway.jsonl` и имеющиеся нумерованные архивы.

```sh
(
  set -eu
  umask 077
  out=$(mktemp /root/rogue-gateway.XXXXXX.tar.gz)
  docker compose exec -T gateway export-logs > "$out"
  tar -tzf "$out"
  printf '%s\n' "$out"
)
```

Скопируйте файл на свой компьютер через SCP, подставив напечатанное имя и адрес VPS. После проверки копии удалите временную выгрузку с VPS. Для выгруженных файлов автоматические ограничения срока хранения не действуют.

```powershell
scp root@vpn.example.org:/root/rogue-gateway.XXXXXX.tar.gz .
```

**Клиент.** В меню Betty выберите «Выгрузить логи» и укажите, куда сохранить ZIP. [Как сопоставить сеансы](../client/betty/README.md#журналы-betty-и-шлюза)

**Для ИИ** передайте только эти два архива или извлечённые JSONL. Проверьте состав перед передачей. Время активности, идентификаторы сеансов и хеши сборок могут быть чувствительными. Исключите `.env`, PKI, профиль VPN, весь каталог `state` и прочие файлы. Укажите период теста в UTC, режим клиента, плановые отключения и время замеченных проблем.

Пример задания для анализа

> Сопоставь события клиента и шлюза по session_id и времени UTC, свяжи переподключения через previous_session_id. Отдели штатные остановки от обрывов. Покажи длительность и причины простоев, время восстановления, переполнение очередей и лимитов, RTT, повторы TCP, CPU и память. Учитывай count и lost. Не складывай интервалы с итогами за те же сеансы. Отдельно укажи пропуски и незавершённые сеансы. Для каждого вывода приведи время и подтверждающие события, а предположения пометь отдельно.
