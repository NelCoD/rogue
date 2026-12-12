# VPN в лаборатории · 6 декабря 2026

**Обновлён демон AmneziaWG.** На этом компьютере с Windows и Docker Desktop не было образов Xray и AWG из ноябрьских прогонов на ARM64. Для Linux/amd64 собраны новый AWG и текущая лаборатория, загружен официальный Xray. Рабочий VPS, профили пользователей, дистрибутивы и прежние исследования не менялись.

## Версии и проверка

| Компонент | Предыдущая фиксация | Проверено 06.12 | Решение |
| --- | --- | --- | --- |
| [amneziawg-go](https://github.com/amnezia-vpn/amneziawg-go/commit/08fe3d33bbb116be09a6183d02609311b8b0c9e8) | [v3.1.20260828](../awg-inputs-20261114/README.md) | **v3.1.20261116** | Собран из последнего тега. В числе изменений исправления гонок и проверка диапазона размеров пакетов. |
| [amneziawg-tools](https://github.com/amnezia-vpn/amneziawg-tools/releases/tag/v3.1.20260812) | v3.1.20260812 | v3.1.20260812 | Пересобран CLI из уже сохранённого архива с проверкой SHA-256. |
| [Xray-core](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9) | [26.11.9 на ARM64](../triad-comparison-20261114/README.md) | 26.11.9 | GitHub Releases показывает Latest и API возвращает `prerelease=false`. Подтверждено командой `xray version` на amd64. |
| [wireguard-tools](https://git.zx2c4.com/wireguard-tools/refs/tags/) | [1.0.20260223](../dpi-cycle-20261205/wireguard.json) | 1.0.20260223 | Проверен подписанный APK `wireguard-tools-wg` сборки r0 для Alpine 3.24 x86_64. Туннель реализован в ядре Linux. |
| [Wintun](https://www.wintun.net/) и [модули Windows](../../client/betty/service/go.mod) | DLL из 0.14.1, Go Wintun `0fa3db229ce2`, WireGuard Windows 1.1.1, x/sys 0.50.0 | Совпадают | Сверены официальный ZIP в кэше и его SHA-256, версии модулей в Go proxy. Клиент не пересобирался. |

В [образе лаборатории](../../requirements.txt) также подтверждены актуальные по PyPI версии h2 4.4.1, hpack 4.2.0 и hyperframe 6.1.0. Это проверка выбранных пакетов, без аудита всех транзитивных зависимостей.

### Как отличить новую сборку

Оба выпуска демона печатают `0.0.20250522`. Сверены Git-тег и его commit через GitHub API и `git ls-remote`. В [Dockerfile](../../lab/awg_lab/Dockerfile) закреплены коммит и SHA-256 исходников, в образе — метки версии и ревизии. Модули проверены командой `go mod verify`. Компиляция Go 1.27.4 и CLI выполнялась без сети после загрузки зависимостей. Производитель исходников отдельно по цифровой подписи не удостоверялся. При новой сборке ID образа может измениться.

| Объект | Идентификатор |
| --- | --- |
| Коммит amneziawg-go | `08fe3d33bbb116be09a6183d02609311b8b0c9e8` |
| SHA-256 архива amneziawg-go с GitHub | `e33d8a62928222592df23b75356d79e0ea6b590943cbe3a4cfcdf9c357bb416e` |
| SHA-256 собранного amneziawg-go | `96b66ba160c292fe3c71a0e3b41be7ef17dfff0cc8d1a76d3c7fb1028ef4eb8b` |
| SHA-256 собранного awg | `723822767067c4aa300cfdfb7855c540aa88eb0c84d3a6a04adc477b074866f6` |
| Docker ID `rogue-awg-lab:3.1.20261116` | `sha256:0f8b17cf1c7aeda2c3c8048f230d82aa409b11d5fc4ec88f25391adff4cded19` |
| Docker ID `rogue-xray-lab:26.11.9` | `sha256:d42420dca2014cbd06e24daad8a039b455b7d9e905cda1cf871254cfffda2149` |
| Docker ID `rogue-lab-local:worktree` | `sha256:55d39b40a155ead65e9dcc85f50800a9755e8852f0891ab872828a09e3cc7219` |

## Что прошло на стенде

Docker Engine 29.9.3, Compose 5.7.0, Linux 6.18.58.1 под WSL2. Прогоны использовали отдельные внутренние сети без опубликованных портов. После завершения временных контейнеров и сетей этих проектов не осталось.

| Прогон | Результат |
| --- | --- |
| AmneziaWG, профиль `junk3`, [UAPI](awg-uapi.json) и [CLI](awg-cli.json) | В каждом из двух проектов прошли прогрев и 4 из 4 HTTP-нагрузок. У обоих пиров проверены настройки. Между адресами TUN прошло UDP-эхо на 32, 512 и 1200 байт. Из приложения не было прямого TCP-доступа к защищённому ресурсу. |
| [Xray VLESS по TCP/TLS](xray.json) | 4 из 4 сессий Xray и 12 из 12 контрольных сессий TLS, HTTP/2 и HTTPS прошли. Выполнены 10 проверок изоляции, включая запрос к запрещённому адресу. |
| [WireGuard ядра](wireguard.json) | Рукопожатие подтверждено ядром, ICMP-ответ получен через туннель. Пассивный наблюдатель опознал обмен. |

На Windows прошёл 41 модульный тест AWG, Xray и выбора локального Docker. В Linux прошли все 7 тестов детектора. При повторной калибровке на Windows у двух временных признаков из 92 эталонов последняя цифра отличается на один шаг представления числа с плавающей точкой. Из-за этого две строгие проверки воспроизводимости на Windows не проходят. На всех 96 отложенных образцах результаты с исходными и пересчитанными эталонами совпали. Эталоны и пороги сохранены. Для файлов модели и классификатора в Git закреплены переводы строк LF, чтобы при извлечении на Windows сохранялись исходные хеши.

## Что известно о России

Репрезентативного распределения пользователей РФ по протоколам в открытых источниках найти не удалось. Для выбора тестов полезны три разных наблюдения.

* **Реальные подключения.** В российских сетях у HopFox с 30 октября по 5 ноября зафиксированы 2 464 попытки XHTTP и 2 014 попыток REALITY. Успешны соответственно 74% и 66%. Клиент автоматически переключается после сбоя, один человек может дать несколько попыток. В более раннем окне 27 октября – 2 ноября сервис также наблюдал AmneziaWG с 63% успешных попыток. [Данные сервиса и ограничения](https://krakobit.com/ru/articles/vpn-protocols-iran-china-russia-hopfox-data-2026/) · [Сводка Теплицы за ноябрь](https://te-st.org/2026/11/30/2602vpn/).
* **Публичные конфигурации.** На 29 ноября в открытом пуле из 2 652 действующих ключей было 911 VLESS и 42 Hysteria 2. Проверку передачи более 64 КБ из России прошли всего 3 и 1 соответственно. Ключи отражают предложение одного бесплатного пула. Переносить результат на частные серверы и платные подписки нельзя. [Методика и снимок пула](https://te-st.org/2026/11/30/2602vpn/).
* **Практика сервисов.** В [интервью представителям рынка](https://meduza.io/feature/2026/04/03/mozhno-li-deystvitelno-zablokirovat-vse-vpn/) в апреле упоминались VLESS с REALITY, AmneziaWG, Shadowsocks и Trojan. [Открытый набор tiredvpn](https://github.com/tiredvpn/tiredvpn-measurements) позволяет рассматривать доступность отдельно по сети, дате и адресу сервера.

## Что стоит добавить

[Xray-core](https://github.com/XTLS/Xray-core) — реализация, VLESS — прокси-протокол, [XHTTP](https://xtls.github.io/en/config/transports/xhttp.html) — транспорт, [REALITY](https://xtls.github.io/en/config/transport.html) — вариант защиты соединения. В статистике сервисов названия обозначают их собственные профили. В [нынешнем сравнении](../../lab/xray_compare/run.py) VLESS работает поверх TCP с TLS. В лаборатории уже есть отдельный [Xray TUN](../../lab/xray_tun_poc/README.md), AmneziaWG и [контроли HTTP/3](../../lab/aligned/README.md).

| Приоритет | Недостающий сценарий | Что он позволит проверить |
| --- | --- | --- |
| 1 | VLESS + TCP + REALITY и отдельно VLESS + XHTTP + TLS на установленном Xray | В первом опыте меняется защита соединения, во втором меняется транспорт. Для REALITY нужен локальный тестовый TLS-сайт. После двух отдельных прогонов можно измерить совместный профиль XHTTP + REALITY. |
| 2 | [Hysteria 2, официальный выпуск 2.14.0](https://github.com/HyNetworks/hysteria/releases/tag/app/v2.14.0) | Появится полноценный [QUIC-туннель для TCP и UDP](https://v2.hysteria.network/docs/developers/Protocol/). Сравнить с обычным HTTP/3 при тех же потерях и задержке. Уже имеющийся QUIC-эхо-тест проверяет другой сценарий. [Реализацию Xray](https://xtls.github.io/en/config/inbounds/hysteria.html) можно проверить отдельно. |
| 3 | [sing-box 1.14.8](https://github.com/SagerNet/sing-box/releases/tag/v1.14.8), затем Shadowsocks | Повторить один и тот же VLESS или Hysteria 2 на другом ядре и проверить, зависят ли признаки от реализации. [Поддерживаемые протоколы](https://sing-box.sagernet.org/configuration/outbound/). |

Для каждого профиля сохранить версию, настройки без секретов, результат прикладного обмена, холодную и прогретую фазы, потери и ложные срабатывания на обычном веб-трафике. Открытие соединения само по себе не подтверждает передачу данных. Эти сценарии предложены для следующего этапа. Полевых проверок российских операторов здесь не проводилось.

## Повторение в PowerShell

Нужны Docker Desktop в режиме Linux/amd64, Python, OpenSSL в PATH и свободные префиксы сетей. В примере OpenSSL поставлен вместе с Git for Windows. Из корня проекта подготовьте образы, если их нет на машине. Первичная загрузка требует сети.

```powershell
$env:Path = "C:\Program Files\Git\usr\bin;" + $env:Path
$env:PYTHONUTF8 = "1"
python -m pip download --only-binary=:all: --require-hashes -r requirements.txt -d wheelhouse
docker build --network=none --pull=false -t rogue-lab-local:worktree .
docker build -f lab/awg_lab/Dockerfile -t rogue-awg-lab:3.1.20261116 research/awg-inputs-20261114
$ref = "ghcr.io/xtls/xray-core@sha256:d42420dca2014cbd06e24daad8a039b455b7d9e905cda1cf871254cfffda2149"
docker pull --platform linux/amd64 $ref
docker tag $ref rogue-xray-lab:26.11.9
```

Для новых отчётов создаётся отдельный каталог. Команды не меняют прошедшие прогоны.

```powershell
$out = New-Item -ItemType Directory -Path ("state/vpn-" + [guid]::NewGuid().ToString("N"))
$lab = docker image inspect --format '{{.Id}}' rogue-lab-local:worktree
$awg = docker image inspect --format '{{.Id}}' rogue-awg-lab:3.1.20261116
$xray = docker image inspect --format '{{.Id}}' rogue-xray-lab:26.11.9
foreach ($mode in 'uapi','cli') {
    python lab/awg_lab/run.py --lab-image $lab --awg-image $awg --prefix 10.249 --backend $mode --awg-profile junk3 --suite --udp-probe --output "$out/awg-$mode.json"
    if ($LASTEXITCODE) { throw "AWG $mode" }
}
python lab/xray_compare/run.py --lab-image $lab --xray-image $xray --prefix 10.247 --per-cell 1 --output "$out/xray.json"
if ($LASTEXITCODE) { throw "Xray" }
curl.exe -fsSL https://dl-cdn.alpinelinux.org/alpine/v3.24/main/x86_64/wireguard-tools-wg-1.0.20260223-r0.apk -o "$out/wg.apk"
if ((Get-FileHash "$out/wg.apk").Hash -ne '7018fb5f9ba9e029416d05a3530c8b43a2c63694942d59f083a79e2766027a15') { throw "SHA-256 wg.apk" }
python lab/traffic_detection/check_wireguard.py --image $awg --wg-apk "$out/wg.apk" > "$out/wireguard.json"
if ($LASTEXITCODE) { throw "WireGuard" }
```
