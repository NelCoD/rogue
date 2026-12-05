# Локальный набор пакетных наблюдений

Набор объединяет внешние тракты Rogue и AWG, Xray/TLS, обычный HTTPS, UDP echo и реальный QUIC с TLS-аутентификацией и QUIC stream echo. Все endpoints находятся во временных внутренних Docker-сетях. QUIC-контроль не является HTTP/3; UDP и QUIC используют собственное framing и не эквивалентны HTTP-трафику. Никакой классификатор не работает на сетевом пути.

Каждый опыт записывает отдельный `rogue-packet-observation-v1` с состоянием сенсора, потерями ядра, настройками offload и метками нагрузки. Исследовательская метка класса добавляется только раннером после сетевого измерения. Содержание пакетов, адреса и порты не входят в вывод сенсора. Пробы HTTPS/Xray создают отдельные внешние соединения; Rogue/AWG испытываются в уже прогретом туннеле. Различия реализации, маршрута, порта и состояния могут сами определять результаты. В одном проекте несколько сессий, поэтому независимой единицей для разделения анализа является проект.

Сценарии версионированы в `scenarios.py`: базовые `short`, `large`, `sequential`, `long` из `workload_contract.py`, а также `idle3` с паузой 3 с и `sustained` с пятью запросами через 2 с — около 8 с на сессию. Это не исследование простоя в течение минут или часов. Пакетные сенсоры стартуют непосредственно перед нагрузкой и останавливаются с коротким интервалом после неё. Для Rogue/AWG их внешнее соединение уже существует, поэтому начало туннеля не входит в эти сэмплы.

`analyze.py` отбрасывает неполные или не соответствующие контракту проекты; `unknown` не становится отрицательным результатом. Он выводит агрегаты на каждый класс/сценарий и выбирает простое пороговое правило **только на первом проекте каждого класса**, проверяя его на последующих проектах; у Xray и HTTPS разделение делается по общему ID проекта. В отчёте есть TP/FN/FP/TN и balanced accuracy для обучающей и отложенной частей. Тест по одному хосту и одной реализации с двумя проектами служит проверкой методики, а не оценкой обобщения на другие сети и продукты.

Сбор с увеличенным буфером использует отдельный одноразовый контейнер, который разделяет только сетевое пространство посредника и получает `NET_RAW` и `NET_ADMIN`; второй capability нужен для `SO_RCVBUFFORCE` данного сокета. Системные лимиты хоста не меняются. Отдельный `offload_ab.py` временно меняет offload **только на интерфейсе в своём одноразовом сетевом пространстве**, затем восстанавливает исходные значения и проверяет очистку; он не влияет на сетевые интерфейсы хоста.

## Подготовка QUIC-образа

Фиксированный lock `quic-requirements-arm64.txt` содержит хеши скачанных wheel для Python 3.12, Linux musllinux ARM64; для другой архитектуры потребуется другой lock. Сборка использует локальный `rogue-lab-dev:20261114`; перед ней проверьте, что `docker image inspect --format '{{.Id}}' rogue-lab-dev:20261114` возвращает `sha256:4be259bb00c452bf903587255c924f91aaa8df4011c96ee2131f96c25c13b774`.

В новом временном каталоге подготовьте `wheelhouse/`, скачайте туда **именно зафиксированные** пакеты из lock с `pip download --dest /путь/к/wheelhouse --require-hashes --only-binary=:all: --platform musllinux_1_2_aarch64 --python-version 3.12 --implementation cp -r lab/packet_dataset/quic-requirements-arm64.txt`, скопируйте lock в `requirements.txt`, а `Dockerfile.quic` в `Dockerfile`. Выполните `docker build --network none --pull=false` для этого каталога. Это отдельный локальный образ; во время испытаний интернет не используется. Сверяйте полный image ID, указанный в манифесте конкретного прогона.

## Проверки и запуск

Сначала проверьте доступный локальный Docker, свободный частный префикс, маршруты хоста и доверенность образов. Раннеры не координируют одновременно запущенные проекты; запускайте их последовательно. Каждый выходной файл/каталог должен быть новым. Хостовые маршруты, IPv6 и полная изоляция хоста не доказаны; при аварии процесса проверьте проект и временный каталог из незавершённого отчёта.

```sh
python3 -m unittest discover -s lab -p 'test_packet_capture.py'
python3 -m unittest discover -s lab/packet_dataset -p 'test_*.py'

# Добавьте --packet-dataset к соответствующим отдельным раннерам:
python3 lab/dpi_tcp_poc/run.py --image "$LAB_IMAGE_ID" --prefix 10.249 --repeats 2 --packet-dataset --output-dir /private/tmp/dataset-rogue-new
python3 lab/dpi_udp_awg/run.py --lab-image "$LAB_IMAGE_ID" --awg-image "$AWG_IMAGE_ID" --prefix 10.249 --repeats 2 --packet-dataset --output-dir /private/tmp/dataset-awg-new
python3 lab/xray_compare/run.py --lab-image "$LAB_IMAGE_ID" --xray-image "$XRAY_IMAGE_ID" --prefix 10.249 --seed 1 --per-cell 1 --packet-dataset --output /private/tmp/dataset-xray-1.json
python3 lab/xray_compare/run.py --lab-image "$LAB_IMAGE_ID" --xray-image "$XRAY_IMAGE_ID" --prefix 10.249 --seed 2 --per-cell 1 --packet-dataset --output /private/tmp/dataset-xray-2.json
python3 lab/packet_dataset/run_controls.py --lab-image "$LAB_IMAGE_ID" --quic-image "$QUIC_IMAGE_ID" --prefix 10.249 --repeats 2 --output-dir /private/tmp/dataset-controls-new
python3 lab/packet_dataset/offload_ab.py --image "$LAB_IMAGE_ID" --prefix 10.249 --repeats 2 --output /private/tmp/dataset-offload-new.json

python3 lab/packet_dataset/analyze.py \
  --xray /private/tmp/dataset-xray-1.json --xray /private/tmp/dataset-xray-2.json \
  --rogue /private/tmp/dataset-rogue-new/manifest.json --awg /private/tmp/dataset-awg-new/manifest.json \
  --controls /private/tmp/dataset-controls-new/manifest.json --output /private/tmp/dataset-analysis-new.json
```

`LAB_IMAGE_ID`, `AWG_IMAGE_ID`, `XRAY_IMAGE_ID` и `QUIC_IMAGE_ID` — полные ID существующих локальных образов `sha256:…`, не имена для скачивания. Отчёты сохраняют ID, версии, хеши исходников, план и подтверждение очистки. Seed фиксирует порядок, но не тайминги. Критерии и технические пределы самого захвата описаны в [PACKET_CAPTURE.md](../PACKET_CAPTURE.md).
