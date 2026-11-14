# Локальная офлайн-сборка awg для Linux/arm64

14.11.2026 собрана утилита **из исходного кода** `amneziawg-tools v3.1.20260812`, commit `ee0f0a9aa34ff0a0da4b3433b9512781cfe02843`. Это наша лабораторная сборка, не официальный бинарный релиз и не подтверждение безопасности или воспроизводимости побайтно. Она не является готовым VPN.

Источник получен из [официального репозитория](https://github.com/amnezia-vpn/amneziawg-tools); локальный `HEAD` совпадает с commit, а `git archive HEAD` совпадает побайтно со сборочным архивом `/private/tmp/rogue-awg-inputs-20261114/amneziawg-tools-ee0f0a9.tar`, SHA-256 `148462bc33626e056f717a1ada51902c32ebc85e10f18a0920b50b37e50beb1d`. Тег `v3.1.20260812` является lightweight tag, локальный commit не содержит `gpgsig`, `git verify-commit` завершился кодом 1 без подтверждения подписи. Идентификатор commit и HTTPS-источник сами по себе не доказывают личность автора; независимое подтверждение происхождения не выполнено.

## Зависимости и проверка

Локальный образ Python/Alpine `sha256:4be259bb00c452bf903587255c924f91aaa8df4011c96ee2131f96c25c13b774`, Linux/arm64, Alpine 3.24.4, использован как основа временного сборщика. Компилятор и зависимости — 18 файлов APK Alpine v3.24 main/aarch64, загруженные с `https://dl-cdn.alpinelinux.org/alpine/v3.24/main`; [перечень SHA-256](awg-tools-build-20261114-packages.sha256). GCC `15.2.0-r5` 52 501 295 Б, SHA-256 `ff3fecfc32c9a1bed4a47a32ccfee6f6f575708258f912c218dce8ed0d892221`, получен 16 HTTP range-запросами: для каждого проверены `206`, `Content-Range` и длина. Сетевой контрольный запрос 0–0 вернул общий размер 52 501 295 Б. Остальные APK получены через `apk fetch --recursive` из того же официального репозитория.

Все 18 APK успешно прошли `apk verify` **без сети** по ключам, находившимся в исходном образе. SHA-256 двух ключей: `73867d92083f2f8ab899a26ccda7ef63dfaa0032a938620eda605558958a8041` и `d11f6b21c61b4274e182eb888883a8ba8acdbf820dcc7a6d82a7d9fc2fd2836d`. Это проверка относительно ключей образа; происхождение самого базового образа и независимая подлинность ключей в этом этапе не проверялись.

## Сборка и результат

Сборка выполнялась в одноразовом контейнере `--network none --cap-drop ALL --security-opt no-new-privileges`, с ограничениями памяти, процессов и CPU. Пакеты и исходный tar монтировались только для чтения; единственное writable монтирование — новый каталог результата. Пакеты установлены **только внутрь временного контейнера** с `apk add --network=no`, затем запущен `make -C /tmp/awg-source/src -j2 wg`. Контейнер удалён после завершения; на хост компилятор не установлен, сеть или маршруты хоста не менялись.

Команда, использованная после подготовки файлов:

```sh
docker run --rm --pull never --network none --cap-drop ALL \
  --security-opt no-new-privileges --pids-limit 128 --memory 1024m --cpus 2 \
  --mount type=bind,src=/private/tmp/rogue-awg-cbuild-20261114,dst=/pkgs,readonly \
  --mount type=bind,src=/private/tmp/rogue-awg-inputs-20261114/amneziawg-tools-ee0f0a9.tar,dst=/input/tools.tar,readonly \
  --mount type=bind,src=/private/tmp/rogue-awg-tools-output-20261114,dst=/out \
  --entrypoint sh sha256:4be259bb00c4 -c 'set -eu; apk verify /pkgs/*.apk; apk add --network=no --repositories-file /dev/null --no-cache /pkgs/*.apk; mkdir -p /tmp/awg-source; tar -xf /input/tools.tar -C /tmp/awg-source; make -C /tmp/awg-source/src -j2 wg; cp /tmp/awg-source/src/wg /out/awg; chmod 0755 /out/awg; /out/awg --version'
```

Результат `/private/tmp/rogue-awg-tools-output-20261114/awg`: ELF 64-bit ARM aarch64, динамический загрузчик `/lib/ld-musl-aarch64.so.1`, SHA-256 `e4aa29dfb116c36f2bc40bc1a359c66b9553a9c5abc781d59347a3c0022630a7`. В чистом контейнере без сети и без capabilities `awg --version` вернул `v3.1.20260812`, создание тестовой пары ключей через pipe прошло без сохранения и вывода секрета, `awg show interfaces` завершился успешно. Эти проверки не подтверждают работоспособность конкретного туннеля, всех команд, совместимость Windows или отсутствие уязвимостей.

Каталоги `/private/tmp` могут очищаться системой. Пакеты, исходники и бинарник остаются там на момент отчёта; они не помещались в git. До повторения необходимо проверить актуальность файлов по перечисленным SHA-256, подготовить отдельный пустой каталог результата и учитывать, что зависимости Alpine могли обновиться. Две независимые побайтово одинаковые сборки не проверялись.
