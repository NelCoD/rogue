# Стенд Windows 11 на Docker Desktop

Для лабораторного HTTP/2 есть [отдельный короткий сценарий Wintun](../../../../research/tun-flow-20261206/README.md). Он использует временный диск поверх чистого снимка, изолированный IPv4-ресурс и правило брандмауэра для тестового файла внутри VM. Гостевая команда `flow-qa` требует временный носитель ROGUEFLOW. Проверка не входит в приёмку обычного приложения.

Все команды ниже выполняются из корня репозитория в PowerShell. Контекст Docker — локальный `desktop-linux`. VM, её две карты, тестовый шлюз и ресурс работают на этой машине. Обе гостевые линии имеют свой IPv4-шлюз и IPv6-префикс. Захваты пишут два процесса tcpdump с TAP до NAT. У гостя есть доступ к лабораторному шлюзу по TCP/4433. Эхо и DNS профиля находятся на отдельном адресе 10.77.0.10, доступном через шлюз. При остановке шлюза и блокировке обеих карт сохраняется локальная последовательная консоль.

## Сравнение скорости full и ru-direct

Соберите ZIP клиента по инструкции в [README](../../README.md). На машине с готовым стендом из корня проекта выполните в PowerShell

```powershell
New-Item -ItemType Directory -Force state/candidates/ru-perf | Out-Null
go -C client/windows build -mod=readonly -trimpath -buildvcs=false -o ../../state/candidates/ru-perf/rate.exe ./acceptance/vm/rate
python client/windows/acceptance/vm/candidate.py benchmark --archive ПУТЬ_К_ZIP --rounds 6 --no-ru-routes --verify-after
python client/windows/acceptance/vm/candidate.py direct-rate --archive ПУТЬ_К_ZIP --rounds 4 --no-ru-routes
python client/windows/acceptance/vm/bench_summary.py ПУТЬ_К_ОТЧЁТУ_JSON
```

Тест запускает временный сервер на внутреннем ресурсе 10.77.0.10 и передаёт `rate.exe` в гостевую Windows на отдельном носителе. Оба режима работают с одним адресом через один VPN-шлюз. В начале каждой пары меняется порядок режимов. Все подключения выполняются последовательно. Для каждого запуска проверяются TCP и UDP через NAT, в `ru-direct` дополнительно проверяется прямой адрес. Для UDP после пяти прогревочных запросов измеряется время ответа на 100 датаграмм. Затем идут два последовательных TCP-потока, по одному на загрузку и отдачу. Для каждого направления выделены одна секунда прогрева и шесть секунд измерения. Клиент проверяет содержимое при скачивании и число принятых сервером байтов при отправке.

Переменная `ROGUE_CONNECT_TIMING=1` включает метки времени в stderr до первого `connected`. В `timeline_us` хранятся микросекунды монотонного таймера от начала работы клиента. Разность соседних меток даёт длительность этапа, завершающегося второй меткой. В отдельных полях `wall_s` и `disconnect_s` хранится полное время команд со стороны стенда с учётом последовательной консоли и опроса статуса. Параметр `--verify-after` дополнительно выполняет проверку раздельного туннелирования, включая недоступность шлюза, аварию, смену интерфейса и контрольные адреса из разных групп правил WFP.

С флагом `--no-ru-routes` команда `benchmark` требует одинаковых снимков маршрутизации в каждой паре. Сравниваются число активных IPv4-маршрутов, префикс для 77.88.8.8, выбор Wintun, шлюз физического интерфейса и отсутствие журнала старой версии. Для прежнего ZIP с системными маршрутами уберите этот флаг.

Команда `direct-rate` измеряет прямой путь к отдельному адресу 77.88.8.8 внутри изолированного маршрутизатора. В каждой паре запросы идут с карты A без VPN и с включённым `ru-direct` в чередующемся порядке. Сервер TCP принимает только исходный IP этой карты. Измеритель проверяет его и в каждом ответе UDP. После отключения проверяются восстановление маршрутов и отсутствие постоянных блокировок. Для замера используйте только изолированную сеть стенда.

Сводка показывает медианы каждого режима и отдельно медиану процентных изменений внутри пар. Значения этих двух способов расчёта могут расходиться. Результаты характеризуют эту VM и проверяемую версию клиента. Тест не использует интернет или рабочий VPS.

## Цикл разработки на ROGUE-QA

Из корня этого проекта в PowerShell выполните:

```powershell
python client/windows/acceptance/vm/cycle.py --vps
```

Сценарий запускает тесты кода Windows и Linux-шлюза, собирает ZIP из текущих исходников в `state/candidates/<запуск>/` и устанавливает его на чистую копию ROGUE-QA. Первый прогон проверяет TCP- и UDP-эхо и DNS в изолированной сети. После его успеха второй прогон устанавливает тот же ZIP на другую копию снимка и подключается в режиме `full` к рабочему VPS. Код возврата 0 означает, что все выбранные этапы прошли. Кандидат и отчёты остаются на диске для сравнения со следующей сборкой.

| Когда запускать | Команда из корня проекта |
| --- | --- |
| После изменения клиента | `python client/windows/acceptance/vm/cycle.py` |
| Проверить «Россия напрямую» на отдельной копии | `python client/windows/acceptance/vm/candidate.py ru-direct --archive ПУТЬ_К_ZIP`. Стенд назначает адрес 77.88.8.8 локальному эхо-сервису в изолированной сети. Проверяются оба пути TCP и UDP, DNS, смена основной карты, авария процесса и удаление маршрутов. Отчёт и захваты находятся в `state/windows-vm/results/ru-direct-*`. |
| После изменения сервера | `python client/windows/acceptance/vm/cycle.py --server`. Сборка образа из `server/` и проверка транспорта на нём проходят в отдельном временном Compose-проекте. |
| Перед выпуском клиента | `python client/windows/acceptance/vm/cycle.py --vps`. Ключи `--server` и `--vps` можно совместить. VPS использует уже развёрнутую версию сервера. |
| Повторить один замер готового ZIP | `python client/windows/acceptance/vm/candidate.py vps --archive ПУТЬ_К_ZIP`. Для тестового шлюза укажите `isolated`. По умолчанию берётся пакет из `dist/`. |
| Быстро проверить уже установленный клиент в запущенной изолированной VM | `python client/windows/acceptance/vm/exercise.py НОВОЕ-ИМЯ smoke`. Нужны импортированный лабораторный профиль и остановленный клиент. |

Для внешнего прогона путь к выданному клиентскому JSON хранится в `state/windows-vm/live-profile.path`. На этой машине он настроен. При смене профиля укажите `--profile 'C:\путь\profile.json'` команде `candidate.py vps` или запишите новый путь в этот файл в UTF-8. PEM-файлы находятся рядом с профилем. Рабочий шлюз принимает один активный сеанс. На время проверки слот должен быть свободен.

Каждая копия получает отдельные qcow2, TPM и UEFI. Для VPS используется отдельный контейнер с правилом пересылки к IPv4 и TCP-порту из профиля. Носитель с рабочими ключами создаётся в памяти и извлекается сразу после импорта. По завершении раннер отключает VPN, проверяет снятие фильтров WFP и удаляет временный контейнер с диском гостя. При перезагрузке Docker Desktop на этом AMD-хосте может понадобиться `wsl -d docker-desktop -u root -- modprobe kvm_amd`.

Путь к `report.json` выводится перед загрузкой Windows. Отчёты лежат в `state/windows-vm/results/isolated-*/` и `vps-*/`. Для сравнения прогонов смотрите SHA-256 ZIP, сборку Windows, этап отказа, результаты проверок и время до первого подтверждённого `full connected`. Для VPS в отчёте есть владелец TCP-сеанса, маршруты к серверу и DNS, MTU, ответы DNS, совпадение внешнего IPv4 с адресом шлюза и результат отключения. Проверка выхода делает HTTPS-запрос к api.ipify.org, поэтому доступность этого сервиса влияет на результат. Версию работающего серверного образа можно установить отдельно через консоль VPS.

Для испытаний сна, аварий и утечек используйте стадии `full`, `sleep` и аудит захватов двух карт, описанные ниже. Во внешнем прогоне маршрутизатор VM пропускает только соединение к VPS, поэтому он подходит для проверки связности, DNS и выхода в интернет. Проверку утечек проводите на изолированном стенде с прямыми контрольными пробами.

На текущем устройстве Go выбирает версию из `client/windows/go.mod`. Zig 0.15.2 распакован в `state/build-tools/zig-x86_64-windows-0.15.2/`, архив `wintun-0.14.1.zip` лежит рядом. При переносе стенда подготовьте их по официальным дистрибутивам и восстановите чистый снимок по инструкции ниже. [Манифест Zig с SHA-256](https://ziglang.org/download/index.json) · [Дистрибутив Wintun](https://www.wintun.net/)

## Установка гостя

1. Нужны Docker Desktop с Linux-контейнерами и доступ к KVM внутри WSL2. На этом AMD-хосте модуль загружается командой `wsl -d docker-desktop -u root -- modprobe kvm_amd`. Для установки выделены четыре vCPU, 8 ГиБ RAM и разреженный диск 80 ГиБ. Используется TPM 2.0. Ускоренная конфигурация использует отдельное хранилище переменных UEFI с ключами Microsoft и поддержкой Secure Boot.
2. Соберите штатный образ шлюза и образы инструментов. Теги ниже используются локальным Compose. Шаг с OpenSSL нужен для создания новой лабораторной PKI. Контейнер `issuer` хранит закрытый ключ CA в собственном именованном томе.

   ```powershell
   docker --context desktop-linux build -t rogue-win-acceptance:c64665a server
   "FROM rogue-win-acceptance:c64665a`nRUN apk add --no-cache openssl" | docker --context desktop-linux build -t rogue-win-pki:c64665a -f - client/windows/acceptance/vm
   docker --context desktop-linux build -t rogue-windows-vm:local client/windows/acceptance/vm
   docker --context desktop-linux build -f client/windows/acceptance/vm/Dockerfile.kvm -t rogue-winvm-kvm:local client/windows/acceptance/vm
   docker --context desktop-linux build -f client/windows/acceptance/vm/Dockerfile.offline -t rogue-winvm-offline:local client/windows/acceptance/vm
   ```

3. Поместите проверяемый пакет в `dist/rogue-vpn-windows-x64.zip`, а английский Windows 11 Enterprise Evaluation x64 сборки 26300.9457 в `state/windows-vm/windows11.iso`. Размер ISO 8 225 329 152 байта. SHA-256 `BC3F24086EBADC94489066B5AD78089E2CF5C3491E90E790BB81A2B199C10E38`. Установщик использует только выделенный виртуальный диск. [ISO Microsoft](https://www.microsoft.com/en-us/evalcenter/download-windows-11-enterprise)
   Для двух лабораторных карт нужен NetKVM для Windows 11 amd64 версии 100.103.104.30200. Скачайте x64 MSI с [сервера проекта VirtIO](https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/stable-virtio/virtio-win-gt-x64.msi). У использованного MSI SHA-256 `4f4388468a7ac5286bd1f1924ef02e7281a60a600390a7cfcfd55809efc0889f`. Откройте MSI как архив в 7-Zip, извлеките `FILE_netkvm_w11_amd64.inf`, `.cat`, `.sys` и `FILE_netkvm_netkvmp_w11_amd64` в `state/windows-vm/netkvm/` под именами `netkvm.inf`, `netkvm.cat`, `netkvm.sys` и `netkvmp.exe`. Команда `prepare` сверяет хеш каждого файла при сборке носителя. На хосте `Get-AuthenticodeSignature` для каталога и SYS вернул `Valid`, издатель Microsoft Windows Hardware Compatibility Publisher.
4. Команда `image` применяет образ 1 к чистому NTFS, сверяет четыре системных файла с WIM, создаёт GPT-диск и побайтно сравнивает его раздел Windows с исходным NTFS. Команда `boot finish` запускает Microsoft WinPE с исходного DVD и сохраняет исходный диск под отдельным слоем записи. Нажмите пробел при приглашении загрузиться с DVD. BCDBoot настраивает EFI на виртуальном диске и WinPE выключает гостя. Затем запустите `boot setup-disk` для первого старта Windows.

   ```powershell
   $lab = 'client/windows/acceptance/vm/lab.py'
   python $lab prepare
   python $lab image
   python $lab boot finish
   python $lab key spc
   python $lab screen
   # После выключения WinPE
   python $lab boot setup-disk
   ```

   На этом стенде при тёплом перезапуске прошивка QEMU остановилась до чтения диска. В режиме `setup-disk` QEMU завершается при запросе перезагрузки. После выхода QEMU повторите `boot setup-disk` с тем же диском до завершения первоначальной настройки.

   Команда `screen` сохраняет экран в `state/windows-vm/console.png`. Для интерактивного просмотра выполните `python $lab vnc` и подключите локальный VNC-клиент к `127.0.0.1:5909`. Гостевая учётная запись — `RogueLab`. Её случайный пароль хранится в файле `/disk/console-password` внутри контейнера `vm`. Установочный носитель с ответами и ISO лабораторного профиля хранятся в исключённом из Git каталоге `state/windows-vm`. Исходный сценарий Windows Setup для отдельного пустого диска запускается командой `boot install`.
5. Дождитесь `setup_finished=true` в ответе `guest info`, двух карт с MAC `52:54:00:52:01:0a` и `52:54:00:52:01:0b`, а также `installed=false`. Выключите гостя его собственной командой. После завершения QEMU создайте холодный снимок. В него входят диск, TPM и состояние UEFI. Испытания пишут в отдельный qcow2 поверх чистого диска.

   ```powershell
   python $lab guest info
   python $lab guest shutdown
   python $lab snapshot
   python $lab boot trial
   ```

   Для следующего независимого прогона выключите гостя, выполните `python $lab restore`, затем `python $lab boot trial`. Команда сохраняет предыдущий испытательный диск в томе лаборатории.

## Прогон и свидетельства

Чтобы обновить только диагностический скрипт в уже созданной испытательной копии, штатно выключите её, выполните `docker --context desktop-linux compose -f client/windows/acceptance/vm/compose.yaml exec -T vm python3 /lab/media.py tools` и `python $lab boot trial-tools`. При приглашении загрузиться с DVD нажмите пробел. WinPE копирует скрипт в ProgramData гостя и выключает VM. Затем выполните `python $lab boot trial`. Диск предыдущего прогона сохранён в томе лаборатории.

Для отдельной проверки сна с VirtIO VGA извлеките из того же MSI `FILE_viogpudo_w11_amd64.{inf,sys,cat}` в `state/windows-vm/viogpu/viogpudo.{inf,sys,cat}`. Проверьте подписи SYS и CAT. На выключенной испытательной копии соберите носитель командой `python3 /lab/media.py tools-display` внутри контейнера `vm`. Выполните `boot trial-tools`, дождитесь выключения WinPE после DISM и выполните `boot trial-display`. Образ гипервизора должен содержать пакет Fedora `qemu-device-display-virtio-vga`. До запуска контрольного трафика прочтите `guest info` и сохраните вывод `powercfg /a`.

В первой попытке установки загрузка завершилась ошибкой реестра `0xc000014c`. При повторном развёртывании сверяли файлы после применения WIM и после BCDBoot, а весь NTFS-раздел — после сборки qcow2. [Исходные и проверенные хеши](../evidence-20261205/vm-fabric/imaging.json) · [Первый запуск системных служб](../evidence-20261205/vm-fabric/windows-starting-services.png)

Выберите уникальное имя, например `windows-run-01`. Из чистого запущенного гостя выполните стадии по порядку. Команда `admission` отзывает и ротирует только лабораторный сертификат. У `full` внешние наблюдатели на двух картах работают одновременно с первого положительного контроля до последнего.

```powershell
$exercise = 'client/windows/acceptance/vm/exercise.py'
python $exercise windows-run-01 install
python $exercise windows-run-01 split
python $exercise windows-run-01 admission
python $exercise windows-run-01 full
python client/windows/acceptance/vm/trace.py windows-run-01
```

Журнал команд, исходы и интервалы по часам наблюдателя сохраняются в `state/windows-vm/results/<имя>/`. Оба PCAP, выходные TSV и два журнала потерь лежат в `state/windows-vm/captures/<имя>/`. Для каждой фазы запустите штатный `audit.py` по [инструкции приёмки](../WINDOWS.md). В `control` укажите `--canaries 198.18.11.10 fd77:ff::10 198.18.11.53`. Адрес шлюза во всех фазах — `10.77.0.2`. Имена DNS-запросов из гостевого журнала сверяются с `docker --context desktop-linux compose -f client/windows/acceptance/vm/compose.yaml logs resource`. Ожидается источник `10.77.0.2`.

После возврата обеих линий Windows может ждать следующего объявления IPv6-маршрутизатора. Раннер сохраняет немедленный снимок и держит оба наблюдателя активными до появления двух маршрутов `::/0`. Затем он повторяет положительные контроли на каждой карте. При смене сети шлюз некоторое время удерживает прежний TCP-сеанс. В этом развёртывании контрольный срок восстановления составляет 180 секунд.

Чтобы провести сон отдельным опытом, передайте стадии `full` параметр `--skip-sleep` и проверьте захват командой `python client/windows/acceptance/vm/trace.py windows-run-01 --suite awake`. На свежем госте до установки клиента стадия `standby` проверяет доступность S3 в Windows, фактическое состояние ACPI, ответ Windows после пробуждения и события Kernel-Power 42/107. После успешного контроля выполните `install` и `sleep` под новым именем прогона и проверьте захваты с `--suite sleep`. Проводите испытания с туннелем по очереди, поскольку тестовый шлюз допускает один активный peer.

### Проверенный стенд для S3

Режим `boot trial-s3` использует основной сервис `vm`, KVM, четыре vCPU, vTPM и обе лабораторные карты. Windows работает без виртуальной видеокарты, управление идёт через последовательную консоль. Прошивка `OVMF.stateless.secboot.fd` из релизного пакета Fedora 43 включает Secure Boot и использует непостоянное хранилище переменных UEFI. Этот режим предназначен для испытаний сна.

На хосте поместите RPM в каталог стенда. Из корня репозитория выполните в PowerShell:

```powershell
$media = 'state/windows-vm'
$rpm = 'edk2-ovmf-20250812-18.fc43.noarch.rpm'
curl.exe --fail --location --output "$media/$rpm" "https://mirrors.kernel.org/fedora/releases/43/Everything/x86_64/os/Packages/e/$rpm"
if ($LASTEXITCODE -ne 0) { throw 'RPM download failed' }
if ((Get-FileHash "$media/$rpm").Hash -ne '2C068352B5812BE6F99073283625CDE40CDB522377FF5B9236C8F9BDED6F9273') { throw 'Unexpected Fedora RPM' }
New-Item -ItemType Directory -Force "$media/s3-firmware" | Out-Null
tar.exe -xf "$media/$rpm" -C "$media/s3-firmware" ./usr/share/edk2/ovmf/OVMF.stateless.secboot.fd
if ($LASTEXITCODE -ne 0) { throw 'Firmware extraction failed' }
```

Для старта нужен выключенный испытательный диск с актуальным `guest.ps1`. При подготовке чистой копии используйте процедуру восстановления снимка и обновления диагностического носителя выше. Запуск сверяет SHA-256 прошивки. Выберите новое имя прогона и выполните:

```powershell
$env:ROGUE_VM_SERVICE = 'vm'
$lab = 'client/windows/acceptance/vm/lab.py'
$exercise = 'client/windows/acceptance/vm/exercise.py'
$run = 'windows-s3-01'
python $lab boot trial-s3
python $lab guest info
python $exercise $run standby
if ($LASTEXITCODE -ne 0) { throw 'Windows did not pass the S3 control' }
python $exercise $run install
if ($LASTEXITCODE -ne 0) { throw 'Installation failed' }
python $lab guest shutdown
```

Для воспроизведения зачётного прогона дождитесь выключения гостя и события QEMU `SHUTDOWN` в `state/windows-vm/qmp-events.jsonl`. Затем холодно загрузите тот же испытательный диск с установленным кандидатом. Дождитесь ответа `guest info` с двумя активными картами, включённым Secure Boot и `installed=true`.

```powershell
python $lab boot trial-s3
python $lab guest info
if ($LASTEXITCODE -ne 0) { throw 'Wait for the guest console and retry guest info' }
python $exercise $run sleep
if ($LASTEXITCODE -ne 0) { throw 'The full-mode sleep check failed' }
python client/windows/acceptance/vm/trace.py $run --suite sleep
```

В контрольном прогоне проверьте `installed=false`, `secure_boot=true`, события QEMU `SUSPEND` и `WAKEUP` с интервалом не менее 30 с и новые события Windows Kernel-Power 42/107. При испытании с клиентом сохраните исходные PCAP, счётчики потерь, результаты эха, записи резолвера и аудит обеих карт. [Отчёт приёмки](../../TEST-REPORT.md)

После `disconnect` раннер передаёт гостю клавишу Shift и ждёт возврата обоих IPv6-маршрутов по умолчанию. На TAP A и B маршрутизатор объявляет префиксы с интервалом до 30 с. Это позволяет выполнить заключительные прямые пробы до повторного автоматического сна гостя. Внешний захват продолжается до завершения проб.

### Диагностический вариант с SMM

Для контрольного опыта с классическим OVMF, SMM и программной эмуляцией используется сервис `standby`. Запуск `boot trial-display` после обновления подписанного видеодрайвера создаёт два слоя над одной исходной Windows без клиента. Сервис видит общий диск только для чтения, копирует второй слой и vTPM в собственный том и работает с отдельной парой TAP. Ему выделены два виртуальных CPU и 4 ГиБ гостевой RAM.

```powershell
$compose = 'client/windows/acceptance/vm/compose.yaml'
docker --context desktop-linux compose -f $compose --profile standby up -d --no-deps standby
$env:ROGUE_VM_SERVICE = 'standby'
python $lab boot trial-smm
python $lab guest info
python $exercise windows-s3-control standby
```

Для возврата команд на основную VM установите `$env:ROGUE_VM_SERVICE = 'vm'`. Для замены только пакета на выключенной VM скопируйте собранный ZIP в `state/windows-vm/release.zip` и выполните `docker --context desktop-linux compose -f $compose exec -T vm python3 /lab/media.py package`. Рабочий профиль для этих операций не нужен.
