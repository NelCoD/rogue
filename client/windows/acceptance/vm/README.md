# Стенд Windows 11 на Docker Desktop

Все команды ниже выполняются из корня репозитория в PowerShell. Контекст Docker — локальный `desktop-linux`. VM, её две карты, тестовый шлюз и ресурс работают на этой машине. Обе гостевые линии имеют свой IPv4-шлюз и IPv6-префикс. Захваты пишут два процесса tcpdump с TAP до NAT. У гостя есть доступ к лабораторному шлюзу по TCP/4433. Эхо и DNS профиля находятся на отдельном адресе 10.77.0.10, доступном через шлюз. При остановке шлюза и блокировке обеих карт сохраняется локальная последовательная консоль.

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
