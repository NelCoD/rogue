# Проверка Betty на Windows 11

Понадобятся Docker Desktop с локальным контекстом `desktop-linux`, KVM, остановленная VM с чистым снимком, ISO Windows 11 и [инструменты сборки Betty](../../../client/betty/README.md#архитектура-и-сборка). Все команды выполняются в PowerShell из корня проекта.

## Проверка MSI

Для полного цикла выполните

```powershell
python tests/acceptance/windows/cycle.py --server
```

[Сценарий](cycle.py) запускает тесты Go и PKI, собирает образ шлюза, проверяет сертификаты и транспорт, собирает MSI и запускает Linux TUN и Windows 11. Пакет, `linux.json` и `windows.json` сохраняются в `state/candidates/<запуск>/`. С готовым образом Go вместо `--server` можно указать `--gateway ИМЯ`.

Для отдельной проверки готового [MSI](../../../client/betty/README.md) и локального образа используйте новое имя отчёта.

```powershell
python tests/acceptance/windows_qa.py --gateway rogue-gateway-dev:go-lab --betty dist/betty-x64.msi --output state/betty-windows.json
```

[Раннер](../windows_qa.py) монтирует исходный диск только для чтения и создаёт одноразовую Windows, временные сертификаты и внутреннюю сеть Docker `10.245.3.0/24`. Шлюз занимает адрес `.2`, маршрутизатор VM — `.4`, ресурсы TCP и UDP — `.10` и `.11`. Управление идёт через последовательную консоль.

[Гостевой сценарий](guest.ps1) устанавливает MSI, запускает [тест службы](../../../client/betty/service/service_qa_windows_test.go) и удаляет пакет. Проверяются импорт, `ru-direct`, два TCP-соединения, пять ответов UDP, выгрузка журнала, отключение, недоступность шлюза и аварийная остановка службы в режиме `full`. Стенд сверяет хеш MSI в госте и на хосте, идентификатор сеанса и хеши обеих сборок по журналам. Успешный отчёт содержит `status=pass`, `journal_match.builds_match=true` и `cleanup=true`. Окно Flutter покрывают отдельные тесты в `client/betty/test`.

Без `--betty` запускается только [тест транспорта Wintun](../../../client/betty/service/flow_qa_windows_test.go) с маршрутом к лабораторной подсети.

## Установка гостя

1. Нужны Docker Desktop с Linux-контейнерами и доступ к KVM внутри WSL2. На этом AMD-хосте модуль загружается командой `wsl -d docker-desktop -u root -- modprobe kvm_amd`. Для установки выделены четыре vCPU, 8 ГиБ RAM и разреженный диск 80 ГиБ. Используется TPM 2.0. Ускоренная конфигурация использует отдельное хранилище переменных UEFI с ключами Microsoft и поддержкой Secure Boot.
2. Соберите образы инструментов. Базовый образ содержит утилиты лаборатории, а `rogue-win-pki` создаёт одноразовые сертификаты. Для приёмки нужен [лабораторный образ Go](../../../server/go/README.md#сборка-для-приёмки).

   ```powershell
   $vm = 'tests/acceptance/windows'
   docker --context desktop-linux build -t rogue-gateway-dev:current -f tests/Dockerfile.tools tests
   "FROM rogue-gateway-dev:current`nRUN apk add --no-cache openssl" | docker --context desktop-linux build -t rogue-win-pki:c64665a -f - $vm
   docker --context desktop-linux build -f "$vm/Dockerfile.kvm" -t rogue-winvm-kvm:local $vm
   docker --context desktop-linux build -f "$vm/Dockerfile.offline" -t rogue-winvm-offline:local $vm
   ```

3. Поместите английский ISO Windows 11 Enterprise Evaluation x64 сборки 26300.9457 в `state/windows-vm/windows11.iso`. Размер ISO 8 225 329 152 байта. SHA-256 `BC3F24086EBADC94489066B5AD78089E2CF5C3491E90E790BB81A2B199C10E38`. Установщик использует только выделенный виртуальный диск. [ISO Microsoft](https://www.microsoft.com/en-us/evalcenter/download-windows-11-enterprise)
   Для двух лабораторных карт нужен NetKVM для Windows 11 amd64 версии 100.103.104.30200. Скачайте x64 MSI с [сервера проекта VirtIO](https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/stable-virtio/virtio-win-gt-x64.msi). У использованного MSI SHA-256 `4f4388468a7ac5286bd1f1924ef02e7281a60a600390a7cfcfd55809efc0889f`. Откройте MSI как архив в 7-Zip, извлеките `FILE_netkvm_w11_amd64.inf`, `.cat`, `.sys` и `FILE_netkvm_netkvmp_w11_amd64` в `state/windows-vm/netkvm/` под именами `netkvm.inf`, `netkvm.cat`, `netkvm.sys` и `netkvmp.exe`. Команда `prepare` сверяет хеш каждого файла при сборке носителя. На хосте `Get-AuthenticodeSignature` для каталога и SYS вернул `Valid`, издатель Microsoft Windows Hardware Compatibility Publisher.
4. Команда `image` применяет образ 1 к чистому NTFS, сверяет четыре системных файла с WIM, создаёт GPT-диск и побайтно сравнивает его раздел Windows с исходным NTFS. Команда `boot finish` запускает Microsoft WinPE с исходного DVD и сохраняет исходный диск под отдельным слоем записи. Нажмите пробел при приглашении загрузиться с DVD. BCDBoot настраивает EFI на виртуальном диске и WinPE выключает гостя. Затем запустите `boot setup-disk` для первого старта Windows.

   ```powershell
   $lab = 'tests/acceptance/windows/lab.py'
   python $lab prepare
   python $lab image
   python $lab boot finish
   python $lab key spc
   python $lab screen
   # После выключения WinPE
   python $lab boot setup-disk
   ```

   На этом стенде при тёплом перезапуске прошивка QEMU остановилась до чтения диска. В режиме `setup-disk` QEMU завершается при запросе перезагрузки. После выхода QEMU повторите `boot setup-disk` с тем же диском до завершения первоначальной настройки.

   Команда `screen` сохраняет экран в `state/windows-vm/console.png`. Для интерактивного просмотра выполните `python $lab vnc` и подключите локальный VNC-клиент к `127.0.0.1:5909`. Гостевая учётная запись — `RogueLab`. Её случайный пароль хранится в файле `/disk/console-password` внутри контейнера `vm`. Установочный носитель с ответами хранится в исключённом из Git каталоге `state/windows-vm`. Исходный сценарий Windows Setup для отдельного пустого диска запускается командой `boot install`.
5. Дождитесь `setup_finished=true` в ответе `guest info`, двух карт с MAC `52:54:00:52:01:0a` и `52:54:00:52:01:0b`, а также `installed=false`. Выключите гостя его собственной командой. После завершения QEMU создайте холодный снимок. В него входят диск, TPM и состояние UEFI. Испытания пишут в отдельный qcow2 поверх чистого диска.

   ```powershell
   python $lab guest info
   python $lab guest shutdown
   python $lab snapshot
   ```

После создания снимка оставьте Windows выключенной. Для проверки MSI сценарий сам создаёт временный диск поверх чистой копии.
