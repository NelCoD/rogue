# Betty для Android

Отладочный клиент для Android 7.0 и новее использует общее ядро Betty и системный `VpnService`. Идентификатор приложения для разработки — `local.rogue.betty.dev`. Фон главного экрана и меню заполняет окно до краёв. Кнопки учитывают вырезы экрана и системную навигацию.

## Подключение

1. Откройте **Меню → Добавить** и вставьте приглашение `betty://invite/v1/…` или профиль `betty://v1/…`, `betty://ssh/v1/…`. Если список пуст, нажатие на лапу сразу открывает ввод.
2. Выберите карточку, вернитесь на главный экран и нажмите на лапу. При первом подключении Android запросит системное разрешение VPN. Если на этом Android-устройстве уже работает другой VPN, подтверждение может заменить его. Разрешение на уведомления запрашивается отдельно и не обязательно для подключения.
3. Дождитесь подтверждения соединения от шлюза. Для завершения сеанса нажмите на лапу ещё раз или выберите **Отключить** в уведомлении Betty.

Поддерживаются выбор и удаление карточек, обновление управляемых маршрутов. Список можно менять, пока туннель выключен. Импорт QR, экспорт журналов, режим «Россия напрямую» и раздача Wi-Fi в эту версию не входят.

## Как устроен туннель

- [Flutter](lib/android.dart) вызывает команды через MethodChannel. [Служба Android](android/app/src/main/kotlin/local/rogue/betty/BettyVpnService.kt) создаёт TUN с адресом устройства и DNS профиля, устанавливает MTU из ядра и маршрут `0.0.0.0/0`. Используется полный IPv4-туннель. Для IPv6 обход VPN не разрешён.
- [Адаптер Go](service/main_android.go) получает дескриптор через JNI. Сокеты шлюза, включая отдельный канал UDP и транспорт SSH, проходят через `VpnService.protect()` перед соединением. Ошибка защиты отменяет открытие сокета. Общая реализация обрабатывает mTLS, HTTP/2, TCP и UDP.
- [Хранилище](android/app/src/main/kotlin/local/rogue/betty/ProfileStorage.kt) шифрует профили и незавершённые регистрации с помощью AES-GCM. Ключ шифрования хранится в Android Keystore. Файлы лежат в закрытом каталоге без резервного копирования. В команду запуска службы передаётся только номер сеанса.
- После обнаружения обрыва ядро удерживает TUN во время повторных попыток с общим бюджетом до 15 секунд. При отказе в доступе или исчерпании попыток служба закрывает туннель. **После закрытия Android может вернуть обычный маршрут.** Постоянный VPN и блокировка трафика вне VPN не реализованы.

## Сборка APK

Проверенное окружение на macOS с Apple Silicon — Flutter 3.50.3, Dart 3.14.3, Go 1.27.4, JDK 25, Android SDK 36, Build Tools 36.0.0 и NDK 28.2.13676358. На другой машине установите Flutter и Go, добавьте их каталоги `bin` в `PATH`. Установите Android SDK и NDK через SDK Manager в Android Studio. Проверьте раздел Android toolchain в выводе `flutter doctor -v`. Если Gradle запускается из IDE без Go в `PATH`, задайте в окружении IDE переменную `BETTY_GO` с полным путём к исполняемому файлу Go.

Для телефона ARM64 или эмулятора Apple Silicon из корня репозитория выполните

```sh
cd client/betty
flutter pub get --enforce-lockfile
flutter analyze --no-pub
flutter test --no-pub
flutter build apk --debug --target-platform android-arm64 --no-pub
```

APK появится в `build/app/outputs/flutter-apk/app-debug.apk`. [Gradle](android/app/build.gradle.kts) собирает `libbetty.so` из `service` и соседних модулей через Go и Android NDK для каждой выбранной архитектуры. Если нужен один APK с поддержкой ARMv7, ARM64 и x86-64, выполните

```sh
flutter build apk --debug --target-platform android-arm,android-arm64,android-x64 --no-pub
```

Для отдельных APK добавьте `--split-per-abi`. Пути из `android/local.properties` в Git не попадают. Релизная подпись не настроена.

## Запуск

Создайте эмулятор в Device Manager или подключите телефон с включённой отладкой по USB. Для запуска на эмуляторе из `client/betty` подставьте его идентификатор из `flutter emulators` и идентификатор запущенного устройства из `flutter devices`.

```sh
flutter emulators
flutter emulators --launch <emulator-id>
flutter devices
flutter run -d <device-id>
```

## Проверки

Тесты [интерфейса](test/android_vpn_test.dart) проверяют размеры экрана, ожидание подтверждения, отказ пользователя и повторное чтение профилей. Для [тестов Go](service/tun_android_test.go) на Android ARM64 используются локальные парные сокеты. Разрешение VPN для них не требуется. На macOS укажите в `ANDROID_NDK_HOME` каталог установленного NDK, например `$ANDROID_HOME/ndk/28.2.13676358`. Из `client/betty` при единственном запущенном эмуляторе выполните

```sh
mkdir -p build
(
  cd service
  GOOS=android GOARCH=arm64 CGO_ENABLED=1 \
    CC="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/darwin-x86_64/bin/aarch64-linux-android24-clang" \
    go test -mod=readonly -c -o ../build/betty-mobile.test .
)
adb -e push build/betty-mobile.test /data/local/tmp/betty-mobile.test
adb -e shell /data/local/tmp/betty-mobile.test -test.v -test.timeout=15s
```

На эмуляторе Android 16 с локальным тестовым шлюзом и одноразовыми сертификатами проверены импорт профиля, чтение из Keystore, обычный и SSH-транспорт, двусторонняя передача TCP и UDP, повторное подключение и восстановление после разрыва потока. Перед выпуском на физическом телефоне нужно проверить регистрацию через панель, работу с рабочим шлюзом, DNS, смену Wi-Fi и мобильной сети, сон, отзыв разрешения и поведение IPv6.
