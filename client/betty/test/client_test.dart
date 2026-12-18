import 'dart:async';
import 'dart:io';
import 'package:betty/qr.dart';
import 'package:betty/main.dart';
import 'package:betty/platform.dart';
import 'package:betty/puppy.dart';
import 'package:betty/scene_motion.dart';
import 'package:material_ui/material_ui.dart';
import 'package:flutter_test/flutter_test.dart';

class FakeVpn implements VpnPlatform {
  FakeVpn({this.supportsDirect = true});
  @override
  final bool supportsDirect;
  @override
  bool get windowControls => supportsDirect;
  @override
  void window(WindowAction action) {}
  @override
  Future<String?> chooseQR() async => null;
  final profiles = <Map<String, dynamic>>[];
  bool direct = true;
  String? warning;
  String state = 'off';
  bool stoppedAfterError = false;
  int exports = 0;
  String? refreshed;
  Map<String, dynamic>? wifi;
  String? key;

  @override
  Future<Map<String, dynamic>> call(String action, [String value = '']) async {
    switch (action) {
      case 'wifi-start':
        if (value.isNotEmpty) key = value;
        wifi = {'enabled': true, 'configured': true, 'clients': 1};
      case 'wifi-stop':
        wifi = {'enabled': false, 'configured': true, 'clients': 0};
      case 'wifi-password':
        key = value;
        wifi!['configured'] = true;
      case 'add':
        profiles.insert(0, {
          'id': value,
          'name': value == 'alpha' ? 'Germany' : 'Poland',
        });
      case 'select':
        final index = profiles.indexWhere((item) => item['id'] == value);
        profiles.insert(0, profiles.removeAt(index));
      case 'delete':
        profiles.removeWhere((item) => item['id'] == value);
      case 'connect':
        state = 'loading';
      case 'disconnect':
        state = 'off';
      case 'direct':
        direct = value == 'ru-direct';
        warning = null;
      case 'export':
        exports++;
      case 'refresh':
        refreshed = value;
    }
    return {
      'state': state,
      if (wifi != null) 'wifi': Map<String, dynamic>.from(wifi!),
      'running': state != 'off' && !(state == 'error' && stoppedAfterError),
      'direct': direct,
      if (warning != null) 'warning': warning,
      'profiles': profiles,
      if (state == 'error') 'error': 'Ошибка шлюза',
    };
  }
}

void main() {
  testWidgets('A stalled background cannot block startup or the controls', (
    tester,
  ) async {
    // Keep the first decode pending without depending on file I/O speed.
    final key = await sceneArtwork.obtainKey(ImageConfiguration.empty);
    final images = tester.binding.imageCache;
    images.putIfAbsent(
      key,
      () => OneFrameImageStreamCompleter(Completer<ImageInfo>().future),
    );
    addTearDown(() => images.evict(key));

    final vpn = FakeVpn()..profiles.add({'name': 'Test', 'id': 'test'});
    var started = false;
    final startup = startBetty(vpn).then((_) => started = true);
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 100));
    expect(started, isFalse);
    expect(find.text('Выключено'), findsOneWidget);
    await tester.pump(const Duration(milliseconds: 400));
    expect(started, isTrue);
    await startup;
    await tester.tapAt(tester.getCenter(find.byType(SceneMotion)));
    await tester.pump();
    expect(vpn.state, 'loading');
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets(
    'Real command and status paths drive reactions independently of the label',
    (tester) async {
      final vpn = FakeVpn();
      vpn.profiles.add({'name': 'Test', 'id': 'test'});
      await tester.pumpWidget(Betty(platform: vpn));
      await tester.pumpAndSettle();
      PuppyState dog() =>
          tester.widget<SceneMotion>(find.byType(SceneMotion)).puppy;
      expect(dog(), PuppyState.off);
      await tester.tapAt(tester.getCenter(find.byType(SceneMotion)));
      await tester.pump();
      expect(dog(), PuppyState.connecting);
      for (final status in ['on', 'error', 'on']) {
        vpn.state = status;
        await tester.pump(const Duration(seconds: 2));
        await tester.pump();
        expect(dog(), status == 'on' ? PuppyState.online : PuppyState.lost);
      }
      await tester.tapAt(tester.getCenter(find.byType(SceneMotion)));
      await tester.pumpAndSettle();
      expect(dog(), PuppyState.off);
      await tester.pumpWidget(const SizedBox());
    },
  );

  testWidgets('A routing warning keeps the effective mode visible', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(440, 660);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    const warning = 'Прямые исключения отключены.';
    final vpn = FakeVpn()
      ..direct = false
      ..warning = warning
      ..state = 'on';
    await tester.pumpWidget(Betty(platform: vpn));
    await tester.pumpAndSettle();
    expect(find.text('Подключено'), findsOneWidget);
    expect(find.text(warning), findsOneWidget);
    await tester.tap(find.byTooltip('Меню'));
    await tester.pumpAndSettle();
    expect(find.text(warning), findsOneWidget);
    expect(
      tester.widget<CheckboxListTile>(find.byType(CheckboxListTile)).value,
      false,
    );
    expect(find.text('Сохранить полный режим'), findsNothing);
    vpn.state = 'off';
    await tester.pump(const Duration(seconds: 2));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Сохранить полный режим'));
    await tester.pumpAndSettle();
    expect(find.text(warning), findsNothing);
    expect(vpn.direct, false);
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('Unconfirmed hotspot shutdown never displays an off switch', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(440, 660);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    const message = 'Проверьте мобильный хот-спот в Windows.';
    final vpn = FakeVpn()
      ..state = 'error'
      ..stoppedAfterError = true
      ..wifi = {'enabled': false, 'unknown': true, 'problem': message};
    await tester.pumpWidget(Betty(platform: vpn));
    await tester.pumpAndSettle();
    expect(find.text(message), findsOneWidget);
    await tester.tap(find.byTooltip('Меню'));
    await tester.pumpAndSettle();
    expect(find.text('Состояние неизвестно'), findsOneWidget);
    expect(find.byType(Switch), findsNothing);
    vpn.wifi = {'enabled': true, 'problem': message};
    await tester.pump(const Duration(seconds: 2));
    await tester.pumpAndSettle();
    final toggle = tester.widget<Switch>(find.byType(Switch));
    expect(toggle.value, isTrue);
    expect(toggle.onChanged, isNull);
    await tester.pumpWidget(const SizedBox());
  });

  test('Decode a panel-sized QR image locally', () async {
    final png = await File('test/invite-qr.png').readAsBytes();
    expect(
      await decodeInvite(png),
      'betty://invite/v1/203.0.113.42:8443/' + 'ABcdEFgh123-' * 56 + '/example',
    );
  });

  testWidgets('Profiles, mode, connect, recovery and export', (tester) async {
    tester.view.physicalSize = const Size(440, 660);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    final vpn = FakeVpn();
    await tester.pumpWidget(Betty(platform: vpn));
    await tester.pumpAndSettle();
    expect(find.text('Выключено'), findsOneWidget);
    Future<void> tap(Finder item) async {
      await tester.tap(item);
      await tester.pumpAndSettle();
    }

    await tap(find.byTooltip('Меню'));
    expect(
      tester.widget<CheckboxListTile>(find.byType(CheckboxListTile)).value,
      true,
    );
    await tap(find.text('Россия напрямую'));
    expect(vpn.direct, false);
    for (final key in ['alpha', 'bravo']) {
      await tap(find.text('Добавить'));
      await tester.enterText(find.byType(TextField), key);
      await tap(find.widgetWithText(FilledButton, 'Добавить'));
    }
    expect(find.text('Poland'), findsOneWidget);
    await tap(find.text('Germany'));
    expect(vpn.profiles.first['id'], 'alpha');
    await tap(find.byTooltip('Удалить профиль').first);
    await tap(find.text('Удалить'));
    expect(find.text('Germany'), findsNothing);
    await tap(find.text('Выгрузить логи'));
    expect(vpn.exports, 1);
    await tap(find.byTooltip('Назад'));
    await tester.tapAt(const Offset(220, 300));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 300));
    expect(find.text('Подключение…'), findsOneWidget);
    for (final target in ['on', 'error']) {
      vpn.state = target;
      await tester.pump(const Duration(seconds: 2));
      await tester.pumpAndSettle();
      expect(
        find.text(target == 'on' ? 'Подключено' : 'Ошибка'),
        findsOneWidget,
      );
    }
    await tap(find.byTooltip('Меню'));
    expect(find.text('Ошибка шлюза'), findsOneWidget);
    expect(find.text('Скопировать'), findsOneWidget);
    await tap(find.byTooltip('Назад'));
    await tester.tapAt(const Offset(220, 300));
    await tester.pumpAndSettle();
    expect(vpn.state, 'off');
    vpn.state = 'error';
    vpn.stoppedAfterError = true;
    await tester.pump(const Duration(seconds: 2));
    await tester.pumpAndSettle();
    expect(find.text('VPN отключён'), findsOneWidget);
    await tester.tapAt(const Offset(220, 300));
    await tester.pump();
    expect(vpn.state, 'loading');
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('Routes with the same exit are selected and deleted by ID', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(440, 660);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    final vpn = FakeVpn();
    vpn.profiles.addAll([
      {'id': 'relay', 'name': 'Germany', 'routeHint': 'через Санкт-Петербург'},
      {'id': 'warsaw', 'name': 'Poland', 'managed': true},
      {'id': 'direct', 'name': 'Germany', 'routeHint': 'напрямую'},
    ]);
    await tester.pumpWidget(Betty(platform: vpn));
    await tester.pumpAndSettle();
    await tester.tap(find.byTooltip('Меню'));
    await tester.pumpAndSettle();
    expect(find.text('Germany'), findsNWidgets(2));
    expect(find.text('Poland'), findsOneWidget);
    expect(find.text('через Санкт-Петербург'), findsOneWidget);
    await tester.tap(find.byTooltip('Обновить маршруты'));
    await tester.pumpAndSettle();
    expect(vpn.refreshed, 'warsaw');
    await tester.tap(find.text('напрямую'));
    await tester.pumpAndSettle();
    expect(vpn.profiles.first['id'], 'direct');
    await tester.tap(find.byTooltip('Удалить профиль').first);
    await tester.pumpAndSettle();
    expect(find.text('Удалить Germany?'), findsOneWidget);
    expect(
      find.descendant(
        of: find.byType(AlertDialog),
        matching: find.text('напрямую'),
      ),
      findsOneWidget,
    );
    await tester.tap(find.text('Удалить'));
    await tester.pumpAndSettle();
    expect(vpn.profiles.map((p) => p['id']), ['relay', 'warsaw']);
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('Windows hotspot uses its own switch and never echoes the key', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(440, 660);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    final vpn = FakeVpn()
      ..wifi = {'enabled': false, 'configured': false, 'clients': 0};
    vpn.profiles.addAll([
      for (final id in ['a', 'b', 'c']) {'name': 'Germany', 'id': id},
    ]);
    await tester.pumpWidget(Betty(platform: vpn));
    await tester.pumpAndSettle();
    Future<void> tap(Finder item) async {
      await tester.tap(item);
      await tester.pumpAndSettle();
    }

    await tap(find.byTooltip('Меню'));
    final toggle = find.byType(Switch);
    expect(tester.widget<Switch>(toggle).onChanged, isNull);
    vpn.state = 'on';
    await tester.pump(const Duration(seconds: 2));
    await tester.pumpAndSettle();
    await tap(toggle);
    expect(
      tester.widget<TextField>(find.byType(TextField)).obscureText,
      isTrue,
    );
    await tester.enterText(find.byType(TextField), 'short');
    await tap(find.text('Включить'));
    expect(find.textContaining('От 8 до 63'), findsOneWidget);
    expect(vpn.key, isNull);
    await tester.enterText(find.byType(TextField), 'my pass 1234');
    await tap(find.text('Включить'));
    expect(vpn.key, 'my pass 1234');
    expect(find.text('my pass 1234'), findsNothing);
    expect(tester.widget<Switch>(toggle).value, isTrue);
    expect(find.textContaining('Устройств 1'), findsOneWidget);
    await tap(toggle);
    await tap(find.byTooltip('Изменить пароль Wi-Fi'));
    await tester.enterText(find.byType(TextField), 'new pass 123');
    await tap(find.text('Сохранить'));
    expect(vpn.key, 'new pass 123');
    expect(tester.widget<Switch>(toggle).value, isFalse);
    await tap(toggle);
    expect(tester.widget<Switch>(toggle).value, isTrue);
    expect(vpn.key, 'new pass 123');
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('Mac can select SSH without Windows features', (tester) async {
    tester.view.physicalSize = const Size(440, 660);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    final vpn = FakeVpn(supportsDirect: false);
    vpn.profiles.addAll([
      {'id': 'plain', 'name': 'Poland', 'managed': true},
      {'id': 'ssh', 'name': 'Poland', 'routeHint': 'SSH'},
    ]);
    await tester.pumpWidget(Betty(platform: vpn));
    await tester.pumpAndSettle();
    await tester.tap(find.byTooltip('Меню'));
    await tester.pumpAndSettle();
    await tester.tap(find.byTooltip('Обновить маршруты'));
    await tester.pumpAndSettle();
    expect(vpn.refreshed, 'plain');
    await tester.tap(find.text('SSH'));
    await tester.pumpAndSettle();
    expect(vpn.profiles.first['id'], 'ssh');
    expect(find.byType(Switch), findsNothing);
    expect(find.text('Точка доступа Wi-Fi'), findsNothing);
    expect(
      tester.widget<CheckboxListTile>(find.byType(CheckboxListTile)).onChanged,
      isNull,
    );
    expect(find.byTooltip('Закрыть'), findsNothing);
    await tester.pumpWidget(const SizedBox());
  });
}
