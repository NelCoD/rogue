import 'dart:convert';

import 'package:betty/android.dart';
import 'package:betty/main.dart';
import 'package:betty/scene.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

void main() {
  final binding = TestWidgetsFlutterBinding.ensureInitialized();
  final actions = <String>[];
  late String state;
  late bool storageAvailable;
  String? failure;

  setUp(() {
    actions.clear();
    state = 'off';
    storageAvailable = true;
    failure = null;
    binding.defaultBinaryMessenger.setMockMethodCallHandler(
      AndroidVpn.channel,
      (MethodCall call) async {
        actions.add(call.method);
        if (call.method == 'connect' && failure == null) state = 'loading';
        if (call.method == 'disconnect') state = 'off';
        final running = state == 'loading' || state == 'on';
        final withProfiles = call.method != 'status';
        final unavailable = withProfiles && !storageAvailable;
        return jsonEncode({
          'state': unavailable && !running ? 'error' : state,
          'running': running,
          if (unavailable) ...{
            'profilesUnavailable': true,
            'error': 'Не удалось открыть хранилище Betty',
          },
          if (call.method == 'connect' && failure != null)
            'commandError': failure,
          if (withProfiles && storageAvailable)
            'profiles': [
              {'id': 'test', 'name': 'Тест'},
            ],
        });
      },
    );
  });
  tearDown(
    () => binding.defaultBinaryMessenger.setMockMethodCallHandler(
      AndroidVpn.channel,
      null,
    ),
  );

  Future<void> start(WidgetTester tester, Size size) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = size;
    tester.view.padding = const FakeViewPadding(top: 32, bottom: 24);
    addTearDown(tester.view.reset);
    await tester.pumpWidget(Betty(platform: AndroidVpn()));
    await tester.pump();
    expect(actions, ['profiles']);
    expect(tester.widget<Scene>(find.byType(Scene)).phase, Phase.off);
  }

  for (final size in [
    const Size(360, 640),
    const Size(412, 915),
    const Size(360, 840),
    const Size(915, 412),
  ]) {
    testWidgets('Android scene fits $size with system insets', (tester) async {
      await start(tester, size);
      final scene = tester.getRect(find.byType(Scene));
      expect(scene.width / scene.height, closeTo(2 / 3, 0.001));
      expect(scene.center.dx, closeTo(size.width / 2, 0.01));
      expect(
        tester.getTopLeft(find.byTooltip('Меню')).dy,
        greaterThanOrEqualTo(32),
      );
      if (size.height > size.width) {
        expect(scene.width, greaterThanOrEqualTo(size.width));
      }
      final paw = scene.topLeft + const Offset(239, 331) * (scene.width / 480);
      await tester.tapAt(paw);
      await tester.pump();
      await tester.pump();
      expect(actions.last, 'connect');
      expect(tester.widget<Scene>(find.byType(Scene)).phase, Phase.loading);
      state = 'on';
      await tester.pump(const Duration(seconds: 2));
      await tester.pump();
      expect(tester.widget<Scene>(find.byType(Scene)).phase, Phase.on);
      await tester.tapAt(paw);
      await tester.pump();
      expect(actions.last, 'disconnect');
      await tester.pumpWidget(const SizedBox());
    });
  }

  testWidgets('Android retries a locked store before offering a profile', (
    tester,
  ) async {
    storageAvailable = false;
    await tester.pumpWidget(Betty(platform: AndroidVpn()));
    await tester.pump();
    expect(find.text('Не удалось открыть хранилище Betty'), findsOneWidget);
    await tester.tap(find.byType(Scene));
    await tester.pumpAndSettle();
    expect(find.byType(AlertDialog), findsNothing);
    storageAvailable = true;
    await tester.pump(const Duration(seconds: 2));
    await tester.pump();
    expect(actions, ['profiles', 'profiles']);
    expect(find.text('Тест'), findsOneWidget);
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('A locked store cannot prevent stopping an active VPN', (
    tester,
  ) async {
    state = 'on';
    storageAvailable = false;
    await tester.pumpWidget(Betty(platform: AndroidVpn()));
    await tester.pump();
    expect(tester.widget<Scene>(find.byType(Scene)).phase, Phase.on);
    await tester.tap(find.byType(Scene));
    await tester.pump();
    expect(actions, ['profiles', 'disconnect']);
    expect(tester.widget<Scene>(find.byType(Scene)).phase, Phase.disconnected);
    expect(find.text('Не удалось открыть хранилище Betty'), findsOneWidget);
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('Android denial leaves the session off and no desktop controls', (
    tester,
  ) async {
    await start(tester, const Size(412, 915));
    failure = 'Android не разрешил подключение VPN';
    await tester.tap(find.byType(Scene));
    await tester.pump();
    await tester.pump();
    expect(find.text(failure!), findsOneWidget);
    await tester.tap(find.byTooltip('Меню'));
    await tester.pumpAndSettle();
    expect(find.text('Тест'), findsOneWidget);
    expect(find.text('Россия напрямую'), findsNothing);
    expect(find.text('Точка доступа Wi-Fi'), findsNothing);
    expect(find.text('Выгрузить логи'), findsNothing);
    expect(find.byTooltip('Закрыть'), findsNothing);
    expect(actions, ['profiles', 'connect']);
    await tester.pumpWidget(const SizedBox());
  });
}
