import 'dart:io';
import 'package:betty/qr.dart';
import 'package:betty/main.dart';
import 'package:betty/platform.dart';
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
  final profiles = <Map<String, dynamic>>[];
  bool direct = true;
  String state = 'off';
  bool stoppedAfterError = false;
  int exports = 0;
  String? refreshed;

  @override
  Future<Map<String, dynamic>> call(String action, [String value = '']) async {
    switch (action) {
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
      case 'export':
        exports++;
      case 'refresh':
        refreshed = value;
    }
    return {
      'state': state,
      'running': state != 'off' && !(state == 'error' && stoppedAfterError),
      'direct': direct,
      'profiles': profiles,
      if (state == 'error') 'error': 'Ошибка шлюза',
    };
  }
}

void main() {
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

  testWidgets('Other platforms keep direct routing disabled', (tester) async {
    await tester.pumpWidget(Betty(platform: FakeVpn(supportsDirect: false)));
    await tester.pumpAndSettle();
    await tester.tap(find.byTooltip('Меню'));
    await tester.pumpAndSettle();
    expect(
      tester.widget<CheckboxListTile>(find.byType(CheckboxListTile)).onChanged,
      isNull,
    );
    expect(find.byTooltip('Закрыть'), findsNothing);
    await tester.pumpWidget(const SizedBox());
  });
}
