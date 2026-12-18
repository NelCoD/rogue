import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';

import 'platform.dart';

class MacOSVpn implements VpnPlatform {
  static const _dialogs = MethodChannel('local.rogue.betty/dialogs');

  Process? _host;
  StreamIterator<String>? _replies;
  Future<void> _pending = Future.value();

  @override
  bool get supportsDirect => false;
  @override
  bool get windowControls => false;
  @override
  void window(WindowAction action) {}
  Future<void> showWindow() => _dialogs.invokeMethod<void>('firstFrame');
  @override
  Future<String?> chooseQR() => _dialogs.invokeMethod<String>('openQR');

  @override
  Future<Map<String, dynamic>> call(String action, [String value = '']) async {
    if (action == 'export') {
      final path = await _dialogs.invokeMethod<String>('saveLogs');
      if (path == null) return {};
      value = path;
    }
    // A poll and a button press may overlap. The child replies in input order.
    final reply = _pending.then((_) => _request(action, value));
    _pending = reply.then<void>((_) {}, onError: (Object _) {});
    return reply;
  }

  Future<Map<String, dynamic>> _request(String action, String value) async {
    if (_host == null) {
      final contents = File(Platform.resolvedExecutable).parent.parent;
      final host = await Process.start(
        '${contents.path}/Helpers/betty-host',
        [],
      );
      _host = host;
      unawaited(host.stderr.drain<void>());
      _replies = StreamIterator(
        host.stdout.transform(utf8.decoder).transform(const LineSplitter()),
      );
    }
    final host = _host!;
    final replies = _replies!;
    late Map<String, dynamic> reply;
    try {
      host.stdin.writeln(jsonEncode({'action': action, 'value': value}));
      await host.stdin.flush();
      if (!await replies.moveNext()) throw StateError('Betty host exited');
      reply = jsonDecode(replies.current) as Map<String, dynamic>;
    } catch (_) {
      _host = null;
      _replies = null;
      await replies.cancel();
      await host.stdin.close().catchError((Object _) {});
      rethrow;
    }
    if (action == 'export' && reply['commandError'] != null) {
      throw FileSystemException('Не удалось сохранить архив');
    }
    return reply;
  }
}
