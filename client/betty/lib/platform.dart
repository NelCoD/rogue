import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:isolate';

import 'package:ffi/ffi.dart';

enum WindowAction { minimize, close, drag }

abstract interface class VpnPlatform {
  bool get supportsDirect;
  bool get windowControls;
  void window(WindowAction action);
  Future<String?> chooseQR();
  Future<Map<String, dynamic>> call(String action, [String value = '']);
}

class WindowsVpn implements VpnPlatform {
  @override
  Future<String?> chooseQR() => Isolate.run(() {
    final choose = DynamicLibrary.executable()
        .lookupFunction<Pointer<Utf16> Function(), Pointer<Utf16> Function()>(
          'BettyChooseQR',
        );
    final name = choose();
    if (name == nullptr) return null;
    try {
      return name.toDartString();
    } finally {
      malloc.free(name);
    }
  });

  @override
  bool get supportsDirect => Platform.isWindows;

  @override
  bool get windowControls => Platform.isWindows;

  @override
  void window(WindowAction action) {
    final send = DynamicLibrary.executable()
        .lookupFunction<Void Function(Int32), void Function(int)>(
          'BettyWindow',
        );
    send(action.index);
  }

  @override
  Future<Map<String, dynamic>> call(String action, [String value = '']) {
    final message = jsonEncode({'action': action, 'value': value});
    return Isolate.run(() => _request(message, action == 'export'));
  }

  static Map<String, dynamic> _request(String message, bool save) {
    final send = DynamicLibrary.executable()
        .lookupFunction<
          Pointer<Utf8> Function(Pointer<Utf8>, Int32),
          Pointer<Utf8> Function(Pointer<Utf8>, int)
        >('BettyCommand');
    final request = message.toNativeUtf8();
    Pointer<Utf8> result = nullptr;
    try {
      result = send(request, save ? 1 : 0);
      if (result == nullptr) {
        throw StateError('Service unavailable');
      }
      return jsonDecode(result.toDartString()) as Map<String, dynamic>;
    } finally {
      calloc.free(request);
      if (result != nullptr) malloc.free(result);
    }
  }
}
