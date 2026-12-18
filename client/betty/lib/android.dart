import 'dart:convert';

import 'package:flutter/services.dart';

import 'platform.dart';

class AndroidVpn implements VpnPlatform {
  static const channel = MethodChannel('local.rogue.betty/vpn');

  @override
  bool get supportsDirect => false;
  @override
  bool get windowControls => false;
  @override
  void window(WindowAction action) {}
  @override
  Future<String?> chooseQR() async => null;

  @override
  Future<Map<String, dynamic>> call(String action, [String value = '']) async {
    final json = await channel.invokeMethod<String>(action, value);
    if (json == null) throw StateError('Android VPN service unavailable');
    return jsonDecode(json) as Map<String, dynamic>;
  }
}
