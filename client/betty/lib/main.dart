import 'dart:async';
import 'dart:io';
import 'dart:math' as math;

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import 'android.dart';
import 'macos.dart';
import 'platform.dart';
import 'puppy.dart';
import 'scene.dart';
import 'scene_motion.dart';
import 'settings.dart';

Future<void> main() async {
  if (Platform.isAndroid) {
    WidgetsFlutterBinding.ensureInitialized();
    await SystemChrome.setEnabledSystemUIMode(SystemUiMode.edgeToEdge);
    await startBetty(AndroidVpn());
    return;
  }
  final platform = Platform.isMacOS ? MacOSVpn() : WindowsVpn();
  await startBetty(platform);
  if (platform is MacOSVpn) {
    await WidgetsBinding.instance.waitUntilFirstFrameRasterized;
    await platform.showWindow();
  }
}

class _PhoneScene extends StatelessWidget {
  const _PhoneScene({required this.scene});

  final Scene scene;

  @override
  Widget build(BuildContext context) {
    return LayoutBuilder(
      builder: (context, box) {
        // Keep the illustration, shader and touch target in one 2:3 viewport.
        // Limit the side crop so the puppy fits even on very tall phones.
        final height = math.min(box.maxHeight, box.maxWidth * 1.92);
        final width = height * 2 / 3;
        final top = (box.maxHeight - height) * 0.42;
        final wide = width < box.maxWidth;
        return Stack(
          fit: StackFit.expand,
          children: [
            const DecoratedBox(
              decoration: BoxDecoration(
                gradient: LinearGradient(
                  begin: Alignment.topCenter,
                  end: Alignment.bottomCenter,
                  colors: [
                    Color(0xff302e45),
                    Color(0xff413d55),
                    Color(0xff935f63),
                    Color(0xff684753),
                  ],
                  stops: [0, 0.42, 0.86, 1],
                ),
              ),
            ),
            Positioned(
              left: (box.maxWidth - width) / 2,
              top: top,
              width: width,
              height: height,
              child: ShaderMask(
                blendMode: BlendMode.dstIn,
                shaderCallback: (rect) => LinearGradient(
                  begin: wide ? Alignment.centerLeft : Alignment.topCenter,
                  end: wide ? Alignment.centerRight : Alignment.bottomCenter,
                  colors: const [
                    Colors.transparent,
                    Colors.white,
                    Colors.white,
                    Colors.transparent,
                  ],
                  stops: const [0, 0.08, 0.94, 1],
                ).createShader(rect),
                child: scene,
              ),
            ),
            const IgnorePointer(
              child: DecoratedBox(
                decoration: BoxDecoration(
                  gradient: LinearGradient(
                    begin: Alignment.topCenter,
                    end: Alignment.bottomCenter,
                    colors: [Colors.transparent, Color(0x9c261d32)],
                    stops: [0.88, 1],
                  ),
                ),
              ),
            ),
          ],
        );
      },
    );
  }
}

Future<void> startBetty(VpnPlatform platform) async {
  final binding = WidgetsFlutterBinding.ensureInitialized();
  binding.deferFirstFrame();
  runApp(Betty(platform: platform));
  // Build the controls and query the service while the shared image decodes.
  // A slow or damaged asset must never block access to the window.
  try {
    await loadSceneImage(sceneArtwork)
        .then((info) => info.dispose())
        .timeout(const Duration(milliseconds: 500), onTimeout: () {});
  } catch (error) {
    debugPrint('Scene background unavailable: $error');
  } finally {
    binding.allowFirstFrame();
  }
}

class Betty extends StatelessWidget {
  const Betty({super.key, required this.platform});
  final VpnPlatform platform;

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'betty',
      debugShowCheckedModeBanner: false,
      locale: const Locale('ru'),
      supportedLocales: const [Locale('ru')],
      localizationsDelegates: GlobalMaterialLocalizations.delegates,
      theme: ThemeData(
        brightness: Brightness.dark,
        colorScheme: ColorScheme.fromSeed(
          seedColor: peach,
          brightness: Brightness.dark,
          primary: peach,
          surface: dusk,
        ),
        scaffoldBackgroundColor: dusk,
        filledButtonTheme: FilledButtonThemeData(
          style: FilledButton.styleFrom(
            backgroundColor: peach,
            foregroundColor: const Color(0xff3d2630),
            minimumSize: const Size(0, 48),
          ),
        ),
      ),
      home: Client(platform: platform),
    );
  }
}

class Client extends StatefulWidget {
  const Client({super.key, required this.platform});
  final VpnPlatform platform;
  @override
  State<Client> createState() => _ClientState();
}

class _ClientState extends State<Client> {
  Timer? timer;
  bool menu = false,
      busy = false,
      disconnecting = false,
      refreshing = false,
      loaded = false,
      running = false,
      direct = true;
  int revision = 0;
  String? vpnError, actionError, routeWarning;
  Map<String, dynamic>? wifi;
  Phase phase = Phase.loading;
  List<Map<String, dynamic>> profiles = [];

  // Menu command failures can change the label but are not tunnel losses.
  PuppyState get puppy => switch (phase) {
    Phase.off => PuppyState.off,
    Phase.loading when !loaded || disconnecting => PuppyState.quiet,
    Phase.loading => PuppyState.connecting,
    Phase.on => PuppyState.online,
    Phase.disconnected || Phase.error => PuppyState.lost,
  };

  @override
  void initState() {
    super.initState();
    refresh();
    timer = Timer.periodic(const Duration(seconds: 2), (_) => refresh());
  }

  @override
  void dispose() {
    timer?.cancel();
    super.dispose();
  }

  void apply(Map<String, dynamic> data, {required bool withProfiles}) {
    wifi = data['wifi'] as Map<String, dynamic>?;
    running = data['running'] == true;
    direct = data['direct'] == true;
    routeWarning = data['warning'] as String?;
    phase = Phase.values.byName(data['state']);
    if (phase == Phase.error && !running) phase = Phase.disconnected;
    vpnError = data['error'];
    if (withProfiles) {
      loaded = data['profilesUnavailable'] != true;
      if (loaded) {
        profiles = List<Map<String, dynamic>>.from(data['profiles'] ?? []);
      }
    }
  }

  void unavailable() {
    loaded = false;
    wifi = null;
    routeWarning = null;
    phase = Phase.error;
    vpnError = 'Служба Betty недоступна';
  }

  Future<void> refresh() async {
    if (busy || refreshing) return;
    refreshing = true;
    final version = revision;
    final needProfiles = !loaded;
    try {
      final result = await widget.platform.call(
        needProfiles ? 'profiles' : 'status',
      );
      if (!mounted || version != revision) return;
      setState(() => apply(result, withProfiles: needProfiles));
    } catch (_) {
      if (mounted && version == revision) setState(unavailable);
    } finally {
      refreshing = false;
    }
  }

  Future<String?> command(String name, [String value = '']) async {
    if (busy) return 'Дождитесь завершения операции';
    revision++;
    setState(() {
      actionError = null;
      busy = true;
      disconnecting = name == 'disconnect';
      if (name == 'connect' || name == 'disconnect') phase = Phase.loading;
    });
    try {
      final result = await widget.platform.call(name, value);
      if (!mounted || name == 'export') return null;
      setState(() {
        apply(result, withProfiles: true);
        if (name != 'add' && !name.startsWith('wifi-'))
          actionError = result['commandError'];
      });
      return result['commandError'];
    } catch (_) {
      if (!mounted) return null;
      if (name == 'export') {
        setState(() => actionError = 'Не удалось сохранить архив');
      } else {
        setState(unavailable);
      }
      return vpnError;
    } finally {
      if (mounted) {
        setState(() {
          busy = false;
          disconnecting = false;
        });
      }
    }
  }

  void add() {
    showDialog<void>(
      context: context,
      builder: (_) => AddProfile(
        chooseQR: widget.platform.chooseQR,
        submit: (value) => command('add', value),
      ),
    );
  }

  void toggle() {
    if (busy) return;
    // Stopping a live tunnel must not depend on access to saved profiles.
    if (running) {
      command('disconnect');
    } else if (!loaded || actionError != null) {
      setState(() => menu = true);
    } else if (profiles.isEmpty) {
      setState(() => menu = true);
      add();
    } else {
      command('connect');
    }
  }

  Widget titleBar() {
    final native = widget.platform.windowControls;
    return Row(
      children: [
        IconButton(
          tooltip: menu ? 'Назад' : 'Меню',
          color: cream,
          onPressed: () => setState(() {
            menu = !menu;
            actionError = null;
          }),
          icon: Icon(menu ? Icons.arrow_back_rounded : Icons.menu_rounded),
        ),
        Expanded(
          child: GestureDetector(
            behavior: HitTestBehavior.opaque,
            onPanStart: native
                ? (_) => widget.platform.window(WindowAction.drag)
                : null,
            child: const SizedBox(height: 44),
          ),
        ),
        if (native) ...[
          IconButton(
            tooltip: 'Свернуть',
            color: cream,
            icon: const Icon(Icons.remove_rounded),
            onPressed: () => widget.platform.window(WindowAction.minimize),
          ),
          IconButton(
            tooltip: 'Закрыть',
            color: cream,
            icon: const Icon(Icons.close_rounded),
            onPressed: () => widget.platform.window(WindowAction.close),
          ),
        ],
      ],
    );
  }

  Widget settings({bool android = false}) => Settings(
    profiles: profiles,
    editable: !running && !busy && loaded,
    direct: direct,
    supportsDirect: widget.platform.supportsDirect,
    android: android,
    wifi: android ? null : wifi,
    running: running,
    routeWarning: routeWarning,
    connected: loaded && running && phase == Phase.on,
    error: actionError ?? vpnError,
    command: command,
    add: add,
    busy: busy,
  );

  Widget phone() {
    final problem = actionError ?? vpnError;
    return AnnotatedRegion<SystemUiOverlayStyle>(
      value: const SystemUiOverlayStyle(
        statusBarColor: Colors.transparent,
        statusBarIconBrightness: Brightness.light,
        systemNavigationBarColor: Colors.transparent,
        systemNavigationBarIconBrightness: Brightness.light,
        systemNavigationBarContrastEnforced: false,
      ),
      child: PopScope(
        canPop: !menu,
        onPopInvokedWithResult: (popped, _) {
          if (!popped && menu) {
            setState(() {
              menu = false;
              actionError = null;
            });
          }
        },
        child: Scaffold(
          body: Stack(
            fit: StackFit.expand,
            children: [
              if (menu)
                settings(android: true)
              else
                _PhoneScene(
                  scene: Scene(
                    phase: actionError == null ? phase : Phase.error,
                    puppy: puppy,
                    onTap: toggle,
                  ),
                ),
              SafeArea(
                child: Align(
                  alignment: Alignment.topCenter,
                  child: Padding(
                    padding: const EdgeInsets.fromLTRB(8, 6, 8, 0),
                    child: titleBar(),
                  ),
                ),
              ),
              if (!menu && problem != null)
                Align(
                  alignment: Alignment.bottomCenter,
                  child: SafeArea(
                    top: false,
                    child: Padding(
                      padding: const EdgeInsets.fromLTRB(16, 0, 16, 12),
                      child: Text(
                        problem,
                        textAlign: TextAlign.center,
                        style: const TextStyle(
                          color: cream,
                          fontSize: 14,
                          shadows: [
                            Shadow(blurRadius: 5, color: Colors.black87),
                          ],
                        ),
                      ),
                    ),
                  ),
                ),
            ],
          ),
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    if (widget.platform is AndroidVpn) return phone();
    return Scaffold(
      body: SafeArea(
        child: LayoutBuilder(
          builder: (context, box) {
            final width = math.min(box.maxWidth, box.maxHeight * 2 / 3);
            return Center(
              child: SizedBox(
                width: width,
                height: width * 1.5,
                child: Stack(
                  fit: StackFit.expand,
                  children: [
                    AnimatedSwitcher(
                      duration: const Duration(milliseconds: 220),
                      child: menu
                          ? settings()
                          : Scene(
                              phase: actionError != null ? Phase.error : phase,
                              puppy: puppy,
                              warning: !running && wifi?['problem'] != null
                                  ? wifi!['problem'] as String
                                  : routeWarning,
                              onTap: toggle,
                            ),
                    ),
                    Positioned(top: 6, left: 8, right: 8, child: titleBar()),
                  ],
                ),
              ),
            );
          },
        ),
      ),
    );
  }
}
