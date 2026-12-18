import 'dart:async';
import 'dart:io';
import 'dart:math' as math;

import 'package:material_ui/material_ui.dart';

import 'macos.dart';
import 'platform.dart';
import 'puppy.dart';
import 'scene.dart';
import 'scene_motion.dart';
import 'settings.dart';

Future<void> main() async {
  final platform = Platform.isMacOS ? MacOSVpn() : WindowsVpn();
  await startBetty(platform);
  if (platform is MacOSVpn) {
    await WidgetsBinding.instance.waitUntilFirstFrameRasterized;
    await platform.showWindow();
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
      profiles = List<Map<String, dynamic>>.from(data['profiles'] ?? []);
      loaded = true;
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
    if (!loaded || actionError != null) {
      setState(() => menu = true);
    } else if (running) {
      command('disconnect');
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

  @override
  Widget build(BuildContext context) {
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
                          ? Settings(
                              profiles: profiles,
                              editable: !running && !busy && loaded,
                              direct: direct,
                              supportsDirect: widget.platform.supportsDirect,
                              wifi: wifi,
                              running: running,
                              routeWarning: routeWarning,
                              connected: loaded && running && phase == Phase.on,
                              error: actionError ?? vpnError,
                              command: command,
                              add: add,
                              busy: busy,
                            )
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
