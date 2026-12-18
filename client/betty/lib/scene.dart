import 'package:material_ui/material_ui.dart';
import 'puppy.dart';
import 'scene_motion.dart';
import 'settings.dart';

enum Phase {
  off('Выключено', cream),
  loading('Подключение…', Color(0xffffcd85)),
  on('Подключено', Color(0xffa0f4ce)),
  disconnected('VPN отключён', Color(0xffff9298)),
  error('Ошибка', Color(0xffff9298));

  const Phase(this.label, this.tint);
  final String label;
  final Color tint;
}

class Scene extends StatefulWidget {
  const Scene({
    super.key,
    required this.phase,
    required this.onTap,
    this.puppy = PuppyState.quiet,
    this.warning,
  });
  final Phase phase;
  final PuppyState puppy;
  final VoidCallback onTap;
  final String? warning;

  @override
  State<Scene> createState() => _SceneState();
}

class _SceneState extends State<Scene> {
  bool hover = false;
  bool pressed = false;

  @override
  Widget build(BuildContext context) {
    final phase = widget.phase;
    final failed = phase == Phase.error || phase == Phase.disconnected;
    final tint = phase.tint;
    return LayoutBuilder(
      builder: (context, box) {
        // The paw on the supplied 2:3 artwork is centred at (239,331) / 480.
        final unit = box.maxWidth / 480;
        final size = 242 * unit;
        return Stack(
          fit: StackFit.expand,
          children: [
            const Image(
              image: sceneArtwork,
              fit: BoxFit.fill,
              excludeFromSemantics: true,
            ),
            if (!MediaQuery.disableAnimationsOf(context))
              SceneMotion(artwork: sceneArtwork, puppy: widget.puppy),
            Positioned(
              left: 118 * unit,
              top: 210 * unit,
              width: size,
              height: size,
              child: Semantics(
                button: true,
                label: phase.label,
                liveRegion: true,
                child: FocusableActionDetector(
                  mouseCursor: SystemMouseCursors.click,
                  onShowHoverHighlight: (v) => setState(() => hover = v),
                  onShowFocusHighlight: (v) => setState(() => hover = v),
                  actions: {
                    ActivateIntent: CallbackAction<ActivateIntent>(
                      onInvoke: (_) {
                        widget.onTap();
                        return null;
                      },
                    ),
                  },
                  child: GestureDetector(
                    onTap: widget.onTap,
                    onTapDown: (_) => setState(() => pressed = true),
                    onTapCancel: () => setState(() => pressed = false),
                    onTapUp: (_) => setState(() => pressed = false),
                    child: AnimatedContainer(
                      duration: const Duration(milliseconds: 260),
                      decoration: BoxDecoration(
                        shape: BoxShape.circle,
                        boxShadow: [
                          BoxShadow(
                            color: tint.withValues(
                              alpha: hover
                                  ? 0.38
                                  : phase == Phase.off
                                  ? 0
                                  : 0.24,
                            ),
                            spreadRadius: hover ? 6 : 1,
                            blurRadius: 28,
                            blurStyle: BlurStyle.outer,
                          ),
                        ],
                      ),
                      child: Stack(
                        fit: StackFit.expand,
                        children: [
                          if (phase == Phase.on || failed)
                            ClipOval(
                              child: OverflowBox(
                                minWidth: box.maxWidth,
                                maxWidth: box.maxWidth,
                                minHeight: box.maxHeight,
                                maxHeight: box.maxHeight,
                                child: Transform.translate(
                                  offset: Offset(unit, 29 * unit),
                                  child: ColorFiltered(
                                    colorFilter: ColorFilter.matrix(
                                      phase == Phase.on
                                          ? const [
                                              0,
                                              .88,
                                              0,
                                              0,
                                              0,
                                              .8,
                                              .18,
                                              0,
                                              0,
                                              4,
                                              .45,
                                              .2,
                                              .3,
                                              0,
                                              9,
                                              0,
                                              0,
                                              0,
                                              1,
                                              0,
                                            ]
                                          : const [
                                              1.12,
                                              0,
                                              0,
                                              0,
                                              0,
                                              0,
                                              .64,
                                              0,
                                              0,
                                              0,
                                              .26,
                                              0,
                                              .74,
                                              0,
                                              0,
                                              0,
                                              0,
                                              0,
                                              1,
                                              0,
                                            ],
                                    ),
                                    child: const Image(
                                      image: sceneArtwork,
                                      fit: BoxFit.fill,
                                      excludeFromSemantics: true,
                                    ),
                                  ),
                                ),
                              ),
                            ),
                          AnimatedContainer(
                            duration: const Duration(milliseconds: 100),
                            decoration: BoxDecoration(
                              shape: BoxShape.circle,
                              color: pressed
                                  ? Colors.black26
                                  : hover
                                  ? Colors.white10
                                  : Colors.transparent,
                            ),
                          ),
                          if (phase == Phase.loading)
                            CircularProgressIndicator(
                              color: tint,
                              strokeWidth: 4 * unit,
                              strokeCap: StrokeCap.round,
                            ),
                        ],
                      ),
                    ),
                  ),
                ),
              ),
            ),
            Positioned(
              top: 462 * unit,
              left: 0,
              right: 0,
              child: Center(
                child: AnimatedSwitcher(
                  duration: const Duration(milliseconds: 200),
                  child: Container(
                    key: ValueKey(phase),
                    padding: EdgeInsets.symmetric(
                      horizontal: 15 * unit,
                      vertical: 7 * unit,
                    ),
                    decoration: BoxDecoration(
                      color: const Color(0x88342d40),
                      borderRadius: BorderRadius.circular(30),
                    ),
                    child: Row(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        Icon(
                          failed ? Icons.error_outline_rounded : Icons.circle,
                          size: (failed ? 17 : 8) * unit,
                          color: tint,
                        ),
                        SizedBox(width: 8 * unit),
                        Text(
                          phase.label,
                          style: TextStyle(
                            color: tint,
                            fontSize: 15 * unit,
                            fontWeight: FontWeight.w500,
                          ),
                        ),
                      ],
                    ),
                  ),
                ),
              ),
            ),
            if (widget.warning != null)
              Positioned(
                left: 28 * unit,
                right: 28 * unit,
                top: 530 * unit,
                child: Semantics(
                  liveRegion: true,
                  child: Container(
                    padding: EdgeInsets.all(12 * unit),
                    decoration: BoxDecoration(
                      color: dusk,
                      borderRadius: BorderRadius.circular(14 * unit),
                    ),
                    child: Text(
                      widget.warning!,
                      textAlign: TextAlign.center,
                      style: TextStyle(color: cream, fontSize: 15 * unit),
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
