import 'dart:async';
import 'dart:math' as math;
import 'dart:ui' as ui;

import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';

import 'puppy.dart';

const sceneArtwork = AssetImage('assets/betty.png');

// Use the same image cache entry for startup, both Image widgets and the
// shader. Each listener owns its ImageInfo and releases it after use.
Future<ImageInfo> loadSceneImage(AssetImage asset) async {
  final stream = asset.resolve(ImageConfiguration.empty);
  final ready = Completer<ImageInfo>();
  final listener = ImageStreamListener(
    (info, _) => ready.complete(info),
    onError: ready.completeError,
  );
  stream.addListener(listener);
  try {
    return await ready.future;
  } finally {
    stream.removeListener(listener);
  }
}

/// A decorative layer between the static illustration and the paw button.
class SceneMotion extends StatefulWidget {
  const SceneMotion({super.key, required this.artwork, required this.puppy});

  final AssetImage artwork;
  final PuppyState puppy;

  @override
  State<SceneMotion> createState() => _SceneMotionState();
}

class _SceneMotionState extends State<SceneMotion> {
  late final _SceneClock _clock;
  late final AppLifecycleListener _lifecycle;
  ui.FragmentShader? _shader;
  bool _enabled = false;

  @override
  void initState() {
    super.initState();
    _clock = _SceneClock(widget.puppy);
    _lifecycle = AppLifecycleListener(onStateChange: (_) => _syncClock());
    _load();
  }

  @override
  void didUpdateWidget(SceneMotion oldWidget) {
    super.didUpdateWidget(oldWidget);
    _clock.sequence.update(widget.puppy);
  }

  // Share the decoded artwork with the background and the tinted button.
  Future<void> _bind(
    ui.FragmentShader shader,
    int slot,
    AssetImage asset,
  ) async {
    final info = await loadSceneImage(asset);
    try {
      shader.setImageSampler(
        slot,
        info.image,
        filterQuality: FilterQuality.medium,
      );
      // All shader inputs must be valid even before the first reaction.
      if (slot == 0) shader.setImageSampler(2, info.image);
    } finally {
      info.dispose();
    }
  }

  Future<void> _load() async {
    ui.FragmentShader? shader;
    try {
      final program = await ui.FragmentProgram.fromAsset('shaders/scene.frag');
      if (!mounted) return;
      shader = program.fragmentShader();
      await Future.wait([
        _bind(shader, 0, widget.artwork),
        _bind(shader, 1, const AssetImage('assets/continents.png')),
      ]);
    } catch (error) {
      // The original illustration and all controls work without the overlay.
      shader?.dispose();
      debugPrint('Scene animation unavailable: $error');
      return;
    }
    if (!mounted) {
      shader.dispose();
      return;
    }
    setState(() => _shader = shader);
    _syncClock();
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    _enabled = TickerMode.valuesOf(context).enabled;
    _syncClock();
  }

  void _syncClock() {
    // Windows can draw frames before sending any lifecycle notification.
    // Flutter disables frames when hidden, paused or detached.
    _clock.run(
      _enabled && WidgetsBinding.instance.framesEnabled ? _shader : null,
    );
  }

  @override
  void dispose() {
    _lifecycle.dispose();
    _clock.dispose();
    _shader?.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final shader = _shader;
    if (shader == null) return const SizedBox.shrink();
    return IgnorePointer(
      child: RepaintBoundary(
        child: CustomPaint(painter: _ScenePainter(shader, _clock)),
      ),
    );
  }
}

class _SceneClock extends ChangeNotifier {
  _SceneClock(PuppyState initial) : sequence = PuppySequence(initial);

  final PuppySequence sequence;
  final _player = _ClipPlayer();
  static const _period = Duration(microseconds: 1000000 ~/ 30);
  final _random = math.Random();
  Timer? _timer;
  int _elapsed = 0;
  int _blinkAt = 4000;

  void run(ui.FragmentShader? shader) {
    if (shader == null) {
      _timer?.cancel();
      _timer = null;
      return;
    }
    if (_timer != null) return;
    // Count only visible time. Timer.tick also accounts for dropped frames.
    final start = _elapsed;
    _timer = Timer.periodic(_period, (timer) {
      final previous = _elapsed;
      _elapsed = start + (timer.tick * _period.inMicroseconds ~/ 1000);
      if (sequence.playing != null && _player.advance(shader, _elapsed)) {
        sequence.finish();
        _blinkAt = _elapsed + 4000 + _random.nextInt(5001);
      }
      if (_elapsed >= _blinkAt + 300) {
        _blinkAt = _elapsed + 4000 + _random.nextInt(5001);
      }
      if (!_player.failed && sequence.playing == null && blink == 0) {
        final next = sequence.startNext(_elapsed - previous);
        if (next != null) _player.start(next);
      }
      notifyListeners();
    });
  }

  double get turn => (_elapsed % 240000) / 240000;
  double get reaction => _player.opacity;

  // A shorter inhale, a slower exhale, then a soft rest.
  double get breath {
    final t = _elapsed % 4800;
    final phase = t < 1900 ? t / 1900 : (4600 - t) / 2700;
    return 0.5 - 0.5 * math.cos(math.pi * math.max(0, phase));
  }

  double get blink {
    // The clips have their own eyelids. Never interrupt a blink at a join.
    if (sequence.playing != null) return 0;
    final t = _elapsed - _blinkAt;
    if (t <= 0 || t >= 300) return 0;
    if (t < 100) return Curves.easeInOut.transform(t / 100);
    if (t <= 150) return 1;
    return Curves.easeInOut.transform((300 - t) / 150);
  }

  @override
  void dispose() {
    _timer?.cancel();
    _player.dispose();
    super.dispose();
  }
}

/// Keep only the displayed texture and one decoded frame ahead. If decoding
/// takes longer than usual, hold the image instead of skipping a gesture.
class _ClipPlayer {
  ui.Codec? _codec;
  ui.FrameInfo? _ready;
  late PuppyClip _clip;
  int _shown = 0;
  int _due = 0;
  bool _disposed = false;
  bool failed = false;
  double opacity = 0;

  Future<void> start(PuppyClip clip) async {
    _clip = clip;
    _shown = _due = 0;
    try {
      final data = await rootBundle.load(clip.asset);
      if (_disposed) return;
      final codec = await ui.instantiateImageCodec(
        data.buffer.asUint8List(data.offsetInBytes, data.lengthInBytes),
      );
      if (_disposed) {
        codec.dispose();
        return;
      }
      _codec = codec;
      await _decode(codec);
    } catch (error) {
      _fail(error);
    }
  }

  Future<void> _decode(ui.Codec codec) async {
    try {
      final frame = await codec.getNextFrame();
      if (_disposed) {
        frame.image.dispose();
      } else {
        _ready = frame;
      }
    } catch (error) {
      _fail(error);
    }
  }

  void _fail(Object error) {
    if (_disposed) return;
    debugPrint('Puppy animation unavailable: $error');
    failed = true;
    _codec?.dispose();
    _codec = null;
    opacity = 0;
  }

  bool advance(ui.FragmentShader shader, int now) {
    if (failed) return true;
    final codec = _codec;
    if (codec == null || now < _due) return false;
    if (_shown == codec.frameCount) {
      codec.dispose();
      _codec = null;
      return true;
    }
    final frame = _ready;
    if (frame == null) return false;
    _ready = null;
    shader.setImageSampler(2, frame.image, filterQuality: FilterQuality.medium);
    frame.image.dispose();
    // Only dissolve at rest. The raised head is a shared, full-opacity
    // boundary between listen and wag (or settle if cancelled).
    final fadeIn = _clip == PuppyClip.wag || _clip == PuppyClip.settle
        ? 1.0
        : _shown / 4;
    _shown++;
    final fadeOut = _clip == PuppyClip.listen
        ? 1.0
        : (codec.frameCount - _shown) / 4;
    opacity = Curves.easeInOut.transform(
      math.min(1.0, math.min(fadeIn, fadeOut)),
    );
    final start = _shown == 1 ? now : math.max(now - 32, _due);
    _due = start + frame.duration.inMilliseconds;
    if (_shown < codec.frameCount) _decode(codec);
    return false;
  }

  void dispose() {
    _disposed = true;
    _ready?.image.dispose();
    _codec?.dispose();
  }
}

class _ScenePainter extends CustomPainter {
  _ScenePainter(this.shader, this.clock) : super(repaint: clock);

  final ui.FragmentShader shader;
  final _SceneClock clock;

  @override
  void paint(Canvas canvas, Size size) {
    shader
      ..setFloat(0, clock.turn)
      ..setFloat(1, clock.breath)
      ..setFloat(2, clock.blink)
      ..setFloat(3, clock.reaction);
    final paint = Paint()..shader = shader;
    canvas.save();
    // All coordinates, including the eyelids, are in betty.png pixels.
    canvas.scale(size.width / 1024, size.height / 1536);
    canvas.drawRect(const Rect.fromLTRB(80, 288, 936, 940), paint);
    canvas.drawRect(
      clock.reaction > 0
          ? const Rect.fromLTRB(80, 1000, 1024, 1428)
          : const Rect.fromLTRB(160, 1010, 900, 1350),
      paint,
    );
    canvas.restore();
  }

  @override
  bool shouldRepaint(_ScenePainter old) =>
      shader != old.shader || clock != old.clock;
}
