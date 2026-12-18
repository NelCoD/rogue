import 'dart:math';

/// Waiting for the first status and stopping by request are both quiet.
enum PuppyState { quiet, off, connecting, online, lost }

enum PuppyClip {
  yawn,
  listen,
  wag,
  settle,
  alert;

  String get asset => 'assets/motion/$name.webp';
}

/// Each clip starts and ends in one of two poses. Only the next action is
/// replaceable. The one on screen always plays through to its last frame.
class PuppySequence {
  PuppySequence(PuppyState initial) {
    update(initial);
  }

  final _random = Random();
  PuppyState _state = PuppyState.quiet;
  PuppyClip? _pending;
  PuppyClip? _playing;
  bool _raised = false;
  int _idleMs = 0;
  int _yawnAt = 0;

  PuppyClip? get playing => _playing;
  bool get raised => _raised;

  void update(PuppyState next) {
    if (next == _state) return;
    final previous = _state;
    _state = next;
    _idleMs = 0;
    _pending = switch (next) {
      PuppyState.connecting => PuppyClip.listen,
      // An immediate success can arrive before Flutter paints "connecting".
      PuppyState.online when previous != PuppyState.quiet => PuppyClip.listen,
      PuppyState.lost
          when previous == PuppyState.online ||
              previous == PuppyState.connecting =>
        PuppyClip.alert,
      _ => null,
    };
    if (next == PuppyState.off) _yawnAt = 22000 + _random.nextInt(18001);
  }

  /// Called with visible idle time only. Waiting for the tunnel holds the
  /// final listening frame, never a repeated loop of the head lifting.
  PuppyClip? startNext(int deltaMs) {
    if (_playing != null) return null;
    if (_raised) {
      if (_state == PuppyState.connecting) return null;
      if (_state == PuppyState.online) {
        _pending = null;
        return _playing = PuppyClip.wag;
      }
      // Cancellation or failure: return to the paws before any ear reaction.
      return _playing = PuppyClip.settle;
    }
    if (_pending != null) {
      _playing = _pending;
      _pending = null;
      return _playing;
    }
    if (_state == PuppyState.off) {
      _idleMs += deltaMs;
      if (_idleMs >= _yawnAt) {
        _idleMs = 0;
        _yawnAt = 50000 + _random.nextInt(40001);
        return _playing = PuppyClip.yawn;
      }
    }
    return null;
  }

  void finish() {
    _raised = _playing == PuppyClip.listen;
    _playing = null;
  }
}
