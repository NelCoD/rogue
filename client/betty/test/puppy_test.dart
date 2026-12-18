import 'dart:ui' as ui;

import 'package:betty/puppy.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('Opening the window does not replay a previous success or loss', () {
    for (final state in [PuppyState.online, PuppyState.lost]) {
      final dog = PuppySequence(PuppyState.quiet)..update(state);
      expect(dog.startNext(120000), isNull);
    }
  });

  test('First success before the next frame still plays both clips once', () {
    final dog = PuppySequence(PuppyState.quiet)
      ..update(PuppyState.off)
      ..update(PuppyState.online);
    expect(dog.startNext(33), PuppyClip.listen);
    dog.finish();
    expect(dog.startNext(33), PuppyClip.wag);
    dog.finish();
    expect(dog.startNext(33), isNull);
  });

  test('Fast success during a yawn waits for both the yawn and head lift', () {
    final dog = PuppySequence(PuppyState.off);
    expect(dog.startNext(15000), isNull);
    expect(dog.startNext(26000), PuppyClip.yawn);
    dog.update(PuppyState.connecting);
    dog.update(PuppyState.online);
    expect(dog.startNext(5000), isNull);
    expect(dog.playing, PuppyClip.yawn);
    dog.finish();
    expect(dog.startNext(0), PuppyClip.listen);
    dog.finish();
    expect(dog.raised, isTrue);
    expect(dog.startNext(0), PuppyClip.wag);
    dog.finish();
    expect(dog.raised, isFalse);
    dog.update(PuppyState.online);
    expect(dog.startNext(120000), isNull);
  });

  test('A long handshake holds the listening pose until confirmation', () {
    final dog = PuppySequence(PuppyState.connecting);
    expect(dog.startNext(0), PuppyClip.listen);
    dog.finish();
    for (var i = 0; i < 20; i++) {
      dog.update(PuppyState.connecting);
      expect(dog.startNext(2000), isNull);
      expect(dog.raised, isTrue);
    }
    dog.update(PuppyState.online);
    expect(dog.startNext(0), PuppyClip.wag);
  });

  test('Cancellation finishes the lift and settles without wag or alarm', () {
    final dog = PuppySequence(PuppyState.connecting);
    expect(dog.startNext(0), PuppyClip.listen);
    dog.update(PuppyState.quiet);
    dog.update(PuppyState.off);
    expect(dog.playing, PuppyClip.listen);
    dog.finish();
    expect(dog.startNext(0), PuppyClip.settle);
    dog.finish();
    expect(dog.startNext(2000), isNull);
  });

  test('Failed handshake returns to rest before raising an ear once', () {
    final dog = PuppySequence(PuppyState.connecting);
    expect(dog.startNext(0), PuppyClip.listen);
    dog.update(PuppyState.lost);
    dog.finish();
    expect(dog.startNext(0), PuppyClip.settle);
    dog.finish();
    expect(dog.startNext(0), PuppyClip.alert);
    dog.finish();
    dog.update(PuppyState.lost);
    expect(dog.startNext(120000), isNull);
  });

  test('Loss during wag and recovery during alert never cut a clip', () {
    final dog = PuppySequence(PuppyState.off)..update(PuppyState.online);
    expect(dog.startNext(0), PuppyClip.listen);
    dog.finish();
    expect(dog.startNext(0), PuppyClip.wag);
    dog.update(PuppyState.lost);
    expect(dog.playing, PuppyClip.wag);
    dog.finish();
    expect(dog.startNext(0), PuppyClip.alert);
    dog.update(PuppyState.online);
    expect(dog.playing, PuppyClip.alert);
    dog.finish();
    expect(dog.startNext(0), PuppyClip.listen);
    dog.finish();
    expect(dog.startNext(0), PuppyClip.wag);
  });

  test('Flapping only replaces reactions which have not started', () {
    final dog = PuppySequence(PuppyState.online)..update(PuppyState.lost);
    expect(dog.startNext(0), PuppyClip.alert);
    for (var i = 0; i < 10; i++) {
      dog.update(PuppyState.connecting);
      dog.update(PuppyState.online);
    }
    dog.update(PuppyState.off);
    expect(dog.playing, PuppyClip.alert);
    dog.finish();
    expect(dog.startNext(0), isNull);
  });

  TestWidgetsFlutterBinding.ensureInitialized();
  test(
    'All animation assets decode at the expected size and cadence',
    () async {
      for (final clip in PuppyClip.values) {
        final data = await rootBundle.load(clip.asset);
        final codec = await ui.instantiateImageCodec(
          data.buffer.asUint8List(data.offsetInBytes, data.lengthInBytes),
        );
        try {
          expect(codec.frameCount, switch (clip) {
            PuppyClip.yawn || PuppyClip.alert => 75,
            PuppyClip.listen => 36,
            PuppyClip.wag => 84,
            PuppyClip.settle => 26,
          });
          for (var i = 0; i < codec.frameCount; i++) {
            final frame = await codec.getNextFrame();
            expect(frame.image.width, 960);
            expect(frame.image.height, 432);
            expect(frame.duration.inMilliseconds, inInclusiveRange(66, 67));
            frame.image.dispose();
          }
        } finally {
          codec.dispose();
        }
      }
    },
  );
}
