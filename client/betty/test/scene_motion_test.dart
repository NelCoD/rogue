import 'dart:typed_data';
import 'dart:ui' as ui;

import 'package:betty/scene.dart';
import 'package:betty/scene_motion.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

void main() {
  testWidgets('Reduced motion keeps the original scene and a working paw', (
    tester,
  ) async {
    var taps = 0;
    await tester.pumpWidget(
      MaterialApp(
        home: MediaQuery(
          data: const MediaQueryData(disableAnimations: true),
          child: Center(
            child: SizedBox(
              width: 360,
              height: 540,
              child: Scene(phase: Phase.off, onTap: () => taps++),
            ),
          ),
        ),
      ),
    );
    expect(find.byType(SceneMotion), findsNothing);
    expect(find.byType(Image), findsOneWidget);
    await tester.tap(find.byType(GestureDetector));
    expect(taps, 1);
  });

  testWidgets('Motion starts before the first Windows lifecycle event', (
    tester,
  ) async {
    // Load real shader inputs outside the fake timer zone, then advance
    // the scene with pump so this also exercises the packaged shader.
    // On Windows a visible window can spend its entire first session here.
    expect(tester.binding.lifecycleState, isNull);
    await tester.pumpWidget(const SizedBox());
    final context = tester.element(find.byType(SizedBox));
    await tester.runAsync(() async {
      await ui.FragmentProgram.fromAsset('shaders/scene.frag');
      await precacheImage(const AssetImage('assets/betty.png'), context);
      await precacheImage(const AssetImage('assets/continents.png'), context);
    });
    final key = GlobalKey();
    await tester.pumpWidget(
      MaterialApp(
        home: Center(
          child: SizedBox(
            width: 384,
            height: 576,
            child: RepaintBoundary(
              key: key,
              child: Scene(phase: Phase.off, onTap: () {}),
            ),
          ),
        ),
      ),
    );
    await tester.pump();

    Future<Uint8List> frame(int ms) async {
      await tester.pump(Duration(milliseconds: ms));
      final layer =
          key.currentContext!.findRenderObject() as RenderRepaintBoundary;
      final bytes = await tester.runAsync(() async {
        final image = await layer.toImage();
        final data = await image.toByteData();
        image.dispose();
        return data!.buffer.asUint8List();
      });
      return bytes!;
    }

    // Use regions rather than exact colours to tolerate renderer differences.
    int changes(Uint8List a, Uint8List b, int x, int y, int w, int h) {
      var count = 0;
      for (var row = y; row < y + h; row++) {
        for (var col = x; col < x + w; col++) {
          final i = (row * 384 + col) * 4;
          if ((a[i] - b[i]).abs() > 5) count++;
        }
      }
      return count;
    }

    final rest = await frame(0);
    final inhale = await frame(1900);
    expect(changes(rest, inhale, 220, 425, 65, 40), greaterThan(40));
    expect(changes(rest, inhale, 130, 501, 85, 23), 0); // paws
    final shut = await frame(2235);
    final open = await frame(365);
    expect(changes(shut, open, 132, 458, 18, 19), greaterThan(40));
    expect(changes(shut, open, 173, 448, 18, 19), greaterThan(40));
    expect(changes(rest, open, 95, 120, 200, 46), greaterThan(50));
    expect(changes(rest, open, 140, 215, 100, 100), 0); // button

    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
    final hidden = await frame(5000);
    expect(changes(open, hidden, 0, 0, 384, 576), 0);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    final resumed = await frame(1900);
    expect(changes(hidden, resumed, 220, 425, 65, 40), greaterThan(40));
    await tester.pumpWidget(const SizedBox());
  });
}
