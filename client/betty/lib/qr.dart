import 'dart:typed_data';
import 'dart:ui' as ui;
import 'package:zxing2/qrcode.dart';

Future<String> decodeInvite(Uint8List bytes) async {
  final buffer = await ui.ImmutableBuffer.fromUint8List(bytes);
  try {
    final descriptor = await ui.ImageDescriptor.encoded(buffer);
    try {
      final w = descriptor.width;
      final h = descriptor.height;
      if (w < 40 || h < 40 || w > 4096 || h > 4096 || w * h > 10000000) {
        throw const FormatException();
      }
      final codec = await descriptor.instantiateCodec();
      try {
        final image = (await codec.getNextFrame()).image;
        try {
          final rgba = (await image.toByteData(
            format: ui.ImageByteFormat.rawRgba,
          ))!;
          // QR luminance is unchanged for the panel's monochrome images.
          final source = RGBLuminanceSource(
            w,
            h,
            rgba.buffer.asInt32List(rgba.offsetInBytes, w * h),
          );
          final result = QRCodeReader().decode(
            BinaryBitmap(HybridBinarizer(source)),
          );
          if (!result.text.startsWith('betty://invite/v1/') ||
              result.text.length > 4096) {
            throw const FormatException();
          }
          return result.text;
        } finally {
          image.dispose();
        }
      } finally {
        codec.dispose();
      }
    } finally {
      descriptor.dispose();
    }
  } finally {
    buffer.dispose();
  }
}
