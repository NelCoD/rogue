#!/bin/sh
set -eu
export PATH="/opt/homebrew/bin:/usr/local/go/bin:$PATH"
cd "$SRCROOT/../service"
mkdir -p "$TARGET_BUILD_DIR/$CONTENTS_FOLDER_PATH/Helpers" "$DERIVED_FILE_DIR/betty"
min_version="-mmacosx-version-min=$MACOSX_DEPLOYMENT_TARGET"
set --
for arch in $ARCHS; do
    case "$arch" in
        arm64) goarch=arm64 ;;
        x86_64) goarch=amd64 ;;
        *) echo "Unsupported macOS architecture: $arch" >&2; exit 1 ;;
    esac
    part="$DERIVED_FILE_DIR/betty/host-$arch"
    CGO_ENABLED=1 GOOS=darwin GOARCH="$goarch" CC=/usr/bin/clang \
        CGO_CFLAGS="-O2 -arch $arch $min_version" CGO_LDFLAGS="-arch $arch $min_version" \
        "${BETTY_GO:-go}" build -mod=readonly -trimpath -o "$part" .
    set -- "$@" "$part"
done
host="$TARGET_BUILD_DIR/$CONTENTS_FOLDER_PATH/Helpers/betty-host"
/usr/bin/lipo -create "$@" -output "$host"
/usr/bin/codesign --force --options runtime --sign "${EXPANDED_CODE_SIGN_IDENTITY:--}" "$host"
