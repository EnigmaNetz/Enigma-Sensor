#!/bin/bash
set -e
umask 022

SENSOR_BIN=../../bin/enigma-sensor-linux
VERSION=$(awk '/^Version: /{print $2}' DEBIAN/control)
PKG_DIR=./enigma-sensor_${VERSION}_amd64
GO_BUILD_SRC=../../cmd/enigma-sensor
# The Zeek runtime the sensor runs, found relative to /usr/local/bin/enigma-sensor.
ZEEK_DEB_DIR=../linux/zeek/ubuntu-22.04
ZEEK_BUNDLE=$PKG_DIR/usr/local/lib/enigma-sensor/zeek

# Clean up any previous build
rm -rf $PKG_DIR

# Always rebuild: an existing binary may predate the current source, and go build is cached.
echo "[INFO] Building Go binary..."
(cd ../.. && GOOS=linux GOARCH=amd64 go build -o bin/enigma-sensor-linux ./cmd/enigma-sensor)
if [ ! -f "$SENSOR_BIN" ]; then
  echo "[ERROR] Failed to build $SENSOR_BIN. Aborting."
  exit 1
fi

# Create directory structure
mkdir -p $PKG_DIR/DEBIAN
mkdir -p $PKG_DIR/usr/local/bin
mkdir -p $PKG_DIR/etc/systemd/system
mkdir -p $PKG_DIR/etc/enigma-sensor
mkdir -p $PKG_DIR/usr/share/doc/enigma-sensor

# Bundled Zeek: checksum-verified and version-checked by stage-bundle.sh.
bash ../linux/zeek/stage-bundle.sh "$ZEEK_DEB_DIR" "$ZEEK_BUNDLE"

# Copy control files
cp DEBIAN/control $PKG_DIR/DEBIAN/
cp DEBIAN/postinst $PKG_DIR/DEBIAN/
cp DEBIAN/prerm $PKG_DIR/DEBIAN/

# Ensure maintainer scripts have Unix line endings
for script in $PKG_DIR/DEBIAN/*; do
  dos2unix "$script"
done

# Copy binary (rename to enigma-sensor for install)
cp $SENSOR_BIN $PKG_DIR/usr/local/bin/enigma-sensor

# License and third-party notices
cp ../../LICENSE ../../THIRD_PARTY_NOTICES $PKG_DIR/usr/share/doc/enigma-sensor/

# Copy systemd service
cp etc/systemd/system/enigma-sensor.service $PKG_DIR/etc/systemd/system/

# Set permissions for all directories
find $PKG_DIR -type d -exec chmod 755 {} +

# Set permissions for all files
find $PKG_DIR -type f -exec chmod 644 {} +

# Set permissions for executables and maintainer scripts. The file pass above clears
# the bundled zeek's execute bit, so it is set again here.
chmod 755 $PKG_DIR/usr/local/bin/enigma-sensor
chmod 755 "$ZEEK_BUNDLE/bin/zeek"
chmod 755 $PKG_DIR/DEBIAN/postinst $PKG_DIR/DEBIAN/prerm

# Force DEBIAN directory permissions last
chmod 755 $PKG_DIR/DEBIAN

# Build the .deb
mkdir -p ../../bin
fakeroot dpkg-deb --build $PKG_DIR ../../bin/enigma-sensor_${VERSION}_amd64.deb

echo "Debian package built: ../../bin/enigma-sensor_${VERSION}_amd64.deb"