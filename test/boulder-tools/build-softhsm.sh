#!/bin/bash -ex

# Builds SoftHSM into /softhsm, laid out like Ubuntu's softhsm2 packages so
# that it can be copied over the root of the final image.

# This commit contains initial ML-DSA support as well as several fixes.
# https://github.com/softhsm/SoftHSMv2/tree/dc29e173bda9f50aced2030e6eb482c3e0f790e3
SOFTHSM_COMMIT=dc29e173bda9f50aced2030e6eb482c3e0f790e3

apt-get update
apt-get install -y --no-install-recommends \
  build-essential \
  autoconf \
  automake \
  libtool \
  pkg-config \
  libssl-dev

git init -q /tmp/softhsm
cd /tmp/softhsm
git fetch -q --depth 1 https://github.com/softhsm/SoftHSMv2 "${SOFTHSM_COMMIT}"
git checkout -q FETCH_HEAD

sh -e autogen.sh
./configure \
  --prefix=/usr \
  --libdir=/usr/lib \
  --sysconfdir=/etc/softhsm \
  --localstatedir=/var \
  --with-p11-kit=/usr/share/p11-kit/modules \
  --disable-static \
  --enable-ecc \
  --enable-eddsa \
  --enable-mldsa
make -j"$(nproc)"
make install-strip DESTDIR=/softhsm
find /softhsm -name '*.la' -delete
