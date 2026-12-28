#!/bin/sh
# Статические charon, swanctl, xl2tpd и pppd. Запускается внутри контейнера Alpine нужной архитектуры:
#   sh native/build.sh native/out/arm64
set -eu
STRONGSWAN=6.0.7  STRONGSWAN_COMMIT=5973ff8e41deef4e015e1138a2de688acedf6f75
XL2TPD=v1.3.20    XL2TPD_COMMIT=07b3063e2b6870fad16366bc8d7c52a6f2a4292f
PPP=v2.5.3        PPP_COMMIT=4b02040f4838237ecd08852c77acd2c89c32f392
# Папка плагина на Станции: эти пути зашиваются в программы.
D=/data/opt/jarvisd/plugins/l2tp-ipsec

mkdir -p "$1"
OUT=$(cd "$1" && pwd)
apk add --no-cache build-base linux-headers git autoconf automake libtool pkgconf gperf bison flex gettext-dev python3 gmp-dev
apk add --no-cache gmp-static || true

fetch() { # репозиторий тег коммит
    git clone -q --depth 1 -b "$2" "https://github.com/$1" "/src/${1#*/}"
    test "$(git -C "/src/${1#*/}" rev-parse HEAD)" = "$3"
}
fetch strongswan/strongswan "$STRONGSWAN" "$STRONGSWAN_COMMIT"
fetch xelerance/xl2tpd "$XL2TPD" "$XL2TPD_COMMIT"
fetch ppp-project/ppp "$PPP" "$PPP_COMMIT"

cd /src/strongswan
./autogen.sh
./configure --prefix="$D" --sysconfdir="$D/data/etc" --with-piddir="$D/data/run" \
    --disable-defaults --enable-static --disable-shared --enable-monolithic \
    --enable-charon --enable-ikev1 --enable-swanctl --enable-vici \
    --enable-kernel-netlink --enable-socket-default --enable-nonce --enable-random \
    --enable-aes --enable-des --enable-sha1 --enable-sha2 --enable-md5 --enable-hmac --enable-kdf --enable-gmp
make -j"$(nproc)" LDFLAGS=-all-static
cp src/charon/charon src/swanctl/swanctl "$OUT/"

cd /src/xl2tpd
CFLAGS="-DPPPD='\"$D/pppd\"'" LDFLAGS=-static make -j"$(nproc)" xl2tpd
cp xl2tpd "$OUT/"

cd /src/ppp
./autogen.sh
./configure --sysconfdir="$D/data/etc" --with-runtime-dir="$D/data/run" --with-logfile-dir="$D/data/run" \
    --disable-plugins --disable-eaptls --disable-peap --without-openssl --without-pam --without-pcap
make -j"$(nproc)" LDFLAGS=-all-static
cp pppd/pppd "$OUT/"

strip "$OUT/charon" "$OUT/swanctl" "$OUT/xl2tpd" "$OUT/pppd"
# Лицензии и точные версии исходников (GPL).
cp /src/strongswan/COPYING "$OUT/LICENSE.strongswan"
cp /src/xl2tpd/LICENSE "$OUT/LICENSE.xl2tpd"
cp /src/ppp/README "$OUT/LICENSE.ppp"
{
    echo "https://github.com/strongswan/strongswan $STRONGSWAN $STRONGSWAN_COMMIT (GPL-2.0)"
    echo "https://github.com/xelerance/xl2tpd $XL2TPD $XL2TPD_COMMIT (GPL-2.0)"
    echo "https://github.com/ppp-project/ppp $PPP $PPP_COMMIT"
    echo "Alpine: musl (MIT), GMP (LGPL-3.0 / GPL-2.0). Сборка: native/build.sh репозитория плагина."
} > "$OUT/SOURCES.txt"
chmod -R a+rX "$OUT"

# Дымовая проверка: всё статическое и запускается.
for f in charon swanctl xl2tpd pppd; do
    if readelf -l "$OUT/$f" | grep -q INTERP; then echo "$f не статический" >&2; exit 1; fi
done
# strongSwan не стартует без файла настроек: даём пустой.
: > /tmp/strongswan.conf
export STRONGSWAN_CONF=/tmp/strongswan.conf
"$OUT/pppd" --version
# --version у swanctl спрашивает демон, поэтому проверяем справку.
"$OUT/swanctl" --help 2>&1 | grep -q strongSwan
"$OUT/charon" --version
ls -l "$OUT"
