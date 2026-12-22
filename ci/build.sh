#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
python3 -B tests/test_identification.py
sh -n tpac-device-identification/files/etc/hotplug.d/dhcp/90-tpac-identification
mkdir -p artifacts
rm -f artifacts/*.ipk
python3 -B ci/package.py
(cd artifacts && sha256sum -c SHA256SUMS)
