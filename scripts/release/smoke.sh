#!/usr/bin/env bash
# Only run this on an ephemeral, hosted Actions runner.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]] || exit 1
cd "$(dirname "$0")/../.."
version=${1#v}
arch=$(go env GOARCH)
archive="firebreak-ce-$version-linux-$arch.tar.gz"
[[ -f dist/$archive && ! -e /etc/systemd/system/firebreak-ce.service && ! -e /etc/systemd/system/firebreak-cap.service ]]
[[ ! -e /usr/local/bin/firebreak-ce && ! -e /usr/local/bin/firebreak-cap && ! -e /var/lib/firebreak-ce ]]
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
tar -xOzf "dist/$archive" LICENSE | cmp - LICENSE
printf '%s\n' "$version" >dist/VERSION
(cd dist && sha256sum "$archive" >SHA256SUMS)
# Fail before replacing the old binary if the payload was corrupted.
cp dist/{VERSION,SHA256SUMS} "$scratch/"
printf 'broken\n' >"$scratch/$archive"
printf 'existing\n' >"$scratch/firebreak-ce"
if bash install.sh --no-service --offline "$scratch" --bin-dir "$scratch"; then exit 1; fi
grep -qx existing "$scratch/firebreak-ce"
bash install.sh --no-service --offline dist --bin-dir "$scratch"
"$scratch/firebreak-ce" --version
"$scratch/firebreak-cap" --probe | jq -e '.helperAvailable == true'
test ! -e /etc/systemd/system/firebreak-ce.service
test ! -e /etc/systemd/system/firebreak-cap.service
rm "$scratch/firebreak-ce" "$scratch/firebreak-cap"
# No terminal in CI. Only check the file's permissions and persistence.
sudo bash install.sh --service --offline dist | tee "$scratch/output" >/dev/null
sudo systemctl is-enabled --quiet firebreak-cap
sudo systemctl is-active --quiet firebreak-cap
sudo systemctl is-enabled --quiet firebreak-ce
sudo systemctl is-active --quiet firebreak-ce
sudo test -S /run/firebreak-ce/cap.sock
sudo systemd-analyze verify /etc/systemd/system/firebreak-ce.service /etc/systemd/system/firebreak-cap.service
curl -fsS http://127.0.0.1:9080/local/login-state | jq -e '.hasAdmin == false and .hasAccounts == false'
curl -fsS http://127.0.0.1:9080/ | grep -q '/assets/console-'
token=/var/lib/firebreak-ce/admin.token
test "$(sudo stat -c '%U:%a' "$token")" = firebreak-ce:600
inode=$(sudo stat -c '%i' "$token")
sudo bash install.sh --service --offline dist | tee -a "$scratch/output" >/dev/null
test "$(sudo stat -c '%i' "$token")" = "$inode"
if grep -Eq '[0-9a-f]{64}' "$scratch/output"; then exit 1; fi
sudo systemctl is-active --quiet firebreak-cap
sudo systemctl is-active --quiet firebreak-ce
sudo systemctl stop firebreak-ce firebreak-cap
