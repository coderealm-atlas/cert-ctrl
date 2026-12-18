#!/usr/bin/env bash
set -euo pipefail
umask 077

case "${1:-manual}" in
  install.updated|cert.updated|cert.wrap_ready|manual) ;;
  *) exit 0 ;;
esac

cert_dir=/etc/haproxy/certs
config=/etc/haproxy/haproxy.cfg
exec 9>"$cert_dir/.certctrl-reload.lock"
flock -w 20 9
stage=$(mktemp -d "$cert_dir/.certctrl-reload.XXXXXX")
names=(haproxy.pem rakumo_cn_haproxy.pem sockspecs_cn_haproxy.pem)
prefixes=('' rakumo_cn_ sockspecs_cn_)
domains=(api.cjj365.cc rakumo.cn sockspecs.cn)
replacing=0

cleanup() {
  rc=$?
  trap - EXIT
  if (( rc != 0 && replacing )); then
    for name in "${names[@]}"; do
      if [[ -f "$stage/$name.old" ]]; then
        mv -f "$stage/$name.old" "$cert_dir/$name"
      fi
    done
    if haproxy -c -f "$config"; then
      systemctl reload haproxy.service || echo 'Rollback reload failed' >&2
    fi
  fi
  rm -rf -- "$stage"
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Snapshot and validate all three pairs before replacing any live bundle.
for i in "${!names[@]}"; do
  name=${names[$i]}
  prefix=${prefixes[$i]}
  cp -- "$cert_dir/${prefix}fullchain.pem" "$stage/$name.chain"
  cp -- "$cert_dir/${prefix}private.key" "$stage/$name.key"
  openssl x509 -in "$stage/$name.chain" -checkend 0 -noout
  openssl x509 -in "$stage/$name.chain" -checkhost "${domains[$i]}" -noout
  openssl pkey -in "$stage/$name.key" -passin pass: -check -noout
  openssl x509 -in "$stage/$name.chain" -pubkey -noout > "$stage/$name.certpub"
  openssl pkey -in "$stage/$name.key" -passin pass: -pubout > "$stage/$name.keypub"
  cmp -s "$stage/$name.certpub" "$stage/$name.keypub" || {
    echo "Certificate/key mismatch: $name" >&2
    exit 1
  }
  cat "$stage/$name.chain" "$stage/$name.key" > "$stage/$name.new"
  chmod 600 "$stage/$name.new"
  cp -p -- "$cert_dir/$name" "$stage/$name.old"
done

replacing=1
for name in "${names[@]}"; do
  mv -f "$stage/$name.new" "$cert_dir/$name"
done
haproxy -c -f "$config"
systemctl reload haproxy.service
replacing=0
echo "HAProxy certificates loaded: ${1:-manual}"
