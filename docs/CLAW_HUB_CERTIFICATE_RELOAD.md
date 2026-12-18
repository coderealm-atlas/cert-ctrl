# claw-hub certificate reload repair

Checked on 2026-12-18 (UTC). The running agent identifies itself as
`v0.1.4-0-gf137f927`. HAProxy reads combined PEM files, while the central
install plan (version 8, device 107) copies certificate chains and keys to
separate files. Updated source material was present, but these served bundles
were stale:

| SNI | Served expiry | Downloaded expiry |
| --- | --- | --- |
| api.cjj365.cc | 2026-12-31 | 2027-03-01 |
| rakumo.cn | 2026-12-19 | 2027-02-17 |
| sockspecs.cn | 2027-01-17 | 2027-03-17 |

The cached script ignores `cert.wrap_ready`. The Dec 18 log shows that script
returning before the material copy. Source review also found that this event
had no registered handler and that script failures were swallowed at both the
manager and dispatcher layers.

The source fix parses and handles wrap readiness in both transports, awaits
certificate installation before the hook, and propagates hook failures without
marking the event processed. This does not retroactively replay events that an
old agent has already acknowledged; apply the current install configuration
once after upgrading. Do not delete the entire state database to force replay.

## Central script

Use `scripts/claw-hub-after-update.sh` as the contents of the `posix.sh` block in
the management server's `after_update_script` field:

```text
@@@BEGIN posix.sh
<the complete script, including its bash shebang>
@@@END
```

Preserve other platform blocks. The script is specifically for this host's
three configured HAProxy bundles; it requires root, bash, OpenSSL, flock and
the existing HAProxy/systemd installation. It snapshots source files, checks
expiry, hostnames and matching public keys, replaces bundles atomically per
file, checks the HAProxy configuration and reloads. On validation/reload failure
after replacement it restores the previous bundles, attempts to reload them,
and returns nonzero. It does not restart HAProxy or change routing.

The operator is updating the central script. This code change alone does not
replace the running agent or deploy the script to production. After release of
the fixed agent, pull/apply the central plan, then verify actual TLS certificates
for all three SNI names rather than relying only on the agent's service status.

## Regression checks

The C++ tests cover standalone wrap readiness, deployment before the hook,
copy failure suppressing the hook, and hook failure remaining retryable.
`python3 tests/test_haproxy_after_update.py -v` validates successful deployment,
key and hostname mismatches, failed HAProxy validation, reload rollback, and
ignoring unassignment without touching production services.

Verified locally: 47 C++ tests passed (5 dispatcher, 3 signal parsing, 23 install-manager, 12 WebSocket, 4 polling unit tests), plus all 6 shell deployment regression tests. Real-server polling tests were not run. No production agent or script was replaced.
