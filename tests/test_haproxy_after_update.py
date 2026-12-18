"""Exercise the deployment hook without contacting or reloading real services."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "scripts/claw-hub-after-update.sh"


class HaproxyCertificateHookTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="certctrl-haproxy-test-")
        self.root = Path(self.tmp.name)
        self.certs = self.root / "certs"
        self.certs.mkdir()
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.log = self.root / "service.log"
        self.env = dict(os.environ, PATH=f"{self.bin}:{os.environ['PATH']}",
                        TEST_LOG=str(self.log))
        for prefix, name, domain in [
            ("", "haproxy.pem", "api.cjj365.cc"),
            ("rakumo_cn_", "rakumo_cn_haproxy.pem", "rakumo.cn"),
            ("sockspecs_cn_", "sockspecs_cn_haproxy.pem", "sockspecs.cn"),
        ]:
            subprocess.run([
                "openssl", "req", "-x509", "-newkey", "ec",
                "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "1",
                "-subj", f"/CN={domain}",
                "-keyout", str(self.certs / f"{prefix}private.key"),
                "-out", str(self.certs / f"{prefix}fullchain.pem"),
            ], check=True, capture_output=True)
            (self.certs / name).write_text(f"old bundle: {name}\n")
        self.names = ["haproxy.pem", "rakumo_cn_haproxy.pem",
                      "sockspecs_cn_haproxy.pem"]
        self.before = {name: (self.certs / name).read_bytes() for name in self.names}
        self.mock("haproxy", 'echo validate >> "$TEST_LOG"\n'
                  'exit "${FAIL_VALIDATE:-0}"\n')
        self.mock("systemctl", 'echo reload >> "$TEST_LOG"\n'
                  'if [ "${FAIL_RELOAD:-0}" = 1 ] && '
                  '[ ! -f "$TEST_LOG.failed" ]; then\n'
                  'touch "$TEST_LOG.failed"; exit 1; fi\n')
        self.script = self.root / "hook.sh"
        self.script.write_text(SCRIPT.read_text().replace(
            "cert_dir=/etc/haproxy/certs", f"cert_dir={self.certs}").replace(
            "config=/etc/haproxy/haproxy.cfg", f"config={self.root}/haproxy.cfg"))

    def tearDown(self):
        self.tmp.cleanup()

    def mock(self, name, content):
        p = self.bin / name
        p.write_text("#!/bin/sh\n" + content)
        p.chmod(0o700)

    def run_hook(self, event="cert.wrap_ready"):
        return subprocess.run(["bash", str(self.script), event], env=self.env,
                              capture_output=True, text=True)

    def assert_preserved(self):
        for name, old in self.before.items():
            self.assertEqual((self.certs / name).read_bytes(), old)

    def test_wrap_ready_loads_all_bundles(self):
        result = self.run_hook()
        self.assertEqual(result.returncode, 0, result.stderr)
        for name in self.names:
            text = (self.certs / name).read_text()
            self.assertIn("BEGIN CERTIFICATE", text)
            self.assertIn("BEGIN PRIVATE KEY", text)
            self.assertEqual((self.certs / name).stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.log.read_text(), "validate\nreload\n")

    def test_mismatched_key_leaves_all_bundles_untouched(self):
        shutil.copyfile(self.certs / "rakumo_cn_private.key", self.certs / "private.key")
        self.assertNotEqual(self.run_hook().returncode, 0)
        self.assert_preserved()
        self.assertFalse(self.log.exists())

    def test_wrong_hostname_leaves_all_bundles_untouched(self):
        for suffix in ["fullchain.pem", "private.key"]:
            shutil.copyfile(self.certs / f"rakumo_cn_{suffix}", self.certs / suffix)
        self.assertNotEqual(self.run_hook().returncode, 0)
        self.assert_preserved()

    def test_invalid_haproxy_config_restores_files(self):
        self.env["FAIL_VALIDATE"] = "1"
        self.assertNotEqual(self.run_hook().returncode, 0)
        self.assert_preserved()
        self.assertNotIn("reload", self.log.read_text())

    def test_reload_failure_restores_and_reloads_previous_files(self):
        self.env["FAIL_RELOAD"] = "1"
        self.assertNotEqual(self.run_hook().returncode, 0)
        self.assert_preserved()
        self.assertEqual(self.log.read_text(), "validate\nreload\nvalidate\nreload\n")

    def test_unassignment_does_not_reinstall_old_material(self):
        self.assertEqual(self.run_hook("cert.unassigned").returncode, 0)
        self.assert_preserved()
        self.assertFalse(self.log.exists())


if __name__ == "__main__":
    unittest.main()
