"""Installer checks use staged roots and never alter the host's services."""
import hashlib
import hmac
import http.server
import json
import os
from pathlib import Path
import plistlib
import pty
import select
import signal
import shlex
import shutil
import subprocess
import tarfile
import tempfile
import threading
import time
import unittest

REPO = Path(__file__).resolve().parents[1]
BINARY = REPO / "bin/opensesame-client"
SECRET = "ab" * 32


class InstallerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.root = self.base / "root"
        self.mock = self.base / "commands"
        self.mock.mkdir()
        self.secret = self.base / "secret"
        self.secret.write_text(SECRET + "\n")
        self.env = {**os.environ, "PATH": str(self.mock) + ":" + os.environ["PATH"]}
        self.command("uname", '#!/bin/sh\n[ "$1" = -m ] && echo x86_64 || echo Linux\n')

    def command(self, name, body):
        p = self.mock / name
        p.write_text(body)
        p.chmod(0o755)

    def run_install(self, *args, release=False):
        base = ["bash", str(REPO / "scripts/install-client.sh"), "--server", "https://server.example.com", "--device", "device-a", "--secret-file", str(self.secret), "--root", str(self.root), "--no-start"]
        if not release:
            base += ["--binary", str(BINARY)]
        else:
            # No real network: the mock curl from release_fixture answers.
            self.assertIn("curl", os.listdir(self.mock))
        return subprocess.run(base + list(args), env=self.env, text=True, capture_output=True, stdin=subprocess.DEVNULL, timeout=15)

    def test_linux_stages_secret_separately_and_does_not_start_services(self):
        self.command("systemctl", "#!/bin/sh\nexit 77\n")
        result = self.run_install()
        self.assertEqual(result.returncode, 0, result.stderr)
        config = self.root / "etc/opensesame/client.env"
        self.assertEqual(config.stat().st_mode & 0o777, 0o600)
        self.assertEqual(config.parent.stat().st_mode & 0o777, 0o700)
        self.assertIn(SECRET, config.read_text())
        unit = (self.root / "etc/systemd/system/opensesame-client.service").read_text()
        self.assertIn("DynamicUser=yes", unit)
        self.assertIn("--device ${OPENSESAME_DEVICE_ID}", unit)
        self.assertNotIn(SECRET, unit + result.stdout + result.stderr)
        target = self.root / "usr/local/bin/opensesame-client"
        self.assertEqual(target.parent.stat().st_mode & 0o777, 0o755)
        self.assertEqual(target.stat().st_mode & 0o777, 0o755)

    def test_interactive_prompt_hides_the_device_secret(self):
        argv = ["bash", str(REPO / "scripts/install-client.sh"), "--server", "https://server.example.com", "--device", "device-a", "--binary", str(BINARY), "--root", str(self.root), "--no-start"]
        pid, fd = pty.fork()
        if pid == 0:
            os.execve("/bin/bash", argv, self.env)
        output = b""
        submitted = False
        complete = False
        try:
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                if not select.select([fd], [], [], 0.2)[0]:
                    continue
                try:
                    chunk = os.read(fd, 4096)
                except OSError:
                    complete = True
                    break
                if not chunk:
                    complete = True
                    break
                output += chunk
                if b"(hidden): " in output and not submitted:
                    os.write(fd, (SECRET + "\n").encode())
                    submitted = True
            if not complete:
                os.kill(pid, signal.SIGKILL)
            _, status = os.waitpid(pid, 0)
            self.assertTrue(submitted, output.decode())
            self.assertEqual(os.waitstatus_to_exitcode(status), 0, output.decode())
            self.assertNotIn(SECRET.encode(), output)
            self.assertIn(SECRET, (self.root / "etc/opensesame/client.env").read_text())
        finally:
            os.close(fd)

    def test_rejects_config_injection_and_expiry_length_intervals_before_writing(self):
        for args in [("--server", "https://example.com\nExecStart=/bin/false"), ("--device", "a;false"), ("--interval", "10m"), ("--family", "all")]:
            result = self.run_install(*args)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(self.root.exists())

    def test_invalid_secret_is_not_printed_or_installed(self):
        self.secret.write_text("not-a-device-secret")
        result = self.run_install()
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("not-a-device-secret", result.stdout + result.stderr)
        self.assertFalse(self.root.exists())

    def test_rejects_binary_without_device_support(self):
        old = self.base / "old-client"
        old.write_text('#!/bin/sh\necho "legacy client"\n')
        old.chmod(0o755)
        result = self.run_install("--binary", str(old))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("predates Workers Device support", result.stderr)
        self.assertFalse(self.root.exists())

    def release_fixture(self, valid, latest="v2.1.0", assets=True):
        """A mock GitHub: curl resolves releases/latest to `latest`, and serves
        that release's assets from a directory, or nothing when assets is False."""
        asset = "opensesame-2.1.0-linux-amd64"
        archive = self.base / (asset + ".tar.gz")
        with tarfile.open(archive, "w:gz") as tar:
            tar.add(BINARY, arcname=asset + "/opensesame-client")
        digest = hashlib.sha256(archive.read_bytes()).hexdigest() if valid else "0" * 64
        if assets:
            (self.base / "SHA256SUMS").write_text(digest + "  " + archive.name + "\n")
        self.env["OPENSESAME_TEST_ASSETS"] = str(self.base)
        self.env["OPENSESAME_TEST_LATEST"] = latest
        self.command("curl", "\n".join([
            "#!/usr/bin/env python3",
            "import os, sys, shutil",
            "from pathlib import Path",
            "args = sys.argv[1:]",
            "if '-w' in args:",
            "    # Resolving releases/latest: print where it redirects.",
            "    assert args[-1].endswith('/releases/latest'), args",
            "    print('https://github.com/jitdor/opensesame-access/releases/tag/' + os.environ['OPENSESAME_TEST_LATEST'], end='')",
            "    sys.exit(0)",
            "src = Path(os.environ['OPENSESAME_TEST_ASSETS']) / args[-3].rsplit('/', 1)[-1]",
            "if not src.exists():",
            "    sys.stderr.write('curl: (22) The requested URL returned error: 404\\n')",
            "    sys.exit(22)",
            "shutil.copyfile(src, args[-1])",
            "",
        ]))

    def test_release_checksum_mismatch_aborts_installation(self):
        self.release_fixture(False)
        result = self.run_install(release=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("checksum verification failed", result.stderr)
        self.assertFalse(self.root.exists())

    def test_installs_the_latest_verified_release_by_default(self):
        self.release_fixture(True)
        result = self.run_install(release=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Installing release v2.1.0.", result.stdout)
        self.assertEqual((self.root / "usr/local/bin/opensesame-client").read_bytes(), BINARY.read_bytes())

    def test_version_flag_is_gone(self):
        result = self.run_install("--version", "v2.1.0")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Unknown option: --version", result.stderr)
        self.assertFalse(self.root.exists())

    def test_release_without_assets_says_to_build_and_pass_binary(self):
        self.release_fixture(True, latest="v4.0.0", assets=False)
        result = self.run_install(release=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Release v4.0.0 carries no SHA256SUMS", result.stderr)
        self.assertIn("--binary", result.stderr)
        self.assertFalse(self.root.exists())

    def test_unparseable_latest_release_aborts_before_downloading(self):
        self.release_fixture(True, latest="not-a-version")
        result = self.run_install(release=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("did not name a release version", result.stderr)
        self.assertFalse(self.root.exists())

    def test_macos_launchagent_contains_no_secret(self):
        self.command("uname", "#!/bin/sh\necho Darwin\n")
        self.command("id", "#!/bin/sh\necho 1000\n")
        result = self.run_install()
        self.assertEqual(result.returncode, 0, result.stderr)
        user_path = self.root / Path(os.environ["HOME"]).relative_to("/")
        plist = user_path / "Library/LaunchAgents/com.opensesame.client.plist"
        data = plistlib.loads(plist.read_bytes())
        self.assertTrue(data["RunAtLoad"])
        self.assertTrue(data["KeepAlive"])
        self.assertNotIn(SECRET, plist.read_text())
        wrapper = user_path / "Library/Application Support/OpenSesame/run-client.sh"
        subprocess.run(["bash", "-n", str(wrapper)], check=True)
        self.assertEqual(wrapper.stat().st_mode & 0o777, 0o700)
        self.assertNotIn(SECRET, wrapper.read_text())

    def test_interval_is_passed_only_when_given(self):
        # Without --interval the Client follows the server's recommended
        # cadence; an explicit --interval would switch that off.
        self.command("systemctl", "#!/bin/sh\nexit 77\n")
        result = self.run_install()
        self.assertEqual(result.returncode, 0, result.stderr)
        unit = (self.root / "etc/systemd/system/opensesame-client.service").read_text()
        self.assertNotIn("--interval", unit)
        self.assertNotIn("OPENSESAME_INTERVAL", (self.root / "etc/opensesame/client.env").read_text())
        shutil.rmtree(self.root)
        result = self.run_install("--interval", "30s")
        self.assertEqual(result.returncode, 0, result.stderr)
        unit = (self.root / "etc/systemd/system/opensesame-client.service").read_text()
        self.assertIn("--family ${OPENSESAME_FAMILY} --interval ${OPENSESAME_INTERVAL} --verbose", unit)
        self.assertIn("OPENSESAME_INTERVAL='30s'", (self.root / "etc/opensesame/client.env").read_text())

    def test_macos_wrapper_passes_interval_only_when_given(self):
        self.command("uname", "#!/bin/sh\necho Darwin\n")
        self.command("id", "#!/bin/sh\necho 1000\n")
        wrapper = self.root / Path(os.environ["HOME"]).relative_to("/") / "Library/Application Support/OpenSesame/run-client.sh"
        result = self.run_install()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("--interval", wrapper.read_text())
        result = self.run_install("--interval", "45s")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('--family "$OPENSESAME_FAMILY" --interval "$OPENSESAME_INTERVAL" --verbose', wrapper.read_text())
        subprocess.run(["bash", "-n", str(wrapper)], check=True)

    def test_macos_bootstrap_is_retried_while_the_old_agent_tears_down(self):
        self.command("uname", "#!/bin/sh\necho Darwin\n")
        self.command("id", "#!/bin/sh\necho 1000\n")
        self.command("sleep", "#!/bin/sh\nexit 0\n")
        calls = self.base / "launchctl-calls"
        # bootout succeeds; bootstrap fails twice, as it does while the old job
        # is still going away, then loads.
        self.command("launchctl", "\n".join([
            "#!/bin/sh",
            f"echo \"$1\" >> '{calls}'",
            '[ "$1" = bootstrap ] || exit 0',
            f"n=$(grep -c bootstrap '{calls}')",
            '[ "$n" -ge 3 ] && exit 0',
            'echo "Bootstrap failed: 5: Input/output error" >&2',
            "exit 5",
            "",
        ]))
        env = {**self.env, "HOME": str(self.base / "home")}
        argv = ["bash", str(REPO / "scripts/install-client.sh"), "--server", "https://server.example.com", "--device", "device-a", "--secret-file", str(self.secret), "--binary", str(BINARY)]
        result = subprocess.run(argv, env=env, text=True, capture_output=True, stdin=subprocess.DEVNULL, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls.read_text().split(), ["bootout", "bootstrap", "bootstrap", "bootstrap"])
        self.assertIn("at the interval the server recommends", result.stdout)
        # One that never loads is reported, not left silently unloaded.
        calls.write_text("")
        self.command("launchctl", "#!/bin/sh\n[ \"$1\" = bootstrap ] || exit 0\necho 'Bootstrap failed: 5: Input/output error' >&2\nexit 5\n")
        result = subprocess.run(argv, env=env, text=True, capture_output=True, stdin=subprocess.DEVNULL, timeout=15)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Input/output error", result.stderr)
        self.assertIn("could not load the Client agent", result.stderr)

    def test_enrollment_code_generates_a_key_pair_and_sends_only_its_public_half(self):
        posted = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                posted.append((self.path, body))
                ok = self.path == "/v1/devices/device-a/enroll" and body.get("code") == "ab" * 12
                self.send_response(200 if ok else 403)
                self.end_headers()
                self.wfile.write(b'{"ok":true}' if ok else b'{"error":"invalid_credentials"}')

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        base = ["bash", str(REPO / "scripts/install-client.sh"), "--server", f"http://127.0.0.1:{server.server_port}", "--device", "device-a", "--root", str(self.root), "--no-start", "--binary", str(BINARY)]
        refused = subprocess.run(base + ["--enroll-code", "cd" * 12], env=self.env, text=True, capture_output=True, stdin=subprocess.DEVNULL, timeout=15)
        self.assertNotEqual(refused.returncode, 0)
        self.assertFalse(self.root.exists())
        result = subprocess.run(base + ["--enroll-code", "ab" * 12], env=self.env, text=True, capture_output=True, stdin=subprocess.DEVNULL, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(posted[-1][0], "/v1/devices/device-a/enroll")
        self.assertRegex(posted[-1][1]["public_key"], r"^ed25519:[0-9a-f]{64}$")
        config = (self.root / "etc/opensesame/client.env").read_text()
        self.assertRegex(config, r"OPENSESAME_DEVICE_SECRET='ed25519:[0-9a-f]{64}'")
        # The private half never leaves the machine and never reaches the server.
        self.assertNotIn(config.split("'")[1], json.dumps(posted) + result.stdout + result.stderr)
        self.assertNotIn(posted[-1][1]["public_key"], config)

    def test_installed_client_authenticates_first_knock_and_refresh(self):
        requests = []
        ready = threading.Event()

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                raw = self.rfile.read(int(self.headers["Content-Length"]))
                requests.append((self.path, raw, self.headers, time.time()))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"ok":true,"address":"203.0.113.5"}')
                if len(requests) >= 2:
                    ready.set()

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        result = self.run_install("--server", f"http://127.0.0.1:{server.server_port}", "--family", "4", "--interval", "1s")
        self.assertEqual(result.returncode, 0, result.stderr)
        env = dict(self.env)
        for line in (self.root / "etc/opensesame/client.env").read_text().splitlines():
            key, value = line.split("=", 1)
            env[key] = shlex.split(value)[0]
        process = subprocess.Popen([str(self.root / "usr/local/bin/opensesame-client"), "--server", env["OPENSESAME_SERVER"], "--device", env["OPENSESAME_DEVICE_ID"], "--family", env["OPENSESAME_FAMILY"], "--interval", env["OPENSESAME_INTERVAL"]], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            self.assertTrue(ready.wait(5), "Client did not knock and refresh")
        finally:
            process.terminate()
            process.wait(timeout=5)
        for path, raw, headers, timestamp in requests[:2]:
            self.assertEqual(path, "/v1/devices/device-a/knock")
            self.assertEqual(headers["X-OpenSesame-Protocol"], "2")
            body = json.loads(raw)
            digest = hashlib.sha256(raw).hexdigest()
            accepted = {hmac.new(SECRET.encode(), f"{int(timestamp)//60 + shift}:knock:device:device-a:4:{digest}".encode(), hashlib.sha256).hexdigest() for shift in (-1, 0, 1)}
            self.assertIn(headers["X-OpenSesame-Auth"], accepted)
            self.assertRegex(body["nonce"], r"^[0-9a-f]{32}$")
            self.assertNotIn(SECRET, raw.decode())
        self.assertLess(requests[1][3] - requests[0][3], 3)
        # Every knock is signed over its own nonce, so none can be posted twice.
        self.assertNotEqual(json.loads(requests[0][1])["nonce"], json.loads(requests[1][1])["nonce"])

    def run_chamber_install(self, *args):
        base = ["bash", str(REPO / "scripts/install-client.sh"), "--server", "https://server.example.com", "--chamber", "chamber-a", "--node", "laptop.local", "--secret-file", str(self.secret), "--root", str(self.root), "--no-start", "--binary", str(BINARY)]
        return subprocess.run(base + list(args), env=self.env, text=True, capture_output=True, stdin=subprocess.DEVNULL, timeout=15)

    def test_chamber_mode_stages_node_secret_and_identity(self):
        self.command("systemctl", "#!/bin/sh\nexit 77\n")
        result = self.run_chamber_install()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("chamber chamber-a as node laptop.local", result.stdout)
        config = (self.root / "etc/opensesame/client.env").read_text()
        self.assertIn(f"OPENSESAME_SECRET='{SECRET}'", config)
        self.assertIn("OPENSESAME_CHAMBER='chamber-a'", config)
        self.assertIn("OPENSESAME_NODE='laptop.local'", config)
        self.assertNotIn("DEVICE", config)
        unit = (self.root / "etc/systemd/system/opensesame-client.service").read_text()
        self.assertIn("--chamber ${OPENSESAME_CHAMBER} --node ${OPENSESAME_NODE}", unit)
        self.assertIn("--server ${OPENSESAME_SERVER}", unit)
        self.assertNotIn("--device", unit)
        self.assertNotIn(SECRET, unit + result.stdout + result.stderr)

    def test_chamber_mode_defaults_the_node_to_the_hostname(self):
        self.command("hostname", "#!/bin/sh\necho desk-7\n")
        result = subprocess.run(["bash", str(REPO / "scripts/install-client.sh"), "--server", "https://server.example.com", "--chamber", "chamber-a", "--secret-file", str(self.secret), "--root", str(self.root), "--no-start", "--binary", str(BINARY)], env=self.env, text=True, capture_output=True, stdin=subprocess.DEVNULL, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("as node desk-7", result.stdout)
        self.assertIn("OPENSESAME_NODE='desk-7'", (self.root / "etc/opensesame/client.env").read_text())

    def test_chamber_mode_rejects_mixed_modes_and_bad_names_before_writing(self):
        for args in [("--device", "device-a"), ("--enroll-code", "ab" * 12), ("--node", "not a node"), ("--chamber", "bad/name")]:
            result = self.run_chamber_install(*args)
            self.assertNotEqual(result.returncode, 0, args)
            self.assertFalse(self.root.exists(), args)
        # A Device install does not take a node.
        result = self.run_install("--node", "laptop")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.root.exists())
        # A key pair is a Workers credential; a chamber takes a derived secret.
        self.secret.write_text("ed25519:" + "ab" * 32 + "\n")
        result = self.run_chamber_install()
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.root.exists())

    def test_macos_chamber_wrapper_names_the_node_and_no_secret(self):
        self.command("uname", "#!/bin/sh\necho Darwin\n")
        self.command("id", "#!/bin/sh\necho 1000\n")
        result = self.run_chamber_install()
        self.assertEqual(result.returncode, 0, result.stderr)
        user_path = self.root / Path(os.environ["HOME"]).relative_to("/")
        wrapper = (user_path / "Library/Application Support/OpenSesame/run-client.sh").read_text()
        subprocess.run(["bash", "-n", str(user_path / "Library/Application Support/OpenSesame/run-client.sh")], check=True)
        self.assertIn('--chamber "$OPENSESAME_CHAMBER" --node "$OPENSESAME_NODE"', wrapper)
        self.assertNotIn("--device", wrapper)
        self.assertNotIn(SECRET, wrapper)

    def test_installed_chamber_client_knocks_as_its_node(self):
        requests = []
        ready = threading.Event()

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                raw = self.rfile.read(int(self.headers["Content-Length"]))
                requests.append((self.path, raw, self.headers, time.time()))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"ok":true,"address":"203.0.113.5"}')
                if len(requests) >= 2:
                    ready.set()

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        result = self.run_chamber_install("--server", f"http://127.0.0.1:{server.server_port}", "--family", "4", "--interval", "1s")
        self.assertEqual(result.returncode, 0, result.stderr)
        env = dict(self.env)
        for line in (self.root / "etc/opensesame/client.env").read_text().splitlines():
            key, value = line.split("=", 1)
            env[key] = shlex.split(value)[0]
        process = subprocess.Popen([str(self.root / "usr/local/bin/opensesame-client"), "--server", env["OPENSESAME_SERVER"], "--chamber", env["OPENSESAME_CHAMBER"], "--node", env["OPENSESAME_NODE"], "--family", env["OPENSESAME_FAMILY"], "--interval", env["OPENSESAME_INTERVAL"]], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            self.assertTrue(ready.wait(5), "Client did not knock and refresh")
        finally:
            process.terminate()
            process.wait(timeout=5)
        for path, raw, headers, timestamp in requests[:2]:
            self.assertEqual(path, "/chamber-a")
            body = json.loads(raw)
            self.assertEqual(body["node"], "laptop.local")
            digest = hashlib.sha256(raw).hexdigest()
            accepted = {hmac.new(SECRET.encode(), f"{int(timestamp)//60 + shift}:knock:chamber:chamber-a:4:{digest}".encode(), hashlib.sha256).hexdigest() for shift in (-1, 0, 1)}
            self.assertIn(headers["X-OpenSesame-Auth"], accepted)
            self.assertNotIn(SECRET, raw.decode())


if __name__ == "__main__":
    if not BINARY.exists():
        raise SystemExit("Build the Client first: make client")
    unittest.main()
