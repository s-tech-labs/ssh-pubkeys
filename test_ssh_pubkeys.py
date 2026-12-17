#!/usr/bin/env python3
# Tests for ssh-pubkeys: key parsing, fingerprints, --host, every flag, help and version.
#
# Copyright (c) 2026 S-Tech Solutions — https://stech-sol.com
# SPDX-License-Identifier: MIT

"""These tests double as usage examples.

Each test gets its own temporary HOME with an ~/.ssh directory. The keys
below are throwaway public keys; the expected fingerprints are what
`ssh-keygen -lf` prints for them. --host is exercised with a stand-in
`ssh` script on PATH, so no network or SSH server is needed.

Run from the repository root:  python3 -m unittest -v
"""

import builtins
import importlib.util
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest
from unittest.mock import patch

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(HERE, "ssh-pubkeys.py")

# The file name has a hyphen, so load it by path.
spec = importlib.util.spec_from_file_location("ssh_pubkeys", TOOL)
ssh_pubkeys = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ssh_pubkeys)

ED25519 = ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIM53wFBf6iXBOm6cTpm+s1+cBjIfSW47jWJQlbeCcy5E"
           " alice@laptop")
ED25519_FP = "SHA256:Fk30j0xtF7FdHbayIakfoZQlgGonXB1HsI2g5hT5+ik"
RSA = ("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQC5eTUuBH96c8EZ+34x0UDTXd32XZOGM5U2SkCQTQxSqZ2owUhQ"
       "bgLnyjysnYEfc6JHEBE1gH0e71PP2m/ZWJUxs+5KZDlCe3ovs6BAZTsUw52uqkXNhIAMDfHn0n0RrGxpfXcuJkqCKx"
       "Zq/OMt25fB/YwaDde03kpbgP52ZDm/Rw== deploy key")
RSA_FP = "SHA256:nB8d/QH/zdAvZkBLSm/MeksjFYJgkWrtUrjedYiIkKI"
ECDSA = ("ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBD8fRP2WExjQUmZG"
         "mVW2JU3WtmO1BU5+GKOCK9b0Ra0v1cAdiyxZNdQYUa0G1wjTArejRxwfkjCNCQdU/IqdcGc= ci@build")
ECDSA_FP = "SHA256:SfqFJhpqCgf20e/SuF1mRTH/Krt3Qqf2UzL1PoTUfLo"
OTHER = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGcWd2eI8a/U5zx2rXz7Bq5uS7Z1c3t2N0cV0lZcGv1J other@host"

PRIVATE_KEY_TEXT = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----\n"

FAKE_SSH = textwrap.dedent("""\
    #!{python}
    import json, os, sys
    with open(os.environ["FAKE_SSH_LOG"], "a") as log:
        log.write(json.dumps(sys.argv[1:]) + "\\n")
    sys.stderr.write(os.environ.get("FAKE_SSH_STDERR", ""))
    sys.stdout.write(os.environ.get("FAKE_SSH_OUTPUT", ""))
    sys.exit(int(os.environ.get("FAKE_SSH_EXIT", "0")))
""")


class HomeMixin:
    """A temporary HOME with ~/.ssh, and a recording stand-in for ssh on PATH."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = os.path.join(self.tmp.name, "home")
        self.ssh_dir = os.path.join(self.home, ".ssh")
        os.makedirs(self.ssh_dir, mode=0o700)
        bindir = os.path.join(self.tmp.name, "bin")
        os.mkdir(bindir)
        with open(os.path.join(bindir, "ssh"), "w") as fh:
            fh.write(FAKE_SSH.format(python=sys.executable))
        os.chmod(os.path.join(bindir, "ssh"), stat.S_IRWXU)
        self.ssh_log = os.path.join(self.tmp.name, "ssh.jsonl")
        env = {k: v for k, v in os.environ.items() if not k.startswith("FAKE_SSH")}
        env.update({"HOME": self.home, "FAKE_SSH_LOG": self.ssh_log,
                    "PATH": bindir + os.pathsep + os.environ.get("PATH", "")})
        patcher = patch.dict(os.environ, env, clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def put(self, name, text, mode=0o600):
        path = os.path.join(self.ssh_dir, name)
        with open(path, "w") as fh:
            fh.write(text)
        os.chmod(path, mode)
        return path

    def ssh_calls(self):
        if not os.path.exists(self.ssh_log):
            return []
        with open(self.ssh_log) as fh:
            return [json.loads(line) for line in fh]

    def run_main(self, *argv):
        """Run ssh-pubkeys in-process; return (exit code, stdout, stderr)."""
        out, err = io.StringIO(), io.StringIO()
        code = 0
        with patch("sys.stdout", out), patch("sys.stderr", err):
            try:
                ssh_pubkeys.main(list(argv))
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()


BANNER = (
    "==> S-Tech Labs / ssh-pubkeys v0.1.1 <==\n"
    "\n"
    "  Description:  SSH public key deployment scanner. Maps local keys to deployed keys "
    "across your machines.\n"
    "  Repo:         https://github.com/s-tech-labs/ssh-pubkeys\n"
    "  License:      MIT\n"
    "  Copyright:    (c) 2026 S-Tech Solutions \u2014 https://stech-sol.com\n"
    "\n"
    "  Part of S-Tech Labs \u2014 https://labs.stech-sol.com\n"
)

# Every flag the website documents, as the help lists it (short and long form).
WEBSITE_FLAGS = ("-c, --config", "-H, --host", "-j, --json", "-V, --version")

WEBSITE_EXAMPLES = (
    "ssh-pubkeys",
    "ssh-pubkeys --json",
    "ssh-pubkeys --host web-server-01",
)

USAGE_HINT = "Run 'ssh-pubkeys --help' for usage.\n"


class TestHelpAndVersion(unittest.TestCase):
    """ssh-pubkeys --help, ssh-pubkeys --version and what a bad option prints."""

    def run_main(self, *argv):
        """Run ssh-pubkeys in-process; return (exit code, stdout, stderr)."""
        out, err = io.StringIO(), io.StringIO()
        with patch("sys.stdout", out), patch("sys.stderr", err), \
                self.assertRaises(SystemExit) as ctx:
            ssh_pubkeys.main(list(argv))
        return ctx.exception.code, out.getvalue(), err.getvalue()

    def test_version_prints_the_banner(self):
        for flag in ("--version", "-V"):
            code, out, err = self.run_main(flag)
            self.assertEqual(code, 0)
            self.assertEqual(out, BANNER)
            self.assertEqual(err, "")

    def test_version_constant(self):
        self.assertEqual(ssh_pubkeys.VERSION, "0.1.1")

    def test_help_starts_with_name_version_and_description(self):
        for flag in ("--help", "-h"):
            code, out, err = self.run_main(flag)
            self.assertEqual(code, 0)
            self.assertEqual(err, "")
            self.assertTrue(out.startswith(
                "ssh-pubkeys v0.1.1 \u2014 SSH public key deployment scanner. Maps local keys "
                "to deployed keys across your machines.\n\n"), out)

    def test_help_lists_every_website_flag_with_its_short_form(self):
        _, out, _ = self.run_main("--help")
        for flag in WEBSITE_FLAGS + ("-h, --help",):
            self.assertIn("\n  " + flag + " ", out)

    def test_help_leaves_out_the_legacy_fingerprint_flag(self):
        _, out, _ = self.run_main("--help")
        self.assertNotIn("--fingerprint", out)

    def test_help_sections_and_manual_link(self):
        _, out, _ = self.run_main("--help")
        positions = [out.index("\n%s\n  " % heading)
                     for heading in ("Usage:", "Options:", "Examples:", "Exit status:")]
        self.assertEqual(positions, sorted(positions))
        self.assertIn("\n  2  Usage error (bad option or argument)\n", out)
        self.assertTrue(out.endswith("\n\nManual: https://labs.stech-sol.com/tools/ssh-pubkeys\n"))

    def test_help_shows_the_website_examples(self):
        _, out, _ = self.run_main("--help")
        for example in WEBSITE_EXAMPLES:
            self.assertIn("\n  " + example + "\n", out)

    def test_help_fits_80_columns(self):
        _, out, _ = self.run_main("--help")
        for line in out.splitlines()[1:]:
            self.assertLessEqual(len(line), 80, line)

    def test_unknown_option_is_a_usage_error(self):
        code, out, err = self.run_main("--bogus")
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertEqual(err, "ssh-pubkeys: unrecognized arguments: --bogus\n" + USAGE_HINT)

    def test_missing_value_is_a_usage_error(self):
        code, _, err = self.run_main("--host")
        self.assertEqual(code, 2)
        self.assertTrue(err.startswith("ssh-pubkeys: argument --host/-H: expected one argument"),
                        err)
        self.assertTrue(err.endswith(USAGE_HINT))


class TestFingerprints(unittest.TestCase):
    """Fingerprints match what `ssh-keygen -lf key.pub` prints."""

    def test_known_keys(self):
        for line, expected in ((ED25519, ED25519_FP), (RSA, RSA_FP), (ECDSA, ECDSA_FP)):
            self.assertEqual(ssh_pubkeys.parse_key_line(line)["fingerprint"], expected)

    def test_from_data(self):
        data = ED25519.split()[1]
        self.assertEqual(ssh_pubkeys.get_fingerprint_from_data(data), ED25519_FP)
        self.assertEqual(ssh_pubkeys.get_fingerprint_from_data(data, "ssh-ed25519"), ED25519_FP)

    def test_type_mismatch_is_invalid(self):
        self.assertEqual(ssh_pubkeys.get_fingerprint_from_data(ED25519.split()[1], "ssh-rsa"), "invalid")

    def test_not_base64_is_invalid(self):
        self.assertEqual(ssh_pubkeys.get_fingerprint_from_data("not base64!"), "invalid")


class TestParseKeyLine(unittest.TestCase):
    def test_types(self):
        self.assertEqual(ssh_pubkeys.parse_key_line(ED25519)["type"], "ED25519")
        self.assertEqual(ssh_pubkeys.parse_key_line(RSA)["type"], "RSA")
        self.assertEqual(ssh_pubkeys.parse_key_line(ECDSA)["type"], "ECDSA")

    def test_short_type_names(self):
        self.assertEqual(ssh_pubkeys.short_type("ssh-dss"), "DSA")
        self.assertEqual(ssh_pubkeys.short_type("ecdsa-sha2-nistp521"), "ECDSA")
        self.assertEqual(ssh_pubkeys.short_type("sk-ssh-ed25519@openssh.com"), "ED25519-SK")
        self.assertEqual(ssh_pubkeys.short_type("sk-ecdsa-sha2-nistp256@openssh.com"), "ECDSA-SK")
        self.assertEqual(ssh_pubkeys.short_type("ssh-ed25519-cert-v01@openssh.com"), "ED25519-CERT")

    def test_comment_with_spaces_is_kept_whole(self):
        self.assertEqual(ssh_pubkeys.parse_key_line(RSA)["comment"], "deploy key")

    def test_no_comment(self):
        key = ssh_pubkeys.parse_key_line(" ".join(ED25519.split()[:2]))
        self.assertEqual(key["comment"], "")

    def test_options_before_the_key(self):
        line = 'command="/usr/bin/git-shell -c \\"x y\\"",no-pty,from="10.0.0.0/8" ' + RSA
        key = ssh_pubkeys.parse_key_line(line)
        self.assertEqual(key["type"], "RSA")
        self.assertEqual(key["fingerprint"], RSA_FP)
        self.assertEqual(key["comment"], "deploy key")
        self.assertTrue(key["options"].startswith('command="/usr/bin/git-shell'))
        self.assertTrue(key["options"].endswith('from="10.0.0.0/8"'))

    def test_rejects_blank_comment_and_malformed_lines(self):
        for line in ("", "   ", "# ssh-ed25519 AAAA", "only_one_field", "ssh-rsa",
                     "ssh-rsa AAAAnot!!base64 x", "unknown-type AAAAC3Nza x"):
            self.assertIsNone(ssh_pubkeys.parse_key_line(line), line)

    def test_rejects_key_data_of_another_type(self):
        self.assertIsNone(ssh_pubkeys.parse_key_line("ssh-rsa " + ED25519.split()[1]))

    def test_rejects_private_key_text(self):
        self.assertIsNone(ssh_pubkeys.parse_key_line(PRIVATE_KEY_TEXT.splitlines()[0]))


class TestParseSSHConfig(unittest.TestCase):
    def parse(self, text):
        with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as fh:
            fh.write(text)
        self.addCleanup(os.unlink, fh.name)
        return ssh_pubkeys.parse_ssh_config(fh.name)

    def test_basic_config(self):
        hosts = self.parse(
            "Host github.com\n"
            "    HostName github.com\n"
            "    User git\n"
            "    IdentityFile ~/.ssh/id_ed25519\n"
            "Host myserver\n"
            "    HostName 192.168.1.100\n"
            "    User admin\n"
            "    Port 2222\n"
        )
        self.assertEqual([h["host"] for h in hosts], ["github.com", "myserver"])
        self.assertEqual(hosts[0]["user"], "git")
        self.assertTrue(hosts[0]["identity_file"].endswith("/.ssh/id_ed25519"))
        self.assertEqual((hosts[1]["hostname"], hosts[1]["port"]), ("192.168.1.100", 2222))

    def test_equals_sign_tabs_and_keyword_case(self):
        hosts = self.parse("host=bastion\n\tUSER=ops\n\tHostName\tjump.example.com\n")
        self.assertEqual(hosts[0]["host"], "bastion")
        self.assertEqual(hosts[0]["user"], "ops")
        self.assertEqual(hosts[0]["hostname"], "jump.example.com")

    def test_several_patterns_on_one_host_line(self):
        hosts = self.parse("Host web1 web2\n  User deploy\n")
        self.assertEqual(hosts[0]["patterns"], ["web1", "web2"])

    def test_match_blocks_do_not_leak_into_the_previous_host(self):
        hosts = self.parse("Host a\n  User alice\nMatch host *.internal\n  User bob\n")
        self.assertEqual(hosts[0]["user"], "alice")

    def test_comments_and_invalid_port(self):
        hosts = self.parse("# comment\nHost testbox\n    # indented\n    Port not_a_number\n")
        self.assertEqual(len(hosts), 1)
        self.assertIsNone(hosts[0]["port"])

    def test_missing_or_empty_config(self):
        self.assertEqual(ssh_pubkeys.parse_ssh_config("/nonexistent/config"), [])
        self.assertEqual(self.parse(""), [])


class TestLocalFiles(HomeMixin, unittest.TestCase):
    def test_local_keys_are_listed_in_name_order(self):
        self.put("id_rsa.pub", RSA + "\n", 0o644)
        self.put("id_ed25519.pub", ED25519 + "\n", 0o644)
        keys = ssh_pubkeys.get_local_keys()
        self.assertEqual([k["key_file"] for k in keys], ["id_ed25519.pub", "id_rsa.pub"])
        self.assertEqual(keys[0]["fingerprint"], ED25519_FP)
        self.assertEqual(keys[0]["comment"], "alice@laptop")

    def test_no_ssh_dir(self):
        self.assertEqual(ssh_pubkeys.get_local_keys(os.path.join(self.home, "missing")), [])

    def test_private_key_named_pub_is_ignored(self):
        self.put("oops.pub", PRIVATE_KEY_TEXT)
        self.assertEqual(ssh_pubkeys.get_local_keys(), [])

    def test_fifo_named_pub_does_not_block(self):
        if not hasattr(os, "mkfifo"):
            self.skipTest("no FIFOs here")
        os.mkfifo(os.path.join(self.ssh_dir, "pipe.pub"))
        self.assertEqual(ssh_pubkeys.get_local_keys(), [])

    def test_last_used_comes_from_the_private_key_access_time(self):
        pub = self.put("id_ed25519.pub", ED25519 + "\n", 0o644)
        private = self.put("id_ed25519", PRIVATE_KEY_TEXT)
        when = 1_800_000_000  # 2027-01-15
        os.utime(private, (when, when))
        expected = ssh_pubkeys.datetime.fromtimestamp(when).strftime("%Y-%m-%d")
        self.assertEqual(ssh_pubkeys.parse_pubkey_file(pub, "id_ed25519.pub")["last_used"], expected)

    def test_last_used_unknown_without_private_key(self):
        pub = self.put("id_rsa.pub", RSA + "\n", 0o644)
        self.assertEqual(ssh_pubkeys.parse_pubkey_file(pub, "id_rsa.pub")["last_used"], "unknown")

    def test_private_keys_are_never_opened(self):
        self.put("id_ed25519.pub", ED25519 + "\n", 0o644)
        private = self.put("id_ed25519", PRIVATE_KEY_TEXT)
        self.put("authorized_keys", ED25519 + "\n")
        opened = []
        real_open = builtins.open

        def recording_open(file, *args, **kwargs):
            opened.append(os.path.abspath(file) if isinstance(file, str) else file)
            return real_open(file, *args, **kwargs)

        with patch("builtins.open", recording_open):
            code, out, _ = self.run_main("--json")
        self.assertEqual(code, 0)
        self.assertNotIn(private, opened)
        self.assertNotIn("PRIVATE KEY", out)

    def test_authorized_keys(self):
        self.put("authorized_keys", "\n".join([
            "# deployed by config management",
            'command="/usr/bin/git-shell",no-pty ' + ED25519,
            ECDSA,
            "ssh-rsa AAAAbroken!! junk",
            "",
        ]))
        keys = ssh_pubkeys.get_authorized_keys()
        self.assertEqual([k["fingerprint"] for k in keys], [ED25519_FP, ECDSA_FP])
        self.assertEqual(keys[0]["options"], 'command="/usr/bin/git-shell",no-pty')

    def test_no_authorized_keys(self):
        self.assertIsNone(ssh_pubkeys.get_authorized_keys())


class TestMatchKeys(unittest.TestCase):
    def test_match_and_no_match(self):
        local = [{"key_file": "id_rsa.pub", "key_data": "AAAA"},
                 {"key_file": "id_ecdsa.pub", "key_data": "CCCC"}]
        deployed = [{"type": "ED25519", "key_data": "BBBB"}, {"type": "RSA", "key_data": "AAAA"}]
        matches = ssh_pubkeys.match_keys(local, deployed)
        self.assertEqual(matches["id_rsa.pub"], {"status": "deployed", "index": 1})
        self.assertEqual(matches["id_ecdsa.pub"], {"status": "not_deployed", "index": None})


class TestRemoteHost(HomeMixin, unittest.TestCase):
    """--host reads the remote authorized_keys through ssh."""

    def test_ssh_is_run_safely(self):
        os.environ["FAKE_SSH_OUTPUT"] = RSA + "\n"
        keys = ssh_pubkeys.get_remote_authorized_keys("web-server-01")
        self.assertEqual([k["fingerprint"] for k in keys], [RSA_FP])
        argv = self.ssh_calls()[0]
        self.assertIn("BatchMode=yes", argv)
        self.assertIn("ClearAllForwardings=yes", argv)
        self.assertIn("ForwardAgent=no", argv)
        self.assertFalse(any("StrictHostKeyChecking" in a for a in argv))
        self.assertEqual(argv[-3:], ["--", "web-server-01", ssh_pubkeys.REMOTE_COMMAND])

    def test_custom_config_is_passed_to_ssh(self):
        config = self.put("other_config", "Host web\n  HostName 10.0.0.5\n")
        ssh_pubkeys.get_remote_authorized_keys("web", config)
        argv = self.ssh_calls()[0]
        self.assertEqual(argv[argv.index("-F") + 1], config)

    def test_hosts_that_could_be_options_are_refused(self):
        for host in ("-oProxyCommand=touch /tmp/pwned", "web;id", "a b", "", "user@-x", "x$(id)"):
            with self.assertRaises(ssh_pubkeys.RemoteError, msg=host):
                ssh_pubkeys.get_remote_authorized_keys(host)
        self.assertEqual(self.ssh_calls(), [])

    def test_accepted_destinations(self):
        for host in ("web-server-01", "deploy@10.0.0.5", "db.internal.example.com", "::1"):
            ssh_pubkeys.validate_destination(host)

    def test_connection_failure(self):
        os.environ["FAKE_SSH_EXIT"] = "255"
        os.environ["FAKE_SSH_STDERR"] = "ssh: connect to host web port 22: Connection refused\r\n"
        with self.assertRaisesRegex(ssh_pubkeys.RemoteError, "Connection refused"):
            ssh_pubkeys.get_remote_authorized_keys("web")

    def test_missing_remote_file(self):
        os.environ["FAKE_SSH_EXIT"] = "1"
        os.environ["FAKE_SSH_STDERR"] = "cat: .ssh/authorized_keys: No such file or directory\n"
        with self.assertRaisesRegex(ssh_pubkeys.RemoteError, "No such file"):
            ssh_pubkeys.get_remote_authorized_keys("web")

    def test_remote_error_text_cannot_drive_the_terminal(self):
        os.environ["FAKE_SSH_EXIT"] = "255"
        os.environ["FAKE_SSH_STDERR"] = "\x1b]0;owned\x07\x1b[2J banner"
        with self.assertRaises(ssh_pubkeys.RemoteError) as ctx:
            ssh_pubkeys.get_remote_authorized_keys("web")
        self.assertNotIn("\x1b", str(ctx.exception))

    def test_missing_ssh_client(self):
        with patch.object(ssh_pubkeys.shutil, "which", return_value=None):
            with self.assertRaisesRegex(ssh_pubkeys.RemoteError, "ssh client not found"):
                ssh_pubkeys.get_remote_authorized_keys("web")

    def test_output_is_bounded(self):
        cmd = [sys.executable, "-c", "import sys; sys.stdout.write('x' * 100000)"]
        with self.assertRaisesRegex(ssh_pubkeys.RemoteError, "exceeded"):
            ssh_pubkeys.run_bounded(cmd, max_bytes=1000)

    def test_hanging_command_times_out(self):
        cmd = [sys.executable, "-c", "import time; time.sleep(30)"]
        with self.assertRaisesRegex(ssh_pubkeys.RemoteError, "timed out"):
            ssh_pubkeys.run_bounded(cmd, timeout=0.5)


class TestCommandLine(HomeMixin, unittest.TestCase):
    """The website's examples and every documented flag, end to end."""

    def setUp(self):
        super().setUp()
        self.put("id_ed25519.pub", ED25519 + "\n", 0o644)
        self.put("id_rsa.pub", RSA + "\n", 0o644)
        self.put("authorized_keys", ED25519 + "\n" + OTHER + "\n")
        self.put("config", "Host web-server-01\n  HostName 10.0.0.5\n  User deploy\n"
                           "  IdentityFile ~/.ssh/id_rsa\nHost github.com\n  User git\n")

    def test_website_example_default(self):
        """ssh-pubkeys"""
        code, out, _ = self.run_main()
        self.assertEqual(code, 0)
        self.assertIn("key deployment map for", out)
        self.assertIn("Local Keys (2):", out)
        self.assertIn(ED25519_FP, out)
        self.assertIn("Deployed to this machine (authorized_keys: 2 keys):", out)
        self.assertIn('matches local key "alice@laptop"', out)
        self.assertIn('"other@host"', out)
        self.assertIn("deploy key", out)
        self.assertIn("NOT deployed", out)
        self.assertIn("SSH Config Hosts (2):", out)
        self.assertIn("deploy@10.0.0.5", out)

    def test_website_example_json(self):
        """ssh-pubkeys --json"""
        code, out, _ = self.run_main("--json")
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["deployed_on"], "localhost")
        self.assertEqual(data["matches"], {"id_ed25519.pub": "deployed", "id_rsa.pub": "not_deployed"})
        self.assertEqual([k["fingerprint"] for k in data["deployed_keys"]],
                         [ED25519_FP, ssh_pubkeys.parse_key_line(OTHER)["fingerprint"]])
        self.assertEqual([h["host"] for h in data["ssh_config_hosts"]], ["web-server-01", "github.com"])

    def test_website_example_host(self):
        """ssh-pubkeys --host web-server-01"""
        os.environ["FAKE_SSH_OUTPUT"] = "# managed\n" + RSA + "\n"
        code, out, err = self.run_main("--host", "web-server-01")
        self.assertEqual(code, 0, err)
        self.assertIn("Deployed to web-server-01 (authorized_keys: 1 keys):", out)
        self.assertIn('matches local key "deploy key"', out)
        self.assertIn("alice@laptop", out)
        self.assertEqual(self.ssh_calls()[0][-2], "web-server-01")

    def test_host_short_flag_with_json(self):
        os.environ["FAKE_SSH_OUTPUT"] = RSA + "\n"
        code, out, _ = self.run_main("-H", "web-server-01", "-j")
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["deployed_on"], "web-server-01")
        self.assertEqual(data["matches"]["id_rsa.pub"], "deployed")
        self.assertEqual([h["host"] for h in data["ssh_config_hosts"]], ["web-server-01"])

    def test_host_failure_exits_1(self):
        os.environ["FAKE_SSH_EXIT"] = "255"
        os.environ["FAKE_SSH_STDERR"] = "Host key verification failed.\n"
        code, out, err = self.run_main("--host", "web-server-01")
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertIn("Host key verification failed", err)

    def test_invalid_host_exits_without_running_ssh(self):
        code, _, err = self.run_main("--host=-oProxyCommand=id")
        self.assertEqual(code, 1)
        self.assertIn("invalid host", err)
        code, _, err = self.run_main("--host", "-oProxyCommand=id")
        self.assertEqual(code, 2)  # read as an option, so refused as a usage error
        self.assertTrue(err.endswith(USAGE_HINT))
        self.assertEqual(self.ssh_calls(), [])

    def test_custom_config(self):
        other = self.put("work_config", "Host build-box\n  User ci\n")
        code, out, _ = self.run_main("--config", other)
        self.assertEqual(code, 0)
        self.assertIn("build-box", out)
        self.assertNotIn("web-server-01", out)
        code, out, _ = self.run_main("-c", other, "-j")
        self.assertEqual([h["host"] for h in json.loads(out)["ssh_config_hosts"]], ["build-box"])

    def test_missing_custom_config(self):
        code, _, err = self.run_main("--config", "/nonexistent/config")
        self.assertEqual(code, 1)
        self.assertIn("SSH config not found", err)

    def test_no_keys_at_all(self):
        for name in os.listdir(self.ssh_dir):
            os.unlink(os.path.join(self.ssh_dir, name))
        code, out, _ = self.run_main()
        self.assertEqual(code, 0)
        self.assertIn("Local Keys (0):", out)
        self.assertIn("authorized_keys: 0 keys", out)

    def test_comments_cannot_drive_the_terminal(self):
        self.put("authorized_keys", " ".join(OTHER.split()[:2]) + " evil\x1b]0;owned\x07\n")
        code, out, _ = self.run_main()
        self.assertEqual(code, 0)
        self.assertNotIn("\x1b", out)

    def test_old_fingerprint_flag_is_still_accepted(self):
        self.assertEqual(self.run_main("--fingerprint")[0], 0)


class TestInstalledScript(unittest.TestCase):
    """The website installs the script as a symlink in /usr/local/bin."""

    def test_runs_through_a_symlink_from_another_directory(self):
        if not os.access(TOOL, os.X_OK):
            self.skipTest("ssh-pubkeys.py is not executable")
        with tempfile.TemporaryDirectory() as tmp:
            link = os.path.join(tmp, "ssh-pubkeys")
            os.symlink(TOOL, link)
            os.makedirs(os.path.join(tmp, ".ssh"))
            with open(os.path.join(tmp, ".ssh", "id_ed25519.pub"), "w") as fh:
                fh.write(ED25519 + "\n")
            env = dict(os.environ, HOME=tmp)
            result = subprocess.run([link, "--json"], cwd=tmp, env=env, capture_output=True,
                                    text=True, timeout=30)
            version = subprocess.run([link, "-V"], cwd=tmp, capture_output=True, text=True,
                                     timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["local_keys"][0]["fingerprint"], ED25519_FP)
        self.assertEqual(version.stdout, BANNER)

    def test_help_through_a_symlink_names_the_tool(self):
        if not os.access(TOOL, os.X_OK):
            self.skipTest("ssh-pubkeys.py is not executable")
        with tempfile.TemporaryDirectory() as tmp:
            link = os.path.join(tmp, "ssh-pubkeys")
            os.symlink(TOOL, link)
            result = subprocess.run([link, "--help"], cwd=tmp, capture_output=True,
                                    text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(result.stdout.startswith("ssh-pubkeys v0.1.1 \u2014 "))

    def test_errors_name_the_tool_not_the_file(self):
        """Run as ssh-pubkeys.py, messages still say ssh-pubkeys."""
        result = subprocess.run([sys.executable, TOOL, "--bogus"], capture_output=True,
                                text=True, timeout=30)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr,
                         "ssh-pubkeys: unrecognized arguments: --bogus\n" + USAGE_HINT)


if __name__ == "__main__":
    unittest.main()
