#!/usr/bin/env python3
# ssh-pubkeys — SSH public key deployment scanner. Maps local keys to deployed keys across your machines.
#
# Copyright (c) 2026 S-Tech Solutions — https://stech-sol.com
# SPDX-License-Identifier: MIT
# https://github.com/s-tech-labs/ssh-pubkeys · https://labs.stech-sol.com/tools/ssh-pubkeys

"""Scans SSH config, authorized_keys, and local key files to show a deployment map.
Fingerprints are computed in-process (SHA256, as ssh-keygen -l prints them),
so no pip packages or ssh-keygen calls are needed. --host reads a remote
machine's authorized_keys over ssh.

Only public keys are ever read. Private key files are looked at with stat()
alone, to date their last use from their access time.
"""

import argparse
import base64
import binascii
import getpass
import hashlib
import json
import os
import re
import selectors
import shutil
import subprocess
import sys
import time
from datetime import datetime


PROG = "ssh-pubkeys"
VERSION = "0.1.1"
DESCRIPTION = (
    "SSH public key deployment scanner. Maps local keys to deployed keys "
    "across your machines."
)
REPO_URL = "https://github.com/s-tech-labs/ssh-pubkeys"

VERSION_TEXT = (
    "==> S-Tech Labs / %s v%s <==\n"
    "\n"
    "  Description:  %s\n"
    "  Repo:         %s\n"
    "  License:      MIT\n"
    "  Copyright:    (c) 2026 S-Tech Solutions \u2014 https://stech-sol.com\n"
    "\n"
    "  Part of S-Tech Labs \u2014 https://labs.stech-sol.com\n"
) % (PROG, VERSION, DESCRIPTION, REPO_URL)

HELP_TEXT = "%s v%s \u2014 %s\n" % (PROG, VERSION, DESCRIPTION) + """
Usage:
  ssh-pubkeys [options]
  ssh-pubkeys [options] --host <HOST>

Options:
  -c, --config <FILE>   Custom SSH config path (default: ~/.ssh/config)
  -H, --host <HOST>     Read authorized_keys on an SSH host and match local keys
                        (an SSH config alias, a host name or user@host)
  -j, --json            Output as JSON
  -h, --help            Show this help and exit
  -V, --version         Show version and licence and exit

Examples:
  ssh-pubkeys
  ssh-pubkeys --json
  ssh-pubkeys --host web-server-01
  ssh-pubkeys -c ~/.ssh/work_config -H deploy@10.0.0.5 --json

Notes:
  Without --host, local keys are matched against this machine's
  ~/.ssh/authorized_keys. With --host, the remote file is read over ssh in
  batch mode: the key must work without a prompt (ssh-agent) and the host key
  must already be known. Private keys are never opened, only dated by their
  access time.

Exit status:
  0  Deployment map printed
  1  SSH config not found, bad --host, or the remote file could not be read
  2  Usage error (bad option or argument)

Manual: https://labs.stech-sol.com/tools/ssh-pubkeys
"""

# Largest key or authorized_keys file read, in bytes.
MAX_FILE_BYTES = 1024 * 1024
# Limits for reading a remote authorized_keys over ssh.
SSH_CONNECT_TIMEOUT = 10
SSH_TOTAL_TIMEOUT = 30
REMOTE_COMMAND = "cat .ssh/authorized_keys"

KEY_TYPES = {
    "ssh-rsa": "RSA",
    "ssh-dss": "DSA",
    "ssh-ed25519": "ED25519",
    "ecdsa-sha2-nistp256": "ECDSA",
    "ecdsa-sha2-nistp384": "ECDSA",
    "ecdsa-sha2-nistp521": "ECDSA",
    "sk-ecdsa-sha2-nistp256@openssh.com": "ECDSA-SK",
    "sk-ssh-ed25519@openssh.com": "ED25519-SK",
}
CERT_SUFFIX = "-cert-v01@openssh.com"

# An ssh destination: optional user@, then a host name, alias, IPv4 or IPv6
# address. It may not start with "-", so ssh cannot read it as an option.
DESTINATION = re.compile(
    r"^(?:[A-Za-z0-9_][A-Za-z0-9._-]*@)?"
    r"(?:[A-Za-z0-9_][A-Za-z0-9._-]*|[0-9A-Fa-f]*:[0-9A-Fa-f:.]*(?:%[A-Za-z0-9]+)?)$"
)

# C0 and C1 control characters, which could drive the terminal
CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def sanitize(text):
    """Replace control characters so file or server content cannot drive the terminal."""
    return CONTROL_CHARS.sub("?", str(text))


def get_ssh_dir():
    return os.path.expanduser("~/.ssh")


def get_username():
    try:
        return getpass.getuser()
    except Exception:
        return os.environ.get("USER", os.environ.get("LOGNAME", "unknown"))


def safe_read(path, max_bytes=MAX_FILE_BYTES):
    """Read a regular text file, returns list of lines or None.

    Only the first max_bytes are read; FIFOs and devices are refused.
    """
    path = os.path.expanduser(path)
    if not os.path.isfile(path):
        return None
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read(max_bytes).splitlines()
    except OSError:
        return None


def short_type(key_type):
    """ssh-ed25519 -> ED25519, ecdsa-sha2-nistp256 -> ECDSA, certificates get -CERT."""
    if key_type.endswith(CERT_SUFFIX):
        base = key_type[: -len(CERT_SUFFIX)]
        return KEY_TYPES.get(base, base.upper()) + "-CERT"
    return KEY_TYPES.get(key_type, key_type.upper())


def is_key_type(token):
    return token in KEY_TYPES or (
        token.endswith(CERT_SUFFIX) and token[: -len(CERT_SUFFIX)] in KEY_TYPES
    )


def decode_key(key_type, key_data):
    """Return the key blob if key_data is base64 of a key of key_type, else None."""
    try:
        blob = base64.b64decode(key_data, validate=True)
    except (binascii.Error, ValueError):
        return None
    if len(blob) < 4:
        return None
    length = int.from_bytes(blob[:4], "big")
    if blob[4:4 + length] != key_type.encode("ascii"):
        return None
    return blob


def fingerprint(blob):
    """SHA256 fingerprint in the format ssh-keygen -l prints."""
    digest = base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii")
    return "SHA256:" + digest.rstrip("=")


def get_fingerprint_from_data(key_data, key_type=None):
    """Fingerprint for base64 key data; 'invalid' if it is not a public key."""
    try:
        blob = base64.b64decode(key_data, validate=True)
    except (binascii.Error, ValueError):
        return "invalid"
    if key_type is not None and decode_key(key_type, key_data) is None:
        return "invalid"
    return fingerprint(blob)


def split_options(line):
    """Split authorized_keys options from the rest: ('opts', 'type data comment').

    Options run up to the first space outside double quotes.
    """
    in_quotes = False
    escaped = False
    for i, ch in enumerate(line):
        if escaped:
            escaped = False
        elif ch == "\\" and in_quotes:
            escaped = True
        elif ch == '"':
            in_quotes = not in_quotes
        elif ch in " \t" and not in_quotes:
            return line[:i], line[i:].lstrip()
    return line, ""


def parse_key_line(line):
    """Parse a public key line, with or without leading authorized_keys options.

    Returns a dict, or None for blank lines, comments and anything that is
    not a well-formed public key (such as a private key in a .pub file).
    """
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    options = ""
    first = line.split(None, 1)[0]
    if not is_key_type(first):
        options, line = split_options(line)
    parts = line.split(None, 2)
    if len(parts) < 2 or not is_key_type(parts[0]):
        return None
    key_type, key_data = parts[0], parts[1]
    blob = decode_key(key_type, key_data)
    if blob is None:
        return None
    return {
        "type": short_type(key_type),
        "key_type": key_type,
        "key_data": key_data,
        "comment": parts[2].strip() if len(parts) == 3 else "",
        "fingerprint": fingerprint(blob),
        "options": options,
    }


def parse_ssh_config(config_path=None):
    """Parse SSH config file to extract hosts and their IdentityFile paths."""
    path = config_path or os.path.expanduser("~/.ssh/config")
    lines = safe_read(path)
    if not lines:
        return []

    hosts = []
    current = None

    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m = re.match(r"^(\S+?)(?:\s*=\s*|\s+)(.*)$", stripped)
        if not m:
            continue
        keyword, value = m.group(1).lower(), m.group(2).strip()
        if keyword == "host":
            current = {
                "host": value,
                "patterns": value.split(),
                "user": None,
                "identity_file": None,
                "port": None,
                "hostname": None,
            }
            hosts.append(current)
        elif keyword == "match":
            current = None  # Match blocks are not mapped
        elif current is None:
            continue
        elif keyword == "hostname":
            current["hostname"] = value
        elif keyword == "user":
            current["user"] = value.strip('"')
        elif keyword == "identityfile":
            current["identity_file"] = os.path.expanduser(value.strip('"').strip("'"))
        elif keyword == "port":
            try:
                current["port"] = int(value)
            except ValueError:
                current["port"] = None

    return hosts


def last_used(pub_path):
    """Approximate last use of a key: the access date of its private key file.

    Only stat() is called; the private key is never opened. Mounts with
    noatime, or keys held in ssh-agent, make this an upper bound on age.
    """
    private = pub_path[:-4] if pub_path.endswith(".pub") else None
    if not private:
        return "unknown"
    try:
        return datetime.fromtimestamp(os.stat(private).st_atime).strftime("%Y-%m-%d")
    except (OSError, OverflowError, ValueError):
        return "unknown"


def parse_pubkey_file(fpath, filename):
    """Parse a .pub file and return key info dict."""
    lines = safe_read(fpath, max_bytes=64 * 1024)
    if not lines:
        return None
    key = parse_key_line(lines[0])
    if key is None or key["options"]:
        return None
    return {
        "key_file": filename,
        "path": fpath,
        "type": key["type"],
        "fingerprint": key["fingerprint"],
        "comment": key["comment"],
        "last_used": last_used(fpath),
        "key_data": key["key_data"],
    }


def get_local_keys(ssh_dir=None):
    """Scan ~/.ssh/*.pub for local public keys."""
    ssh_dir = ssh_dir or get_ssh_dir()
    if not os.path.isdir(ssh_dir):
        return []

    keys = []
    try:
        names = sorted(os.listdir(ssh_dir))
    except OSError:
        return []
    for fname in names:
        if fname.endswith(".pub"):
            key_info = parse_pubkey_file(os.path.join(ssh_dir, fname), fname)
            if key_info:
                keys.append(key_info)
    return keys


def parse_authorized_keys_line(line):
    """Parse a single authorized_keys line."""
    key = parse_key_line(line)
    if key is None:
        return None
    return {
        "type": key["type"],
        "key_data": key["key_data"],
        "comment": key["comment"],
        "fingerprint": key["fingerprint"],
        "options": key["options"],
    }


def parse_authorized_keys(lines):
    keys = []
    for line in lines:
        key = parse_authorized_keys_line(line)
        if key:
            keys.append(key)
    return keys


def get_authorized_keys(path=None):
    """Parse ~/.ssh/authorized_keys file; None if there is none."""
    lines = safe_read(path or os.path.join(get_ssh_dir(), "authorized_keys"))
    if lines is None:
        return None
    return parse_authorized_keys(lines)


class RemoteError(Exception):
    """The remote authorized_keys could not be read."""


def validate_destination(host):
    if not host or not DESTINATION.match(host):
        raise RemoteError(
            "invalid host %r: use a name from your SSH config, a host name, "
            "an address, or user@host" % sanitize(host)
        )


def ssh_command(ssh_path, host, config_path=None):
    """ssh argument list for reading a remote authorized_keys, non-interactively.

    Host key checking is left to the user's settings (an unknown or changed
    host key makes the connection fail rather than prompt).
    """
    cmd = [
        ssh_path,
        "-T",
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=%d" % SSH_CONNECT_TIMEOUT,
        "-o", "ForwardAgent=no",
        "-o", "ForwardX11=no",
        "-o", "ClearAllForwardings=yes",
        "-o", "PermitLocalCommand=no",
    ]
    if config_path:
        cmd += ["-F", config_path]
    cmd += ["--", host, REMOTE_COMMAND]
    return cmd


def run_bounded(cmd, max_bytes=MAX_FILE_BYTES, timeout=SSH_TOTAL_TIMEOUT):
    """Run cmd; return (returncode, stdout bytes, stderr bytes).

    Output beyond max_bytes on either stream, or running past timeout,
    stops the process and raises RemoteError.
    """
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE)
    chunks = {proc.stdout: [], proc.stderr: []}
    sizes = {proc.stdout: 0, proc.stderr: 0}
    deadline = time.monotonic() + timeout
    selector = selectors.DefaultSelector()
    try:
        for stream in chunks:
            selector.register(stream, selectors.EVENT_READ)
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RemoteError("ssh timed out after %d seconds" % timeout)
            for key, _ in selector.select(remaining):
                data = os.read(key.fileobj.fileno(), 65536)
                if not data:
                    selector.unregister(key.fileobj)
                    continue
                sizes[key.fileobj] += len(data)
                if sizes[key.fileobj] > max_bytes:
                    raise RemoteError("remote output exceeded %d bytes" % max_bytes)
                chunks[key.fileobj].append(data)
        returncode = proc.wait(timeout=max(deadline - time.monotonic(), 1))
    except subprocess.TimeoutExpired:
        raise RemoteError("ssh timed out after %d seconds" % timeout)
    finally:
        selector.close()
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        proc.stdout.close()
        proc.stderr.close()
    return returncode, b"".join(chunks[proc.stdout]), b"".join(chunks[proc.stderr])


def get_remote_authorized_keys(host, config_path=None):
    """Read ~/.ssh/authorized_keys on host over ssh and parse it."""
    validate_destination(host)
    ssh_path = shutil.which("ssh")
    if not ssh_path:
        raise RemoteError("ssh client not found; install OpenSSH to use --host")
    try:
        code, out, err = run_bounded(ssh_command(ssh_path, host, config_path))
    except OSError as exc:
        raise RemoteError("could not run ssh: %s" % exc.strerror)
    message = " ".join(
        sanitize(line).strip() for line in err.decode("utf-8", "replace").splitlines()
    ).strip()[:500]
    if code == 255:
        raise RemoteError("ssh to %s failed: %s" % (host, message or "connection error"))
    if code != 0:
        raise RemoteError("could not read ~/.ssh/authorized_keys on %s: %s"
                          % (host, message or "exit status %d" % code))
    return parse_authorized_keys(out.decode("utf-8", "replace").splitlines())


def match_keys(local_keys, deployed_keys):
    """Match local keys to deployed keys by key_data."""
    matches = {}
    for local in local_keys:
        matched = False
        for index, deployed in enumerate(deployed_keys):
            if local["key_data"] == deployed["key_data"]:
                matches[local["key_file"]] = {"status": "deployed", "index": index}
                matched = True
                break
        if not matched:
            matches[local["key_file"]] = {"status": "not_deployed", "index": None}

    return matches


def output_text(local_keys, deployed_keys, matches, config_hosts, args):
    """Print formatted text output."""
    username = get_username()
    print("ssh-pubkeys \u2014 key deployment map for %s" % sanitize(username))
    print("\u2500" * 60)
    print()

    # Local keys
    print("Local Keys (%d):" % len(local_keys))
    print("  %-24s %-10s %-51s %s" % ("KEY", "TYPE", "FINGERPRINT", "COMMENT"))
    print("  %s" % ("\u2500" * 100))
    for k in local_keys:
        print("  %-24s %-10s %-51s %s" % (
            sanitize(k["key_file"])[:24],
            sanitize(k["type"]),
            sanitize(k["fingerprint"]),
            sanitize(k["comment"])[:40],
        ))
    print()

    # Deployed keys
    host = getattr(args, "host", None)
    where = sanitize(host) if host else "this machine"
    print("Deployed to %s (authorized_keys: %d keys):" % (where, len(deployed_keys)))
    for dk in deployed_keys:
        matched_local = None
        for lk in local_keys:
            if lk["key_data"] == dk["key_data"]:
                matched_local = lk
                break
        if matched_local:
            print("  \u2713 %-24s \u2014 matches local key \"%s\"  (last used: %s)" % (
                sanitize(matched_local["key_file"]),
                sanitize(matched_local["comment"]),
                matched_local["last_used"],
            ))
        else:
            print("  ? unknown                  \u2014 %s %s \u2014 \"%s\"" % (
                sanitize(dk["type"]),
                sanitize(dk["fingerprint"]),
                sanitize(dk["comment"]),
            ))
    print()

    # Key usage summary
    if local_keys:
        print("Key Usage:")
        for lk in local_keys:
            deployed = matches.get(lk["key_file"], {}).get("status") == "deployed"
            status = "deployed \u2713" if deployed else "NOT deployed \u2717"
            print("  %-24s (%-7s) \u2192 %s" % (
                sanitize(lk["comment"] or lk["key_file"])[:24], sanitize(lk["type"]), status))

    # SSH config hosts
    if config_hosts and not host:
        print()
        print("SSH Config Hosts (%d):" % len(config_hosts))
        for h in config_hosts:
            hostname = h["hostname"] or h["host"]
            user = h["user"] or "?"
            idf = os.path.basename(h["identity_file"]) if h["identity_file"] else "(default)"
            print("  %-15s \u2192 %s@%s  [identity: %s]" % (
                sanitize(h["host"]), sanitize(user), sanitize(hostname), sanitize(idf)))


def output_json(local_keys, deployed_keys, matches, config_hosts, host=None):
    """Print JSON output."""
    data = {
        "username": get_username(),
        "deployed_on": host or "localhost",
        "local_keys": local_keys,
        "deployed_keys": deployed_keys,
        "matches": {
            k: v["status"] for k, v in matches.items()
        },
        "ssh_config_hosts": config_hosts,
    }
    print(json.dumps(data, indent=2, default=str))


class Parser(argparse.ArgumentParser):
    """argparse with the house usage-error format: "ssh-pubkeys: <message>", exit 2."""

    def error(self, message):
        self.exit(2, "%s: %s\nRun '%s --help' for usage.\n" % (PROG, message, PROG))


class TextAction(argparse.Action):
    """Print a fixed text to stdout and exit 0."""

    text = ""

    def __init__(self, option_strings, dest=argparse.SUPPRESS, default=argparse.SUPPRESS, help=None):
        super().__init__(option_strings, dest=dest, default=default, nargs=0, help=help)

    def __call__(self, parser, namespace, values, option_string=None):
        sys.stdout.write(self.text)
        parser.exit(0)


class HelpAction(TextAction):
    """Print the help text and exit."""

    text = HELP_TEXT


class VersionAction(TextAction):
    """Print the version banner and exit."""

    text = VERSION_TEXT


def build_parser():
    # The help text is HELP_TEXT; argparse's own help and usage are not used.
    parser = Parser(prog=PROG, add_help=False)
    parser.add_argument("--config", "-c")
    parser.add_argument("--host", "-H")
    parser.add_argument("--json", "-j", action="store_true")
    # Accepted for compatibility (fingerprints are always computed); not in the help.
    parser.add_argument("--fingerprint", action="store_true")
    parser.add_argument("--help", "-h", action=HelpAction)
    parser.add_argument("--version", "-V", action=VersionAction)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)

    if args.config and not os.path.isfile(os.path.expanduser(args.config)):
        print("Error: SSH config not found: %s" % sanitize(args.config), file=sys.stderr)
        sys.exit(1)
    config_path = os.path.expanduser(args.config) if args.config else None
    config_hosts = parse_ssh_config(config_path)
    local_keys = get_local_keys()

    if args.host:
        config_hosts = [h for h in config_hosts if args.host in h["patterns"]]
        try:
            deployed_keys = get_remote_authorized_keys(args.host, config_path)
        except RemoteError as exc:
            print("Error: %s" % exc, file=sys.stderr)
            sys.exit(1)
    else:
        deployed_keys = get_authorized_keys() or []

    matches = match_keys(local_keys, deployed_keys)

    if args.json:
        output_json(local_keys, deployed_keys, matches, config_hosts, host=args.host)
    else:
        output_text(local_keys, deployed_keys, matches, config_hosts, args)


def run():
    try:
        main()
    except BrokenPipeError:
        # The reader went away (e.g. piped into head); exit quietly.
        try:
            sys.stdout = open(os.devnull, "w")
        except OSError:
            pass
        sys.exit(0)
    except KeyboardInterrupt:
        sys.exit(130)


if __name__ == "__main__":
    run()
