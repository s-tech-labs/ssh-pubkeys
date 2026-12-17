ssh-pubkeys 0.1.1
SSH public key deployment scanner. Maps local keys to deployed keys across
your machines.

Reads your local SSH keys (~/.ssh/*.pub) and authorized_keys, then produces a
deployment map showing which keys are deployed where. Shows key type (ED25519,
RSA, ECDSA), fingerprint, comment, and approximate last-used date (from the
private key's access time). Matches local keys against deployed keys to
identify gaps. Useful for SSH audits, key rotation, and answering 'which
servers have my deploy key?'

  Version:   0.1.1
  Language:  Python
  Platform:  Linux, with Python 3.10 or newer
  Licence:   MIT
  Manual:    https://labs.stech-sol.com/tools/ssh-pubkeys
  Source:    https://github.com/s-tech-labs/ssh-pubkeys

FEATURES
  - Local key discovery from ~/.ssh/*.pub with fingerprint extraction
  - Authorized keys scanning on this machine or a remote host (--host)
  - Deployment map: matching local keys against deployed keys
  - Key type, fingerprint, comment, and last-used date display
  - JSON output for integration with audit tooling

INSTALL
  curl -LO https://labs.stech-sol.com/downloads/ssh-pubkeys/0.1.1/ssh-pubkeys_0.1.1.tar.gz
  tar xzf ssh-pubkeys_0.1.1.tar.gz
  chmod +x ssh-pubkeys/ssh-pubkeys.py
  sudo ln -s $PWD/ssh-pubkeys/ssh-pubkeys.py /usr/local/bin/ssh-pubkeys

  Check the download against the published SHA-256 checksums:
    curl -LO https://labs.stech-sol.com/downloads/ssh-pubkeys/0.1.1/ssh-pubkeys_0.1.1_checksums.txt
    sha256sum --check --ignore-missing ssh-pubkeys_0.1.1_checksums.txt

USAGE
  ssh-pubkeys v0.1.1 — SSH public key deployment scanner. Maps local keys to deployed keys across your machines.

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

REQUIREMENTS
  - Python 3.10 or newer, standard library only.
  - Dependencies: stdlib + ssh client (system, only for --host) — hashlib,
    base64, subprocess

BUILD FROM SOURCE
  git clone https://github.com/s-tech-labs/ssh-pubkeys.git
  cd ssh-pubkeys
  chmod +x ssh-pubkeys.py
  ./ssh-pubkeys.py --version

TEST
  python3 -m unittest -v

LICENCE
  MIT. Copyright (c) 2026 S-Tech Solutions. See LICENSE.

---
Part of S-Tech Labs (https://labs.stech-sol.com), the open source side of
S-Tech Solutions (https://stech-sol.com). For work bigger than a small tool,
Corporate IO (https://corporate-io.com) is S-Tech's custom software house.
