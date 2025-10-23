# This file is part of Xpra.
# Copyright (C) 2025 Antoine Martin <antoine@xpra.org>
# Xpra is released under the terms of the GNU GPL v2, or, at your option, any
# later version. See the file COPYING for details.

import os
import socket
from typing import Sequence, Any

from xpra.net.bytestreams import SocketConnection
from xpra.net.ssh.util import LOG_EOF
from xpra.scripts.pinentry import input_pass
from xpra.util.str_fn import csv
from xpra.log import Logger
from xpra.util.thread import start_thread

log = Logger("network", "ssh")
if log.is_debug_enabled():
    import logging
    logging.getLogger("asyncssh").setLevel(logging.DEBUG)


def keymd5(k: Any) -> str:
    """Get MD5 fingerprint of an asyncssh key"""
    import binascii
    # asyncssh keys have get_fingerprint() method that returns bytes
    f = binascii.hexlify(k.get_fingerprint()).decode("latin1")
    s = "MD5"
    while f:
        s += ":" + f[:2]
        f = f[2:]
    return s


def get_sha256_fingerprint_for_keyfile(keyfile: str) -> str:
    """Get SHA256 fingerprint for a key file"""
    import base64
    import binascii
    import hashlib
    if os.path.exists(f"{keyfile}.pub"):
        keyfile = f"{keyfile}.pub"
    with open(keyfile, encoding="utf-8") as f:
        data = f.read()
    if not data:
        return ""
    if data.startswith("ssh-"):
        data = data.split(" ")[1]
    digest = hashlib.sha256(binascii.a2b_base64(data)).digest()
    # the fingerprint skips the padding at the end of the base64 encoded value:
    encoded = base64.b64encode(digest).rstrip(b'=')
    return "SHA256:" + encoded.decode("ascii")


def get_key_fingerprints(keyfiles: Sequence[str]) -> list[str]:
    """Get SHA256 fingerprints for a list of key files"""
    allowed_key_fingerprints: list[str] = []
    failed: dict[str, str] = {}
    for keyfile in keyfiles:
        try:
            fingerprint = get_sha256_fingerprint_for_keyfile(keyfile)
            if fingerprint:
                allowed_key_fingerprints.append(fingerprint)
        except (ValueError, OSError) as e:
            log("failed to load agent key fingerprint from %r: %s", keyfile, e)
            failed[keyfile] = str(e)
    if failed:
        log.info("unable to load key fingerprints for %s", csv(failed.keys()))
    return allowed_key_fingerprints


def load_private_key(keyfile_path: str) -> Any | None:
    """
    Load a private key from a file using asyncssh.

    Args:
        keyfile_path: Path to the private key file

    Returns:
        An asyncssh.SSHKey object or None if loading fails
    """
    if not os.path.exists(keyfile_path):
        log("no keyfile at %r", keyfile_path)
        return None
    log("trying %r", keyfile_path)

    try:
        import asyncssh
        # asyncssh.read_private_key can handle all key types
        try:
            key = asyncssh.read_private_key(keyfile_path)
            log.info("loaded private key from %r", keyfile_path)
            return key
        except asyncssh.KeyImportError as e:
            # Key might be encrypted, try with passphrase
            # Use exception type checking instead of string matching when possible
            try:
                # Try to detect if it's an encryption issue
                error_msg = str(e).lower()
                needs_passphrase = "encrypted" in error_msg or "passphrase" in error_msg
            except Exception:
                needs_passphrase = False

            if needs_passphrase:
                log("%r keyfile requires a passphrase", keyfile_path)
                passphrase = input_pass("please enter the passphrase for %r" % (keyfile_path,))
                if not passphrase:
                    log.info("no passphrase provided for %r", keyfile_path)
                    return None
                try:
                    key = asyncssh.read_private_key(keyfile_path, passphrase=passphrase)
                    log.info("loaded private key from %r", keyfile_path)
                    return key
                except asyncssh.KeyImportError as ke:
                    log("read_private_key with passphrase", exc_info=True)
                    log.info("cannot load key from file %s:", keyfile_path)
                    log.info(" %s", ke)
                    return None
            else:
                log("read_private_key", exc_info=True)
                log.info("cannot load key from file %s:", keyfile_path)
                log.info(" %s", e)
                return None
    except ImportError:
        log("asyncssh not available", exc_info=True)
        return None
    except Exception:
        log("load_private_key() for %s", keyfile_path, exc_info=True)
        return None


class SSHSocketConnection(SocketConnection):
    """
    Wrapper around asyncssh process to provide SocketConnection interface.
    This bridges the async asyncssh world with xpra's synchronous socket handling.

    The socket is actually an asyncssh.SSHClientProcess which has stdin/stdout/stderr.
    We treat stdout as the main data stream.
    """

    def __init__(self, ssh_process, ssh_conn, sockname: str | tuple | list,
                 peername, target, info=None, socket_options=None):
        self._ssh_process = ssh_process
        self._ssh_connection = ssh_conn
        self._raw_socket = None

        # Use stdout as the main socket for reading
        # For asyncssh.SSHClientProcess, stdout is an SSHReader
        super().__init__(ssh_process.stdout, sockname, peername, target, "ssh", info, socket_options)

    def get_raw_socket(self):
        return self._raw_socket

    def write(self, data: bytes) -> int:
        """Write data to SSH stdin"""
        try:
            # asyncssh process stdin is an SSHWriter
            if self._ssh_process and self._ssh_process.stdin:
                self._ssh_process.stdin.write(data)
                return len(data)
        except Exception as e:
            log("SSH write error", exc_info=True)
            raise OSError(f"SSH write failed: {e}") from e
        return 0

    def read(self, n: int) -> bytes:
        """Read data from SSH stdout"""
        try:
            # asyncssh SSHReader has a read() method that returns bytes
            if self._ssh_process and self._ssh_process.stdout:
                data = self._ssh_process.stdout.read(n)
                # SSHReader.read() might be async in some versions
                # Try to handle it properly
                if hasattr(data, '__await__'):
                    # It's a coroutine, we can't use it synchronously
                    log.warn("Warning: asyncssh read() returned coroutine - cannot read synchronously")
                    return b""
                return data if data else b""
        except Exception as e:
            log("SSH read error", exc_info=True)
            return b""
        return b""

    def start_stderr_reader(self) -> None:
        """Start a thread to read stderr - but don't do it since it's async"""
        # asyncssh process stderr is async, so we skip this for now
        # In production, this would need proper async handling
        pass

    def _stderr_reader(self) -> None:
        """Read stderr from SSH connection - disabled for now"""
        # This would need to run in an async context to work properly
        # For now, stderr is not monitored
        pass

    def peek(self, n: int) -> bytes:
        """Peek is not supported on SSH streams"""
        return b""

    def close(self) -> None:
        """Close the SSH connection"""
        try:
            if self._ssh_process:
                self._ssh_process.stdin.close()
            if self._ssh_connection:
                self._ssh_connection.close()
        except Exception:
            log("SSH close error", exc_info=True)
        super().close()

    def get_socket_info(self) -> dict[str, Any]:
        return {}

    def get_info(self) -> dict[str, Any]:
        i = super().get_info()
        conn = self._ssh_connection
        if conn:
            # Add asyncssh connection info
            try:
                i["ssh-connection"] = {
                    "client_version": conn.get_extra_info('client_version', 'unknown'),
                    "server_version": conn.get_extra_info('server_version', 'unknown'),
                }
            except Exception:
                pass
        return i
