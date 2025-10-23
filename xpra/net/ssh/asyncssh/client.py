# This file is part of Xpra.
# Copyright (C) 2025 Antoine Martin <antoine@xpra.org>
# Xpra is released under the terms of the GNU GPL v2, or, at your option, any
# later version. See the file COPYING for details.

import os
import sys
import asyncio
from typing import Any, NoReturn, Coroutine
from collections.abc import Sequence

from xpra.net.ssh.asyncssh.util import keymd5, get_key_fingerprints, load_private_key, SSHSocketConnection
from xpra.scripts.main import InitException, InitExit, shellquote
from xpra.net.connect import host_target_string
from xpra.platform.paths import get_ssh_known_hosts_files
from xpra.platform.info import get_username
from xpra.util.parsing import TRUE_OPTIONS, str_to_bool
from xpra.scripts.pinentry import input_pass, confirm
from xpra.net.ssh.util import get_default_keyfiles
from xpra.net.bytestreams import SOCKET_TIMEOUT
from xpra.exit_codes import ExitCode
from xpra.util.io import stderr_print, umask_context
from xpra.common import noerr
from xpra.util.str_fn import csv
from xpra.util.env import envint, envbool, envfloat, first_time
from xpra.log import Logger

# pylint: disable=import-outside-toplevel

log = Logger("network", "ssh")

# Import asyncssh
try:
    import asyncssh
    from asyncssh import SSHClientConnection
except ImportError as e:
    log.warn("Warning: asyncssh not available")
    log.warn(" %s", e)
    asyncssh = None
    SSHClientConnection = None

# Configuration from environment
# SSH window size: 2^27 - 1 = 134217727 bytes (~128MB)
# This is the maximum data that can be sent before receiving acknowledgment
# Larger windows improve throughput on high-latency connections
WINDOW_SIZE = envint("XPRA_SSH_WINDOW_SIZE", 2 ** 27 - 1)
# Connection timeout in seconds
TIMEOUT = envint("XPRA_SSH_TIMEOUT", 60)

VERIFY_HOSTKEY = envbool("XPRA_SSH_VERIFY_HOSTKEY", True)
VERIFY_STRICT = envbool("XPRA_SSH_VERIFY_STRICT", False)
ADD_KEY = envbool("XPRA_SSH_ADD_KEY", True)
# Authentication mechanisms
NONE_AUTH = envbool("XPRA_SSH_NONE_AUTH", True)
PASSWORD_AUTH = envbool("XPRA_SSH_PASSWORD_AUTH", True)
AGENT_AUTH = envbool("XPRA_SSH_AGENT_AUTH", True)
KEY_AUTH = envbool("XPRA_SSH_KEY_AUTH", True)
PASSWORD_RETRY = envint("XPRA_SSH_PASSWORD_RETRY", 2)
SSH_AGENT = envbool("XPRA_SSH_AGENT", False)
BANNER = envbool("XPRA_SSH_BANNER", True)
assert PASSWORD_RETRY >= 0
LOG_FAILED_CREDENTIALS = envbool("XPRA_LOG_FAILED_CREDENTIALS", False)
TEST_COMMAND_TIMEOUT = envint("XPRA_SSH_TEST_COMMAND_TIMEOUT", 10)

MSYS_DEFAULT_PATH = os.environ.get("XPRA_MSYS_DEFAULT_PATH", "/mingw64/bin/xpra")
CYGWIN_DEFAULT_PATH = os.environ.get("XPRA_CYGWIN_DEFAULT_PATH", "/cygdrive/c/Program Files/Xpra/Xpra_cmd.exe")
DEFAULT_WIN32_INSTALL_PATH = "C:\\Program Files\\Xpra"

WIN32_REGISTRY_QUERY = "REG QUERY \"HKEY_LOCAL_MACHINE\\Software\\Xpra\" /v InstallPath"

AUTH_MODES: Sequence[str] = os.environ.get("XPRA_ASYNCSSH_AUTH_MODES", "none,agent,key,password").split(",")


class SSHProxyCommandConnection(SSHSocketConnection):
    """Connection through a ProxyCommand"""
    def __init__(self, ssh_channel, peername, target, info):
        super().__init__(ssh_channel, None, "", peername, target, info)
        self.process = None

    def error_is_closed(self, e) -> bool:
        p = self.process
        if p:
            # if the process has terminated, then the connection must be closed:
            if p[0].poll() is not None:
                return True
        return super().error_is_closed(e)

    def get_socket_info(self) -> dict[str, Any]:
        p = self.process
        if not p:
            return {}
        proc, _ssh, cmd = p
        return {
            "process": {
                "pid": proc.pid,
                "returncode": proc.returncode,
                "command": cmd,
            }
        }

    def close(self) -> None:
        try:
            super().close()
        except OSError:
            log("SSHProxyCommandConnection.close()", exc_info=True)


def load_ssh_config() -> Any | None:
    """
    Load SSH configuration from standard locations.

    Checks /etc/ssh/ssh_config and ~/.ssh/config.

    Returns:
        AsyncSSH config object or None if loading fails
    """
    if not asyncssh:
        return None

    etc = "etc" if sys.prefix == "/usr" else sys.prefix + "/etc"
    config_paths = [
        f"{etc}/ssh/ssh_config",
        os.path.expanduser("~/.ssh/config"),
    ]

    # asyncssh can load config directly
    # We'll return the config object for use in connections
    try:
        # asyncssh.read_config() returns an SSHClientConfig object
        return asyncssh.read_config(config_paths)
    except Exception as e:
        log("load_ssh_config()", exc_info=True)
        log.error("Error loading SSH config:")
        log.estr(e)
        return None


def connect_to(display_desc: dict) -> SSHSocketConnection:
    """
    Main entry point for SSH connections using asyncssh.
    This function bridges async asyncssh with synchronous xpra code.
    """
    log("connect_to(%s)", display_desc)

    if not asyncssh:
        raise InitExit(ExitCode.SSH_FAILURE, "asyncssh is not available")

    # Extract connection parameters
    host: str = display_desc["host"]
    port: int = display_desc.get("port", 0) or 22
    default_username = get_username()
    username = display_desc.get("username", "") or default_username
    password: str = display_desc.get("password", "")
    remote_xpra = display_desc["remote_xpra"]
    proxy_command: Sequence[str] = display_desc["proxy_command"]
    socket_dir: str = display_desc.get("socket_dir", "")
    display: str = display_desc.get("display", "")
    display_as_args: list[str] = display_desc["display_as_args"]
    asyncssh_config: dict = display_desc.copy()
    asyncssh_config.update(display_desc.get("asyncssh-config", {}))
    # Also check for old "paramiko-config" key for backward compatibility
    asyncssh_config.update(display_desc.get("paramiko-config", {}))

    def fail(msg: str) -> NoReturn:
        log("connect_to(%s)", display_desc, exc_info=True)
        raise InitExit(ExitCode.SSH_FAILURE, msg) from None

    # Load SSH config
    ssh_config = load_ssh_config()

    def configvalue(key: str, default_value: str | int | list = None) -> Any:
        # Check explicit config first
        if asyncssh_config and key in asyncssh_config:
            return asyncssh_config.get(key)
        # Then check SSH config if available
        if ssh_config and hasattr(ssh_config, 'get'):
            value = ssh_config.get(host, key)
            if value is not None:
                return value
        return default_value

    def configbool(key: str, default_value=True) -> bool:
        return str_to_bool(configvalue(key, default_value), default_value)

    def get_keyfiles(config_name="key") -> list[str]:
        keyfiles: list[str] = []
        # Get from asyncssh_config
        keyfile = asyncssh_config.get(config_name, "")
        if keyfile:
            keyfiles.append(keyfile)
        # Get from SSH config
        if ssh_config:
            identity_files = ssh_config.get(host, "identityfile") or []
            if isinstance(identity_files, str):
                identity_files = [identity_files]
            keyfiles.extend(identity_files)
        # Add default keyfiles
        if not configbool("identitiesonly", False):
            keyfiles += get_default_keyfiles()
        return keyfiles

    # Override port if specified in config or display_desc
    config_port = configvalue("port", port)
    if config_port:
        try:
            port = int(config_port)
        except (TypeError, ValueError):
            raise InitExit(ExitCode.SSH_FAILURE, f"invalid ssh port specified: {config_port!r}") from None

    # Check for ProxyJump in SSH config (issue #3745)
    proxyjump = configvalue("proxyjump", "")
    if proxyjump:
        log("found proxyjump=%r for host %r", proxyjump, host)
        # asyncssh supports tunnel parameter with comma-separated hosts
        # ProxyJump format: user@host:port or just host
        # We need to format it for asyncssh tunnel parameter
        # asyncssh tunnel accepts: "user@host:port" or comma-separated list
        return connect_with_proxyjump(display_desc, proxyjump, host, port, username, password,
                                      proxy_command, remote_xpra, socket_dir, display_as_args,
                                      asyncssh_config, ssh_config, get_keyfiles)

    # Check for ProxyCommand
    proxycommand = configvalue("proxycommand", "")
    if proxycommand:
        log("found proxycommand=%r for host %r", proxycommand, host)
        return connect_with_proxycommand(display_desc, proxycommand, host, port, username, password,
                                         proxy_command, remote_xpra, socket_dir, display_as_args,
                                         asyncssh_config, get_keyfiles)

    # Check for explicit proxy_host in display_desc
    if "proxy_host" in display_desc:
        return connect_with_proxy_host(display_desc, host, port, username, password,
                                       proxy_command, remote_xpra, socket_dir, display_as_args,
                                       asyncssh_config, get_keyfiles, default_username)

    # Plain direct connection
    keys = get_keyfiles()
    auth_modes = get_auth_modes(asyncssh_config, password)
    log("authentication modes=%s", auth_modes)

    # Create connection using asyncio
    conn = asyncio_run(do_connect_direct(
        host, port, username, password, keys, auth_modes,
        proxy_command, remote_xpra, socket_dir, display_as_args,
        asyncssh_config, display_desc
    ))

    conn.target = host_target_string("ssh", username, host, port, display)
    conn.timeout = SOCKET_TIMEOUT
    log("asyncssh.client.connect_to(%s)=%s", display_desc, conn)
    return conn


def connect_with_proxyjump(display_desc: dict, proxyjump: str, host: str, port: int, username: str, password: str,
                            proxy_command: Sequence[str], remote_xpra: Sequence[str], socket_dir: str, display_as_args: Sequence[str],
                            asyncssh_config: dict[str, Any], ssh_config: Any, get_keyfiles_fn) -> SSHSocketConnection:
    """
    Handle ProxyJump connections for multi-hop SSH tunneling (issue #3745).

    Args:
        display_desc: Display descriptor dictionary with connection details
        proxyjump: ProxyJump string (format: user@host:port or comma-separated list)
        host: Target SSH server hostname
        port: Target SSH server port
        username: SSH username for target host
        password: SSH password (if any)
        proxy_command: Command to run on remote host
        remote_xpra: Xpra command to execute on remote host
        socket_dir: Socket directory on remote host
        display_as_args: Display arguments
        asyncssh_config: AsyncSSH configuration dictionary
        ssh_config: SSH config object
        get_keyfiles_fn: Function to retrieve SSH keyfiles

    Returns:
        SSHSocketConnection object configured for target host
    """
    log("connecting via ProxyJump: %s", proxyjump)

    # asyncssh supports comma-separated tunnel hosts
    # Format: user@host:port,user@host2:port2,...
    tunnel = proxyjump

    keys = get_keyfiles_fn()
    auth_modes = get_auth_modes(asyncssh_config, password)

    conn = asyncio_run(do_connect_with_tunnel(
        host, port, username, password, keys, auth_modes,
        tunnel, proxy_command, remote_xpra, socket_dir, display_as_args,
        asyncssh_config, display_desc
    ))

    conn.target = host_target_string("ssh", username, host, port, display_desc.get("display", ""))
    conn.timeout = SOCKET_TIMEOUT
    return conn


def connect_with_proxycommand(display_desc: dict, proxycommand: str, host: str, port: int, username: str, password: str,
                               proxy_command: Sequence[str], remote_xpra: Sequence[str], socket_dir: str, display_as_args: Sequence[str],
                               asyncssh_config: dict[str, Any], get_keyfiles_fn) -> SSHProxyCommandConnection:
    """
    Handle SSH connections via ProxyCommand.

    Args:
        display_desc: Display descriptor dictionary with connection details
        proxycommand: ProxyCommand string from SSH config
        host: Target SSH server hostname
        port: Target SSH server port
        username: SSH username
        password: SSH password (if any)
        proxy_command: Command to run on remote host
        remote_xpra: Xpra command to execute on remote host
        socket_dir: Socket directory on remote host
        display_as_args: Display arguments
        asyncssh_config: AsyncSSH configuration dictionary
        get_keyfiles_fn: Function to retrieve SSH keyfiles

    Returns:
        SSHProxyCommandConnection object
    """
    log("connecting via ProxyCommand: %s", proxycommand)

    keys = get_keyfiles_fn()
    auth_modes = get_auth_modes(asyncssh_config, password)

    conn = asyncio_run(do_connect_with_proxycommand(
        host, port, username, password, keys, auth_modes,
        proxycommand, proxy_command, remote_xpra, socket_dir, display_as_args,
        asyncssh_config, display_desc
    ))

    conn.target = host_target_string("ssh", username, host, port, display_desc.get("display", ""))
    conn.timeout = SOCKET_TIMEOUT
    return conn


def connect_with_proxy_host(display_desc, host, port, username, password,
                             proxy_command, remote_xpra, socket_dir, display_as_args,
                             asyncssh_config, get_keyfiles_fn, default_username):
    """Handle explicit proxy_host connections"""
    proxy_host = display_desc["proxy_host"]
    proxy_port = int(display_desc.get("proxy_port", 22))
    proxy_username = display_desc.get("proxy_username", username) or default_username
    proxy_password = display_desc.get("proxy_password", password)

    # Build tunnel string for asyncssh
    tunnel = f"{proxy_username}@{proxy_host}:{proxy_port}"

    keys = get_keyfiles_fn()
    # TODO: proxy_keys for proxy host authentication not yet implemented
    # proxy_keys = get_keyfiles_fn("proxy_key")
    auth_modes = get_auth_modes(asyncssh_config, password)

    conn = asyncio_run(do_connect_with_tunnel(
        host, port, username, password, keys, auth_modes,
        tunnel, proxy_command, remote_xpra, socket_dir, display_as_args,
        asyncssh_config, display_desc
    ))

    to_str = host_target_string("ssh", username, host, port, display_desc.get("display", ""))
    proxy_str = host_target_string("ssh", proxy_username, proxy_host, proxy_port)
    conn.target = f"{to_str} via {proxy_str}"
    conn.timeout = SOCKET_TIMEOUT
    return conn


def get_auth_modes(asyncssh_config: dict[str, Any], password: str) -> list[str]:
    """
    Determine which authentication methods to use.

    Args:
        asyncssh_config: Configuration dictionary
        password: Password if provided

    Returns:
        List of authentication method names
    """
    def configvalue(key: str):
        if asyncssh_config and key in asyncssh_config:
            return asyncssh_config.get(key)
        return None

    def configbool(key: str, default_value=True) -> bool:
        return str_to_bool(configvalue(key), default_value)

    auth_str = configvalue("auth")
    if auth_str:
        return auth_str.split("+")

    auth = []
    identitiesonly = configbool("identitiesonly", False)
    if not identitiesonly:
        if configbool("noneauthentication", NONE_AUTH):
            auth.append("none")
        if password and configbool("passwordauthentication", PASSWORD_AUTH):
            auth.append("password")
    if configbool("agentauthentication", AGENT_AUTH):
        auth.append("agent")
    if configbool("keyauthentication", KEY_AUTH):
        auth.append("key")
    if not identitiesonly and not password and configbool("passwordauthentication", PASSWORD_AUTH):
        auth.append("password")
    return auth


def asyncio_run(coro: Coroutine[Any, Any, Any]) -> Any:
    """
    Run an async coroutine and return the result.
    Bridge between async asyncssh and synchronous xpra.

    Args:
        coro: An async coroutine to execute

    Returns:
        The result of the coroutine execution

    Raises:
        InitExit: If connection timeout occurs

    Note: This creates a new event loop for each connection.
    For better performance, consider integrating with xpra's
    existing asyncio infrastructure (xpra/net/asyncio/thread.py).
    """
    # Check if there's already an event loop running
    try:
        loop = asyncio.get_running_loop()
        # We're in an async context, which shouldn't happen for this use case
        # but handle it anyway
        log.warn("Warning: asyncio event loop already running, this may cause conflicts with QUIC/uvloop")
        return loop.run_until_complete(coro)
    except RuntimeError:
        # No loop running, create a new one
        pass

    # Create new event loop and run the coroutine
    # TODO: Consider using xpra's existing event loop from xpra/net/asyncio/thread.py
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        # Add timeout to prevent hanging forever
        return loop.run_until_complete(asyncio.wait_for(coro, timeout=TIMEOUT))
    except asyncio.TimeoutError as e:
        log("SSH connection timeout", exc_info=True)
        raise InitExit(ExitCode.SSH_FAILURE, f"SSH connection timeout after {TIMEOUT}s") from e
    finally:
        # Close the loop and cleanup
        try:
            # Cancel any pending tasks
            pending = asyncio.all_tasks(loop)
            for task in pending:
                task.cancel()
            # Wait for task cancellation
            loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
        except Exception:
            log("Error cleaning up asyncio loop", exc_info=True)
        finally:
            loop.close()


async def do_connect_direct(host, port, username, password, keys, auth_modes,
                             proxy_command, remote_xpra, socket_dir, display_as_args,
                             asyncssh_config, display_desc):
    """
    Establish a direct SSH connection to the target host.

    Args:
        host: Target SSH server hostname
        port: Target SSH server port
        username: SSH username
        password: SSH password (if any)
        keys: List of private key file paths
        auth_modes: List of authentication methods
        proxy_command: Command to execute on remote host
        remote_xpra: Xpra command path on remote host
        socket_dir: Socket directory on remote host
        display_as_args: Display arguments
        asyncssh_config: AsyncSSH configuration dictionary
        display_desc: Display descriptor dictionary

    Returns:
        SSHSocketConnection object

    Raises:
        InitExit: If connection or remote command execution fails
    """
    # Build connection options
    options = build_connection_options(username, password, keys, auth_modes, asyncssh_config)

    # Connect
    try:
        conn = await asyncssh.connect(host, port, **options)
    except asyncssh.Error as e:
        log("SSH connection failed", exc_info=True)
        raise InitExit(ExitCode.SSH_FAILURE, f"SSH connection to {host}:{port} failed: {e}") from e

    # Run remote xpra command
    try:
        process = await run_remote_xpra(conn, proxy_command, remote_xpra, socket_dir, display_as_args, asyncssh_config)
    except Exception as e:
        log("Failed to run remote xpra command", exc_info=True)
        conn.close()
        raise InitExit(ExitCode.SSH_FAILURE, f"Failed to execute remote xpra: {e}") from e

    # Wrap in SSHSocketConnection - pass the connection too for cleanup
    peername = (host, port)
    ssh_conn = SSHSocketConnection(process, conn, "", peername, (host, port), {"host": host, "port": port})
    ssh_conn._ssh_connection = conn
    return ssh_conn


async def do_connect_with_tunnel(host, port, username, password, keys, auth_modes,
                                  tunnel, proxy_command, remote_xpra, socket_dir, display_as_args,
                                  asyncssh_config, display_desc):
    """
    Establish SSH connection through tunnel hosts (ProxyJump).

    Args:
        host: Target SSH server hostname
        port: Target SSH server port
        username: SSH username
        password: SSH password (if any)
        keys: List of private key file paths
        auth_modes: List of authentication methods
        tunnel: ProxyJump tunnel specification (comma-separated for multi-hop)
        proxy_command: Command to execute on remote host
        remote_xpra: Xpra command path on remote host
        socket_dir: Socket directory on remote host
        display_as_args: Display arguments
        asyncssh_config: AsyncSSH configuration dictionary
        display_desc: Display descriptor dictionary

    Returns:
        SSHSocketConnection object

    Raises:
        InitExit: If tunnel connection or remote command execution fails
    """
    # Build connection options
    options = build_connection_options(username, password, keys, auth_modes, asyncssh_config)

    # Add tunnel
    options['tunnel'] = tunnel

    # Connect
    try:
        conn = await asyncssh.connect(host, port, **options)
    except asyncssh.Error as e:
        log("SSH tunnel connection failed", exc_info=True)
        raise InitExit(ExitCode.SSH_FAILURE, f"SSH tunnel to {host}:{port} via {tunnel} failed: {e}") from e

    # Run remote xpra command
    try:
        process = await run_remote_xpra(conn, proxy_command, remote_xpra, socket_dir, display_as_args, asyncssh_config)
    except Exception as e:
        log("Failed to run remote xpra command via tunnel", exc_info=True)
        conn.close()
        raise InitExit(ExitCode.SSH_FAILURE, f"Failed to execute remote xpra: {e}") from e

    # Wrap in SSHSocketConnection
    peername = (host, port)
    ssh_conn = SSHSocketConnection(process, conn, "", peername, (host, port), {"host": host, "port": port})
    ssh_conn._ssh_connection = conn
    return ssh_conn


async def do_connect_with_proxycommand(host, port, username, password, keys, auth_modes,
                                        proxycommand, proxy_command, remote_xpra, socket_dir, display_as_args,
                                        asyncssh_config, display_desc):
    """
    Establish SSH connection through ProxyCommand.

    Args:
        host: Target SSH server hostname
        port: Target SSH server port
        username: SSH username
        password: SSH password (if any)
        keys: List of private key file paths
        auth_modes: List of authentication methods
        proxycommand: ProxyCommand string from SSH config
        proxy_command: Command to execute on remote host
        remote_xpra: Xpra command path on remote host
        socket_dir: Socket directory on remote host
        display_as_args: Display arguments
        asyncssh_config: AsyncSSH configuration dictionary
        display_desc: Display descriptor dictionary

    Returns:
        SSHSocketConnection object

    Raises:
        InitExit: If ProxyCommand connection or remote command execution fails
    """
    # Build connection options
    options = build_connection_options(username, password, keys, auth_modes, asyncssh_config)

    # Add proxy_command
    options['proxy_command'] = proxycommand

    # Connect
    try:
        conn = await asyncssh.connect(host, port, **options)
    except asyncssh.Error as e:
        log("SSH ProxyCommand connection failed", exc_info=True)
        raise InitExit(ExitCode.SSH_FAILURE, f"SSH connection via ProxyCommand failed: {e}") from e

    # Run remote xpra command
    try:
        process = await run_remote_xpra(conn, proxy_command, remote_xpra, socket_dir, display_as_args, asyncssh_config)
    except Exception as e:
        log("Failed to run remote xpra command via ProxyCommand", exc_info=True)
        conn.close()
        raise InitExit(ExitCode.SSH_FAILURE, f"Failed to execute remote xpra: {e}") from e

    # Wrap in SSHSocketConnection
    peername = (host, port)
    ssh_conn = SSHSocketConnection(process, conn, "", peername, (host, port), {"host": host, "port": port})
    ssh_conn._ssh_connection = conn
    return ssh_conn


def build_connection_options(username: str, password: str, keys: list[str],
                            auth_modes: list[str], asyncssh_config: dict[str, Any]) -> dict[str, Any]:
    """
    Build options dict for asyncssh.connect().

    Args:
        username: SSH username
        password: SSH password (if any)
        keys: List of private key file paths
        auth_modes: List of authentication methods to use
        asyncssh_config: Additional configuration options

    Returns:
        Dictionary of options for asyncssh.connect()
    """
    # Load known_hosts for host key verification
    known_hosts_files = get_ssh_known_hosts_files()

    options = {
        'username': username,
        'known_hosts': known_hosts_files if VERIFY_HOSTKEY else None,
    }

    # Add authentication options
    client_keys = []
    for keyfile in keys:
        key = load_private_key(keyfile)
        if key:
            client_keys.append(key)

    if client_keys:
        options['client_keys'] = client_keys

    if password:
        options['password'] = password

    # Agent authentication - asyncssh automatically uses SSH_AUTH_SOCK
    # No need to explicitly set agent_path

    # Preferred authentication methods
    # asyncssh uses different names than our auth_modes
    auth_methods = []
    for mode in auth_modes:
        if mode == "publickey" or mode == "key":
            auth_methods.append("publickey")
        elif mode == "password":
            auth_methods.append("password")
        elif mode == "keyboard-interactive":
            auth_methods.append("keyboard-interactive")
        elif mode == "none":
            pass  # asyncssh handles this automatically

    if auth_methods:
        options['preferred_auth'] = auth_methods

    return options


async def run_remote_xpra(conn, xpra_proxy_command, remote_xpra, socket_dir, display_as_args, asyncssh_config):
    """
    Execute xpra command on remote host and return the process.

    Args:
        conn: Active SSH connection
        xpra_proxy_command: Xpra command arguments to execute
        remote_xpra: List of possible xpra command paths
        socket_dir: Socket directory on remote host
        display_as_args: Additional display arguments
        asyncssh_config: AsyncSSH configuration dictionary

    Returns:
        AsyncSSH process object with stdin/stdout/stderr

    Note:
        Uses create_process() to execute the command asynchronously
    """
    # Determine xpra command
    xpra_cmd = await find_remote_xpra(conn, remote_xpra)

    # Build command
    cmd = f'"{xpra_cmd}" ' + ' '.join(shellquote(x) for x in xpra_proxy_command)
    if socket_dir:
        cmd += f' "--socket-dir={socket_dir}"'
    if display_as_args:
        cmd += " " + " ".join(shellquote(x) for x in display_as_args)

    log("executing remote command: %s", cmd)

    # Create process - this returns an SSHClientProcess
    # which has stdin, stdout, stderr attributes
    process = await conn.create_process(cmd)

    # Return the process object which will be wrapped by SSHSocketConnection
    return process


async def find_remote_xpra(conn, remote_xpra_list):
    """
    Find xpra executable on remote system.

    Detects the remote OS and searches for xpra command in the provided list.
    Handles platform-specific paths for Windows (MSYS2, Cygwin), and Unix systems.

    Args:
        conn: Active SSH connection
        remote_xpra_list: List of possible xpra command paths to try

    Returns:
        Path to xpra executable on remote system

    Note:
        Falls back to first item in remote_xpra_list or "xpra" if not found
    """
    # Detect OS
    result = await conn.run('echo $OSTYPE', check=False)
    osname = result.stdout.strip() if result.stdout else "unknown"

    log("remote OS: %s", osname)

    # Try each xpra command in the list
    for xpra_cmd in remote_xpra_list:
        if osname.startswith("msys") or osname.startswith("cygwin"):
            # Windows paths
            test_cmd = f'command -v "{xpra_cmd}"'
        else:
            # Unix-like
            test_cmd = f'command -v {xpra_cmd}'

        result = await conn.run(test_cmd, check=False)
        if result.exit_status == 0 and result.stdout:
            found_path = result.stdout.strip()
            log("found xpra at: %s", found_path)
            return found_path

    # Default fallback
    log.warn("Warning: could not find xpra command on remote host, using default")
    return remote_xpra_list[0] if remote_xpra_list else "xpra"
