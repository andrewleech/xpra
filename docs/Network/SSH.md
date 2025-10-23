# ![SSH](../images/icons/ssh.png) SSH Transport

See also [network](README.md)

***

## OpenSSH
With Posix servers already running an SSH server, xpra sessions can be accessed without any extra configuration. ie:
```
xpra attach ssh://USERNAME@HOST/DISPLAY
```
(the `DISPLAY` value may be omitted if the user only has a single active session)

Similarly, it is possible to start new sessions and connect to them in one command:
```
xpra seamless ssh://USERNAME@HOST/ --start=xterm
```

The sessions do not require any specific `bind` command line options: the default xpra configuration will already create unix domain sockets which are forwarded to the client by the SSH transport. Those sockets can be seen with `xpra list` on the server.

***

## Builtin SSH Server
This mode can be used to enable SSH connections on servers that do not include an SSH server by default (ie: MS Windows servers), or to use SSH authentication and encryption but without allowing full shell logins via SSH on the server system. (as the connection can only be used to connect to the xpra server)

The builtin SSH server is implemented using [paramiko](http://www.paramiko.org/).

This mode can be used with plain TCP sockets which end up being upgraded to SSH. The server also supports the `bind-ssh` option: these sockets will only allow SSH connections. ie:
```
xpra seamless --bind-ssh=0.0.0.0:10000 --start=xterm
```
The client can then connect to this port using ssh:
```
xpra attach ssh://HOST:10000/
```
The SSH server's private key must be accessible to the user running the xpra server. The filenames can be configured using the OpenSSH `IdentityFile` option or the `XPRA_SSH_DEFAULT_KEYFILES` environment variable. Otherwise, the server will try to open key files found in `~/.ssh/`)

Regular TCP sockets can also be upgraded to SSH.

For details, see [#1920](https://github.com/Xpra-org/xpra/issues/1920), use the `-d ssh` [debug logging flag](../Usage/Logging.md).

***

## Client

The client can either use the builtin ssh client (based on [asyncssh](https://github.com/ronf/asyncssh)), or an external tool. \
This can be configured using the `ssh` command line option. The default setting is `auto` which will use the builtin client if `asyncssh` is present and fallback to the platform's default external tool when it is not.

On most platforms the default external tool is the `ssh` command, but on MS Windows it is putty `plink`.

### `ssh`
This mechanism relies on [openssh](https://www.openssh.com/) on Posix systems, optionally using [sshpass](https://sourceforge.net/projects/sshpass/) to supply passwords via the command line or connection files.

Since this mechanism relies on executing the ssh client program, you can use the same command line options as you normally would and / or use the openssh configuration files for using tunnels, restricting ciphers, etc.
ie: `--ssh="ssh -x -c blowfish-cbc"`

The `--exit-ssh` switch controls whether the SSH transport is killed when the client terminates, this can be useful if openssh is set up to use connection sharing. (see [#203](https://github.com/Xpra-org/xpra/issues/203) for details)

### `plink`
On MS Windows, the installer will bundle the [tortoisesvn](https://tortoisesvn.net/) version of [PuTTY plink](https://www.chiark.greenend.org.uk/~sgtatham/putty/latest.html) which includes a more user-friendly GUI for host key confirmation and password input.

### Builtin SSH Client (asyncssh)

This backend is built into the client connection code and provides better diagnostics (using the `--debug=ssh` switch), and it provides a GUI for confirming host keys, entering key passphrases or passwords.

The builtin client supports standard OpenSSH configuration files (`~/.ssh/config`) including:
* **ProxyJump**: Multi-hop SSH tunneling through intermediate hosts (see [#3745](https://github.com/Xpra-org/xpra/issues/3745))
* **ProxyCommand**: Custom proxy commands
* **IdentityFile**: SSH key specifications
* Most standard SSH config options

The builtin client can accept configuration options in the command line.
After `--ssh=paramiko` (kept for backward compatibility), add a double-colon `:` and then one or more of the available options:
* `auth`: Specify the authentication methods used, in the order that they will be used.
  Available values: `agent`, `key`, `password`, `none`
  e.g.: `--ssh=paramiko:auth=agent+key`
* `stricthostkeychecking`: _See `man ssh_config` --> `StrictHostKeyChecking`_
  Available values: `yes (default)`, `no`
  e.g.: `--ssh=paramiko:stricthostkeychecking=no`

Multiple options can be given as a comma-separated string, e.g.: `--ssh=paramiko:auth=agent+key,stricthostkeychecking=no`

#### ProxyJump / Multi-Hop Tunneling

The builtin SSH client now supports ProxyJump for connecting through intermediate hosts. Simply configure it in your `~/.ssh/config`:

```
Host target-server
    HostName 192.168.1.100
    ProxyJump user@bastion-host.example.com
```

Then connect normally:
```
xpra attach ssh://target-server/
```

You can also specify comma-separated hosts for multi-hop tunneling:
```
Host target-server
    HostName 192.168.1.100
    ProxyJump user@jump1.example.com,user@jump2.example.com
```

### passwords

You can specify the password to use on the command line URI:
```
xpra attach ssh://USERNAME:PASSWORD@HOSTNAME/
```
But this exposes the password in the process list: [obfuscate passwords](https://github.com/Xpra-org/xpra/issues/3196)
