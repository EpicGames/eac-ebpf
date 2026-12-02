# Easy Anti-Cheat eBPF

The eBPF components of the Easy Anti-Cheat Linux client, published to satisfy the source distribution requirements of the GNU General Public License, version 2.

## Building

```sh
cd Kernel
make
```

`vmlinux.h` is not kept in this repository. The build generates it from the running kernel's BTF, which requires a kernel built with `CONFIG_DEBUG_INFO_BTF`.

Building needs `clang`, `bpftool` and the libbpf headers. Shipped builds use bpftool v7.7.0 with its vendored libbpf 1.7.0.

## Shipped versions

Each shipped build of the Easy Anti-Cheat Linux client names, in its third-party notices, the commit here that its bundled eBPF program was built from. This section maps those commits to tags, so the source matching a given release can be found without reading the notices file.

| Tag    | Commit  | First shipped |
|--------|---------|---------------|
| v0.1.0 | 4cceae9 | 2026-12-02    |

## Contributions

Epic Games does not accept contributions to this repository. The code is maintained internally and published here to meet the license's source distribution requirement.

## Security 

If you believe you've discovered a security vulnerability such as privilege escalation, please report it to us by either emailing security@epicgames.com, or directly submitting it to our HackerOne bug bounty program (https://hackerone.com/epicgames).

Because anti-cheat systems are designed to detect and respond to cheating as part of normal operations, individual cheats are not considered security vulnerabilities. Novel cheating techniques may be considered vulnerabilities. See our HackerOne program rules and scope for more details.

## License

Licensed under the GNU General Public License, version 2 only (`GPL-2.0-only`). See [LICENSE](./LICENSE) for the full text.

`Kernel/ProcessProtectionEvents.h` is dual licensed under `GPL-2.0-only OR MIT`. It defines the structures the eBPF program and Easy Anti-Cheat exchange, so it is also compiled into Easy Anti-Cheat itself, which uses it under the MIT option. See [LICENSE.MIT](./LICENSE.MIT) for the full text of that option.

On a machine with the Easy Anti-Cheat Linux client installed, these notices are also written to disk at `/var/lib/easyanticheat_eos/THIRD-PARTY-NOTICES.txt`, naming the commit here that the installed build's embedded program was compiled from.

Copyright Epic Games, Inc. All Rights Reserved. Epic, Epic Games, Easy Anti-Cheat, and their respective logos are trademarks or registered trademarks of Epic Games, Inc. in the United States of America and elsewhere.
