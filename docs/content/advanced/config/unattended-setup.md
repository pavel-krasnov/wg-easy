---
title: Unattended Setup
---

If you want to run the setup without any user interaction, e.g. with a tool like Ansible, you can use these environment variables to configure the setup.

wg-easy uses these values to configure a new installation on its first start.

| Env                                     | Example                                        | Description                                               | Group |
| --------------------------------------- | ---------------------------------------------- | --------------------------------------------------------- | ----- |
| `INIT_ENABLED`                          | `true`                                         | Enables the below env vars                                | 0     |
| `INIT_USERNAME`                         | `admin`                                        | Sets admin username                                       | 1     |
| `INIT_PASSWORD` or `INIT_PASSWORD_FILE` | `Se!ureP%ssw` or `/run/secrets/admin_password` | Sets the admin password directly or reads it from a file  | 1     |
| `INIT_HOST`                             | `vpn.example.com`                              | Host clients will connect to                              | 1     |
| `INIT_PORT`                             | `51820`                                        | Port clients will connect to and wireguard will listen on | 1     |
| `INIT_DNS`                              | `1.1.1.1,8.8.8.8`                              | Sets global dns setting                                   | 2     |
| `INIT_IPV4_CIDR`                        | `10.8.0.0/24`                                  | Sets IPv4 cidr                                            | 3     |
| `INIT_IPV6_CIDR`                        | `2001:0DB8::/32`                               | Sets IPv6 cidr                                            | 3     |
| `INIT_ALLOWED_IPS`                      | `10.8.0.0/24,2001:0DB8::/32`                   | Sets global Allowed IPs                                   | 4     |

/// warning | Variables have to be used together

Supply every setting in a group. For the group 1 password, set exactly one of `INIT_PASSWORD` and `INIT_PASSWORD_FILE`. If you set `INIT_IPV4_CIDR`, you also have to set `INIT_IPV6_CIDR`.

If you want to skip the setup process, you have to configure group `1`

///

/// note | Security

The initial username and password is not checked for complexity. Make sure to set a long enough username and password. Otherwise, the user won't be able to log in.

Remove the setup variables after setup is complete. If you use `INIT_PASSWORD_FILE`, remove it from the container configuration when you remove the secret mount. wg-easy reads the file on every startup while the variable is set, even after setup is complete. See [Docker and Podman secrets](./optional-config.md#docker-and-podman-secrets) for file handling and a Compose example.

///

## Custom AmneziaWG 3.1 Initialization

To supply a complete custom AmneziaWG 3.1 server configuration on first startup instead of using automatic defaults/random headers, set `INIT_ENABLED=true`, activate AmneziaWG (`EXPERIMENTAL_AWG=true` with the `amneziawg` kernel module or `OVERRIDE_AUTO_AWG=awg`), and set `INIT_AWG_CUSTOM=true`.

When `INIT_AWG_CUSTOM` is `false` or omitted, upstream automatic initialization is preserved unchanged. When `INIT_AWG_CUSTOM=true`:

- All 20 mandatory parameters below are required. Missing or invalid values abort initialization atomically before any database changes are committed.
- `INIT_AWG_I1` through `INIT_AWG_I5` are optional and have no dependency on each other. Omit unused variables to leave them unset; explicitly setting one to an empty or whitespace-only string is rejected.
- All values are validated through the same shared Zod schemas used by the Admin Panel (including `Jmin <= Jmax`, canonical 32-byte base64 `HeaderProtectionKey`, `S1-S4 >= 12` when header protection is enabled, `H1-H4` bounds `1..2147483647`, and `0..65535` uint16 ranges).
- On already initialized databases (`setup_step = 0`), all `INIT_AWG_*` variables are ignored—even if missing or invalid—and are never parsed at module startup.
- Server-only/shared parameters (`S1-S4`, `H1-H4`, `HeaderProtectionKey`, `RandomTrailers`) are copied to client configs. Per-client defaults in `user_configs_table` and individual client overrides are never overwritten.

| Env                                 | Required | Accepted format                             |
| ----------------------------------- | -------- | ------------------------------------------- |
| `INIT_AWG_CUSTOM`                   | Yes      | `true` to enable custom initialization      |
| `INIT_AWG_JC`                       | Yes      | Integer `1`–`128`                           |
| `INIT_AWG_JMIN`                     | Yes      | Integer `0`–`1279` (`<= Jmax`)              |
| `INIT_AWG_JMAX`                     | Yes      | Integer `0`–`1280` (`>= Jmin`)              |
| `INIT_AWG_S1` – `INIT_AWG_S4`       | Yes      | Integer `12`–`1132` (with header key)       |
| `INIT_AWG_H1` – `INIT_AWG_H4`       | Yes      | Integer or `lower-upper` (`1`–`2147483647`) |
| `INIT_AWG_HEADER_PROTECTION_KEY`    | Yes      | Canonical 32-byte base64 key                |
| `INIT_AWG_RANDOM_TRAILERS`          | Yes      | `true`, `false`, `on`, or `off`             |
| `INIT_AWG_CONTENT_PADDING_ADDITION` | Yes      | Integer or `lower-upper` (`0`–`65535`)      |
| `INIT_AWG_REKEY_AFTER_TIME`         | Yes      | Integer or `lower-upper` (`0`–`65535`)      |
| `INIT_AWG_REKEY_TIMEOUT`            | Yes      | Integer or `lower-upper` (`0`–`65535`)      |
| `INIT_AWG_REJECT_AFTER_TIME`        | Yes      | Integer or `lower-upper` (`0`–`65535`)      |
| `INIT_AWG_KEEPALIVE_TIMEOUT`        | Yes      | Integer or `lower-upper` (`0`–`65535`)      |
| `INIT_AWG_MAX_HANDSHAKE_ATTEMPTS`   | Yes      | Integer or `lower-upper` (`0`–`65535`)      |
| `INIT_AWG_DISABLE_COOKIES`          | Yes      | `true`, `false`, `on`, or `off`             |
| `INIT_AWG_I1` – `INIT_AWG_I5`       | No       | Non-empty string without control chars      |

See `docker-compose.awg-custom.example.yml` in the repository root for a complete Docker Compose example.
