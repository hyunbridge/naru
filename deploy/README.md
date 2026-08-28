# Running Naru as a service

Use the systemd unit on hosts where a container runtime is not available or
would consume too much memory. It runs Naru under a dedicated user with bounded
resources and a read-only filesystem.

## Install

### Debian package

Install the package without starting an unconfigured edge, copy the example,
then fill in Supabase and ACME credentials:

```sh
sudo apt install ./naru_*.deb
sudo install -d -m 0700 /etc/naru
sudo install -m 0600 /usr/share/doc/naru/examples/naru.env /etc/naru/naru.env
sudoedit /etc/naru/naru.env
sudo systemctl enable --now naru
```

Package upgrades restart Naru only if it was already running. Removing or
purging the package deliberately preserves `/var/lib/naru`: it contains the
edge identity and authenticated session.

### Bare binary

```sh
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin naru
sudo install -m 0755 naru /usr/bin/naru
sudo install -d -m 0700 /etc/naru
sudo install -m 0600 naru.env /etc/naru/naru.env
sudo install -m 0644 naru.service /etc/systemd/system/naru.service
```

Move the identity and authenticated session when replacing a host:

```sh
sudo install -d -o naru -g naru -m 0700 /var/lib/naru
sudo cp -p /home/ubuntu/naru/data/identity.key /var/lib/naru/
sudo cp -p /home/ubuntu/naru/data/auth-session.json /var/lib/naru/
sudo chown naru:naru /var/lib/naru/identity.key /var/lib/naru/auth-session.json
```

Restart one edge at a time so the load balancer can drain it on `/readyz`:

```sh
sudo pkill -x naru
sudo systemctl daemon-reload
sudo systemctl enable --now naru
systemd-analyze security naru.service
```

## Troubleshooting

`MemoryDenyWriteExecute=` is the directive most likely to abort a service at
startup. Rust and aws-lc do not need writable-executable pages, but if Naru dies
immediately with no log line of its own, drop this one first and confirm.

`RestrictAddressFamilies=` includes `AF_NETLINK` deliberately. glibc's
`getaddrinfo` uses netlink to enumerate local addresses for RFC 3484 source
selection. Removing it breaks every upstream that is named rather than numbered,
and the failure looks like a network problem rather than a policy one.

## Filesystem isolation

`ProtectSystem=strict` leaves the host filesystem readable. To hide it, replace
that directive with:

```ini
TemporaryFileSystem=/:ro
BindReadOnlyPaths=/usr/bin/naru /etc/ssl/certs /etc/resolv.conf /etc/nsswitch.conf /usr/lib /lib
```

Add `/lib64` on x86_64. `StateDirectory=` is mounted after this and remains
writable.
