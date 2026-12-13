# Ecovacs Bumper

This add-on runs [Bumper](https://github.com/DeebotUniverse/bumper) (the actively maintained DeebotUniverse fork), a local replacement for the Ecovacs cloud, so that Ecovacs robots can be controlled from Home Assistant without leaving your network.

## Quick start

1. **Set `announce_ip`** in the add-on Configuration tab to the local IP address of Home Assistant. This is the only required option. The robots are told to connect to this address.
2. **Decide how port 443 reaches the add-on** (see *Port 443 and 8443*). The add-on publishes the HTTPS port on 8443, but the Ecovacs app and robots use 443.
3. **Start the add-on.** On the first start the certificates are generated automatically (see below). The add-on log shows what it is doing.
4. **Redirect the Ecovacs domains to Home Assistant** in your DNS (see below).
5. **Trust the CA certificate** on the device running the Ecovacs app (see below), and add the Ecovacs integration in Home Assistant (see below).

## Options

| Option | Default | Description |
| --- | --- | --- |
| `announce_ip` | _(empty)_ | Local IPv4 address of Home Assistant. Required. Cannot be `0.0.0.0`. |
| `listen` | `0.0.0.0` | IPv4 address the servers listen on. |
| `debug` | `false` | Debug log level (add-on Log tab). |
| `proxy_mqtt` | `false` | Experimental. Also forward MQTT traffic to the official Ecovacs servers. |
| `proxy_web` | `false` | Experimental. Also forward web requests to the official Ecovacs servers. |

## Ports

| Port | Purpose |
| --- | --- |
| 8443/tcp | Web server over HTTPS (port 443 inside the add-on). Published on **8443** by default because 443 is usually used by another service on the Home Assistant host. The Ecovacs app and robots call the Ecovacs domains on port 443, so read *Port 443 and 8443* below. |
| 8883/tcp | MQTT over TLS. The robots use this port, do not change it. |
| 5223/tcp | XMPP over TLS. The robots use this port, do not change it. |
| 8007/tcp | Web server over HTTP: web interface and the address used by the Home Assistant integration. |

## Port 443 and 8443

The web server answers HTTPS on port 443 inside the add-on, published on host port **8443** by default so that the add-on starts even when something else (a reverse proxy add-on, for example) already uses 443. The host port can be changed in the add-on *Network* section.

The Ecovacs app and the robots, however, always call the redirected Ecovacs domains on port **443**, and DNS cannot change the port. So whatever the domains resolve to must answer on 443 and pass the traffic to this add-on. Pick one:

1. **443 is free on the Home Assistant host.** In the add-on *Network* section set the HTTPS port to 443, then restart. Nothing else is needed.
2. **443 is used on the Home Assistant host.** Point the Ecovacs domains in DNS to another machine (or a container with its own IP) that listens on 443 and forwards the raw TCP connection to `<announce_ip>:8443`, for example with the `stream` module of nginx or with HAProxy in TCP mode. Do not terminate TLS there: Bumper must present its own certificate.
3. **A firewall or router that can redirect ports.** A destination NAT rule that sends `<announce_ip>:443` to `<announce_ip>:8443` for the robots and phones works too, but it also hides whatever uses 443 on that IP for those devices.

Port 8007 (HTTP) is independent of this: the Home Assistant integration only uses 8007 and 8883. According to Bumper's documentation, older robots look up their servers through `lbo.ecovacs.net:8007`. This part comes from reading Bumper's documentation and code, it has not been tested with a real robot.

## Files

Everything is stored in the Home Assistant configuration folder, in the `ecovacs_bumper` subfolder. You can browse it with the File editor, Samba or SSH add-ons, where it appears as `/config/ecovacs_bumper/` (inside this add-on it is mounted at `/homeassistant/ecovacs_bumper/`):

| Path | Content |
| --- | --- |
| `certs/` | `ca.crt`, `ca.key`, `ca.pem`, `bumper.crt`, `bumper.key` |
| `data/` | Bumper database (registered robots and clients) |

Logs are written to the add-on Log tab only. The add-on needs write access to the whole Home Assistant configuration folder (that is how Home Assistant maps it), but it only touches the `ecovacs_bumper` subfolder. The folder contains your private keys, so keep it out of public backups and repositories.

**Upgrading from 0.3.x.** Version 0.4.0 switched to a different Bumper, with a different certificate type and database. On the first start the old `certs`, `data` and `logs` folders are renamed to `certs.old-<date>`, `data.old-<date>` and `logs.old-<date>` (nothing is deleted, so you can remove them when you no longer need them) and Bumper starts clean. The robots must be connected again, and the new CA must be trusted again on your devices.

## Certificates

When `ca.crt`, `bumper.crt` or `bumper.key` are missing in `certs/`, Bumper creates a new CA (valid about 18 years) and a server certificate (valid 666 days). If you put your own three files there before the first start, they are used as they are.

- **Trust the CA.** Import `certs/ca.crt` on the devices that must trust Bumper, such as the phone running the Ecovacs app. Bumper's own [mobile app guide](https://github.com/DeebotUniverse/bumper/blob/main/docs/usage/mobile_app.md) lists the steps for iOS and Android (recent Android versions need extra steps).
- **Renewal.** The log shows a warning when the server certificate has expired or expires within 30 days. To renew it, stop the add-on, empty the `certs/` folder and start it again. This creates a **new CA**, so import `ca.crt` again on your devices.

## DNS

The robots find the servers by name, so the Ecovacs domains must resolve to the IP address of Home Assistant. In your DNS server (dnsmasq, Pi-hole, router, Unbound) override these domains and all their subdomains:

- `ecouser.com`
- `ecouser.net`
- `ecovacs.com`
- `ecovacs.net`

See Bumper's [DNS configuration](https://github.com/DeebotUniverse/bumper/blob/main/docs/getting_started/dns.md) for examples.

## Home Assistant integration

When adding the [Ecovacs integration](https://www.home-assistant.io/integrations/ecovacs/), choose the self-hosted instance and use:

| Field | Value |
| --- | --- |
| REST URL | `http://<announce_ip>:8007` |
| MQTT URL | `mqtts://<announce_ip>:8883` |
| Verify MQTT SSL certificate | disabled |
| Username / password | Any valid e-mail address and any string, since Bumper does not enforce authentication |

## Troubleshooting

- **The add-on stops right after starting.** Read the last line of the log: it names the missing or invalid option. If the message says that host port 8443 is already in use, change the HTTPS port in the add-on *Network* section.
- **The robot does not connect.** Check that the Ecovacs domains resolve to the Home Assistant IP from the robot's network, that `announce_ip` is correct, that ports 8883 and 5223 are not blocked, and that 443 reaches the add-on (see *Port 443 and 8443*).
- **Need more detail.** Turn on `debug` and restart.

More documentation is available in the [Bumper docs](https://github.com/DeebotUniverse/bumper/tree/main/docs).
