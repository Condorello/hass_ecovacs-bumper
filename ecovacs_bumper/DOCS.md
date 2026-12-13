# Ecovacs Bumper

This add-on runs [Bumper](https://github.com/DeebotUniverse/bumper) (the actively maintained DeebotUniverse fork), a local replacement for the Ecovacs cloud, so that Ecovacs robots can be controlled from Home Assistant without leaving your network.

## Quick start

1. **Set `announce_ip`** in the add-on Configuration tab to the local IP address of Home Assistant. This is the only required option. The robots are told to connect to this address.
2. **Make sure port 443 is free** on the Home Assistant host (see *Port 443*). The add-on publishes it itself.
3. **Start the add-on.** On the first start the certificates are generated automatically (see below). The add-on log shows what it is doing.
4. **Redirect the Ecovacs domains to Home Assistant** in your DNS (see below).
5. **Trust the CA certificate** on the device running the Ecovacs app (see below), and add the Ecovacs integration in Home Assistant (see below).

## Options

| Option | Default | Description |
| --- | --- | --- |
| `announce_ip` | _(empty)_ | Local IPv4 address of Home Assistant. Required. Cannot be `0.0.0.0`. |
| `listen` | `0.0.0.0` | IPv4 address the servers listen on. |
| `debug` | `false` | Debug log level (add-on Log tab). It also logs, for every connection on port 443, the name the robot asked for and the TLS ciphers it offers (see *Connection problems*). |
| `cert_key_type` | `rsa` | Key type of the generated certificates: `rsa` or `ec`. RSA is accepted by the widest range of robots. When you change it, the existing certificates are set aside and new ones are generated (see *Certificates*). |
| `legacy_tls` | `false` | Also accept old TLS cipher suites (SHA-1, no forward secrecy) from clients. Turn it on only if the log shows `NO_SHARED_CIPHER` (see *Connection problems*). TLS 1.0 and 1.1 stay disabled. |
| `proxy_mqtt` | `false` | Experimental. Also forward MQTT traffic to the official Ecovacs servers. |
| `proxy_web` | `false` | Experimental. Also forward web requests to the official Ecovacs servers. |

## Ports

| Port | Purpose |
| --- | --- |
| 443/tcp | HTTPS **and** MQTT over TLS. The Ecovacs app and the robots call the Ecovacs domains on port 443, and some robots also speak MQTT over TLS on it. The add-on tells them apart by the server name of each connection (see *Port 443*). It must stay **443** on the Home Assistant IP, as in Bumper's own Docker setup (`-p 443:443 -p 8007:8007 -p 8883:8883 -p 5223:5223`). The add-on does not start while another service on the host already uses 443. |
| 8883/tcp | MQTT over TLS. The robots and the Home Assistant integration use this port, do not change it. |
| 5223/tcp | XMPP over TLS. The robots use this port, do not change it. |
| 8007/tcp | Web server over HTTP: web interface and the address used by the Home Assistant integration. |

## Port 443

The Ecovacs app and the robots always call the redirected Ecovacs domains on port 443, and DNS cannot change the port, so the add-on publishes 443 on the host and the port must stay 443. Bumper's own Docker image uses the same four ports (443, 5223, 8007, 8883).

Two kinds of traffic arrive on 443: HTTPS requests (the app, and robots asking for the web API) and, from some robots, MQTT over TLS. Bumper's web server cannot read MQTT, so a small router built into the add-on (`sni_router.py`) reads the server name (SNI) at the start of every TLS connection and forwards the connection, without decrypting it, to the right Bumper server, the same way Bumper's own `nginx.conf` does:

| Server name | Goes to |
| --- | --- |
| `mq*.ecovacs.*`, `mq*.ecouser.*`, `*.aliyuncs.com` MQTT hosts | MQTT broker (8883) |
| other `ecovacs.*`, `ecouser.*`, `aliyun.com`, `aliyuncs.com` names | web server (internal port 8443, not published) |
| no name, or anything else | MQTT broker (8883) |

With `debug` on, the log shows one line per connection with the name and the decision.

If another service on the Home Assistant host already uses 443 (a reverse proxy add-on, for example), the add-on cannot start. The simplest fix is to move that service to another port. If you cannot, change the host port of 443 in the add-on *Network* section (for example to 8444) and send the robots and phones to 443 of another machine, or use a destination NAT rule on your router or firewall from `<announce_ip>:443` to `<announce_ip>:8444`. These workarounds are not tested here.

Port 8007 (HTTP) is independent of this: the Home Assistant integration only uses 8007 and 8883.

## Files

Everything is stored in the Home Assistant configuration folder, in the `ecovacs_bumper` subfolder. You can browse it with the File editor, Samba or SSH add-ons, where it appears as `/config/ecovacs_bumper/` (inside this add-on it is mounted at `/homeassistant/ecovacs_bumper/`):

| Path | Content |
| --- | --- |
| `certs/` | `ca.crt`, `ca.key`, `ca.pem`, `bumper.crt`, `bumper.key` |
| `data/` | Bumper database (registered robots and clients) |

Logs are written to the add-on Log tab only. The add-on needs write access to the whole Home Assistant configuration folder (that is how Home Assistant maps it), but it only touches the `ecovacs_bumper` subfolder. The folder contains your private keys, so keep it out of public backups and repositories.

**Upgrading from 0.3.x.** Version 0.4.0 switched to a different Bumper, with a different certificate type and database. On the first start the old `certs`, `data` and `logs` folders are renamed to `certs.old-<date>`, `data.old-<date>` and `logs.old-<date>` (nothing is deleted, so you can remove them when you no longer need them) and Bumper starts clean. The robots must be connected again, and the new CA must be trusted again on your devices.

## Certificates

When `ca.crt`, `bumper.crt` or `bumper.key` are missing in `certs/`, Bumper creates a new CA (valid about 18 years) and a server certificate (valid 666 days) with the key type chosen in `cert_key_type` (RSA by default, which is what Bumper used before 0.4 and what robots expect most often). If you put your own three files there before the first start, they are used as they are.

If the key type of the existing `bumper.crt` differs from `cert_key_type` (for example after upgrading from 0.4.0 or 0.4.1, which generated EC certificates, or after you change the option), the add-on moves the `certs` folder to `certs.old-<date>` and Bumper creates a new CA and certificate. The log says so. Import the new `ca.crt` again on your devices. Switching the key type also switches the signature algorithm of the login tokens (RS256 for RSA, ES256 for EC) so that they stay consistent with the certificate.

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

## Connection problems

The robots are old embedded devices, and Python's TLS server is strict, so a robot sometimes fails the TLS handshake before it reaches Bumper. With `debug` on, the add-on log shows one line like this for every connection on port 443:

```
SNI router: 192.168.1.54:51234 SNI='mq-ww.ecouser.net' -> mqtt (127.0.0.1:8883)
SNI router: 192.168.1.54:51234 offers versions=[...] alpn=[...] ciphers=[...]
```

- **`BadHttpMethod` / `Invalid method encountered` with `MQTT` in the log.** The robot sent MQTT to the web server. This is what the SNI router prevents. If you still see it, check that the add-on is at least version 0.4.2 and that you did not change the 443 mapping in *Network*.
- **`SSL: NO_SHARED_CIPHER` in the log.** The robot and the add-on have no common cipher suite. First check `cert_key_type`: use `rsa`, then restart the add-on and import the new `ca.crt` again if it was regenerated. If the error remains, turn `legacy_tls` on and restart: the add-on then also accepts the old SHA-1 and non-forward-secret suites. The `offers ... ciphers=[...]` line in the debug log shows what the robot really offers. Please report it if it is a suite that `legacy_tls` does not cover. Leave `legacy_tls` off if you do not need it.
- **`SSL handshake failed` / `certificate unknown`.** The robot does not trust the CA of Bumper. Robots normally do not verify the certificate; an app on the phone does, so import `ca.crt` there.

## Troubleshooting

- **The add-on stops right after starting.** Read the last line of the log: it names the missing or invalid option. If the message says that host port 443 is already in use, see *Port 443*.
- **The robot does not connect.** Check that the Ecovacs domains resolve to the Home Assistant IP from the robot's network, that `announce_ip` is correct, and that ports 443, 8883 and 5223 are not blocked. Then turn on `debug` and read *Connection problems*.
- **Need more detail.** Turn on `debug` and restart.

More documentation is available in the [Bumper docs](https://github.com/DeebotUniverse/bumper/tree/main/docs).
