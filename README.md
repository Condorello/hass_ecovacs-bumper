# hass_ecovacs-bumper

Home Assistant add-on for Ecovacs local backend. This is a personal project. The repository has been created for personal use and for future reference only.

This is a Home Assistant add-on that installs a local [Bumper](https://github.com/DeebotUniverse/bumper) server (the actively maintained DeebotUniverse fork), allowing you to manage Ecovacs vacuum cleaners locally. For more information, please refer to the Bumper project: https://github.com/DeebotUniverse/bumper

## Installation

**From the add-on store (recommended).** In Home Assistant go to *Settings → Add-ons → Add-on Store → ⋮ → Repositories*, add `https://github.com/Condorello/hass_ecovacs-bumper`, then install **Ecovacs Bumper**.

**As a local add-on.** Download the `ecovacs_bumper` folder as-is and upload it to Home Assistant inside the `/addons` directory. The add-on will then be available for installation.

## Configuration

After installation, set the `announce_ip` option to the local IP address of Home Assistant. The specified ports must not be changed, as the robot operates on those ports.

Certificates and the local database are kept in the Home Assistant configuration folder:

```
/config/ecovacs_bumper/certs
/config/ecovacs_bumper/data
```

On first start Bumper generates the certificates by itself (RSA by default, option `cert_key_type`). You can also put your own `ca.crt`, `bumper.crt` and `bumper.key` in the `certs` directory before starting.

Port 443 is shared by HTTPS and MQTT over TLS: a small router inside the add-on sends each connection to the right Bumper server by server name. If a robot fails with `NO_SHARED_CIPHER`, see "Connection problems" in the documentation (`legacy_tls` option).

**Upgrading from 0.3.x:** the old certificates and database are set aside (renamed, not deleted), and the robots must be connected again. Port 443 of Home Assistant must be free (see "Port 443" in the documentation).

See [`ecovacs_bumper/DOCS.md`](ecovacs_bumper/DOCS.md) for all the options, the DNS setup and how to connect the Home Assistant Ecovacs integration, and [`ecovacs_bumper/CHANGELOG.md`](ecovacs_bumper/CHANGELOG.md) for the changes.
