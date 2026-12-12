# hass_ecovacs-bumper

Home Assistant add-on for Ecovacs local backend. This is a personal project. The repository has been created for personal use and for future reference only.

This is a Home Assistant add-on that installs a local [Bumper](https://github.com/bmartin5692/bumper) server, allowing you to manage Ecovacs vacuum cleaners locally. For more information, please refer to the original project repository created by the author: https://github.com/bmartin5692/bumper

## Installation

**From the add-on store (recommended).** In Home Assistant go to *Settings → Add-ons → Add-on Store → ⋮ → Repositories*, add `https://github.com/Condorello/hass_ecovacs-bumper`, then install **Ecovacs Bumper**.

**As a local add-on.** Download the `ecovacs_bumper` folder as-is and upload it to Home Assistant inside the `/addons` directory. The add-on will then be available for installation.

## Configuration

After installation, set the `announce_ip` option to the local IP address of Home Assistant. The specified ports must not be changed, as the robot operates on those ports.

Bumper requires TLS certificates and a directory to store its database. The add-on keeps them in the Home Assistant configuration folder:

```
/config/ecovacs_bumper/certs
/config/ecovacs_bumper/data
```

The first directory holds the certificates, the second one is used to store the local database (and `logs`, when file logging is enabled). If the certificates are missing, the add-on generates them on first start (option `generate_certs`). You can also create them yourself, following https://bumper.readthedocs.io/en/latest/Create_Certs/, and put `ca.crt`, `bumper.crt` and `bumper.key` in the `certs` directory.

See [`ecovacs_bumper/DOCS.md`](ecovacs_bumper/DOCS.md) for all the options, the DNS setup and how to connect the Home Assistant Ecovacs integration, and [`ecovacs_bumper/CHANGELOG.md`](ecovacs_bumper/CHANGELOG.md) for the changes.
