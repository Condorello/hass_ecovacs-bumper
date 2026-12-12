# Changelog

## 0.3.2

- Fix: Bumper crashed on start with `ModuleNotFoundError: No module named 'passlib'`. Bumper imports `passlib` directly but does not list it in its requirements, and recent `amqtt` versions no longer install it. It is now installed explicitly.
- The expired-certificate warning no longer states that robots cannot connect, and now says how to renew the certificate.

## 0.3.1

- Fix: the image failed to build on current Home Assistant Supervisor versions with `base name (${BUILD_FROM}) should not be blank`. The Supervisor no longer passes `BUILD_FROM` (`build.yaml` is deprecated), so the Dockerfile now sets the base image itself (`ghcr.io/home-assistant/base:latest`). A `BUILD_FROM` passed in by older Supervisors is still honoured.

## 0.3.0

- Certificates, database and logs are now stored in the Home Assistant configuration folder, in `/config/ecovacs_bumper/` (`certs`, `data`, `logs`), instead of `/addon_configs/ecovacs_bumper/`. The add-on now maps `homeassistant_config` (mounted at `/homeassistant`).
- On first start, existing `certs` and `data` from the old location are copied to the new one, if the new one is empty. The old files are not deleted or modified.
- Clear error if the Home Assistant configuration folder is not mounted or is read-only.

## 0.2.0

- The add-on options (`announce_ip`, `listen`, `debug`, `log_to_stdout`) are now actually passed to Bumper. Before, `run.sh` ignored them.
- New option `generate_certs` (default on): if `ca.crt`, `bumper.crt` or `bumper.key` are missing, a CA and a server certificate are generated on first start. Existing certificates are never overwritten.
- New options `proxy_mqtt` and `proxy_web` to enable Bumper's (experimental) proxy mode.
- `announce_ip` and `listen` are validated, with a clear error in the add-on log instead of a robot that silently cannot connect.
- Warning in the log when the server certificate has expired or expires within 30 days.
- Without `log_to_stdout`, log files are now written to `/addon_configs/ecovacs_bumper/logs` instead of a temporary folder inside the container.
- Defaults: `log_to_stdout` is now on (so logs show up in the add-on Log tab) and `debug` is now off. Only new installations are affected; saved options are kept.
- Dockerfile: added the `openssl` command line tool, removed the debug-only build steps.
- Added `repository.yaml` (install by repository URL), `DOCS.md` and English/Italian option translations.

## 0.1.5 and earlier

Initial versions of the add-on.
