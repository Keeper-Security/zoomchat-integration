# Changelog

All notable changes to the Keeper Zoom Team Chat app are documented in this file.

## [1.1.0] - 2026-12-23

### Added

- OIDC support on Kubernetes. When running in Docker or Kubernetes, `localhost` / `127.0.0.1` in the Keeper service
  URL is rewritten to the `commander-zoom` service name. On Kubernetes, set `fsGroup: 1000` for mounted volumes so the
  non-root user can write to them.

## [1.0.0] - 2026-12-22

### Added

- Initial release: a Keeper chatbot for Zoom Team Chat, deployed as an admin-managed Zoom app.
  `/keeper request-record`, `/keeper request-folder`, `/keeper one-time-share`, `/keeper create-secret` and
  `/keeper help`, PEDM approval cards and Cloud SSO device approval cards.
- Docker image `keeper/zoom-app` for linux/amd64 and linux/arm64. It runs as the non-root user `1000:1000` and reads
  its configuration from Keeper Secrets Manager records created by Commander's `zoom-app-setup`.

[1.1.0]: https://github.com/Keeper-Security/zoomchat-integration/releases/tag/v1.1.0
[1.0.0]: https://github.com/Keeper-Security/zoomchat-integration/releases/tag/v1.0.0
