# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### Changed

- **Project renamed from `auth-proxy` to OAB Sentinel** ([`openabdev/openab-sentinel`](https://github.com/openabdev/openab-sentinel), [#74](https://github.com/openabdev/openab-sentinel/issues/74)).
  - **Rationale:** The project's positioning has outgrown "auth-proxy". It is the mandatory policy checkpoint for Muse / Grok Bot custom-connector egress — policy evaluation, human approval gates, and durable audit — infrastructure that stands guard over every outbound call, and joins the OpenAB role-metaphor family (Shepherd, Switchboard, Sentinel).
  - **Scope note:** This change updates product naming, positioning, documentation, and repository URLs with zero behavior changes. Workspace crate names (`ap-*`), the `auth-proxy` binary name, and runtime/wire/Kubernetes identifiers remain unchanged and are tracked in [#75](https://github.com/openabdev/openab-sentinel/issues/75).
