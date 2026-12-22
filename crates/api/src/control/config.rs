use std::path::{Path, PathBuf};

use concord_common::mesh::InboundPorts;
use concord_common::sync::lock;
use concord_common::{CoreOptions, Origin};
use concord_engine::{
    ConfigOpGuard, ConfigSyncPoint, ControllerCors, Failure, General, IpCidr, LifeTicket,
    OnCommitted, Outcome, PeerAdmission, ProfileSource, SetupRequest, TunPatch as EngineTunPatch,
    UpdateRequest, inbound_table, is_geox_key, ops,
};
use concord_proto::ApiError;
use concord_proto::types::*;
use serde_json::Value;

use super::{Control, ControllerSettings, core_error, data_error};
use crate::convert;

/// What `reload_profile_as` reads.
pub enum Reload {
    Text(String),
    Path(String),
    /// The file the core was started with, or the working profile.
    Started,
}

#[derive(Default)]
struct Apply {
    /// The profile's own controller settings take effect with it.
    loads: bool,
    keep_listener_settings: bool,
}

/// A value the engine would pass over while committing the rest of the patch.
fn patchable(params: &ConfigPatchParams) -> Result<(), ApiError> {
    if let Some(hours) = params.geo_update_interval
        && u32::try_from(hours).is_err()
    {
        return Err(ApiError::invalid_field(
            "geoUpdateInterval",
            format!("{hours} is not a number of hours"),
        ));
    }
    if let Some(key) = params.geox_url.keys().find(|key| !is_geox_key(key)) {
        return Err(ApiError::invalid_field(
            "geoxUrl",
            format!("unknown geo resource {key:?}"),
        ));
    }
    let lines = params.authentication.iter().flatten();
    if lines.into_iter().any(|line| !line.contains(':')) {
        return Err(ApiError::invalid_field(
            "authentication",
            "a line is not `user:password`",
        ));
    }
    Ok(())
}

fn core_options(options: Options) -> CoreOptions {
    CoreOptions {
        test_url: concord_common::TestUrl::new(&options.test_url),
        skip_cert_verify: options.skip_cert_verify,
        delay_test_timeout: options.delay_test_timeout,
        mitm_capture: options.mitm_capture,
        mitm_trusted_ca: options.mitm_trusted_ca,
        memory_watchdog: options.memory_watchdog,
        memory_limit: options.memory_limit,
        memory_safety_margin: options.memory_safety_margin,
        memory_report_only: options.memory_report_only,
    }
}

impl Control {
    /// The file a core running on its own was started with, which a reload
    /// that names no profile reads again, as mihomo's does.
    pub fn set_profile_source(&self, path: PathBuf) {
        *lock(&self.profile_source) = Some(path);
    }

    /// Startup CLI watchdog defaults (`concord run`): lower precedence than explicit host patches,
    /// higher than profile YAML, and preserved across `SIGHUP` and controller reloads.
    pub fn set_cli_watchdog_options(&self, options: Options) {
        self.engine.set_cli_watchdog_options(&core_options(options));
    }

    /// mihomo's `PUT /configs` for a core running on its own: the profile
    /// replaces the working `config.yaml` whole, after it validates, and is
    /// applied as `concord run` applies it. A path must be absolute and inside
    /// the home directory, as mihomo's safe paths are by default.
    pub async fn reload_profile_as(
        &self,
        origin: Origin,
        reload: Reload,
    ) -> Result<ConfigApplyResult, ApiError> {
        self.reload_profile_forcing(origin, reload, true).await
    }

    /// `PUT /configs`: without `force` the global ports and LAN settings stay as they are.
    pub async fn reload_profile_forcing(
        &self,
        origin: Origin,
        reload: Reload,
        force: bool,
    ) -> Result<ConfigApplyResult, ApiError> {
        let ticket = self.life_ticket()?;
        self.require_initialized()?;
        if self.host_owned() {
            return Err(ApiError::unsupported_capability(
                "profile_reload",
                "the host owns the profile",
            ));
        }
        let config_op = Some(self.engine.begin_config_sync_barrier());
        let started = lock(&self.profile_source).clone();
        let source = match reload {
            Reload::Text(text) => ProfileSource::Text(text.into_bytes()),
            Reload::Path(path) => {
                if !Path::new(&path).is_absolute() {
                    return Err(ApiError::invalid_field(
                        "path",
                        "path is not a absolute path",
                    ));
                }
                let file = self
                    .engine
                    .read_profile_file(path)
                    .await
                    .map_err(|failure| ApiError::invalid_field("path", failure.to_string()))?;
                ProfileSource::File(file)
            }
            Reload::Started => match started {
                Some(path) => ProfileSource::File(
                    self.engine
                        .read_started_file(self.read_scope(), path)
                        .await
                        .map_err(|failure| ApiError::internal(failure.to_string()))?,
                ),
                None => ProfileSource::Started,
            },
        };
        let profile_error = |failure: Failure| match failure {
            Failure::Open { .. } => ApiError::internal(failure.to_string()),
            Failure::Config(err) => ApiError::invalid_field("profile", err.to_string()),
            failure => core_error(failure),
        };
        let params = ConfigApplyParams::default();
        let loads = origin == Origin::Host;
        let apply = Apply {
            loads,
            keep_listener_settings: !force,
        };
        self.config_apply_with(
            ticket,
            origin,
            source,
            params,
            profile_error,
            apply,
            config_op,
        )
        .await
    }

    pub async fn config_apply_as(
        &self,
        origin: Origin,
        params: ConfigApplyParams,
    ) -> Result<ConfigApplyResult, ApiError> {
        self.config_apply_as_guarded(origin, params, None).await
    }

    async fn config_apply_as_guarded(
        &self,
        origin: Origin,
        mut params: ConfigApplyParams,
        config_op: Option<ConfigOpGuard>,
    ) -> Result<ConfigApplyResult, ApiError> {
        let ticket = self.life_ticket()?;
        let source = match (params.profile.take(), params.overlay.take()) {
            (Some(profile), overlay) => ProfileSource::Merged {
                path: profile.path,
                overlay: overlay
                    .map(|overlay| overlay.to_string())
                    .unwrap_or_default(),
            },
            (None, Some(_)) => {
                return Err(ApiError::invalid_field(
                    "overlay",
                    "an overlay needs the profile it is applied to",
                ));
            }
            (None, None) => ProfileSource::Working,
        };
        let apply = Apply::default();
        self.config_apply_with(ticket, origin, source, params, core_error, apply, config_op)
            .await
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "internal apply path forwarding request context, error mapper, and config barrier guard"
    )]
    async fn config_apply_with(
        &self,
        ticket: LifeTicket,
        origin: Origin,
        source: ProfileSource,
        params: ConfigApplyParams,
        error: impl FnOnce(Failure) -> ApiError,
        apply: Apply,
        config_op: Option<ConfigOpGuard>,
    ) -> Result<ConfigApplyResult, ApiError> {
        let loads = apply.loads;
        self.require_initialized()?;
        let _answering = self.engine.hold_first_loads();
        let mut host = params.host.unwrap_or_default();
        let host_credential = host.host_credential.take();
        let admission = PeerAdmission {
            host_ports: self.host_peer_ports(params.tailscale_inbound)?,
            controller: self.controller_address(&host, loads),
            keep_listener_settings: apply.keep_listener_settings,
        };
        let warnings = self
            .engine
            .setup_admitting_with_guard(
                ticket,
                origin,
                SetupRequest {
                    source,
                    selected: params.selection,
                    options: core_options(params.options),
                },
                host_credential,
                Some(self.on_committed(ticket, host, loads)),
                admission,
                config_op,
            )
            .await
            .map_err(error)?;
        Ok(ConfigApplyResult {
            warnings: warnings.into_iter().map(convert::warning).collect(),
        })
    }

    /// Settles the commit on its own task, so a request that goes away leaves nothing undone.
    fn on_committed(&self, ticket: LifeTicket, host: HostSettings, loads: bool) -> OnCommitted {
        let control = self.this.clone();
        Box::new(move |outcome| {
            if let Some(control) = control.upgrade() {
                control.settle(ticket, outcome, host, loads);
            }
        })
    }

    /// The ports a host's request opens to tailnet peers. A core that owns its profile reads
    /// them from the profile, whatever a request says.
    fn host_peer_ports(&self, table: Option<TailscaleInbound>) -> Result<InboundPorts, ApiError> {
        if !self.host_owned() {
            return Ok(InboundPorts::default());
        }
        let table = table.unwrap_or_default();
        inbound_table("tailscaleInbound", &table.tcp, &table.udp)
            .map_err(|err| ApiError::invalid_field("tailscaleInbound", err.to_string()))
    }

    /// Where the controller listens once the request has committed. The engine asks while it
    /// holds the config guard, so the value in force is read no earlier than that.
    fn controller_address(
        &self,
        host: &HostSettings,
        loads: bool,
    ) -> Box<dyn FnOnce(&General) -> String + Send> {
        let control = self.this.clone();
        let sent = host.external_controller.clone();
        Box::new(move |general| {
            let Some(control) = control.upgrade() else {
                return String::new();
            };
            if loads {
                return general.external_controller.clone();
            }
            match sent.filter(|_| control.host_owned()) {
                Some(sent) => sent,
                None => control.controller.borrow().address.clone(),
            }
        })
    }

    /// Publishes how a commit of `ticket` ended; the controller settings take effect only with
    /// the request's own profile or patch: a host's from what it sent, a core running on its
    /// own, when it `loads` its profile, from the profile it installed.
    fn settle(
        &self,
        ticket: LifeTicket,
        outcome: Outcome<'_>,
        mut host: HostSettings,
        loads: bool,
    ) {
        match outcome {
            Outcome::Installed {
                general,
                controller,
            } => {
                self.bus.gate().set_level(general.log_level);
                if loads {
                    self.set_external_controller(ControllerSettings {
                        address: controller
                            .unwrap_or(&general.external_controller)
                            .to_owned(),
                        secret: general.secret.clone(),
                        cors: general.external_controller_cors.clone(),
                    });
                } else {
                    if let (Some(address), Some(checked)) =
                        (&mut host.external_controller, controller)
                    {
                        checked.clone_into(address);
                    }
                    self.adopt_host_controller(host);
                }
                self.publish(Some(ticket), None);
            }
            Outcome::InstalledDefault { log_level } => {
                self.bus.gate().set_level(log_level);
                self.publish(Some(ticket), None);
            }
            Outcome::Failed(failure) => {
                self.publish(Some(ticket), Some(&ApiError::internal(failure.to_string())));
            }
        }
        self.refresh();
    }

    pub async fn config_update_as(
        &self,
        origin: Origin,
        request: UpdateRequest,
    ) -> Result<ChangeSeq, ApiError> {
        let ticket = self.life_ticket()?;
        self.require_configured()?;
        self.commit_config_update(ticket, origin, request, HostSettings::default())
            .await
    }

    pub(super) async fn config_patch(
        &self,
        params: ConfigPatchParams,
    ) -> Result<ChangeSeq, ApiError> {
        let ticket = self.life_ticket()?;
        patchable(&params)?;
        let host = HostSettings {
            external_controller: params.external_controller.clone(),
            secret: params.secret.clone(),
            external_controller_cors: params.external_controller_cors.clone(),
            ..HostSettings::default()
        };
        self.require_configured()?;
        let request = UpdateRequest {
            tun: params.tun.map(|tun| EngineTunPatch {
                enable: tun.enable,
                device: tun.device,
                auto_route: tun.auto_route,
            }),
            allow_lan: params.allow_lan,
            bind_address: params.bind_address,
            lan_allowed_ips: prefixes(params.lan_allowed_ips)?,
            lan_disallowed_ips: prefixes(params.lan_disallowed_ips)?,
            mixed_port: params.mixed_port,
            find_process_mode: params.find_process_mode.map(convert::engine_lookup),
            mode: params.mode.map(convert::engine_mode),
            log_level: params.log_level.map(convert::engine_level),
            ipv6: params.ipv6,
            tcp_concurrent: params.tcp_concurrent,
            unified_delay: params.unified_delay,
            authentication: params.authentication,
            host_credential: params.host_credential,
            geo_auto_update: params.geo_auto_update,
            geo_update_interval: params.geo_update_interval,
            geox_url: params.geox_url,
            options: params.options.map(core_options),
        };
        self.commit_config_update(ticket, Origin::Host, request, host)
            .await
    }

    async fn commit_config_update(
        &self,
        ticket: LifeTicket,
        origin: Origin,
        request: UpdateRequest,
        host: HostSettings,
    ) -> Result<ChangeSeq, ApiError> {
        let controller = self.controller_address(&host, false);
        let seq = self
            .engine
            .update_with_controller(
                ticket,
                origin,
                request,
                Some(controller),
                Some(self.on_committed(ticket, host, false)),
            )
            .await
            .map_err(core_error)?;
        Ok(ChangeSeq { seq })
    }

    pub(super) async fn config_apply(
        &self,
        params: ConfigApplyParams,
    ) -> Result<ConfigApplyResult, ApiError> {
        self.config_apply_as(Origin::Host, params).await
    }

    pub(super) async fn config_apply_guarded(
        &self,
        params: ConfigApplyParams,
        guard: Option<ConfigOpGuard>,
    ) -> Result<ConfigApplyResult, ApiError> {
        self.config_apply_as_guarded(Origin::Host, params, guard)
            .await
    }

    pub(super) async fn config_sync(&self, _params: Empty) -> Result<Empty, ApiError> {
        self.engine.sync_config().await.map_err(core_error)?;
        Ok(Empty {})
    }

    pub(super) async fn config_sync_at(
        &self,
        _params: Empty,
        point: Option<ConfigSyncPoint>,
    ) -> Result<Empty, ApiError> {
        self.engine
            .sync_config_at(point)
            .await
            .map_err(core_error)?;
        Ok(Empty {})
    }

    fn adopt_host_controller(&self, host: HostSettings) {
        let HostSettings {
            external_controller,
            secret,
            external_controller_cors,
            ..
        } = host;
        if !self.host_owned()
            || !self.configured()
            || (external_controller.is_none()
                && secret.is_none()
                && external_controller_cors.is_none())
        {
            return;
        }
        let mut next = self.controller.borrow().clone();
        if let Some(address) = external_controller {
            next.address = address;
        }
        if let Some(secret) = secret {
            next.secret = secret;
        }
        if let Some(cors) = external_controller_cors {
            next.cors = ControllerCors::or_defaults(cors.allow_origins, cors.allow_private_network);
        }
        self.set_external_controller(next);
    }

    pub(super) async fn config_general(&self, _params: Empty) -> Result<GeneralState, ApiError> {
        self.require_configured()?;
        self.engine
            .general()
            .await
            .map(convert::general_state)
            .ok_or_else(|| ApiError::conflict("initialized", "config.apply has not run"))
    }

    pub(super) async fn config_validate(
        &self,
        params: ConfigValidateParams,
    ) -> Result<ConfigValidateResult, ApiError> {
        let context = self.engine.load_context();
        let message = ops::validate_config(self.read_scope(), params.profile.path, context)
            .await
            .map_err(data_error)?;
        Ok(ConfigValidateResult {
            issues: message.into_iter().map(Issue::message).collect(),
        })
    }

    pub(super) async fn config_decrypt(
        &self,
        params: ConfigDecryptParams,
    ) -> Result<TextResult, ApiError> {
        let text = ops::decrypt_config(self.read_scope(), params.profile.path, params.key)
            .await
            .map_err(data_error)?;
        self.text_result(params.output, text)
    }

    pub(super) async fn config_read(
        &self,
        params: ConfigReadParams,
    ) -> Result<ConfigReadResult, ApiError> {
        let mut config = ops::read_config(self.read_scope(), params.profile.path)
            .await
            .map_err(data_error)?;
        if let Value::Object(map) = &mut config
            && let Some(rules) = map.remove("rule")
        {
            map.insert("rules".to_string(), rules);
        }
        match params.output {
            Output::Inline { .. } => Ok(ConfigReadResult {
                config: Some(config),
                file: None,
                size: None,
            }),
            Output::File { file } => {
                let bytes = serde_json::to_vec(&config)
                    .map_err(|err| ApiError::internal(err.to_string()))?;
                let size = self.write_output(&file, &bytes)?;
                Ok(ConfigReadResult {
                    config: None,
                    file: Some(file),
                    size: Some(size),
                })
            }
        }
    }
}

fn prefixes(texts: Option<Vec<String>>) -> Result<Option<Vec<IpCidr>>, ApiError> {
    texts
        .map(|texts| {
            texts
                .iter()
                .map(|text| {
                    text.parse()
                        .map_err(|_| ApiError::invalid_params(format!("invalid prefix: {text}")))
                })
                .collect()
        })
        .transpose()
}
