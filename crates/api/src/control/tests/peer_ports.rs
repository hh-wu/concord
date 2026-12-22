//! A port table is checked against the controller address its request will leave in force.

use super::*;

const JOINED: &str = "mesh:\n  tailscale:\n    enable: true\n    ephemeral: true\n";

fn listing(port: u16) -> String {
    format!("{JOINED}    inbound: {{tcp: [{port}]}}\n")
}

struct Rig {
    control: Arc<Control>,
    home: tempfile::TempDir,
    port: u16,
}

impl Rig {
    async fn new(profile_controller: bool) -> Self {
        let home = tempfile::tempdir().unwrap();
        let control = control_with(ControlOptions {
            profile_controller,
            ..ControlOptions::default()
        });
        init(&control, home.path()).await;
        Rig {
            control,
            home,
            port: port_to_bind_later(),
        }
    }

    fn address(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }

    fn controller(&self) -> String {
        self.control.external_controller().borrow().address.clone()
    }

    async fn load(&self, profile: &str) -> Result<(), String> {
        std::fs::write(self.home.path().join("config.yaml"), profile).unwrap();
        let loaded = self
            .control
            .reload_profile_as(Origin::Host, Reload::Started);
        loaded.await.map(drop).map_err(|err| format!("{err:?}"))
    }

    async fn put(&self, profile: String) -> Result<(), String> {
        let reload = Reload::Text(profile);
        let put = self.control.reload_profile_as(Origin::Controller, reload);
        put.await.map(drop).map_err(|err| format!("{err:?}"))
    }

    async fn host_apply(&self, controller: Option<String>, tcp: Vec<i64>) -> Result<(), String> {
        std::fs::write(self.home.path().join("config.yaml"), JOINED).unwrap();
        let params = ConfigApplyParams {
            host: controller.map(|address| HostSettings {
                external_controller: Some(address),
                ..HostSettings::default()
            }),
            tailscale_inbound: Some(TailscaleInbound {
                tcp,
                udp: Vec::new(),
            }),
            ..ConfigApplyParams::default()
        };
        let applied = self.control.config_apply_as(Origin::Host, params).await;
        applied.map(drop).map_err(|err| format!("{err:?}"))
    }
}

fn refused(result: Result<(), String>) {
    let text = result.expect_err("the controller's port was opened to peers");
    assert!(text.contains("external-controller"), "{text}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_put_profile_is_checked_against_the_controller_that_stays() {
    let rig = Rig::new(true).await;
    let profile = format!("external-controller: {}\n", rig.address());
    rig.load(&profile).await.unwrap();
    assert_eq!(rig.controller(), rig.address());
    refused(rig.put(listing(rig.port)).await);
    assert_eq!(rig.controller(), rig.address());
    rig.control.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_loaded_profile_is_checked_against_its_own_controller() {
    let rig = Rig::new(true).await;
    let address = rig.address();
    rig.load(&format!("external-controller: {address}\n"))
        .await
        .unwrap();
    refused(
        rig.load(&format!(
            "external-controller: {address}\n{}",
            listing(rig.port)
        ))
        .await,
    );
    rig.load(&listing(rig.port)).await.unwrap();
    assert_eq!(rig.controller(), "");
    rig.control.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hosts_apply_that_names_no_controller_is_checked_against_the_one_in_force() {
    let rig = Rig::new(false).await;
    rig.host_apply(Some(rig.address()), Vec::new())
        .await
        .unwrap();
    assert_eq!(rig.controller(), rig.address());
    refused(rig.host_apply(None, vec![rig.port.into()]).await);
    assert_eq!(rig.controller(), rig.address());
    rig.control.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_apply_behind_one_that_sets_the_controller_is_checked_against_that_controller() {
    let rig = Rig::new(false).await;
    rig.host_apply(None, Vec::new()).await.unwrap();
    let (reached, resume) = rig.control.engine.pause_next_setup();
    let mut first = std::pin::pin!(rig.host_apply(Some(rig.address()), Vec::new()));
    tokio::select! {
        ended = &mut first => panic!("the first apply did not stop: {ended:?}"),
        reached = reached => reached.unwrap(),
    }
    assert_eq!(rig.controller(), "");

    let mut second = std::pin::pin!(rig.host_apply(None, vec![rig.port.into()]));
    let early = tokio::time::timeout(Duration::from_millis(300), second.as_mut()).await;
    assert!(
        early.is_err(),
        "the second apply did not wait for the first"
    );
    resume.send(()).unwrap();
    let (first, second) = tokio::join!(first, second);
    first.unwrap();
    refused(second);
    assert_eq!(rig.controller(), rig.address());
    let in_force = rig.control.engine.peer_ports_in_force().await.unwrap();
    assert!(in_force.is_empty(), "{in_force:?}");
    rig.control.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hosts_apply_is_checked_against_the_controller_it_sends() {
    let rig = Rig::new(false).await;
    rig.host_apply(None, Vec::new()).await.unwrap();
    refused(
        rig.host_apply(Some(rig.address()), vec![rig.port.into()])
            .await,
    );
    assert_eq!(rig.controller(), "");
    rig.control.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hosts_apply_that_turns_the_controller_off_may_list_its_port() {
    let rig = Rig::new(false).await;
    rig.host_apply(Some(rig.address()), Vec::new())
        .await
        .unwrap();
    rig.host_apply(Some(String::new()), vec![rig.port.into()])
        .await
        .unwrap();
    assert_eq!(rig.controller(), "");
    rig.control.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hosts_table_is_refused_whole_before_anything_is_applied() {
    let rig = Rig::new(false).await;
    for tcp in [vec![0], vec![22, 22], vec![22, 1], vec![70000]] {
        let params = ConfigApplyParams {
            tailscale_inbound: Some(TailscaleInbound {
                tcp: tcp.clone(),
                udp: Vec::new(),
            }),
            ..ConfigApplyParams::default()
        };
        let err = rig.control.config_apply_as(Origin::Host, params).await;
        let text = err.unwrap_err().message;
        assert!(text.contains("tailscaleInbound.tcp"), "{tcp:?}: {text}");
    }
    rig.control.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_patch_enforces_controller_and_mixed_port_compatibility_with_tailscale_inbound() {
    let rig = Rig::new(false).await;
    let udp_port = port_to_bind_later();
    let other_controller = format!("127.0.0.1:{}", port_to_bind_later());
    std::fs::write(
        rig.home.path().join("config.yaml"),
        format!("{JOINED}mixed-port: 0\n"),
    )
    .unwrap();
    rig.control
        .config_apply_as(
            Origin::Host,
            ConfigApplyParams {
                host: Some(HostSettings {
                    external_controller: Some(String::new()),
                    secret: Some(String::new()),
                    ..HostSettings::default()
                }),
                tailscale_inbound: Some(TailscaleInbound {
                    tcp: vec![rig.port.into()],
                    udp: vec![udp_port.into()],
                }),
                ..ConfigApplyParams::default()
            },
        )
        .await
        .unwrap();

    let err = rig
        .control
        .config_patch(ConfigPatchParams {
            external_controller: Some(rig.address()),
            secret: Some("should-not-adopt".to_owned()),
            ..ConfigPatchParams::default()
        })
        .await
        .expect_err("controller collides with tailscale inbound tcp port");
    assert!(
        err.message.contains("external-controller"),
        "{}",
        err.message
    );
    assert_eq!(rig.controller(), "");
    assert_eq!(rig.control.external_controller().borrow().secret, "");

    let err = rig
        .control
        .config_patch(ConfigPatchParams {
            mixed_port: Some(rig.port),
            ..ConfigPatchParams::default()
        })
        .await
        .expect_err("mixed-port collides with tailscale inbound tcp port");
    assert!(
        err.message.contains(&format!("tcp port {}", rig.port)),
        "{}",
        err.message
    );
    assert_eq!(rig.control.engine.general().await.unwrap().mixed_port, 0);

    rig.control
        .config_patch(ConfigPatchParams {
            mixed_port: Some(udp_port),
            external_controller: Some(other_controller.clone()),
            secret: Some("compat-secret".to_owned()),
            ..ConfigPatchParams::default()
        })
        .await
        .unwrap();
    assert_eq!(
        rig.control.engine.general().await.unwrap().mixed_port,
        udp_port
    );
    assert_eq!(rig.controller(), other_controller);
    assert_eq!(
        rig.control.external_controller().borrow().secret,
        "compat-secret"
    );
    rig.host_apply(Some(other_controller.clone()), vec![rig.port.into()])
        .await
        .unwrap();

    rig.host_apply(Some(rig.address()), Vec::new())
        .await
        .unwrap();
    assert_eq!(rig.controller(), rig.address());
    rig.control.shutdown().await;
}
