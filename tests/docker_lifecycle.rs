#![cfg(target_os = "linux")]

use std::{sync::Arc, time::Duration};

use axum::{Json, Router, routing::get};
use serde_json::json;
use tokio::{
    net::TcpListener,
    sync::RwLock,
    time::{sleep, timeout},
};
use wings::{
    config::Configuration,
    environment::ProcessState,
    events::EventBus,
    panel::PanelClient,
    router::{
        backend::WingsServerBackend,
        build_router_with_state,
        state::{PowerAction, RouterState, ServerBackend},
    },
    server::ServerManager,
};

async fn serve(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{address}")
}

#[tokio::test]
#[ignore = "requires a local Docker daemon and alpine:3.21"]
async fn docker_lifecycle() {
    let (notify, mut notified) = tokio::sync::mpsc::channel(1);
    let panel = Router::new()
        .route(
            "/api/remote/servers/{id}/transfer/success",
            axum::routing::post(move || async move {
                notify.send(()).await.unwrap();
                axum::http::StatusCode::NO_CONTENT
            }),
        )
        .route(
            "/api/remote/servers/{id}",
            get(|| async {
                Json(json!({
                    "settings": {
                        "container": {"image":"~alpine:3.21"},
                        "build":{"memory_limit":128,"io_weight":500},
                        "skip_egg_scripts":false
                    },
                    "process_configuration": {
                        "startup":{"done":["regex:^READY"]},
                        "stop":{"type":"command","value":"exit"}
                    }
                }))
            }),
        )
        .route(
            "/api/remote/servers/{id}/install",
            get(|| async {
                Json(
                    json!({"container_image":"alpine:3.21", "entrypoint":"/bin/sh",
                "script":"echo installed > /mnt/server/installed"}),
                )
            })
            .post(|| async { axum::http::StatusCode::NO_CONTENT }),
        );
    let remote = serve(panel).await;
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = Configuration::default();
    cfg.token = "local-test".into();
    cfg.remote = remote.clone();
    cfg.system.root_directory = tmp.path().into();
    cfg.system.data = tmp.path().join("data");
    cfg.system.machine_id.directory = tmp.path().join("machine");
    cfg.system.tmp_directory = tmp.path().join("install");
    cfg.system.log_directory = tmp.path().join("logs");
    cfg.system.check_permissions_on_boot = false;
    cfg.system.user.uid = std::fs::metadata(tmp.path())
        .map(|m| std::os::unix::fs::MetadataExt::uid(&m))
        .unwrap();
    cfg.system.user.gid = std::os::unix::fs::MetadataExt::gid(&tmp.path().metadata().unwrap());
    cfg.docker.network.network_mode = "none".into();
    std::fs::create_dir_all(&cfg.system.machine_id.directory).unwrap();
    let manager = Arc::new(ServerManager::new(EventBus::default()));
    let backend = Arc::new(WingsServerBackend::new(
        manager.clone(),
        Arc::new(RwLock::new(cfg.clone())),
        PanelClient::new(remote, "local", "test"),
        None,
    ));
    let api = serve(build_router_with_state(RouterState::new(
        cfg.clone(),
        backend.clone(),
    )))
    .await;
    let id = uuid::Uuid::new_v4().to_string();
    let response = reqwest::Client::new()
        .post(format!("{api}/api/servers"))
        .bearer_auth("local-test")
        .json(&json!({"uuid":id,"start_on_completion":true}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 202);
    let server = manager.get(&id).await.unwrap();
    use futures_util::{SinkExt, StreamExt};
    let result = timeout(Duration::from_secs(75), async {
        let client = bollard::Docker::connect_with_local_defaults()?;
        loop {
            if client
                .inspect_container(&id, None)
                .await
                .ok()
                .and_then(|c| c.state)
                .and_then(|s| s.running)
                == Some(true)
            {
                break;
            }
            sleep(Duration::from_millis(200)).await;
        }
        anyhow::ensure!(server.filesystem().read_file("installed")? == b"installed\n");
        use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Message};
        use wings::router::tokens::WebsocketPayload;
        let mut request = format!("{}/api/servers/{id}/ws", api.replace("http://", "ws://")).into_client_request()?;
        request.headers_mut().insert("Origin", cfg.remote.parse()?);
        let (mut socket, _) = tokio_tungstenite::connect_async(request).await?;
        let now = chrono::Utc::now().timestamp();
        let token = sign_token(&WebsocketPayload {
            server_uuid: id.clone(), user_uuid: uuid::Uuid::new_v4().to_string(),
            jti: uuid::Uuid::new_v4().to_string(), iat: Some(now), exp: Some(now+300),
            sub: String::new(), scope: "websocket".into(),
            permissions: vec!["websocket.connect".into(), "control.console".into()]
        }, "local-test")?;
        socket.send(Message::text(json!({"event":"auth","args":[token]}).to_string())).await?;
        for expected in ["auth success", "status"] {
            let frame = socket.next().await.unwrap()?;
            let value: serde_json::Value = serde_json::from_str(frame.to_text()?)?;
            anyhow::ensure!(value["event"] == expected, "unexpected websocket message: {value}");
        }
        socket.send(Message::text(json!({"event":"send command","args":["echo READY; echo mounted > /home/container/check"]}).to_string())).await?;
        let (mut stats, mut console, mut running) = (false, false, false);
        while !(stats && console && running) {
            let frame = socket.next().await.unwrap()?;
            let value: serde_json::Value = serde_json::from_str(frame.to_text()?)?;
            match value["event"].as_str() {
                Some("stats") => stats = true,
                Some("console output") if value["args"][0].as_str().is_some_and(|line| line.starts_with("READY")) => console = true,
                Some("status") if value["args"][0] == "running" => running = true,
                _ => {}
            }
        }
        socket.close(None).await?;
        anyhow::ensure!(
            server.filesystem().read_file("check")? == b"mounted\n",
            "mount failed"
        );
        anyhow::ensure!(
            backend
                .read_logs(&id, 30)
                .await?
                .iter()
                .any(|line| line.starts_with("READY"))
        );
        let first = client.inspect_container(&id, None).await?.id;
        backend.send_commands(&id, vec!["exit 17".into()]).await?;
        loop {
            if let Ok(current) = client.inspect_container(&id, None).await
                && current.id != first
                && current.state.and_then(|s| s.running) == Some(true)
            {
                break;
            }
            sleep(Duration::from_millis(200)).await;
        }
        backend
            .send_commands(&id, vec!["echo READY".into()])
            .await?;
        while server.state() != ProcessState::Running {
            sleep(Duration::from_millis(50)).await;
        }
        manager.persist_states(cfg.system.states_path()).await?;
        backend.power_action(&id, PowerAction::Stop, 5).await?;
        anyhow::ensure!(server.state() == ProcessState::Offline);
        backend.recover_servers().await;
        anyhow::ensure!(server.state() == ProcessState::Starting);
        backend
            .send_commands(&id, vec!["echo READY".into()])
            .await?;
        while server.state() != ProcessState::Running {
            sleep(Duration::from_millis(50)).await;
        }
        backend.recover_servers().await;
        anyhow::ensure!(server.state() == ProcessState::Running);
        backend.power_action(&id, PowerAction::Stop, 5).await?;
        anyhow::ensure!(server.state() == ProcessState::Offline);
        Ok::<_, anyhow::Error>(())
    })
    .await;
    if !matches!(result, Ok(Ok(()))) {
        eprintln!(
            "state {:?}, console {:?}",
            server.state(),
            server.console_buffer().tail(10)
        );
    }
    backend.delete_server(&id).await.unwrap();
    result.expect("container lifecycle timed out").unwrap();

    use wings::router::tokens::{TransferPayload, sign_token};
    use wings::server::{
        Server,
        configuration::ServerConfiguration,
        transfer::{Transfer, archive_and_send},
    };
    let source_id = uuid::Uuid::new_v4().to_string();
    let source = Server::new(
        ServerConfiguration {
            uuid: source_id.clone(),
            ..Default::default()
        },
        tmp.path().join("source"),
        EventBus::default(),
    )
    .unwrap();
    source
        .filesystem()
        .write_file("world/level.dat", b"transfer-ok")
        .unwrap();
    let token = sign_token(
        &TransferPayload {
            sub: source_id.clone(),
            iat: None,
            exp: Some(chrono::Utc::now().timestamp() + 120),
            scope: "transfer".into(),
        },
        "local-test",
    )
    .unwrap();
    let transfer = Transfer::new(&source_id, source.events().clone());
    let received = timeout(Duration::from_secs(20), async {
        archive_and_send(
            &source,
            &format!("{api}/api/transfers"),
            &format!("Bearer {token}"),
            &reqwest::Client::new(),
            &transfer,
        )
        .await?;
        notified.recv().await.unwrap();
        let (data, _) = backend.read_file(&source_id, "world/level.dat").await?;
        anyhow::ensure!(data == b"transfer-ok");
        Ok::<_, anyhow::Error>(())
    })
    .await;
    if backend.server_exists(&source_id).await {
        backend.delete_server(&source_id).await.unwrap();
    }
    received.expect("transfer timed out").unwrap();
}
