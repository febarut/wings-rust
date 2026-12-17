use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::json;
use tempfile::TempDir;
use tokio::sync::RwLock;
use tokio_tungstenite::tungstenite::{Message as WsClientMsg, client::IntoClientRequest};
use uuid::Uuid;

use wings::cmd::run_activity_cron;
use wings::config::{
    ApiConfig, Configuration, DockerConfig, MachineIdConfig, SftpConfig, SystemConfig,
};
use wings::database::{Activity, Database};
use wings::environment::{
    DockerMetadata, EnvironmentConfiguration, EnvironmentEvent, EnvironmentEventBus, LogCallback,
    ProcessEnvironment, ProcessState,
};
use wings::events::EventBus;
use wings::panel::PanelClient;
use wings::router::backend::WingsServerBackend;
use wings::router::build_router_with_state;
use wings::router::state::{CreateServerRequest, RouterState, ServerBackend};
use wings::router::tokens::{UploadPayload, WebsocketPayload, sign_token};
use wings::router::websocket::WsEventMessage;
use wings::server::ServerManager;
use wings::system::WingsError;

#[derive(Deserialize)]
struct ActivityBatchPayload {
    data: Vec<Activity>,
}

struct MockPanelState {
    expected_auth: String,
    received_batches: Mutex<Vec<Vec<Activity>>>,
}

async fn spawn_mock_panel(expected_auth: &str) -> (String, Arc<MockPanelState>) {
    let state = Arc::new(MockPanelState {
        expected_auth: expected_auth.to_string(),
        received_batches: Mutex::new(Vec::new()),
    });

    let app = Router::new()
        .route(
            "/api/remote/servers/{id}",
            get(|axum::extract::Path(id): axum::extract::Path<String>| async move {
                Json(json!({
                    "settings": {
                        "uuid": id,
                        "skip_egg_scripts": true
                    },
                    "process_configuration": {
                        "startup": {
                            "done": ["Ready"]
                        }
                    }
                }))
            }),
        )
        .route(
            "/api/remote/activity",
            post(
                |State(st): State<Arc<MockPanelState>>,
                 headers: HeaderMap,
                 Json(payload): Json<ActivityBatchPayload>| async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if auth != st.expected_auth {
                        return StatusCode::UNAUTHORIZED;
                    }
                    st.received_batches.lock().unwrap().push(payload.data);
                    StatusCode::NO_CONTENT
                },
            ),
        )
        .with_state(Arc::clone(&state));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock panel");
    let remote = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    (remote, state)
}

fn build_test_config(dir: &TempDir, remote: String) -> Configuration {
    let mut sys = SystemConfig {
        root_directory: dir.path().to_path_buf(),
        log_directory: dir.path().join("logs"),
        data: dir.path().join("volumes"),
        archive_directory: dir.path().join("archives"),
        backup_directory: dir.path().join("backups"),
        tmp_directory: dir.path().join("tmp"),
        machine_id: MachineIdConfig {
            enable: false,
            directory: dir.path().join("machine-id"),
        },
        sftp: SftpConfig::default(),
        ..Default::default()
    };
    sys.check_permissions_on_boot = false;

    std::fs::create_dir_all(&sys.data).unwrap();
    std::fs::create_dir_all(&sys.backup_directory).unwrap();

    Configuration {
        token_id: "id".to_string(),
        token: "secret".to_string(),
        remote,
        api: ApiConfig {
            host: "127.0.0.1".to_string(),
            port: 0,
            trusted_proxies: vec!["127.0.0.1".to_string()],
            upload_limit: 10,
            ..Default::default()
        },
        system: sys,
        docker: DockerConfig::default(),
        ..Default::default()
    }
}

async fn wait_for_activity_count(db: &Database, server_uuid: &str, expected: i64) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        if db.count_server_activity(server_uuid).unwrap() >= expected {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {expected} activity rows for {server_uuid}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

struct MockProcessEnv {
    cfg: EnvironmentConfiguration,
    events: EnvironmentEventBus,
    state: Mutex<ProcessState>,
    commands: Mutex<Vec<String>>,
}

impl MockProcessEnv {
    fn new(initial: ProcessState) -> Self {
        Self {
            cfg: EnvironmentConfiguration::default(),
            events: EnvironmentEventBus::new(64),
            state: Mutex::new(initial),
            commands: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl ProcessEnvironment for MockProcessEnv {
    fn env_type(&self) -> &str {
        "mock"
    }

    fn config(&self) -> &EnvironmentConfiguration {
        &self.cfg
    }

    fn update_metadata(&self, _metadata: DockerMetadata) {}

    fn events(&self) -> &EnvironmentEventBus {
        &self.events
    }

    async fn exists(&self) -> Result<bool, WingsError> {
        Ok(true)
    }

    async fn is_running(&self) -> Result<bool, WingsError> {
        Ok(matches!(
            self.state(),
            ProcessState::Running | ProcessState::Starting
        ))
    }

    async fn in_situ_update(&self) -> Result<(), WingsError> {
        Ok(())
    }

    async fn on_before_start(&self) -> Result<(), WingsError> {
        Ok(())
    }

    async fn start(&self) -> Result<(), WingsError> {
        self.set_state(ProcessState::Starting);
        self.set_state(ProcessState::Running);
        Ok(())
    }

    async fn stop(&self) -> Result<(), WingsError> {
        self.set_state(ProcessState::Offline);
        Ok(())
    }

    async fn wait_for_stop(&self, _duration: Duration, _terminate: bool) -> Result<(), WingsError> {
        self.set_state(ProcessState::Stopping);
        self.set_state(ProcessState::Offline);
        Ok(())
    }

    async fn terminate(&self, _signal: &str) -> Result<(), WingsError> {
        self.set_state(ProcessState::Offline);
        Ok(())
    }

    async fn destroy(&self) -> Result<(), WingsError> {
        self.set_state(ProcessState::Offline);
        Ok(())
    }

    async fn exit_state(&self) -> Result<(u32, bool), WingsError> {
        Ok((0, false))
    }

    async fn create(&self) -> Result<(), WingsError> {
        Ok(())
    }

    async fn attach(&self) -> Result<(), WingsError> {
        Ok(())
    }

    async fn send_command(&self, cmd: &str) -> Result<(), WingsError> {
        self.commands.lock().unwrap().push(cmd.to_string());
        Ok(())
    }

    async fn read_log(&self, _lines: usize) -> Result<Vec<String>, WingsError> {
        Ok(Vec::new())
    }

    fn state(&self) -> ProcessState {
        *self.state.lock().unwrap()
    }

    fn set_state(&self, state: ProcessState) {
        let mut guard = self.state.lock().unwrap();
        if *guard != state {
            *guard = state;
            self.events.publish(EnvironmentEvent::StateChange(state));
        }
    }

    async fn uptime(&self) -> Result<i64, WingsError> {
        Ok(0)
    }

    fn set_log_callback(&self, _cb: Option<LogCallback>) {}
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn assert_activities_match(
    activities: &[Activity],
    expected_server: &str,
    expected_user: &str,
    expected: &[(&str, &str, serde_json::Value)],
) {
    assert_eq!(activities.len(), expected.len());
    let mut actual_events: Vec<&str> = activities.iter().map(|a| a.event.as_str()).collect();
    actual_events.sort_unstable();
    let mut expected_events: Vec<&str> = expected.iter().map(|(e, _, _)| *e).collect();
    expected_events.sort_unstable();
    assert_eq!(actual_events, expected_events);

    for (event, ip, metadata) in expected {
        let act = activities
            .iter()
            .find(|a| a.event == *event)
            .unwrap_or_else(|| panic!("missing activity event {event}"));
        assert_eq!(act.server, expected_server);
        assert_eq!(act.user.as_deref(), Some(expected_user));
        assert_eq!(act.ip, *ip);
        assert_eq!(act.metadata, *metadata);
    }
}

#[tokio::test]
async fn wings_backend_record_activity_persists_and_cron_delivers_power_command_and_upload_to_panel() {
    let dir = TempDir::new().unwrap();
    let (remote, panel_state) = spawn_mock_panel("Bearer id.secret").await;
    let cfg = build_test_config(&dir, remote);

    let db = Arc::new(Database::open_in_memory().unwrap());
    let mgr = Arc::new(ServerManager::new(EventBus::new(32)));
    let panel = PanelClient::new(&cfg.remote, &cfg.token_id, &cfg.token);
    let backend = WingsServerBackend::new(
        mgr,
        Arc::new(RwLock::new(cfg)),
        panel.clone(),
        Some(Arc::clone(&db)),
    );

    let srv_id = Uuid::new_v4().to_string();
    let user_id = Uuid::new_v4().to_string();
    backend
        .create_server(CreateServerRequest {
            uuid: srv_id.clone(),
            start_on_completion: false,
            suspended: false,
            configuration: serde_json::Value::Null,
        })
        .await
        .unwrap();

    backend
        .record_activity(
            &srv_id,
            Some(user_id.clone()),
            "198.51.100.10:51234".to_string(),
            "server:power.start",
            serde_json::Value::Null,
        )
        .await;
    backend
        .record_activity(
            &srv_id,
            Some(user_id.clone()),
            "198.51.100.11".to_string(),
            "server:console.command",
            json!({ "command": "say hello" }),
        )
        .await;
    backend
        .record_activity(
            &srv_id,
            Some(user_id.clone()),
            "203.0.113.42".to_string(),
            "server:file.uploaded",
            json!({ "file": "server.properties", "directory": "/config" }),
        )
        .await;

    wait_for_activity_count(&db, &srv_id, 3).await;

    let expected = [
        ("server:power.start", "198.51.100.10", json!({})),
        (
            "server:console.command",
            "198.51.100.11",
            json!({ "command": "say hello" }),
        ),
        (
            "server:file.uploaded",
            "203.0.113.42",
            json!({ "file": "server.properties", "directory": "/config" }),
        ),
    ];

    let pending = db.fetch_pending_activities(10).unwrap();
    assert_activities_match(&pending, &srv_id, &user_id, &expected);

    run_activity_cron(&db, &panel, 100)
        .await
        .expect("activity cron should deliver all events");

    assert_eq!(db.count_server_activity(&srv_id).unwrap(), 0);
    assert!(db.fetch_pending_activities(10).unwrap().is_empty());

    let batches = panel_state.received_batches.lock().unwrap();
    let delivered: Vec<Activity> = batches.iter().flatten().cloned().collect();
    assert_activities_match(&delivered, &srv_id, &user_id, &expected);
}

#[tokio::test]
async fn actual_ws_power_console_and_http_upload_emit_and_deliver_activity_without_docker() {
    let dir = TempDir::new().unwrap();
    let (remote, panel_state) = spawn_mock_panel("Bearer id.secret").await;
    let cfg = build_test_config(&dir, remote.clone());

    let db = Arc::new(Database::open_in_memory().unwrap());
    let mgr = Arc::new(ServerManager::new(EventBus::new(32)));
    let panel = PanelClient::new(&cfg.remote, &cfg.token_id, &cfg.token);
    let backend = Arc::new(WingsServerBackend::new(
        mgr,
        Arc::new(RwLock::new(cfg.clone())),
        panel.clone(),
        Some(Arc::clone(&db)),
    ));

    let srv_id = Uuid::new_v4().to_string();
    let user_id = Uuid::new_v4().to_string();
    backend
        .create_server(CreateServerRequest {
            uuid: srv_id.clone(),
            start_on_completion: false,
            suspended: false,
            configuration: serde_json::Value::Null,
        })
        .await
        .unwrap();

    let mock_env = Arc::new(MockProcessEnv::new(ProcessState::Offline));
    backend.register_environment(&srv_id, mock_env.clone()).await;

    let state = RouterState::new(cfg.clone(), backend.clone());
    let app = build_router_with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wings_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });

    // 1. Connect WebSocket, authenticate, and emit power.start + console.command.
    let mut ws_req = format!("ws://{wings_addr}/api/servers/{srv_id}/ws")
        .into_client_request()
        .unwrap();
    ws_req.headers_mut().insert("Origin", remote.parse().unwrap());
    ws_req
        .headers_mut()
        .insert("X-Forwarded-For", "198.51.100.77".parse().unwrap());

    let (mut ws, _) = tokio_tungstenite::connect_async(ws_req).await.unwrap();
    let now = now_secs();
    let ws_jwt = sign_token(
        &WebsocketPayload {
            jti: Uuid::new_v4().to_string(),
            sub: user_id.clone(),
            iat: Some(now + 2),
            exp: Some(now + 600),
            scope: "websocket".to_string(),
            user_uuid: user_id.clone(),
            server_uuid: srv_id.clone(),
            permissions: vec![
                "websocket.connect".to_string(),
                "control.start".to_string(),
                "control.console".to_string(),
                "admin.websocket.errors".to_string(),
            ],
        },
        &cfg.token,
    )
    .unwrap();

    ws.send(WsClientMsg::Text(
        serde_json::to_string(&WsEventMessage::new("auth", vec![ws_jwt]))
            .unwrap()
            .into(),
    ))
    .await
    .unwrap();

    // Wait for `auth success`.
    let auth_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let frame = tokio::time::timeout_at(auth_deadline, ws.next())
            .await
            .expect("timed out waiting for auth success")
            .expect("ws closed")
            .expect("ws error");
        if let WsClientMsg::Text(txt) = frame {
            let msg: WsEventMessage = serde_json::from_str(&txt).unwrap();
            if msg.event == "daemon error" || msg.event == "jwt error" {
                panic!(
                    "websocket error while authenticating: {} {:?}",
                    msg.event, msg.args
                );
            }
            if msg.event == "auth success" {
                break;
            }
        }
    }

    ws.send(WsClientMsg::Text(
        serde_json::to_string(&WsEventMessage::new("set state", vec!["start".to_string()]))
            .unwrap()
            .into(),
    ))
    .await
    .unwrap();

    // Wait for MockProcessEnv start -> Server state Running (and surface any WS errors) before sending console command.
    let run_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let frame = tokio::time::timeout_at(run_deadline, ws.next())
            .await
            .expect("timed out waiting for server to reach running state")
            .expect("ws closed while waiting for running state")
            .expect("ws error while waiting for running state");
        if let WsClientMsg::Text(txt) = frame {
            let msg: WsEventMessage = serde_json::from_str(&txt).unwrap();
            if msg.event == "daemon error" || msg.event == "jwt error" {
                panic!(
                    "websocket error while starting server: {} {:?}",
                    msg.event, msg.args
                );
            }
            if msg.event == "status" && msg.args.first().map(String::as_str) == Some("running") {
                break;
            }
        }
    }
    assert!(backend.is_running(&srv_id).await.unwrap());

    ws.send(WsClientMsg::Text(
        serde_json::to_string(&WsEventMessage::new(
            "send command",
            vec!["say wings-test".to_string()],
        ))
        .unwrap()
        .into(),
    ))
    .await
    .unwrap();

    // 2. Upload a file via HTTP POST /upload/file to emit `server:file.uploaded`.
    let upload_jwt = sign_token(
        &UploadPayload {
            jti: Uuid::new_v4().to_string(),
            iat: Some(now + 2),
            exp: Some(now + 600),
            scope: "file-upload".to_string(),
            server_uuid: srv_id.clone(),
            user_uuid: user_id.clone(),
            unique_id: Uuid::new_v4().to_string(),
        },
        &cfg.token,
    )
    .unwrap();

    let boundary = "wings-activity-boundary";
    let multipart_body = format!(
        "--{boundary}\r\n\
         Content-Disposition: form-data; name=\"files\"; filename=\"plugin.jar\"\r\n\
         Content-Type: application/octet-stream\r\n\r\n\
         jar-bytes\r\n\
         --{boundary}--\r\n"
    );
    let upload_resp = reqwest::Client::new()
        .post(format!(
            "http://{wings_addr}/upload/file?token={upload_jwt}&directory=/mods"
        ))
        .header(
            reqwest::header::CONTENT_TYPE,
            format!("multipart/form-data; boundary={boundary}"),
        )
        .header("X-Forwarded-For", "203.0.113.88")
        .body(multipart_body)
        .send()
        .await
        .unwrap();
    assert_eq!(upload_resp.status(), reqwest::StatusCode::OK);

    // Wait for all 3 emitted activity rows to land in SQLite, then verify DB rows before cron delivery.
    wait_for_activity_count(&db, &srv_id, 3).await;

    let expected = [
        ("server:power.start", "198.51.100.77", json!({})),
        (
            "server:console.command",
            "198.51.100.77",
            json!({ "command": "say wings-test" }),
        ),
        (
            "server:file.uploaded",
            "203.0.113.88",
            json!({ "file": "plugin.jar", "directory": "/mods" }),
        ),
    ];

    let pending = db.fetch_pending_activities(10).unwrap();
    assert_activities_match(&pending, &srv_id, &user_id, &expected);

    run_activity_cron(&db, &panel, 100)
        .await
        .expect("activity cron should deliver emitted events");

    assert_eq!(db.count_server_activity(&srv_id).unwrap(), 0);
    assert!(db.fetch_pending_activities(10).unwrap().is_empty());

    assert_eq!(
        mock_env.commands.lock().unwrap().as_slice(),
        &["say wings-test".to_string()]
    );
    let (uploaded_bytes, _) = backend.read_file(&srv_id, "/mods/plugin.jar").await.unwrap();
    assert_eq!(uploaded_bytes, b"jar-bytes");

    let batches = panel_state.received_batches.lock().unwrap();
    let delivered: Vec<Activity> = batches.iter().flatten().cloned().collect();
    assert_activities_match(&delivered, &srv_id, &user_id, &expected);
}
