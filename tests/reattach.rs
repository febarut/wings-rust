use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use bollard::Docker;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};

use wings::environment::{
    DockerEnvironment, DockerMetadata, DockerRuntimeConfig, EnvironmentConfiguration,
    EnvironmentEvent, ProcessEnvironment, ProcessState, ProcessStopConfiguration,
};

struct MockDockerState {
    running: AtomicBool,
    attach_count: AtomicUsize,
    kill_signals: StdMutex<Vec<String>>,
    drop_txs: mpsc::UnboundedSender<oneshot::Sender<()>>,
    attach_lines: Vec<&'static [u8]>,
}

fn encode_multiplexed_stdout(payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(8 + payload.len());
    frame.push(1);
    frame.extend_from_slice(&[0, 0, 0]);
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

async fn read_http_request_head(stream: &mut TcpStream) -> Option<(String, String)> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..pos]);
            let first_line = head.lines().next()?;
            let mut parts = first_line.split_whitespace();
            let method = parts.next()?.to_string();
            let target = parts.next()?.to_string();
            return Some((method, target));
        }
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

fn extract_query_param<'a>(target: &'a str, key: &str) -> Option<&'a str> {
    let (_, query) = target.split_once('?')?;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(v);
            }
        }
    }
    None
}

async fn handle_mock_connection(mut stream: TcpStream, state: Arc<MockDockerState>) {
    let Some((method, target)) = read_http_request_head(&mut stream).await else {
        return;
    };
    let path = target.split('?').next().unwrap_or(&target);

    if method == "POST" && path.ends_with("/attach") {
        let idx = state.attach_count.fetch_add(1, Ordering::SeqCst);
        let resp = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\nContent-Type: application/vnd.docker.multiplexed-stream\r\n\r\n";
        if stream.write_all(resp.as_bytes()).await.is_err() {
            return;
        }
        if let Some(&payload) = state.attach_lines.get(idx) {
            let frame = encode_multiplexed_stdout(payload);
            if stream.write_all(&frame).await.is_err() {
                return;
            }
        }
        let _ = stream.flush().await;
        let (drop_tx, drop_rx) = oneshot::channel::<()>();
        if state.drop_txs.send(drop_tx).is_err() {
            return;
        }
        let _ = drop_rx.await;
        let _ = stream.shutdown().await;
        return;
    }

    if method == "GET" && path.ends_with("/json") {
        let running = state.running.load(Ordering::Acquire);
        let body = format!(
            r#"{{"Id":"test-container","State":{{"Running":{running},"Pid":1234,"StartedAt":"2026-01-01T00:00:00Z"}}}}"#
        );
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.shutdown().await;
        return;
    }

    if method == "POST" && path.ends_with("/kill") {
        let signal = extract_query_param(&target, "signal")
            .unwrap_or("SIGKILL")
            .to_string();
        state.kill_signals.lock().unwrap().push(signal);
        state.running.store(false, Ordering::Release);
        let resp = "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n";
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.shutdown().await;
        return;
    }

    if method == "GET" && path.ends_with("/stats") {
        let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n";
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.shutdown().await;
        return;
    }

    let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.shutdown().await;
}

async fn spawn_mock_docker(
    attach_lines: Vec<&'static [u8]>,
) -> (
    SocketAddr,
    Arc<MockDockerState>,
    mpsc::UnboundedReceiver<oneshot::Sender<()>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (drop_txs, drop_rx) = mpsc::unbounded_channel();
    let state = Arc::new(MockDockerState {
        running: AtomicBool::new(true),
        attach_count: AtomicUsize::new(0),
        kill_signals: StdMutex::new(Vec::new()),
        drop_txs,
        attach_lines,
    });

    let server_state = Arc::clone(&state);
    let server_handle = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let conn_state = Arc::clone(&server_state);
            tokio::spawn(handle_mock_connection(stream, conn_state));
        }
    });

    (addr, state, drop_rx, server_handle)
}

fn make_env(addr: SocketAddr) -> DockerEnvironment {
    let client = Docker::connect_with_http(
        &format!("http://{addr}"),
        5,
        bollard::API_DEFAULT_VERSION,
    )
    .expect("mock docker client");
    DockerEnvironment::with_client(
        "test-container",
        DockerMetadata {
            image: "~ghcr.io/pterodactyl/yolks:java_21".to_string(),
            stop: ProcessStopConfiguration::Command("stop".to_string()),
        },
        EnvironmentConfiguration::default(),
        DockerRuntimeConfig::default(),
        client,
    )
}

#[tokio::test]
async fn docker_stream_disconnect_reconnects_and_terminates_after_exhausted_retries() {
    let (addr, mock_state, mut drop_rx, server_handle) = spawn_mock_docker(vec![
        b"boot\n",
        b"reattach-1\n",
        b"reattach-2\n",
        b"reattach-3\n",
    ])
    .await;

    let env = make_env(addr);
    let (log_tx, mut log_rx) = mpsc::unbounded_channel::<String>();
    env.set_log_callback(Some(Arc::new(move |bytes: &[u8]| {
        let _ = log_tx.send(String::from_utf8_lossy(bytes).into_owned());
    })));
    env.set_state(ProcessState::Running);
    let mut events_rx = env.events().subscribe();

    env.attach().await.expect("initial attach succeeds");

    let expected_lines = ["boot", "reattach-1", "reattach-2", "reattach-3"];
    for (idx, expected) in expected_lines.iter().enumerate() {
        let drop_tx = tokio::time::timeout(Duration::from_secs(5), drop_rx.recv())
            .await
            .expect("timed out waiting for mock attach")
            .expect("drop channel closed");
        let line = tokio::time::timeout(Duration::from_secs(5), log_rx.recv())
            .await
            .expect("timed out waiting for console line")
            .expect("log channel closed");
        assert_eq!(line, *expected, "unexpected line on attach #{idx}");
        assert!(env.is_attached());
        assert_eq!(env.state(), ProcessState::Running);

        // Disconnect the active stream to trigger reattach (or termination on the 4th drop).
        let _ = drop_tx.send(());
    }

    let mut seen_states = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Ok(ev) = events_rx.recv().await {
            if let EnvironmentEvent::StateChange(state) = ev {
                seen_states.push(state);
                if state == ProcessState::Offline {
                    break;
                }
            }
        }
    })
    .await
    .expect("timed out waiting for safe stop to Offline");

    assert_eq!(
        seen_states,
        vec![ProcessState::Stopping, ProcessState::Offline]
    );
    assert_eq!(mock_state.attach_count.load(Ordering::SeqCst), 4);
    assert_eq!(
        *mock_state.kill_signals.lock().unwrap(),
        vec!["SIGKILL".to_string()]
    );
    assert_eq!(env.state(), ProcessState::Offline);
    assert!(!env.is_attached());

    server_handle.abort();
}

#[tokio::test]
async fn docker_stream_disconnect_marks_offline_when_container_already_stopped() {
    let (addr, mock_state, mut drop_rx, server_handle) =
        spawn_mock_docker(vec![b"boot\n"]).await;

    let env = make_env(addr);
    let (log_tx, mut log_rx) = mpsc::unbounded_channel::<String>();
    env.set_log_callback(Some(Arc::new(move |bytes: &[u8]| {
        let _ = log_tx.send(String::from_utf8_lossy(bytes).into_owned());
    })));
    env.set_state(ProcessState::Running);
    let mut events_rx = env.events().subscribe();

    env.attach().await.expect("initial attach succeeds");

    let drop_tx = tokio::time::timeout(Duration::from_secs(5), drop_rx.recv())
        .await
        .expect("timed out waiting for mock attach")
        .expect("drop channel closed");
    let line = tokio::time::timeout(Duration::from_secs(5), log_rx.recv())
        .await
        .expect("timed out waiting for console line")
        .expect("log channel closed");
    assert_eq!(line, "boot");

    mock_state.running.store(false, Ordering::Release);
    let _ = drop_tx.send(());

    tokio::time::timeout(Duration::from_secs(5), async {
        while let Ok(ev) = events_rx.recv().await {
            if ev == EnvironmentEvent::StateChange(ProcessState::Offline) {
                break;
            }
        }
    })
    .await
    .expect("timed out waiting for Offline state");

    assert_eq!(mock_state.attach_count.load(Ordering::SeqCst), 1);
    assert!(mock_state.kill_signals.lock().unwrap().is_empty());
    assert_eq!(env.state(), ProcessState::Offline);
    assert!(!env.is_attached());

    server_handle.abort();
}
