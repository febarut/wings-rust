//! Go 1.22 trace wire format. The single logical processor represents the
//! sampling worker. Only heap measurements and Tokio task counts are emitted.
use super::{Options, binary, failure};
use axum::{extract::Query, http::StatusCode, response::Response};
use std::time::{Duration, Instant};

pub(super) async fn capture(Query(options): Query<Options>) -> Response {
    static ACTIVE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let Ok(_guard) = ACTIVE.try_lock() else {
        return failure(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Could not enable tracing: tracing is already enabled",
        );
    };
    let duration = options
        .seconds
        .and_then(|s| s.parse().ok())
        .and_then(|s| Duration::try_from_secs_f64(s).ok())
        .filter(|d| !d.is_zero())
        .unwrap_or(Duration::from_secs(1));
    let cancel = tokio_util::sync::CancellationToken::new();
    let _cancel_on_disconnect = cancel.clone().drop_guard();
    let worker = tokio::task::spawn_blocking(move || {
        let tid = std::fs::read_link("/proc/thread-self")?;
        let tid = tid.file_name().unwrap().to_string_lossy().parse::<u64>()?;
        let task = tokio::task::id().to_string().parse::<u64>()?;
        let metrics = tokio::runtime::Handle::current().metrics();
        let interval = (duration / 2000).max(Duration::from_millis(20));
        let start = Instant::now();
        let mut strings = vec![4]; // EvStrings
        string(&mut strings, 1, "Tokio live tasks");
        let mut events = Vec::new();
        // EvProcStatus (running), EvGoStatus (running).
        fields(&mut events, &[13, 1, 0, 1, 25, 1, task, tid, 2]);
        let mut previous = 2;
        let mut id = 1;
        loop {
            let now = (start.elapsed().as_nanos() as u64).max(previous + 1);
            let stats = stats_alloc::INSTRUMENTED_SYSTEM.stats();
            let live = stats
                .bytes_allocated
                .saturating_sub(stats.bytes_deallocated);
            fields(&mut events, &[37, now - previous, live as u64]); // EvHeapAlloc
            id += 1;
            string(&mut strings, id, &metrics.num_alive_tasks().to_string());
            fields(&mut events, &[44, 1, 0, 1, id, 0]); // EvUserLog
            previous = now + 1;
            let remaining = duration.saturating_sub(start.elapsed());
            if remaining.is_zero() || cancel.is_cancelled() {
                break;
            }
            tokio::runtime::Handle::current().block_on(async {
                tokio::select! {
                    _ = cancel.cancelled() => {},
                    _ = tokio::time::sleep(remaining.min(interval)) => {},
                }
            });
        }
        let mut trace = b"go 1.22 trace\0\0\0".to_vec();
        let mut frequency = vec![8];
        fields(&mut frequency, &[1_000_000_000]);
        batch(&mut trace, u64::MAX, &frequency);
        batch(&mut trace, u64::MAX, &strings);
        batch(&mut trace, tid, &events);
        Ok::<_, anyhow::Error>(trace)
    })
    .await;
    match worker {
        Ok(Ok(bytes)) => binary("trace", bytes),
        _ => failure(StatusCode::INTERNAL_SERVER_ERROR, "Could not collect trace"),
    }
}

fn fields(out: &mut Vec<u8>, values: &[u64]) {
    for mut value in values.iter().copied() {
        while value >= 128 {
            out.push(value as u8 | 128);
            value >>= 7;
        }
        out.push(value as u8);
    }
}

fn string(table: &mut Vec<u8>, id: u64, text: &str) {
    fields(table, &[5, id, text.len() as u64]);
    table.extend_from_slice(text.as_bytes());
}

fn batch(out: &mut Vec<u8>, tid: u64, data: &[u8]) {
    fields(out, &[1, 1, tid, 1, data.len() as u64]);
    out.extend_from_slice(data);
}
