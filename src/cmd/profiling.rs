use std::collections::BTreeMap;
use std::io::Write;
use std::sync::{
    Mutex,
    atomic::{AtomicU64, Ordering},
};
use std::time::{Duration, Instant};

use axum::{
    Router,
    extract::{Path, Query, RawQuery},
    http::{StatusCode, header},
    response::{Html, IntoResponse, Response},
    routing::get,
};
use flate2::{Compression, write::GzEncoder};
use pprof::protos::{Function, Line, Location, Message, Profile, Sample, ValueType};
use serde::Deserialize;

mod trace;

static THREADS: AtomicU64 = AtomicU64::new(0);

pub fn record_thread_start() {
    THREADS.fetch_add(1, Ordering::Relaxed);
}

const PROFILES: &[&str] = &[
    "allocs",
    "block",
    "goroutine",
    "heap",
    "mutex",
    "threadcreate",
];

pub async fn serve(port: u16, block_rate: u64) -> std::io::Result<()> {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
    let limited = crate::router::LimitListener::new(listener, 128, "pprof")
        .with_read_header_timeout(Duration::from_secs(10));
    RATE.store(block_rate, Ordering::Relaxed);
    let app = Router::new()
        .route("/debug/pprof/", get(index))
        .route("/debug/pprof/profile", get(profile))
        .route("/debug/pprof/cmdline", get(cmdline))
        .route("/debug/pprof/symbol", get(symbol))
        .route("/debug/pprof/trace", get(trace::capture))
        .route("/debug/pprof/{name}", get(snapshot))
        .layer(axum::middleware::map_response(
            |mut response: Response| async move {
                response
                    .headers_mut()
                    .insert(header::X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
                response
            },
        ));
    tokio::spawn(async move {
        if let Err(error) = axum::serve(limited, app).await {
            tracing::error!(%error, "profiling listener stopped");
        }
    });
    Ok(())
}

async fn index() -> Html<String> {
    let links = PROFILES
        .iter()
        .chain(["cmdline", "profile", "symbol", "trace"].iter())
        .map(|name| format!(r#"<li><a href="{name}">{name}</a></li>"#))
        .collect::<String>();
    Html(format!(
        "<title>/debug/pprof/</title><h1>Wings profiles</h1><ul>{links}</ul>"
    ))
}

async fn cmdline() -> Response {
    let mut bytes = std::fs::read("/proc/self/cmdline").unwrap_or_default();
    bytes.pop();
    ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], bytes).into_response()
}

async fn symbol(RawQuery(query): RawQuery) -> String {
    let mut output = String::from("num_symbols: 1\n");
    for word in query.as_deref().unwrap_or("").split('+') {
        let address = match word.strip_prefix("0x") {
            Some(hex) => usize::from_str_radix(hex, 16),
            None => word.parse(),
        };
        if let Ok(pc) = address
            && pc != 0
        {
            backtrace::resolve(pc as *mut _, |symbol| {
                if let Some(name) = symbol.name() {
                    output.push_str(&format!("{pc:#x} {name}\n"));
                }
            });
        }
    }
    output
}

fn failure(code: StatusCode, reason: &str) -> Response {
    (code, [("X-Go-Pprof", "1")], format!("{reason}\n")).into_response()
}

fn binary(name: &str, bytes: Vec<u8>) -> Response {
    (
        [(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{name}\""),
        )],
        bytes,
    )
        .into_response()
}

#[derive(Deserialize)]
struct Options {
    seconds: Option<String>,
    debug: Option<String>,
}

async fn profile(Query(options): Query<Options>) -> Response {
    static ACTIVE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let Ok(permit) = ACTIVE.try_lock() else {
        return failure(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Could not enable CPU profiling: cpu profiling already in use",
        );
    };
    let seconds = options
        .seconds
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|s| *s > 0)
        .unwrap_or(30);
    let cancel = tokio_util::sync::CancellationToken::new();
    let _cancel_on_disconnect = cancel.clone().drop_guard();
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        sample(seconds as u64, cancel)
    })
    .await;
    match result {
        Ok(Ok(bytes)) => binary("profile", bytes),
        _ => failure(StatusCode::INTERNAL_SERVER_ERROR, "CPU profiling failed"),
    }
}

fn sample(seconds: u64, cancel: tokio_util::sync::CancellationToken) -> anyhow::Result<Vec<u8>> {
    let guard = pprof::ProfilerGuardBuilder::default()
        .frequency(100)
        .blocklist(&["libc", "libgcc", "pthread", "vdso"])
        .build()?;
    tokio::runtime::Handle::current().block_on(async {
        tokio::select! {
            _ = cancel.cancelled() => {},
            _ = tokio::time::sleep(Duration::from_secs(seconds)) => {},
        }
    });
    let profile = guard.report().build()?.pprof()?;
    encode(&profile)
}

fn encode(profile: &pprof::protos::Profile) -> anyhow::Result<Vec<u8>> {
    let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
    gzip.write_all(&profile.encode_to_vec())?;
    Ok(gzip.finish()?)
}

static RATE: AtomicU64 = AtomicU64::new(0);
static WAITS: Mutex<BTreeMap<&'static str, (i64, i64)>> = Mutex::new(BTreeMap::new());

/// Only count futures that yielded while waiting for a lock.
pub(crate) async fn measure_wait<F: std::future::Future>(
    site: &'static str,
    future: F,
) -> F::Output {
    use std::task::Poll;
    let rate = RATE.load(Ordering::Relaxed);
    if rate == 0 {
        return future.await;
    }
    let mut future = std::pin::pin!(future);
    let mut start = None;
    let value = std::future::poll_fn(|cx| match future.as_mut().poll(cx) {
        Poll::Pending => {
            start.get_or_insert_with(std::time::Instant::now);
            Poll::Pending
        }
        ready => ready,
    })
    .await;
    if let Some(start) = start {
        let nanos = (start.elapsed().as_nanos() as u64).max(1);
        if nanos >= rate || rand::random::<f64>() < nanos as f64 / rate as f64 {
            let mut waits = WAITS.lock().unwrap();
            let (count, delay) = waits.entry(site).or_default();
            *count = count.saturating_add((rate as f64 / nanos as f64).round().max(1.0) as i64);
            *delay = delay.saturating_add(rate.max(nanos).min(i64::MAX as u64) as i64);
        }
    }
    value
}

type Rows = BTreeMap<&'static str, Vec<i64>>;

fn readings(name: &str) -> Rows {
    let (source, values) = match name {
        "allocs" | "heap" => {
            let stats = stats_alloc::INSTRUMENTED_SYSTEM.stats();
            (
                "Rust system allocator",
                vec![
                    stats.allocations as i64,
                    stats.bytes_allocated as i64,
                    stats.allocations.saturating_sub(stats.deallocations) as i64,
                    stats
                        .bytes_allocated
                        .saturating_sub(stats.bytes_deallocated) as i64,
                ],
            )
        }
        "goroutine" => (
            "Tokio tasks",
            vec![
                tokio::runtime::Handle::current()
                    .metrics()
                    .num_alive_tasks() as i64,
            ],
        ),
        "threadcreate" => (
            "Tokio runtime threads",
            vec![THREADS.load(Ordering::Relaxed) as i64],
        ),
        _ => {
            return WAITS
                .lock()
                .unwrap()
                .iter()
                .map(|(&site, &(count, delay))| (site, vec![count, delay]))
                .collect();
        }
    };
    BTreeMap::from([(source, values)])
}

fn report(name: &str, rows: Rows, duration: Duration) -> Profile {
    let mut profile = Profile {
        time_nanos: chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default(),
        duration_nanos: duration.as_nanos() as i64,
        string_table: vec![String::new()],
        ..Default::default()
    };
    if let Ok(path) = std::env::current_exe() {
        profile
            .string_table
            .push(path.to_string_lossy().into_owned());
        profile.mapping.push(pprof::protos::Mapping {
            id: 1,
            filename: 1,
            has_functions: true,
            ..Default::default()
        });
    }
    let types: &[(&str, &str)] = match name {
        "allocs" | "heap" => &[
            ("alloc_objects", "count"),
            ("alloc_space", "bytes"),
            ("inuse_objects", "count"),
            ("inuse_space", "bytes"),
        ],
        "goroutine" => &[("goroutine", "count")],
        "threadcreate" => &[("threadcreate", "count")],
        _ => &[("contentions", "count"), ("delay", "nanoseconds")],
    };
    for &(kind, unit) in types {
        let ty = profile.string_table.len() as i64;
        profile.string_table.extend([kind.into(), unit.into()]);
        profile.sample_type.push(ValueType { ty, unit: ty + 1 });
        if name == "allocs" && kind == "alloc_space" {
            profile.default_sample_type = ty;
        }
    }
    for (site, value) in rows {
        let id = profile.function.len() as u64 + 1;
        let name = profile.string_table.len() as i64;
        profile.string_table.push(site.into());
        profile.function.push(Function {
            id,
            name,
            system_name: name,
            ..Default::default()
        });
        profile.location.push(Location {
            id,
            mapping_id: profile.mapping.len() as u64,
            line: vec![Line {
                function_id: id,
                line: 0,
            }],
            ..Default::default()
        });
        profile.sample.push(Sample {
            location_id: vec![id],
            value,
            ..Default::default()
        });
    }
    profile
}

async fn snapshot(Path(name): Path<String>, Query(options): Query<Options>) -> Response {
    if !PROFILES.contains(&name.as_str()) {
        return failure(StatusCode::NOT_FOUND, "Unknown profile");
    }
    let debug = options
        .debug
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0);
    let mut duration = Duration::ZERO;
    let mut rows = readings(&name);
    if let Some(raw) = options.seconds.filter(|s| !s.is_empty()) {
        let Ok(seconds @ 1..) = raw.parse::<i64>() else {
            return failure(
                StatusCode::BAD_REQUEST,
                r#"invalid value for "seconds" - must be a positive integer"#,
            );
        };
        if debug != 0 {
            return failure(
                StatusCode::BAD_REQUEST,
                "seconds and debug params are incompatible",
            );
        }
        let start = Instant::now();
        tokio::time::sleep(Duration::from_secs(seconds as u64)).await;
        let before = rows;
        rows = readings(&name);
        duration = start.elapsed();
        for (site, values) in &mut rows {
            if let Some(old) = before.get(site) {
                for (v, previous) in values.iter_mut().zip(old) {
                    *v -= previous;
                }
            }
        }
    }
    if debug != 0 {
        let mut output = format!(
            "{name} profile: total {}\n",
            rows.values().map(|v| v[0]).sum::<i64>()
        );
        for (site, values) in rows {
            output.push_str(&format!("{values:?}\t{site}\n"));
        }
        return output.into_response();
    }
    match encode(&report(&name, rows, duration)) {
        Ok(bytes) => binary(&name, bytes),
        Err(_) => failure(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to collect profile",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[tokio::test]
    async fn block_profile_records_only_contended_locks() {
        RATE.store(1, Ordering::Relaxed);
        let lock = tokio::sync::Mutex::new(());
        let guard = measure_wait("uncontended", lock.lock()).await;
        let _ = tokio::join!(measure_wait("contended", lock.lock()), async {
            drop(guard)
        });
        RATE.store(0, Ordering::Relaxed);
        let data = encode(&report("block", readings("block"), Duration::ZERO)).unwrap();
        let mut bytes = Vec::new();
        flate2::read::GzDecoder::new(data.as_slice())
            .read_to_end(&mut bytes)
            .unwrap();
        let report = pprof::protos::Profile::decode(bytes.as_slice()).unwrap();
        assert!(!report.string_table.iter().any(|s| s == "uncontended"));
        let index = report
            .string_table
            .iter()
            .position(|s| s == "contended")
            .unwrap();
        let id = report
            .function
            .iter()
            .find(|f| f.name == index as i64)
            .unwrap()
            .id;
        let sample = report
            .sample
            .iter()
            .find(|s| s.location_id == [id])
            .unwrap();
        assert_eq!(sample.value[0], 1);
        assert!(sample.value[1] > 0);
    }
}
