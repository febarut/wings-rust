#[cfg(target_os = "linux")]
#[global_allocator]
static ALLOCATOR: &stats_alloc::StatsAlloc<std::alloc::System> = &stats_alloc::INSTRUMENTED_SYSTEM;

fn main() -> anyhow::Result<()> {
    let mut runtime = tokio::runtime::Builder::new_multi_thread();
    #[cfg(target_os = "linux")]
    runtime.on_thread_start(wings::cmd::record_thread_start);
    runtime.enable_all().build()?.block_on(wings::cmd::execute())
}
