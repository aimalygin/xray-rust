/// Physical footprint of another live process in KiB, as `(current, lifetime
/// peak)`. Footprint counts dirty and compressed pages, unlike RSS, and is the
/// measure iOS jetsam limits apply to. The lifetime peak is exact, whereas a
/// sampled RSS can miss a short spike between samples. macOS only.
#[cfg(target_os = "macos")]
pub(crate) fn process_footprint_kib(pid: u32) -> Option<(u64, u64)> {
    let pid = libc::c_int::try_from(pid).ok()?;
    let mut info = std::mem::MaybeUninit::<libc::rusage_info_v4>::uninit();
    // SAFETY: the buffer is a writable rusage_info_v4, the layout the V4
    // flavor fills; it is read only after the call reports success.
    let rc = unsafe {
        libc::proc_pid_rusage(
            pid,
            libc::RUSAGE_INFO_V4,
            info.as_mut_ptr().cast::<libc::rusage_info_t>(),
        )
    };
    if rc != 0 {
        return None;
    }
    let info = unsafe { info.assume_init() };
    Some((
        info.ri_phys_footprint / 1024,
        info.ri_lifetime_max_phys_footprint / 1024,
    ))
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn process_footprint_kib(_pid: u32) -> Option<(u64, u64)> {
    None
}

/// Peak resident set size of this process in KiB (`ru_maxrss` is bytes on
/// macOS and KiB on Linux).
pub(crate) fn current_peak_rss_kib() -> u64 {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
    let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) };
    if rc != 0 {
        return 0;
    }
    let usage = unsafe { usage.assume_init() };
    let max_rss = u64::try_from(usage.ru_maxrss).unwrap_or_default();
    if cfg!(target_os = "macos") {
        max_rss / 1024
    } else {
        max_rss
    }
}

/// Exact counters of another live process at one instant, for the
/// measured-window figures of `protocol-run` (`"counters": true`). Fields a
/// platform cannot read are `None`; on Linux only the footprint stand-in
/// (`RssAnon + VmSwap`) and the context switches exist.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct CounterSnapshot {
    pub instructions: Option<u64>,
    pub cycles: Option<u64>,
    pub user_ns: Option<u64>,
    pub system_ns: Option<u64>,
    pub syscalls_unix: Option<u64>,
    pub syscalls_mach: Option<u64>,
    pub context_switches: Option<u64>,
    pub footprint_kib: Option<u64>,
    pub lifetime_peak_footprint_kib: Option<u64>,
    /// Per performance level (index 0 is the fastest class), summed over the
    /// threads alive at the snapshot: instructions, cycles, user ns, system ns.
    pub levels: Vec<[u64; 4]>,
}

/// The window between two snapshots, as `protocol-run` reports it. Threads
/// that exited inside the window are missing from the per-level sums; the
/// process totals still count them.
pub(crate) fn counters_window_json(
    before: &CounterSnapshot,
    after: &CounterSnapshot,
) -> serde_json::Value {
    let delta = |a: Option<u64>, b: Option<u64>| a.zip(b).map(|(a, b)| b.saturating_sub(a));
    let names = perf_level_names();
    let levels: Vec<_> = after
        .levels
        .iter()
        .enumerate()
        .map(|(index, end)| {
            let start = before.levels.get(index).copied().unwrap_or_default();
            let d = |i: usize| end[i].saturating_sub(start[i]);
            serde_json::json!({"level": index, "name": names.get(index),
                "instructions": d(0), "cycles": d(1), "user_ns": d(2), "system_ns": d(3)})
        })
        .collect();
    serde_json::json!({
        "instructions": delta(before.instructions, after.instructions),
        "cycles": delta(before.cycles, after.cycles),
        "user_ns": delta(before.user_ns, after.user_ns),
        "system_ns": delta(before.system_ns, after.system_ns),
        "syscalls_unix": delta(before.syscalls_unix, after.syscalls_unix),
        "syscalls_mach": delta(before.syscalls_mach, after.syscalls_mach),
        "context_switches": delta(before.context_switches, after.context_switches),
        "footprint_start_kib": before.footprint_kib,
        "footprint_end_kib": after.footprint_kib,
        "lifetime_peak_footprint_kib": after.lifetime_peak_footprint_kib,
        "levels": levels,
    })
}

/// `hw.perflevelN.name` for each level, fastest first; the order of the
/// per-thread counters follows it, so no calibration run is needed.
#[cfg(target_os = "macos")]
fn perf_level_names() -> Vec<String> {
    fn sysctl_bytes(name: &str) -> Option<Vec<u8>> {
        let name = std::ffi::CString::new(name).ok()?;
        let mut len = 0usize;
        // SAFETY: a null buffer asks only for the length.
        let rc = unsafe {
            libc::sysctlbyname(
                name.as_ptr(),
                std::ptr::null_mut(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc != 0 || len == 0 || len > 256 {
            return None;
        }
        let mut buffer = vec![0u8; len];
        // SAFETY: the buffer is `len` writable bytes.
        let rc = unsafe {
            libc::sysctlbyname(
                name.as_ptr(),
                buffer.as_mut_ptr().cast(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        (rc == 0).then(|| {
            buffer.truncate(len);
            buffer
        })
    }
    let count = sysctl_bytes("hw.nperflevels")
        .and_then(|b| {
            b.get(..4)
                .map(|w| u32::from_ne_bytes(w.try_into().unwrap()))
        })
        .unwrap_or(0)
        .min(8);
    (0..count)
        .filter_map(|level| sysctl_bytes(&format!("hw.perflevel{level}.name")))
        .map(|b| String::from_utf8_lossy(b.split(|c| *c == 0).next().unwrap_or(&[])).into_owned())
        .collect()
}

#[cfg(not(target_os = "macos"))]
fn perf_level_names() -> Vec<String> {
    Vec::new()
}

#[cfg(target_os = "macos")]
pub(crate) fn read_counters(pid: u32) -> CounterSnapshot {
    // Not in the libc crate: thread ids of a process, and one thread's
    // counters per performance level (sys/proc_info.h).
    const PROC_PIDLISTTHREADIDS: libc::c_int = 28;
    const PROC_PIDTHREADCOUNTS: libc::c_int = 34;
    let Ok(pid) = libc::c_int::try_from(pid) else {
        return CounterSnapshot::default();
    };
    // The libc binding is deprecated; this is the one call it was used for.
    #[repr(C)]
    struct Timebase {
        numer: u32,
        denom: u32,
    }
    extern "C" {
        fn mach_timebase_info(info: *mut Timebase) -> libc::c_int;
    }
    let mut timebase = Timebase { numer: 0, denom: 0 };
    // SAFETY: the out-pointer is a valid mach_timebase_info_data_t.
    unsafe { mach_timebase_info(&mut timebase) };
    let ns = |ticks: u64| {
        if timebase.denom == 0 {
            ticks
        } else {
            (u128::from(ticks) * u128::from(timebase.numer) / u128::from(timebase.denom)) as u64
        }
    };
    let mut snapshot = CounterSnapshot::default();
    let mut info = std::mem::MaybeUninit::<libc::rusage_info_v4>::uninit();
    // SAFETY: the buffer is a writable rusage_info_v4, the layout V4 fills.
    let rc = unsafe {
        libc::proc_pid_rusage(
            pid,
            libc::RUSAGE_INFO_V4,
            info.as_mut_ptr().cast::<libc::rusage_info_t>(),
        )
    };
    if rc == 0 {
        // SAFETY: filled by the successful call above.
        let info = unsafe { info.assume_init() };
        snapshot.instructions = Some(info.ri_instructions);
        snapshot.cycles = Some(info.ri_cycles);
        snapshot.user_ns = Some(ns(info.ri_user_time));
        snapshot.system_ns = Some(ns(info.ri_system_time));
        snapshot.footprint_kib = Some(info.ri_phys_footprint / 1024);
        snapshot.lifetime_peak_footprint_kib = Some(info.ri_lifetime_max_phys_footprint / 1024);
    }
    let mut task = std::mem::MaybeUninit::<libc::proc_taskinfo>::zeroed();
    let size = std::mem::size_of::<libc::proc_taskinfo>() as libc::c_int;
    // SAFETY: the buffer is `size` writable bytes of a proc_taskinfo.
    if unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTASKINFO,
            0,
            task.as_mut_ptr().cast(),
            size,
        )
    } == size
    {
        // SAFETY: the call filled the whole struct.
        let task = unsafe { task.assume_init() };
        snapshot.syscalls_unix = u64::try_from(task.pti_syscalls_unix).ok();
        snapshot.syscalls_mach = u64::try_from(task.pti_syscalls_mach).ok();
        snapshot.context_switches = u64::try_from(task.pti_csw).ok();
    }
    let mut ids = [0u64; 1024];
    // SAFETY: the buffer holds 1024 u64 thread ids.
    let got = unsafe {
        libc::proc_pidinfo(
            pid,
            PROC_PIDLISTTHREADIDS,
            0,
            ids.as_mut_ptr().cast(),
            std::mem::size_of_val(&ids) as libc::c_int,
        )
    };
    let count = usize::try_from(got).unwrap_or(0) / 8;
    for &tid in &ids[..count.min(ids.len())] {
        // A header word (ptc_len in the low 16 bits) and five words per level.
        let mut counts = [0u64; 1 + 8 * 5];
        // SAFETY: the buffer is writable and its size is passed.
        let got = unsafe {
            libc::proc_pidinfo(
                pid,
                PROC_PIDTHREADCOUNTS,
                tid,
                counts.as_mut_ptr().cast(),
                std::mem::size_of_val(&counts) as libc::c_int,
            )
        };
        if got <= 0 {
            continue;
        }
        let levels = ((counts[0] & 0xffff) as usize).min(8);
        if snapshot.levels.len() < levels {
            snapshot.levels.resize(levels, [0; 4]);
        }
        for (level, sum) in snapshot.levels.iter_mut().enumerate().take(levels) {
            let base = 1 + level * 5;
            sum[0] += counts[base];
            sum[1] += counts[base + 1];
            sum[2] += ns(counts[base + 2]);
            sum[3] += ns(counts[base + 3]);
        }
    }
    snapshot
}

#[cfg(target_os = "linux")]
pub(crate) fn read_counters(pid: u32) -> CounterSnapshot {
    let status = fs_status(pid).unwrap_or_default();
    linux_counters_from_status(&status)
}

#[cfg(target_os = "linux")]
fn fs_status(pid: u32) -> Option<String> {
    std::fs::read_to_string(format!("/proc/{pid}/status")).ok()
}

/// Linux stand-ins from `/proc/<pid>/status`: footprint = `RssAnon + VmSwap`
/// (no exact peak exists), context switches = voluntary + involuntary.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn linux_counters_from_status(status: &str) -> CounterSnapshot {
    let field = |name: &str| {
        status.lines().find_map(|line| {
            let rest = line.strip_prefix(name)?.strip_prefix(':')?;
            rest.split_whitespace().next()?.parse::<u64>().ok()
        })
    };
    let footprint = field("RssAnon").map(|anon| anon + field("VmSwap").unwrap_or(0));
    let switches = field("voluntary_ctxt_switches")
        .zip(field("nonvoluntary_ctxt_switches"))
        .map(|(a, b)| a + b);
    CounterSnapshot {
        footprint_kib: footprint,
        context_switches: switches,
        ..CounterSnapshot::default()
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub(crate) fn read_counters(_pid: u32) -> CounterSnapshot {
    CounterSnapshot::default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_status_stand_ins() {
        let status = "Name:\txray-rust\nRssAnon:\t    2048 kB\nRssFile:\t  4096 kB\n\
            VmSwap:\t      64 kB\nvoluntary_ctxt_switches:\t10\nnonvoluntary_ctxt_switches:\t5\n";
        let snapshot = linux_counters_from_status(status);
        assert_eq!(snapshot.footprint_kib, Some(2112));
        assert_eq!(snapshot.context_switches, Some(15));
        assert_eq!(snapshot.instructions, None);
        assert_eq!(snapshot.lifetime_peak_footprint_kib, None);
    }

    #[test]
    fn window_is_the_difference_and_keeps_unreadable_fields_null() {
        let before = CounterSnapshot {
            instructions: Some(100),
            context_switches: Some(3),
            footprint_kib: Some(1600),
            levels: vec![[10, 20, 30, 40]],
            ..CounterSnapshot::default()
        };
        let after = CounterSnapshot {
            instructions: Some(1100),
            context_switches: Some(8),
            footprint_kib: Some(2400),
            lifetime_peak_footprint_kib: Some(3000),
            levels: vec![[110, 220, 330, 440], [5, 6, 7, 8]],
            ..CounterSnapshot::default()
        };
        let window = counters_window_json(&before, &after);
        assert_eq!(window["instructions"], 1000);
        assert_eq!(window["context_switches"], 5);
        assert!(window["cycles"].is_null());
        assert_eq!(window["footprint_start_kib"], 1600);
        assert_eq!(window["lifetime_peak_footprint_kib"], 3000);
        assert_eq!(window["levels"][0]["instructions"], 100);
        assert_eq!(window["levels"][1]["system_ns"], 8);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn reads_this_process() {
        let before = read_counters(std::process::id());
        let mut x = 0u64;
        for i in 0..1_000_000u64 {
            x = std::hint::black_box(x.wrapping_add(i));
        }
        let after = read_counters(std::process::id());
        assert!(after.instructions.unwrap() > before.instructions.unwrap());
        assert!(after.footprint_kib.unwrap() > 0);
        assert!(after.syscalls_unix.is_some());
        assert!(!after.levels.is_empty());
        assert!(perf_level_names().len() >= after.levels.len().min(1));
    }
}
