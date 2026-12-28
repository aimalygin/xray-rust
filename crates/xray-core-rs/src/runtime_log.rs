use std::fs::File;
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const LOG_QUEUE_CAPACITY: usize = 4096;
const LOG_FLUSH_INTERVAL: Duration = Duration::from_millis(100);
const LOG_FLUSH_BATCH_SIZE: usize = 256;
const LOG_TRIM_CHUNK_BYTES: usize = 64 * 1024;

/// How long a log file may get, and how much of its end stays once it is longer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LogFileLimit {
    max_bytes: u64,
    kept_bytes: u64,
}

impl LogFileLimit {
    /// Keeping half leaves room for as much again before the next trim, and
    /// keeps the copied end clear of the place it is copied to.
    const DEFAULT: Self = Self {
        max_bytes: 32 * 1024 * 1024,
        kept_bytes: 16 * 1024 * 1024,
    };
}

const _: () = assert!(LogFileLimit::DEFAULT.kept_bytes * 2 <= LogFileLimit::DEFAULT.max_bytes);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeLogConfig {
    access_path: PathBuf,
    error_path: PathBuf,
    file_limit: LogFileLimit,
}

impl RuntimeLogConfig {
    /// Logs to `xray-access.log` and `xray-error.log` in `dir`.
    ///
    /// Each file holds up to 32 MiB. A longer one, left by an earlier run or
    /// grown in this one, keeps its newest 16 MiB of whole lines.
    pub fn directory(dir: impl AsRef<Path>) -> Self {
        let dir = dir.as_ref();
        Self {
            access_path: dir.join("xray-access.log"),
            error_path: dir.join("xray-error.log"),
            file_limit: LogFileLimit::DEFAULT,
        }
    }

    pub fn access_path(&self) -> &Path {
        &self.access_path
    }

    pub fn error_path(&self) -> &Path {
        &self.error_path
    }
}

#[derive(Debug, Clone, Default)]
pub struct RuntimeLogger {
    inner: Option<Arc<RuntimeLoggerInner>>,
}

impl RuntimeLogger {
    pub fn disabled() -> Self {
        Self { inner: None }
    }

    pub fn new(config: RuntimeLogConfig) -> io::Result<Self> {
        Self::with_queue_capacity(config, LOG_QUEUE_CAPACITY)
    }

    fn with_queue_capacity(config: RuntimeLogConfig, queue_capacity: usize) -> io::Result<Self> {
        let files = LogFiles {
            access: LogFile::open(config.access_path(), config.file_limit)?,
            error: LogFile::open(config.error_path(), config.file_limit)?,
        };
        let (sender, receiver) = mpsc::sync_channel(queue_capacity);
        let worker = thread::Builder::new()
            .name("xray-runtime-log".to_owned())
            .spawn(move || writer_loop(receiver, files))?;

        Ok(Self {
            inner: Some(Arc::new(RuntimeLoggerInner {
                sender: Some(sender),
                dropped_lines: AtomicU64::new(0),
                worker: Some(worker),
            })),
        })
    }

    pub fn is_enabled(&self) -> bool {
        self.inner.is_some()
    }

    pub fn dropped_lines(&self) -> u64 {
        self.inner
            .as_ref()
            .map_or(0, |inner| inner.dropped_lines.load(Ordering::Relaxed))
    }

    pub fn debug(&self, message: impl FnOnce() -> String) {
        self.write_error("debug", message);
    }

    pub fn error(&self, message: impl FnOnce() -> String) {
        self.write_error("error", message);
    }

    pub fn access(&self, message: impl FnOnce() -> String) {
        let Some(inner) = &self.inner else {
            return;
        };
        inner.enqueue(LogRecord {
            destination: LogDestination::Access,
            level: "access",
            message: message(),
        });
    }

    fn write_error(&self, level: &'static str, message: impl FnOnce() -> String) {
        let Some(inner) = &self.inner else {
            return;
        };
        inner.enqueue(LogRecord {
            destination: LogDestination::Error,
            level,
            message: message(),
        });
    }
}

/// Rate-limits recurring log events. `register` records one event and
/// returns `Some(events_since_last_log)` when enough time has passed since
/// the previous emission (the first event always logs).
///
/// Time is passed in as milliseconds so callers control the clock; pair with
/// [`monotonic_millis`] in production code.
pub(crate) struct LogThrottle {
    interval_millis: u64,
    /// `u64::MAX` means no event has been logged yet.
    last_logged_millis: AtomicU64,
    pending_events: AtomicU64,
}

impl LogThrottle {
    pub(crate) const fn new(interval: Duration) -> Self {
        Self {
            interval_millis: interval.as_millis() as u64,
            last_logged_millis: AtomicU64::new(u64::MAX),
            pending_events: AtomicU64::new(0),
        }
    }

    pub(crate) fn register(&self, now_millis: u64) -> Option<u64> {
        self.pending_events.fetch_add(1, Ordering::Relaxed);
        let last = self.last_logged_millis.load(Ordering::Relaxed);
        let due = last == u64::MAX || now_millis.saturating_sub(last) >= self.interval_millis;
        if !due {
            return None;
        }
        if self
            .last_logged_millis
            .compare_exchange(last, now_millis, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
        {
            // Another thread won the race and logs this window.
            return None;
        }
        Some(self.pending_events.swap(0, Ordering::Relaxed))
    }
}

/// Milliseconds elapsed since the first call in this process. Monotonic, so
/// safe for throttling decisions regardless of wall-clock adjustments.
pub(crate) fn monotonic_millis() -> u64 {
    use std::sync::OnceLock;
    use std::time::Instant;

    static START: OnceLock<Instant> = OnceLock::new();
    u64::try_from(START.get_or_init(Instant::now).elapsed().as_millis()).unwrap_or(u64::MAX)
}

struct RuntimeLoggerInner {
    sender: Option<SyncSender<LogRecord>>,
    dropped_lines: AtomicU64,
    worker: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for RuntimeLoggerInner {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RuntimeLoggerInner")
            .field("queue_connected", &self.sender.is_some())
            .field("dropped_lines", &self.dropped_lines.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl RuntimeLoggerInner {
    fn enqueue(&self, record: LogRecord) {
        let Some(sender) = self.sender.as_ref() else {
            self.dropped_lines.fetch_add(1, Ordering::Relaxed);
            return;
        };
        enqueue_nonblocking(sender, &self.dropped_lines, record);
    }
}

impl Drop for RuntimeLoggerInner {
    fn drop(&mut self) {
        self.sender.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum LogDestination {
    Access,
    Error,
}

#[derive(Debug)]
struct LogRecord {
    destination: LogDestination,
    level: &'static str,
    message: String,
}

fn enqueue_nonblocking(
    sender: &SyncSender<LogRecord>,
    dropped_lines: &AtomicU64,
    record: LogRecord,
) {
    if matches!(
        sender.try_send(record),
        Err(TrySendError::Full(_) | TrySendError::Disconnected(_))
    ) {
        dropped_lines.fetch_add(1, Ordering::Relaxed);
    }
}

fn writer_loop(receiver: Receiver<LogRecord>, mut files: LogFiles) {
    let mut pending_since_flush = 0usize;

    // An earlier run may have left files over the limit. This thread trims
    // them, so opening a log never makes the core's start wait for the copy.
    files.flush();

    loop {
        match receiver.recv_timeout(LOG_FLUSH_INTERVAL) {
            Ok(record) => {
                files.write_record(&record);
                pending_since_flush += 1;

                while pending_since_flush < LOG_FLUSH_BATCH_SIZE {
                    match receiver.try_recv() {
                        Ok(record) => {
                            files.write_record(&record);
                            pending_since_flush += 1;
                        }
                        Err(TryRecvError::Empty) => break,
                        Err(TryRecvError::Disconnected) => {
                            files.flush();
                            return;
                        }
                    }
                }

                if pending_since_flush >= LOG_FLUSH_BATCH_SIZE {
                    files.flush();
                    pending_since_flush = 0;
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if pending_since_flush > 0 {
                    files.flush();
                    pending_since_flush = 0;
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                files.flush();
                return;
            }
        }
    }
}

struct LogFiles {
    access: LogFile,
    error: LogFile,
}

impl LogFiles {
    fn write_record(&mut self, record: &LogRecord) {
        let file = match record.destination {
            LogDestination::Access => &mut self.access,
            LogDestination::Error => &mut self.error,
        };
        file.write_line(record.level, &record.message);
    }

    /// Hands the buffered lines to the system, then applies the size limit.
    fn flush(&mut self) {
        let access_removed = self.access.flush();
        let error_removed = self.error.flush();
        for (name, removed) in [("access", access_removed), ("error", error_removed)] {
            if removed > 0 {
                self.error.write_line(
                    "debug",
                    &format!("Debug runtimeLog trimmed file={name} removedBytes={removed}"),
                );
            }
        }
        if access_removed > 0 || error_removed > 0 {
            let _ = self.error.writer.flush();
        }
    }
}

struct LogFile {
    writer: BufWriter<File>,
    /// `None` once the file could not be shortened: trying again on every
    /// flush would repeat the copy for nothing.
    limit: Option<LogFileLimit>,
    #[cfg(not(unix))]
    path: PathBuf,
}

impl LogFile {
    fn open(path: &Path, limit: LogFileLimit) -> io::Result<Self> {
        Ok(Self {
            writer: open_log_file(path)?,
            limit: Some(limit),
            #[cfg(not(unix))]
            path: path.to_path_buf(),
        })
    }

    fn write_line(&mut self, level: &str, message: &str) {
        let message = single_line_message(message);
        let _ = writeln!(self.writer, "{} {} {}", timestamp_millis(), level, message);
    }

    /// Returns how many of the oldest bytes the size limit removed.
    fn flush(&mut self) -> u64 {
        let _ = self.writer.flush();
        let Some(limit) = self.limit else {
            return 0;
        };
        match self.trim(limit) {
            Ok(removed) => removed,
            Err(_) => {
                self.limit = None;
                0
            }
        }
    }

    fn trim(&self, limit: LogFileLimit) -> io::Result<u64> {
        // Two cores of one process may log to the same files.
        static TRIM: Mutex<()> = Mutex::new(());

        let file = self.writer.get_ref();
        if file.metadata()?.len() <= limit.max_bytes {
            return Ok(0);
        }
        let _trim = TRIM.lock().unwrap_or_else(PoisonError::into_inner);
        let length = file.metadata()?.len();
        if length <= limit.max_bytes {
            return Ok(0);
        }

        #[cfg(unix)]
        {
            without_append(file, |file| shorten(file, length, limit.kept_bytes))
        }
        #[cfg(not(unix))]
        {
            // An append-only handle cannot write anywhere but the end.
            let file = File::options().read(true).write(true).open(&self.path)?;
            shorten(&file, length, limit.kept_bytes)
        }
    }
}

/// Keeps the newest `kept` bytes of a file of `length` bytes, or none of it if
/// they cannot be copied, which a full disk may cause: the limit holds anyway.
fn shorten(file: &File, length: u64, kept: u64) -> io::Result<u64> {
    match move_end_to_start(file, length.saturating_sub(kept)) {
        Ok(removed) => Ok(removed),
        Err(_) => {
            file.set_len(0)?;
            Ok(length)
        }
    }
}

/// Moves everything from the first line that starts at or after `offset` to
/// the start of `file` and cuts the file after it. Returns how many bytes were
/// in front of that line.
///
/// The move is in place, so it needs no room for a second copy and other
/// writers of the file keep appending to it. If the process dies halfway, the
/// file is still over the limit and its end is untouched, so the next run does
/// the same move again.
fn move_end_to_start(mut file: &File, offset: u64) -> io::Result<u64> {
    let mut chunk = vec![0; LOG_TRIM_CHUNK_BYTES];

    let mut removed = offset;
    // The byte before `offset` tells whether a line starts right there.
    if let Some(search_from) = offset.checked_sub(1) {
        file.seek(SeekFrom::Start(search_from))?;
        let searched = read_some(file, &mut chunk)?;
        if let Some(newline) = chunk[..searched].iter().position(|&byte| byte == b'\n') {
            removed = search_from + newline as u64 + 1;
        }
    }

    let mut moved = 0u64;
    loop {
        file.seek(SeekFrom::Start(removed + moved))?;
        let read = read_some(file, &mut chunk)?;
        if read == 0 {
            break;
        }
        file.seek(SeekFrom::Start(moved))?;
        file.write_all(&chunk[..read])?;
        moved += read as u64;
    }
    file.set_len(moved)?;
    Ok(removed)
}

fn read_some(mut file: &File, buffer: &mut [u8]) -> io::Result<usize> {
    loop {
        match file.read(buffer) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}

/// Runs `operation` with `O_APPEND` off, which otherwise sends every write to
/// the end of the file. The flag belongs to this open file alone, so another
/// logger's appends are not affected.
#[cfg(unix)]
fn without_append<T>(
    mut file: &File,
    operation: impl FnOnce(&File) -> io::Result<T>,
) -> io::Result<T> {
    use std::os::fd::AsRawFd;

    // SAFETY: `file` owns a live descriptor and F_GETFL takes no argument.
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: same live descriptor; the flags are its own, less O_APPEND.
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags & !libc::O_APPEND) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let result = operation(file);
    // SAFETY: same live descriptor and its original flags.
    let restored = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags) };
    if restored < 0 {
        let error = io::Error::last_os_error();
        // Without the flag, writes continue from the file position.
        file.seek(SeekFrom::End(0))?;
        return Err(error);
    }
    result
}

fn single_line_message(message: &str) -> String {
    let mut sanitized = String::with_capacity(message.len());
    for character in message.chars() {
        match character {
            '\n' => sanitized.push_str("\\n"),
            '\r' => sanitized.push_str("\\r"),
            character if character.is_control() => {
                use std::fmt::Write as _;
                let _ = write!(sanitized, "\\u{{{:x}}}", u32::from(character));
            }
            character => sanitized.push(character),
        }
    }
    sanitized
}

fn open_log_file(path: &Path) -> io::Result<BufWriter<File>> {
    #[cfg(unix)]
    {
        open_log_file_unix(path).map(BufWriter::new)
    }

    #[cfg(not(unix))]
    {
        use std::fs::OpenOptions;

        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut options = OpenOptions::new();
        options.create(true).append(true);
        let file = options.open(path)?;
        if !file.metadata()?.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "runtime log target is not a regular file",
            ));
        }
        Ok(BufWriter::new(file))
    }
}

/// The sandbox on iOS (and hardened macOS contexts) grants search/traversal
/// through the ancestors of the app container but refuses to open them for
/// reading, so the component-by-component `openat` walk used on other unix
/// platforms fails with EPERM inside a Network Extension. Resolving the whole
/// path in one call is allowed; `O_NOFOLLOW_ANY` rejects symlinks in every
/// path component, which is the property the walk existed to enforce.
#[cfg(target_vendor = "apple")]
fn open_log_file_unix(path: &Path) -> io::Result<File> {
    use std::ffi::CString;
    use std::os::fd::FromRawFd;
    use std::os::unix::ffi::OsStringExt;
    use std::os::unix::fs::DirBuilderExt;

    let path = normalize_apple_system_directory_alias(path);
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
    }
    let path = CString::new(path.into_os_string().into_vec()).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidInput, "runtime log path contains NUL")
    })?;
    // Read access lets a trim copy the end of the file.
    let flags = libc::O_RDWR
        | libc::O_APPEND
        | libc::O_CREAT
        | libc::O_CLOEXEC
        | libc::O_NOFOLLOW_ANY
        | libc::O_NONBLOCK;
    // SAFETY: `path` is NUL-terminated and a creation mode is supplied
    // because O_CREAT is set. The returned fd is uniquely owned.
    let fd = unsafe { libc::open(path.as_ptr(), flags, 0o600) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `open` returned a fresh owned fd and this is its sole owner.
    validate_log_file(unsafe { File::from_raw_fd(fd) })
}

#[cfg(all(unix, not(target_vendor = "apple")))]
fn open_log_file_unix(path: &Path) -> io::Result<File> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Component;

    fn open_directory(path: &CString) -> io::Result<File> {
        let flags = libc::O_RDONLY
            | libc::O_CLOEXEC
            | libc::O_NOFOLLOW
            | libc::O_NONBLOCK
            | libc::O_DIRECTORY;
        // SAFETY: `path` is NUL-terminated and flags request a read-only
        // directory descriptor. The returned fd is uniquely owned.
        let fd = unsafe { libc::open(path.as_ptr(), flags) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `open` returned a fresh owned fd and this is its sole owner.
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "runtime log path has no file name",
        )
    })?;
    let starting_path = if parent.is_absolute() { "/" } else { "." };
    let starting_path = CString::new(starting_path).expect("static path contains no NUL");
    let mut current_dir = open_directory(&starting_path)?;

    for component in parent.components() {
        let Component::Normal(component) = component else {
            if matches!(component, Component::RootDir | Component::CurDir) {
                continue;
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "runtime log path may not contain parent or prefix components",
            ));
        };
        let component = CString::new(component.as_bytes()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "runtime log directory component contains NUL",
            )
        })?;
        let flags = libc::O_RDONLY
            | libc::O_CLOEXEC
            | libc::O_NOFOLLOW
            | libc::O_NONBLOCK
            | libc::O_DIRECTORY;
        // SAFETY: the directory fd is live and `component` is one
        // NUL-terminated path component. No writable access is requested.
        let mut fd = unsafe { libc::openat(current_dir.as_raw_fd(), component.as_ptr(), flags) };
        if fd < 0 && io::Error::last_os_error().kind() == io::ErrorKind::NotFound {
            // SAFETY: both arguments are valid and the mode only grants
            // access to the current user (subject to a stricter umask).
            let mkdir_result =
                unsafe { libc::mkdirat(current_dir.as_raw_fd(), component.as_ptr(), 0o700) };
            if mkdir_result < 0 && io::Error::last_os_error().kind() != io::ErrorKind::AlreadyExists
            {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: same live directory fd and component as above.
            fd = unsafe { libc::openat(current_dir.as_raw_fd(), component.as_ptr(), flags) };
        }
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `openat` returned a fresh owned fd.
        current_dir = unsafe { File::from_raw_fd(fd) };
    }

    let file_name = CString::new(file_name.as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "runtime log file name contains NUL",
        )
    })?;
    // Read access lets a trim copy the end of the file.
    let flags = libc::O_RDWR
        | libc::O_APPEND
        | libc::O_CREAT
        | libc::O_CLOEXEC
        | libc::O_NOFOLLOW
        | libc::O_NONBLOCK;
    // SAFETY: the directory fd is live, `file_name` is one NUL-terminated
    // component, and a creation mode is supplied because O_CREAT is set.
    let fd = unsafe { libc::openat(current_dir.as_raw_fd(), file_name.as_ptr(), flags, 0o600) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `openat` returned a fresh owned fd and this is its sole owner.
    validate_log_file(unsafe { File::from_raw_fd(fd) })
}

#[cfg(unix)]
fn validate_log_file(file: File) -> io::Result<File> {
    use std::os::fd::AsRawFd;

    if !file.metadata()?.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "runtime log target is not a regular file",
        ));
    }
    // SAFETY: `file` owns a live descriptor. Tightening permissions to 0600
    // prevents a pre-existing log from retaining broader access.
    if unsafe { libc::fchmod(file.as_raw_fd(), 0o600) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}

#[cfg(target_vendor = "apple")]
fn normalize_apple_system_directory_alias(path: &Path) -> PathBuf {
    for alias in ["/var", "/tmp", "/etc"] {
        let alias = Path::new(alias);
        if let Ok(suffix) = path.strip_prefix(alias) {
            return Path::new("/private")
                .join(alias.strip_prefix("/").expect("absolute static alias"))
                .join(suffix);
        }
    }
    path.to_path_buf()
}

fn timestamp_millis() -> String {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(duration) => format!("{}.{}", duration.as_secs(), duration.subsec_millis()),
        Err(_) => "0.000".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::mpsc;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use super::{
        monotonic_millis, move_end_to_start, shorten, LogFileLimit, LogThrottle, RuntimeLogConfig,
        RuntimeLogger, RuntimeLoggerInner,
    };

    #[test]
    fn log_throttle_reports_first_event_immediately() {
        let throttle = LogThrottle::new(Duration::from_secs(5));

        assert_eq!(throttle.register(0), Some(1));
    }

    #[test]
    fn log_throttle_suppresses_events_until_interval_elapses() {
        let throttle = LogThrottle::new(Duration::from_secs(5));

        assert_eq!(throttle.register(1_000), Some(1));
        assert_eq!(throttle.register(2_000), None);
        assert_eq!(throttle.register(5_999), None);
        assert_eq!(throttle.register(6_000), Some(3));
        assert_eq!(throttle.register(6_001), None);
    }

    #[test]
    fn monotonic_millis_is_nondecreasing() {
        let first = monotonic_millis();
        let second = monotonic_millis();

        assert!(second >= first);
    }

    #[test]
    fn disabled_logger_does_not_evaluate_message_closure() {
        let logger = RuntimeLogger::disabled();
        let evaluated = AtomicBool::new(false);

        assert!(!logger.is_enabled());
        logger.debug(|| {
            evaluated.store(true, Ordering::SeqCst);
            "should not be built".to_owned()
        });

        assert!(!evaluated.load(Ordering::SeqCst));
    }

    #[test]
    fn enabled_logger_flushes_debug_and_access_files_on_drop() {
        let dir = unique_temp_dir("xray-runtime-log");
        let logger = RuntimeLogger::new(RuntimeLogConfig::directory(&dir))
            .expect("logger should open files");

        logger.debug(|| "Debug routeDecision target=example.com:443".to_owned());
        logger.error(|| "startup probe failed: tls handshake eof".to_owned());
        logger.access(|| "from 10.0.0.2:49152 accepted example.com:443 proxy".to_owned());
        drop(logger);

        let error_log =
            std::fs::read_to_string(dir.join("xray-error.log")).expect("error log should exist");
        let access_log =
            std::fs::read_to_string(dir.join("xray-access.log")).expect("access log should exist");
        assert!(error_log.contains("Debug routeDecision"));
        assert!(error_log.contains("startup probe failed"));
        assert!(access_log.contains("accepted example.com:443"));
    }

    #[test]
    fn full_queue_drops_without_blocking_producer() {
        let (sender, _receiver) = mpsc::sync_channel(1);
        let logger = RuntimeLogger {
            inner: Some(Arc::new(RuntimeLoggerInner {
                sender: Some(sender),
                dropped_lines: AtomicU64::new(0),
                worker: None,
            })),
        };

        logger.debug(|| "first".to_owned());
        logger.debug(|| "second".to_owned());

        assert_eq!(logger.dropped_lines(), 1);
    }

    #[test]
    fn last_clone_owns_writer_shutdown() {
        let dir = unique_temp_dir("xray-runtime-log-clone");
        let logger = RuntimeLogger::new(RuntimeLogConfig::directory(&dir))
            .expect("logger should open files");
        let clone = logger.clone();
        logger.debug(|| "before first drop".to_owned());
        drop(logger);
        clone.debug(|| "before final drop".to_owned());
        drop(clone);

        let error_log =
            std::fs::read_to_string(dir.join("xray-error.log")).expect("error log should exist");

        assert!(error_log.contains("before final drop"));
    }

    #[test]
    fn control_characters_cannot_forge_additional_log_records() {
        let dir = unique_temp_dir("xray-runtime-log-control");
        let logger = RuntimeLogger::new(RuntimeLogConfig::directory(&dir))
            .expect("logger should open files");

        logger.error(|| "proxy\n123 error forged\r\u{7}".to_owned());
        drop(logger);

        let error_log =
            std::fs::read_to_string(dir.join("xray-error.log")).expect("error log should exist");
        assert_eq!(error_log.lines().count(), 1);
        assert!(error_log.contains(r"proxy\n123 error forged\r\u{7}"));
    }

    #[test]
    fn file_left_over_the_limit_keeps_its_newest_whole_lines() {
        let dir = unique_temp_dir("xray-runtime-log-left-over");
        let path = dir.join("xray-error.log");
        let old = numbered_lines(0..1_000);
        std::fs::write(&path, &old).unwrap();

        drop(RuntimeLogger::new(limited_config(&dir, 4_096, 2_048)).unwrap());

        let log = std::fs::read_to_string(&path).unwrap();
        let (kept, note) = log.split_at(log.find("Debug runtimeLog").unwrap());
        let kept = &kept[..=kept.rfind('\n').unwrap()];
        assert!(old.ends_with(kept), "{kept}");
        assert!(kept.starts_with("line "), "{kept}");
        assert!((2_048 - 10..=2_048).contains(&kept.len()), "{}", kept.len());
        assert_eq!(
            note.trim_end(),
            format!(
                "Debug runtimeLog trimmed file=error removedBytes={}",
                old.len() - kept.len()
            )
        );
    }

    #[test]
    fn trimmed_access_log_is_noted_in_the_error_log() {
        let dir = unique_temp_dir("xray-runtime-log-access-note");
        std::fs::write(dir.join("xray-access.log"), numbered_lines(0..1_000)).unwrap();

        drop(RuntimeLogger::new(limited_config(&dir, 4_096, 2_048)).unwrap());

        let access = std::fs::read_to_string(dir.join("xray-access.log")).unwrap();
        assert!(access.ends_with("line 0999\n"));
        assert!(access.len() <= 2_048);
        let error = std::fs::read_to_string(dir.join("xray-error.log")).unwrap();
        assert!(error.contains("trimmed file=access removedBytes="));
    }

    #[test]
    fn file_within_the_limit_is_only_appended_to() {
        let dir = unique_temp_dir("xray-runtime-log-within");
        let path = dir.join("xray-error.log");
        let old = numbered_lines(0..400);
        assert_eq!(old.len(), 4_000);
        std::fs::write(&path, &old).unwrap();

        let logger = RuntimeLogger::new(limited_config(&dir, 4_096, 2_048)).unwrap();
        logger.debug(|| "new".to_owned());
        drop(logger);

        let log = std::fs::read_to_string(&path).unwrap();
        assert!(log.starts_with(&old));
        assert!(log.ends_with(" debug new\n"));
    }

    #[test]
    fn growing_log_stays_near_the_limit_without_losing_recent_lines() {
        let dir = unique_temp_dir("xray-runtime-log-growing");
        let logger = RuntimeLogger::new(limited_config(&dir, 65_536, 32_768)).unwrap();

        for index in 0..3_000 {
            logger.debug(|| format!("record {index:04} {}", "x".repeat(60)));
        }
        assert_eq!(logger.dropped_lines(), 0);
        drop(logger);

        let log = std::fs::read_to_string(dir.join("xray-error.log")).unwrap();
        assert!(log.len() <= 65_536 + 200, "{}", log.len());
        assert!(log.contains("runtimeLog trimmed file=error"));
        let records: Vec<usize> = log
            .lines()
            .filter_map(|line| line.split_once("record ")?.1[..4].parse().ok())
            .collect();
        assert_eq!(records.last(), Some(&2_999));
        assert!(records.len() > 300, "{}", records.len());
        assert!(records.windows(2).all(|pair| pair[1] == pair[0] + 1));
    }

    #[test]
    fn two_loggers_share_a_trimmed_file() {
        let dir = unique_temp_dir("xray-runtime-log-shared");
        let path = dir.join("xray-error.log");
        let first = RuntimeLogger::new(limited_config(&dir, 4_096, 2_048)).unwrap();
        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .and_then(|mut file| {
                std::io::Write::write_all(&mut file, numbered_lines(0..1_000).as_bytes())
            })
            .unwrap();

        let second = RuntimeLogger::new(limited_config(&dir, 4_096, 2_048)).unwrap();
        second.debug(|| "from the second".to_owned());
        drop(second);
        first.debug(|| "from the first".to_owned());
        drop(first);

        let log = std::fs::read_to_string(&path).unwrap();
        assert!(log.len() <= 4_096, "{}", log.len());
        assert!(log.contains("line 0999\n"));
        assert!(log.contains(" debug from the second\n"));
        assert!(log.ends_with(" debug from the first\n"));
    }

    #[test]
    fn moved_end_starts_with_a_whole_line() {
        let dir = unique_temp_dir("xray-runtime-log-move");
        let path = dir.join("log");
        for (offset, removed) in [(50, 50), (51, 60), (59, 60), (0, 0)] {
            std::fs::write(&path, numbered_lines(0..10)).unwrap();
            let file = read_write(&path);

            assert_eq!(move_end_to_start(&file, offset).unwrap(), removed);

            let first = usize::try_from(removed / 10).unwrap();
            assert_eq!(
                std::fs::read_to_string(&path).unwrap(),
                numbered_lines(first..10)
            );
        }

        std::fs::write(&path, "no line ends here").unwrap();
        assert_eq!(move_end_to_start(&read_write(&path), 8).unwrap(), 8);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "ends here");
    }

    #[test]
    fn file_that_cannot_be_copied_is_emptied() {
        let dir = unique_temp_dir("xray-runtime-log-no-copy");
        let path = dir.join("log");
        std::fs::write(&path, numbered_lines(0..10)).unwrap();
        let write_only = std::fs::OpenOptions::new().write(true).open(&path).unwrap();

        assert_eq!(shorten(&write_only, 100, 50).unwrap(), 100);

        assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
    }

    fn limited_config(dir: &std::path::Path, max_bytes: u64, kept_bytes: u64) -> RuntimeLogConfig {
        RuntimeLogConfig {
            file_limit: LogFileLimit {
                max_bytes,
                kept_bytes,
            },
            ..RuntimeLogConfig::directory(dir)
        }
    }

    /// Lines of ten bytes each.
    fn numbered_lines(range: std::ops::Range<usize>) -> String {
        range.map(|index| format!("line {index:04}\n")).collect()
    }

    fn read_write(path: &std::path::Path) -> std::fs::File {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn logger_rejects_symlink_without_touching_target() {
        use std::os::unix::fs::symlink;

        let dir = unique_temp_dir("xray-runtime-log-symlink");
        let target = dir.join("target");
        std::fs::write(&target, "unchanged").unwrap();
        symlink(&target, dir.join("xray-access.log")).unwrap();

        let error = RuntimeLogger::new(RuntimeLogConfig::directory(&dir)).unwrap_err();

        assert_ne!(error.kind(), std::io::ErrorKind::NotFound);
        assert_eq!(std::fs::read_to_string(target).unwrap(), "unchanged");
    }

    #[cfg(unix)]
    #[test]
    fn logger_rejects_intermediate_directory_symlink() {
        use std::os::unix::fs::symlink;

        let root = unique_temp_dir("xray-runtime-log-directory-symlink");
        let base = root.join("base");
        let outside = root.join("outside");
        std::fs::create_dir(&base).unwrap();
        std::fs::create_dir(&outside).unwrap();
        symlink(&outside, base.join("logs")).unwrap();

        let error = RuntimeLogger::new(RuntimeLogConfig::directory(base.join("logs"))).unwrap_err();

        assert_ne!(error.kind(), std::io::ErrorKind::NotFound);
        assert!(!outside.join("xray-access.log").exists());
        assert!(!outside.join("xray-error.log").exists());
    }

    #[cfg(unix)]
    #[test]
    fn logger_rejects_fifo_without_blocking() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let dir = unique_temp_dir("xray-runtime-log-fifo");
        let fifo = dir.join("xray-access.log");
        let fifo_path = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: `fifo_path` is a live NUL-terminated filesystem path.
        assert_eq!(unsafe { libc::mkfifo(fifo_path.as_ptr(), 0o600) }, 0);

        let started = Instant::now();
        let error = RuntimeLogger::new(RuntimeLogConfig::directory(&dir)).unwrap_err();

        assert_ne!(error.kind(), std::io::ErrorKind::NotFound);
        assert!(started.elapsed().as_secs() < 1);
    }

    #[cfg(target_vendor = "apple")]
    #[test]
    fn logger_opens_logs_behind_search_only_ancestor() {
        use std::os::unix::fs::PermissionsExt;

        // SAFETY: `geteuid` has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            return; // root bypasses permission checks, so the scenario cannot be built
        }

        // The iOS Network Extension sandbox lets the process traverse (search)
        // ancestors of the app-group container but not read them. Model that
        // with an ancestor directory whose read bit is dropped.
        let root = unique_temp_dir("xray-runtime-log-search-only");
        let locked = root.join("locked");
        let logs = locked.join("logs");
        std::fs::create_dir_all(&logs).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o311)).unwrap();

        let result = RuntimeLogger::new(RuntimeLogConfig::directory(&logs));

        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
        let logger = result.expect("search-only ancestor must not break file logging");
        drop(logger);
        assert!(logs.join("xray-access.log").exists());
        assert!(logs.join("xray-error.log").exists());
    }

    fn unique_temp_dir(prefix: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "{prefix}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system time should be after epoch")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir should be created");
        dir
    }
}
