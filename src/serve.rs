use std::{
    error::Error,
    fs::{self, File, OpenOptions, Permissions},
    io,
    os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use aumn_hub::{AppState, config::Config, router};
use tokio::{
    net::{TcpListener, UnixListener},
    signal::unix::{SignalKind, signal},
    sync::watch,
};

pub async fn run(config: Config) -> Result<(), Box<dyn Error>> {
    let listen = config
        .listen
        .ok_or("listen address must be explicitly set in hub.toml for `serve`")?;
    for path in [&config.db_path, &config.uds_path] {
        if let Some(dir) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(dir)?;
        }
    }
    let _db_lock = lock_database(&config.db_path)?;
    let mut terminate = signal(SignalKind::terminate())?;
    let tcp = TcpListener::bind(listen).await?;
    let (unix, _socket_guard) = bind_socket(&config.uds_path)?;
    let state = AppState::from_config(&config)?;

    let (stop, stopped) = watch::channel(false);
    tokio::spawn(async move {
        tokio::select! {
            _ = terminate.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
        let _ = stop.send(true);
    });

    tracing::info!(tcp = %tcp.local_addr()?, uds = %config.uds_path.display(), "Hub listening");
    let http = axum::serve(tcp, router(state.clone(), false))
        .with_graceful_shutdown(shutdown(stopped.clone()));
    let socket = axum::serve(unix, router(state, true)).with_graceful_shutdown(shutdown(stopped));
    tokio::try_join!(http.into_future(), socket.into_future())?;
    Ok(())
}

async fn shutdown(mut stopped: watch::Receiver<bool>) {
    let _ = stopped.wait_for(|stopped| *stopped).await;
}

fn lock_database(db_path: &Path) -> Result<File, Box<dyn Error>> {
    let mut lock_path = db_path.as_os_str().to_owned();
    lock_path.push(".daemon.lock");
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(lock_path)?;
    lock.try_lock()
        .map_err(|err| format!("another aumn-hub daemon uses this database: {err}"))?;
    Ok(lock)
}

struct SocketGuard {
    path: PathBuf,
    device: u64,
    inode: u64,
    _lock: File,
}

impl Drop for SocketGuard {
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.path).is_ok_and(|meta| {
            meta.file_type().is_socket() && meta.dev() == self.device && meta.ino() == self.inode
        }) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn bind_socket(path: &Path) -> Result<(UnixListener, SocketGuard), Box<dyn Error>> {
    let mut lock_path = path.as_os_str().to_owned();
    lock_path.push(".lockfile");
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(lock_path)?;
    lock.try_lock()
        .map_err(|err| format!("Lock {}: {err}", path.display()))?;
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.file_type().is_socket() => {
            return Err(format!("{} is not a Unix socket", path.display()).into());
        }
        Ok(_) => match std::os::unix::net::UnixStream::connect(path) {
            Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                fs::remove_file(path)?
            }
            Err(error) => return Err(error.into()),
            Ok(_) => return Err(format!("{} is already listening", path.display()).into()),
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let listener = UnixListener::bind(path)?;
    let meta = fs::symlink_metadata(path)?;
    let guard = SocketGuard {
        path: path.into(),
        device: meta.dev(),
        inode: meta.ino(),
        _lock: lock,
    };
    fs::set_permissions(path, Permissions::from_mode(0o660))?;
    Ok((listener, guard))
}
