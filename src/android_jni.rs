//! Android JNI bridge (`libnat4punch.so`) for `xyz.nat4punch.app.NativeBridge`.
//! Starts the built-in local Web Dashboard (`127.0.0.1:17080`) inside the Android app process
//! and bridges `VpnService.Builder.establish()` into Rust's `open_tun_device`.

use crate::state::AppState;
use crate::tun_dev::set_android_tun_opener;
use crate::web_ui::spawn_web_server;
use anyhow::anyhow;
use jni::objects::{GlobalRef, JClass, JObject, JString, JValue};
use jni::sys::{jint, jstring};
use jni::{JNIEnv, JavaVM};
use std::io::{self, Write};
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use tokio::runtime::Runtime;
use tracing::info;

const DEFAULT_SIGNAL_URL: &str = "wss://p2p2-q.8615768.xyz/ws";

static RUNTIME: OnceLock<Runtime> = OnceLock::new();
static APP_STATE: OnceLock<Arc<AppState>> = OnceLock::new();

#[derive(Clone)]
struct AndroidWebLogMakeWriter {
    app_state: Arc<AppState>,
}

struct AndroidWebLogWriter {
    app_state: Arc<AppState>,
    buf: String,
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for AndroidWebLogMakeWriter {
    type Writer = AndroidWebLogWriter;
    fn make_writer(&'a self) -> Self::Writer {
        AndroidWebLogWriter {
            app_state: self.app_state.clone(),
            buf: String::new(),
        }
    }
}

impl Write for AndroidWebLogWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let text = String::from_utf8_lossy(buf);
        self.buf.push_str(&text);
        while let Some(pos) = self.buf.find('\n') {
            let line = self.buf[..pos].trim_end_matches('\r').to_string();
            self.buf.drain(..=pos);
            if !line.is_empty() {
                self.app_state.push_log_line(&line);
            }
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        if !self.buf.trim().is_empty() {
            let line = std::mem::take(&mut self.buf);
            self.app_state.push_log_line(line.trim_end());
        }
        Ok(())
    }
}

impl Drop for AndroidWebLogWriter {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}

/// Called once from `MainActivity` / `Nat4PunchVpnService` to boot the Tokio runtime + Web UI.
/// Returns the local dashboard URL (e.g. `"http://127.0.0.1:17080"`).
#[no_mangle]
pub extern "system" fn Java_xyz_nat4punch_app_NativeBridge_initRuntime(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
    web_port: jint,
) -> jstring {
    // Never use Android system proxy for P2P signaling / STUN / telemetry
    for k in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ] {
        std::env::remove_var(k);
    }
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    if let Ok(dir) = env.get_string(&data_dir) {
        let dir_str: String = dir.into();
        if !dir_str.is_empty() {
            std::env::set_var("NAT4PUNCH_DATA_DIR", &dir_str);
        }
    }

    let rt = RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("Failed to create Tokio runtime on Android")
    });

    let mut is_first_init = false;
    let state = APP_STATE
        .get_or_init(|| {
            is_first_init = true;
            let st = AppState::new(DEFAULT_SIGNAL_URL);
            let _ = tracing_subscriber::fmt()
                .with_env_filter(tracing_subscriber::EnvFilter::new("info"))
                .with_ansi(false)
                .with_writer(AndroidWebLogMakeWriter {
                    app_state: st.clone(),
                })
                .try_init();
            st
        })
        .clone();

    let port = if web_port > 0 && web_port <= 65535 {
        web_port as u16
    } else {
        17080
    };
    let url = format!("http://127.0.0.1:{}", port);

    if is_first_init {
        let st_clone = state.clone();
        rt.spawn(async move {
            st_clone.restore_saved_forwards().await;
            let bind: SocketAddr = format!("127.0.0.1:{}", port).parse().unwrap();
            match spawn_web_server(bind, st_clone).await {
                Ok(addr) => info!("Android 内置 Web 控制台已启动: http://{}", addr),
                Err(e) => info!("Android Web 控制台启动失败: {}", e),
            }
        });
    }

    env.new_string(url)
        .expect("Failed to allocate Java string")
        .into_raw()
}

/// Register the Kotlin `Nat4PunchVpnService` callback object exposing `int openTun(String vip, int mtu)`.
#[no_mangle]
pub extern "system" fn Java_xyz_nat4punch_app_NativeBridge_registerTunOpener(
    env: JNIEnv,
    _class: JClass,
    callback: JObject,
) {
    let Ok(vm) = env.get_java_vm() else {
        return;
    };
    let Ok(global_cb) = env.new_global_ref(callback) else {
        return;
    };
    let vm = Arc::new(vm);
    let cb_ref: Arc<GlobalRef> = Arc::new(global_cb);

    set_android_tun_opener(Arc::new(move |vip, mtu| {
        let mut env = vm
            .attach_current_thread()
            .map_err(|e| anyhow!("JNI attach_current_thread failed: {}", e))?;
        let j_vip = env
            .new_string(vip.to_string())
            .map_err(|e| anyhow!("JNI new_string failed: {}", e))?;
        let res = env
            .call_method(
                cb_ref.as_obj(),
                "openTun",
                "(Ljava/lang/String;I)I",
                &[JValue::Object(&j_vip), JValue::Int(mtu as jint)],
            )
            .map_err(|e| anyhow!("JNI call openTun failed: {}", e))?;
        let fd = res
            .i()
            .map_err(|e| anyhow!("JNI openTun return type error: {}", e))?;
        Ok(fd)
    }));
}

/// Stop active Mesh VPN session from Android UI / Notification.
#[no_mangle]
pub extern "system" fn Java_xyz_nat4punch_app_NativeBridge_stopVpn(
    _env: JNIEnv,
    _class: JClass,
) {
    if let (Some(rt), Some(st)) = (RUNTIME.get(), APP_STATE.get()) {
        let st = st.clone();
        rt.spawn(async move {
            st.stop_vpn().await;
        });
    }
}
