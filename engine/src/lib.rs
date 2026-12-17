//! JNI bridge for fips-signer-kit's built-in engine
//! (`com.btcforplebs.fipssigner.engine.EngineNative`).
//!
//! Upstream FIPS (`fips-mesh` 0.5.4 from crates.io, the v0.5.4 release of
//! https://github.com/jmcorgan/fips) runs in the app's process as a
//! client-only leaf: no VpnService, no listening port, Nostr off, the node key
//! the app keeps (or a throwaway one). Exposed: `start`, `dial`, `status`,
//! `control` (allow-listed), `stop`.

mod engine;
mod node;
mod vendor;
#[doc(hidden)]
pub mod testkit;

pub use engine::{ENGINE, Options, aaaa_query, config_yaml, mesh_config, parse_aaaa};

use jni::JNIEnv;
use jni::objects::{JClass, JString};
use jni::sys::{jint, jstring};

pub fn options(raw: &str) -> Result<engine::Options, i32> {
    serde_json::from_str(raw).map_err(|_| engine::ERR_CONFIG)
}

/// Start with options JSON. 0, or a negative error code.
pub fn start(raw_opts: &str) -> i32 {
    let opts = match options(raw_opts) {
        Ok(o) => o,
        Err(code) => return code,
    };
    init_logging();
    match engine::start(&opts) {
        Ok(()) => 0,
        Err(e) => {
            tracing::warn!("fips signer engine start: {e:#}");
            engine::ERR_START
        }
    }
}

/// `ws://127.0.0.1:<p>/<token>`, or `error:<code>`.
pub fn dial(npub: &str, port: i32) -> String {
    let Ok(port) = u16::try_from(port) else { return format!("error:{}", engine::ERR_CONFIG) };
    match engine::dial(npub, port) {
        Ok(url) => url,
        Err(code) => format!("error:{code}"),
    }
}

pub fn status() -> String {
    engine::status_json()
}

/// One allow-listed control request, answered with the node's JSON line,
/// or `error:<code>`.
pub fn control(command: &str, params_json: &str) -> String {
    let params = if params_json.is_empty() {
        None
    } else {
        match serde_json::from_str(params_json) {
            Ok(v) => Some(v),
            Err(_) => return format!("error:{}", engine::ERR_CONFIG),
        }
    };
    match engine::control(command, params) {
        Ok(s) => s,
        Err(code) => format!("error:{code}"),
    }
}

pub fn stop() {
    engine::stop()
}

fn init_logging() {
    #[cfg(target_os = "android")]
    {
        use tracing_subscriber::layer::SubscriberExt;
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            if let Ok(layer) = tracing_android::layer("FipsSigner") {
                let filter = tracing_subscriber::EnvFilter::new("info");
                let _ = tracing::subscriber::set_global_default(tracing_subscriber::registry().with(filter).with(layer));
            }
        });
    }
}

fn jstr(env: &mut JNIEnv, s: &JString) -> Option<String> {
    env.get_string(s).ok().map(Into::into)
}

fn out(env: &mut JNIEnv, s: String) -> jstring {
    env.new_string(s).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

fn guarded<T>(fallback: T, f: impl FnOnce() -> T + std::panic::UnwindSafe) -> T {
    std::panic::catch_unwind(f).unwrap_or(fallback)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_btcforplebs_fipssigner_engine_EngineNative_nativeStart(
    mut env: JNIEnv,
    _class: JClass,
    options: JString,
) -> jint {
    let Some(options) = jstr(&mut env, &options) else { return engine::ERR_CONFIG };
    guarded(engine::ERR_START, move || start(&options))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_btcforplebs_fipssigner_engine_EngineNative_nativeDial(
    mut env: JNIEnv,
    _class: JClass,
    npub: JString,
    port: jint,
) -> jstring {
    let Some(npub) = jstr(&mut env, &npub) else { return out(&mut env, format!("error:{}", engine::ERR_CONFIG)) };
    let url = guarded(format!("error:{}", engine::ERR_START), move || dial(&npub, port));
    out(&mut env, url)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_btcforplebs_fipssigner_engine_EngineNative_nativeStatusJson(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let s = guarded("{\"running\":false}".to_string(), status);
    out(&mut env, s)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_btcforplebs_fipssigner_engine_EngineNative_nativeControl(
    mut env: JNIEnv,
    _class: JClass,
    command: JString,
    params: JString,
) -> jstring {
    let (Some(command), Some(params)) = (jstr(&mut env, &command), jstr(&mut env, &params)) else {
        return out(&mut env, format!("error:{}", engine::ERR_CONFIG));
    };
    let s = guarded(format!("error:{}", engine::ERR_START), move || control(&command, &params));
    out(&mut env, s)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_btcforplebs_fipssigner_engine_EngineNative_nativeStop(_env: JNIEnv, _class: JClass) {
    guarded((), stop)
}
