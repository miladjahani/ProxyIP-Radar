pub mod doh;
pub mod models;
pub mod parser;
pub mod prober;

use crate::doh::resolve_target_to_candidates;
use crate::models::{BatchProgress, CheckResult, ScanConfig};
use crate::parser::parse_target;
use crate::prober::check_candidate;
use futures::stream::{self, StreamExt};
use jni::objects::{JClass, JObject, JString, JValue};
use jni::sys::jstring;
use jni::JNIEnv;
use once_cell::sync::Lazy;
use reqwest::Client;
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::runtime::Runtime;

static RUNTIME: Lazy<Runtime> = Lazy::new(|| {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("Failed to initialize Tokio runtime")
});

static HTTP_CLIENT: Lazy<Client> = Lazy::new(|| {
    Client::builder()
        .timeout(Duration::from_secs(10))
        .pool_max_idle_per_host(64)
        .build()
        .expect("Failed to build reqwest client")
});

static CANCEL_FLAG: Lazy<Arc<AtomicBool>> = Lazy::new(|| Arc::new(AtomicBool::new(false)));

fn get_string(env: &mut JNIEnv, input: JString) -> String {
    env.get_string(&input)
        .map(|s| s.into())
        .unwrap_or_default()
}

fn to_jstring(env: &mut JNIEnv, s: &str) -> jstring {
    env.new_string(s)
        .map(|js| js.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_ir_mili_proxyipradar_core_RustCoreBridge_nativeCancelScan(
    _env: JNIEnv,
    _class: JClass,
) {
    CANCEL_FLAG.store(true, Ordering::SeqCst);
}

#[no_mangle]
pub extern "system" fn Java_ir_mili_proxyipradar_core_RustCoreBridge_nativeParseTarget(
    mut env: JNIEnv,
    _class: JClass,
    input: JString,
) -> jstring {
    let raw = get_string(&mut env, input);
    let parsed = parse_target(&raw);
    let out = serde_json::to_string(&parsed).unwrap_or_else(|_| "null".to_string());
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_ir_mili_proxyipradar_core_RustCoreBridge_nativeResolveTarget(
    mut env: JNIEnv,
    _class: JClass,
    target: JString,
    doh_url: JString,
) -> jstring {
    let raw = get_string(&mut env, target);
    let doh = get_string(&mut env, doh_url);
    let doh_effective = if doh.trim().is_empty() {
        "https://cloudflare-dns.com/dns-query".to_string()
    } else {
        doh
    };

    let candidates = RUNTIME.block_on(async {
        resolve_target_to_candidates(&HTTP_CLIENT, &doh_effective, &raw).await
    });
    let list: Vec<String> = candidates.into_iter().map(|(c, _)| c).collect();
    let out = serde_json::to_string(&list).unwrap_or_else(|_| "[]".to_string());
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_ir_mili_proxyipradar_core_RustCoreBridge_nativeCheckSingle(
    mut env: JNIEnv,
    _class: JClass,
    target: JString,
    config_json: JString,
) -> jstring {
    let raw = get_string(&mut env, target);
    let cfg_str = get_string(&mut env, config_json);
    let config: ScanConfig = serde_json::from_str(&cfg_str).unwrap_or_default();

    let results: Vec<CheckResult> = RUNTIME.block_on(async {
        let resolved = resolve_target_to_candidates(&HTTP_CLIENT, &config.doh_url, &raw).await;
        if resolved.is_empty() {
            return vec![CheckResult {
                candidate: raw.clone(),
                source_domain: Some(raw.clone()),
                success: false,
                proxy_ip: raw,
                port_remote: 443,
                inferred_stack: "none".to_string(),
                supports_ipv4: false,
                supports_ipv6: false,
                dual_stack: false,
                response_time_ms: 0,
                colo: None,
                country: None,
                city: None,
                asn: None,
                as_org: None,
                exit_ip: None,
                loc: None,
                engine_mode: config.mode.clone(),
                message: Some("Could not resolve domain via DoH".to_string()),
                probe_results: None,
            }];
        }

        let concurrency = config.concurrency.clamp(1, 64);
        stream::iter(resolved)
            .map(|(cand, src)| {
                let cfg = config.clone();
                async move { check_candidate(&HTTP_CLIENT, &cand, src, &cfg).await }
            })
            .buffer_unordered(concurrency)
            .collect()
            .await
    });

    let out = serde_json::to_string(&results).unwrap_or_else(|_| "[]".to_string());
    to_jstring(&mut env, &out)
}

/// High-concurrency batch scanner with live JNI progress callback:
/// callback.onProgress(progressJson: String)
#[no_mangle]
pub extern "system" fn Java_ir_mili_proxyipradar_core_RustCoreBridge_nativeBatchScan(
    mut env: JNIEnv,
    _class: JClass,
    targets_json: JString,
    config_json: JString,
    callback: JObject,
) -> jstring {
    CANCEL_FLAG.store(false, Ordering::SeqCst);

    let targets_str = get_string(&mut env, targets_json);
    let cfg_str = get_string(&mut env, config_json);
    let targets: Vec<String> = serde_json::from_str(&targets_str).unwrap_or_default();
    let config: ScanConfig = serde_json::from_str(&cfg_str).unwrap_or_default();

    let concurrency = config.concurrency.clamp(1, 128);

    // Phase 1: Concurrent DoH resolution & IP:port deduplication
    let resolved_pairs: Vec<(String, Option<String>)> = RUNTIME.block_on(async {
        let mut dedup_input = HashSet::new();
        let unique_inputs: Vec<String> = targets
            .into_iter()
            .filter(|t| {
                let trimmed = t.trim().to_string();
                !trimmed.is_empty() && dedup_input.insert(trimmed.to_lowercase())
            })
            .collect();

        let all_lists: Vec<Vec<(String, Option<String>)>> = stream::iter(unique_inputs)
            .map(|t| {
                let doh = config.doh_url.clone();
                async move {
                    if CANCEL_FLAG.load(Ordering::Relaxed) {
                        return Vec::new();
                    }
                    resolve_target_to_candidates(&HTTP_CLIENT, &doh, &t).await
                }
            })
            .buffer_unordered(concurrency.min(32))
            .collect()
            .await;

        let mut seen_cand = HashSet::new();
        let mut flat = Vec::new();
        for list in all_lists {
            for (cand, src) in list {
                if seen_cand.insert(cand.clone()) {
                    flat.push((cand, src));
                }
            }
        }
        flat
    });

    let total = resolved_pairs.len();
    let completed = Arc::new(AtomicUsize::new(0));
    let working = Arc::new(AtomicUsize::new(0));
    let failed = Arc::new(AtomicUsize::new(0));

    let (tx, mut rx) = tokio::sync::mpsc::channel::<CheckResult>(concurrency * 2);

    let cfg_clone = config.clone();
    let handle = RUNTIME.spawn(async move {
        let mut s = stream::iter(resolved_pairs)
            .map(|(cand, src)| {
                let cfg = cfg_clone.clone();
                async move {
                    if CANCEL_FLAG.load(Ordering::Relaxed) {
                        return None;
                    }
                    Some(check_candidate(&HTTP_CLIENT, &cand, src, &cfg).await)
                }
            })
            .buffer_unordered(concurrency);

        while let Some(item) = s.next().await {
            if let Some(res) = item {
                if tx.send(res).await.is_err() {
                    break;
                }
            }
        }
    });

    let mut all_results: Vec<CheckResult> = Vec::with_capacity(total);
    while let Some(res) = rx.blocking_recv() {
        let c = completed.fetch_add(1, Ordering::Relaxed) + 1;
        if res.success {
            working.fetch_add(1, Ordering::Relaxed);
        } else {
            failed.fetch_add(1, Ordering::Relaxed);
        }

        let prog = BatchProgress {
            completed: c,
            total,
            working: working.load(Ordering::Relaxed),
            failed: failed.load(Ordering::Relaxed),
            latest: Some(res.clone()),
        };
        all_results.push(res);

        if let Ok(prog_json) = serde_json::to_string(&prog) {
            if let Ok(jstr) = env.new_string(&prog_json) {
                let _ = env.call_method(
                    &callback,
                    "onProgress",
                    "(Ljava/lang/String;)V",
                    &[JValue::Object(&jstr)],
                );
                let _ = env.delete_local_ref(jstr);
            }
        }

        if CANCEL_FLAG.load(Ordering::Relaxed) {
            break;
        }
    }

    handle.abort();

    // Sort working first by lowest latency
    all_results.sort_by(|a, b| {
        b.success
            .cmp(&a.success)
            .then_with(|| a.response_time_ms.cmp(&b.response_time_ms))
    });

    let out = serde_json::to_string(&all_results).unwrap_or_else(|_| "[]".to_string());
    to_jstring(&mut env, &out)
}
