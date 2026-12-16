//! Cross-platform self-updater (GitHub Releases `QwQPoP1234567/nat4punch`):
//! - Windows: download ZIP -> extract -> swap `nat4punch.exe` -> auto-relaunch
//! - Linux: download tar.gz -> extract -> atomic replace binary -> restart service/process
//! - Android: download APK to app filesDir -> trigger Android system package installer
//! - Synology DSM 7: detect DSM arch (`x86_64`/`armv8`) -> return direct `.spk` download URL

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::Duration;
use tracing::info;

const GITHUB_LATEST_API: &str =
    "https://api.github.com/repos/QwQPoP1234567/nat4punch/releases/latest";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateInfo {
    pub current_version: String,
    pub latest_version: String,
    pub has_update: bool,
    pub platform: String,
    /// `"auto_install"` (Windows/Linux), `"android_install"` (Android), `"open_download"` (Synology)
    pub action_mode: String,
    pub download_url: String,
    pub release_url: String,
    pub notes: String,
}

#[derive(Debug, Deserialize)]
struct GhRelease {
    tag_name: String,
    html_url: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    assets: Vec<GhAsset>,
}

#[derive(Debug, Deserialize)]
struct GhAsset {
    name: String,
    browser_download_url: String,
}

pub fn current_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Detect runtime platform and expected release asset suffix.
pub fn detect_platform_and_suffix() -> (&'static str, &'static str, &'static str) {
    #[cfg(target_os = "windows")]
    {
        ("windows", "auto_install", "windows-x86_64.zip")
    }
    #[cfg(target_os = "android")]
    {
        ("android", "android_install", "android.apk")
    }
    #[cfg(all(target_os = "linux", not(target_os = "android")))]
    {
        let is_synology = std::path::Path::new("/etc/synoinfo.conf").exists()
            || std::path::Path::new("/var/packages/nat4punch").exists();
        if is_synology {
            #[cfg(target_arch = "aarch64")]
            return ("synology", "open_download", "synology-armv8.spk");
            #[cfg(not(target_arch = "aarch64"))]
            return ("synology", "open_download", "synology-x86_64.spk");
        } else {
            #[cfg(target_arch = "aarch64")]
            return ("linux", "auto_install", "linux-aarch64.tar.gz");
            #[cfg(not(target_arch = "aarch64"))]
            return ("linux", "auto_install", "linux-x86_64.tar.gz");
        }
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "android")))]
    {
        ("other", "open_download", "")
    }
}

fn parse_semver(s: &str) -> (u32, u32, u32) {
    let clean = s.trim().trim_start_matches('v').trim_start_matches('V');
    let mut parts = clean.split('.');
    let major = parts
        .next()
        .and_then(|x| x.parse::<u32>().ok())
        .unwrap_or(0);
    let minor = parts
        .next()
        .and_then(|x| x.parse::<u32>().ok())
        .unwrap_or(0);
    let patch = parts
        .next()
        .and_then(|x| x.split('-').next())
        .and_then(|x| x.parse::<u32>().ok())
        .unwrap_or(0);
    (major, minor, patch)
}

pub fn is_newer_version(current: &str, latest: &str) -> bool {
    parse_semver(latest) > parse_semver(current)
}

fn build_http_client(timeout_secs: u64) -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .no_proxy()
        .user_agent(format!("nat4punch/{}", current_version()))
        .timeout(Duration::from_secs(timeout_secs))
        .build()?)
}

/// Query GitHub Releases latest API and match the asset for the current platform.
pub async fn check_latest_release() -> Result<UpdateInfo> {
    let client = build_http_client(12)?;
    let rel: GhRelease = client
        .get(GITHUB_LATEST_API)
        .send()
        .await
        .map_err(|e| anyhow!("检查更新失败 (无法访问 GitHub API): {}", e))?
        .error_for_status()
        .map_err(|e| anyhow!("GitHub API 返回异常: {}", e))?
        .json()
        .await?;

    let (platform, action_mode, suffix) = detect_platform_and_suffix();
    let download_url = rel
        .assets
        .iter()
        .find(|a| !suffix.is_empty() && a.name.ends_with(suffix))
        .map(|a| a.browser_download_url.clone())
        .unwrap_or_else(|| rel.html_url.clone());

    let cur = format!("v{}", current_version());
    let has_update = is_newer_version(current_version(), &rel.tag_name);

    let notes_preview = rel
        .body
        .lines()
        .take(6)
        .collect::<Vec<_>>()
        .join("\n");

    Ok(UpdateInfo {
        current_version: cur,
        latest_version: rel.tag_name,
        has_update,
        platform: platform.to_string(),
        action_mode: action_mode.to_string(),
        download_url,
        release_url: rel.html_url,
        notes: notes_preview,
    })
}

/// Download & apply update according to current platform.
/// Returns a JSON-friendly status message (and apk_path on Android).
pub async fn download_and_apply(download_url: &str) -> Result<(String, Option<String>)> {
    if !download_url.starts_with("https://") {
        return Err(anyhow!("无效的更新下载地址"));
    }

    let (platform, _, _) = detect_platform_and_suffix();
    if platform == "synology" || platform == "other" {
        return Ok((
            "请在浏览器中下载新版安装包后手动升级".to_string(),
            None,
        ));
    }

    info!("开始下载更新包: {}", download_url);
    let client = build_http_client(180)?;
    let bytes = client
        .get(download_url)
        .send()
        .await
        .map_err(|e| anyhow!("下载更新包失败: {}", e))?
        .error_for_status()
        .map_err(|e| anyhow!("下载链接返回错误: {}", e))?
        .bytes()
        .await?;

    if bytes.len() < 100_000 {
        return Err(anyhow!("下载的文件过小 ({} 字节)，可能不是有效的安装包", bytes.len()));
    }
    info!("更新包下载完成 ({:.2} MB)，正在准备安装...", bytes.len() as f64 / 1048576.0);

    #[cfg(target_os = "android")]
    {
        let dir = std::env::var("NAT4PUNCH_DATA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| std::env::temp_dir());
        let _ = std::fs::create_dir_all(&dir);
        let apk_path = dir.join("update.apk");
        std::fs::write(&apk_path, &bytes)?;
        let p_str = apk_path.to_string_lossy().to_string();
        info!("Android 新版 APK 已保存至 {}，正在拉起系统安装器...", p_str);
        return Ok((
            "APK 下载完成，正在请求系统安装...".to_string(),
            Some(p_str),
        ));
    }

    #[cfg(target_os = "windows")]
    {
        use std::process::Command;
        let tmp_dir = std::env::temp_dir().join("nat4punch_self_update");
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir)?;
        let zip_path = tmp_dir.join("update.zip");
        std::fs::write(&zip_path, &bytes)?;

        let extract_dir = tmp_dir.join("extracted");
        std::fs::create_dir_all(&extract_dir)?;
        let status = Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                &format!(
                    "Expand-Archive -Path '{}' -DestinationPath '{}' -Force",
                    zip_path.display(),
                    extract_dir.display()
                ),
            ])
            .status()?;
        if !status.success() {
            return Err(anyhow!("解压 Windows 更新包失败"));
        }

        let new_exe = extract_dir.join("nat4punch.exe");
        if !new_exe.exists() {
            return Err(anyhow!("更新包内未找到 nat4punch.exe"));
        }

        let cur_exe = std::env::current_exe()?;
        let old_exe = cur_exe.with_extension("exe.old");
        let _ = std::fs::remove_file(&old_exe);
        std::fs::rename(&cur_exe, &old_exe)
            .map_err(|e| anyhow!("备份旧程序失败 ({}): {}", cur_exe.display(), e))?;
        if let Err(e) = std::fs::copy(&new_exe, &cur_exe) {
            let _ = std::fs::rename(&old_exe, &cur_exe);
            return Err(anyhow!("写入新程序失败: {}", e));
        }

        // Schedule relaunch in 2 seconds and let caller exit cleanly after returning HTTP response
        let relaunch_cmd = format!(
            "timeout /t 2 /nobreak >nul && start \"\" \"{}\"",
            cur_exe.display()
        );
        let _ = Command::new("cmd").args(["/C", &relaunch_cmd]).spawn();
        info!("Windows 新版本已替换就绪，2 秒后自动重启...");
        return Ok((
            "更新完成！程序将在 2 秒后自动重启，请稍后刷新页面。".to_string(),
            None,
        ));
    }

    #[cfg(all(target_os = "linux", not(target_os = "android")))]
    {
        use std::os::unix::fs::PermissionsExt;
        use std::process::Command;
        let tmp_dir = std::env::temp_dir().join("nat4punch_self_update");
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir)?;
        let tar_path = tmp_dir.join("update.tar.gz");
        std::fs::write(&tar_path, &bytes)?;

        let extract_dir = tmp_dir.join("extracted");
        std::fs::create_dir_all(&extract_dir)?;
        let status = Command::new("tar")
            .args([
                "-xzf",
                &tar_path.to_string_lossy(),
                "-C",
                &extract_dir.to_string_lossy(),
            ])
            .status()?;
        if !status.success() {
            return Err(anyhow!("解压 Linux 更新包失败"));
        }

        let new_bin = extract_dir.join("nat4punch");
        if !new_bin.exists() {
            return Err(anyhow!("更新包内未找到 nat4punch 二进制"));
        }
        let mut perms = std::fs::metadata(&new_bin)?.permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&new_bin, perms)?;

        let cur_exe = std::env::current_exe()?;
        let staged = cur_exe.with_extension("new");
        std::fs::copy(&new_bin, &staged)?;
        let mut p2 = std::fs::metadata(&staged)?.permissions();
        p2.set_mode(0o755);
        std::fs::set_permissions(&staged, p2)?;
        std::fs::rename(&staged, &cur_exe)?;

        let _ = Command::new("sh")
            .args([
                "-c",
                &format!(
                    "sleep 2 && (systemctl restart nat4punch 2>/dev/null || \"{}\" web --web-bind 0.0.0.0:17080 >/dev/null 2>&1 &)",
                    cur_exe.display()
                ),
            ])
            .spawn();
        info!("Linux 新版本已替换就绪，2 秒后自动重启...");
        return Ok((
            "更新完成！服务将在 2 秒后自动重启，请稍后刷新页面。".to_string(),
            None,
        ));
    }

    #[allow(unreachable_code)]
    Ok(("不支持自动更新的平台".to_string(), None))
}
