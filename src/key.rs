use anyhow::{Context, Result, bail};
use reqwest::Client;
use rsa::PrivateKey;
use rsa::pkcs1::DecodeRsaPrivateKey;
use std::fs;
use widevine::device::{DeviceType, SecurityLevel};
use widevine::{Cdm, Device, KeyType, LicenseType, Pssh};

use crate::utils::USER_AGENT;

const LICENSE_URL: &str = "https://mlic.dmm.com/drm/widevine/license";

/// SignedMessage { type: SERVICE_CERTIFICATE_REQUEST }，不带 msg
const SERVICE_CERTIFICATE_REQUEST: [u8; 2] = [0x08, 0x04];

#[derive(Debug, Clone)]
pub struct Key {
    pub kid: String,
    pub key: String,
}

pub async fn get_keys(
    pssh: &str,
    privatekey_path: &str,
    clientid_path: &str,
    license_uid: &str,
    access_token: &str,
    privacy: bool,
) -> Result<Vec<Key>> {
    // 解析 PSSH
    let pssh_data = Pssh::from_b64(pssh).context("解析PSSH失败")?;

    // 读取私钥和客户端ID
    let private_key_pem = fs::read_to_string(privatekey_path).context("读取私钥文件失败")?;
    let client_id = fs::read(clientid_path).context("读取客户端ID文件失败")?;

    // 解析 RSA 私钥
    let private_key = PrivateKey::from_pkcs1_pem(&private_key_pem).context("解析私钥失败")?;

    // 创建 Widevine 设备
    let device = Device::new(
        DeviceType::CHROME,
        SecurityLevel::L3,
        private_key,
        &client_id,
    )
    .context("创建Widevine设备失败")?;

    // 创建 CDM
    let cdm = Cdm::new(device);

    let client = Client::new();

    // 创建会话并获取许可证请求
    let session = cdm.open();

    // 隐私模式：用 license 服务器的 service certificate 加密 Client ID
    let session = if privacy {
        let certificate = fetch_service_certificate(&client)
            .await
            .context("获取service certificate失败")?;
        session
            .set_service_certificate(&certificate)
            .context("设置service certificate失败")?
    } else {
        session
    };

    let request = session
        .get_license_request(pssh_data, LicenseType::STREAMING)
        .context("创建许可证请求失败")?;

    let challenge = request.challenge().context("获取challenge失败")?;

    // 发送许可证请求
    let license_response = client
        .post(LICENSE_URL)
        .header("User-Agent", USER_AGENT)
        .header("Host", "mlic.dmm.com")
        .header("Authorization", format!("Bearer {}", access_token))
        .header("Cookie", format!("licenseUID={}", license_uid))
        .header("Content-Type", "application/octet-stream")
        .body(challenge.to_vec())
        .send()
        .await
        .context("获取许可证失败")?;

    let license_status = license_response.status();
    let license_data = license_response
        .bytes()
        .await
        .context("读取许可证响应失败")?;

    // 解析许可证获取密钥
    let keys_set = request.get_keys(&license_data).with_context(|| {
        format!(
            "解析许可证失败 (HTTP {}): {}",
            license_status,
            String::from_utf8_lossy(&license_data)
        )
    })?;

    // 获取所有 CONTENT 类型的密钥
    let keys = keys_set
        .of_type(KeyType::CONTENT)
        .map(|k| Key {
            kid: hex::encode(&k.kid),
            key: hex::encode(&k.key),
        })
        .collect();

    Ok(keys)
}

async fn fetch_service_certificate(client: &Client) -> Result<Vec<u8>> {
    let response = client
        .post(LICENSE_URL)
        .header("User-Agent", USER_AGENT)
        .header("Host", "mlic.dmm.com")
        .header("Content-Type", "application/octet-stream")
        .body(SERVICE_CERTIFICATE_REQUEST.to_vec())
        .send()
        .await
        .context("发送service certificate请求失败")?;

    let status = response.status();
    let data = response
        .bytes()
        .await
        .context("读取service certificate响应失败")?;

    if !status.is_success() {
        bail!(
            "service certificate请求失败 (HTTP {}): {}",
            status,
            String::from_utf8_lossy(&data)
        );
    }

    Ok(data.to_vec())
}
