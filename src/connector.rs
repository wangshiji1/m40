use anyhow::{Context, Result};
use kube::config::KubeConfigOptions;
use kube::{Client, Config};
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct TlsOptions {
    pub ca_cert: Option<PathBuf>,
    pub client_cert: Option<PathBuf>,
    pub client_key: Option<PathBuf>,
    pub tls_server_name: Option<String>,
    pub accept_invalid_certs: bool,
    pub proxy_url: Option<String>,
    pub timeout_secs: u64,
}

impl Default for TlsOptions {
    fn default() -> Self {
        Self {
            ca_cert: None,
            client_cert: None,
            client_key: None,
            tls_server_name: None,
            accept_invalid_certs: false,
            proxy_url: None,
            timeout_secs: 30,
        }
    }
}

pub struct ClusterConnector {
    pub context_name: Option<String>,
    pub kubeconfig_path: Option<String>,
    pub tls: TlsOptions,
}

impl ClusterConnector {
    pub fn new(context_name: Option<String>, kubeconfig_path: Option<String>) -> Self {
        Self {
            context_name,
            kubeconfig_path,
            tls: TlsOptions::default(),
        }
    }

    pub fn with_tls(mut self, tls: TlsOptions) -> Self {
        self.tls = tls;
        self
    }

    pub async fn connect(&self) -> Result<Client> {
        let client = if let Some(ref ctx) = self.context_name {
            let opts = KubeConfigOptions {
                context: Some(ctx.clone()),
                cluster: None,
                user: None,
                kubeconfig: self.kubeconfig_path.clone().map(PathBuf::from),
            };
            let mut kube_config = kube::Config::from_kubeconfig(&opts).await?;
            self.apply_tls_to_config(&mut kube_config);
            Client::try_from(kube_config)?
        } else if let Some(ref path) = self.kubeconfig_path {
            let opts = KubeConfigOptions {
                context: None,
                cluster: None,
                user: None,
                kubeconfig: Some(PathBuf::from(path)),
            };
            let mut kube_config = kube::Config::from_kubeconfig(&opts).await?;
            self.apply_tls_to_config(&mut kube_config);
            Client::try_from(kube_config)?
        } else {
            match Config::incluster() {
                Ok(mut config) => {
                    self.apply_tls_to_config(&mut config);
                    Client::try_from(config)?
                }
                Err(_) => {
                    let mut config = Client::try_default().await?.into();
                    self.apply_tls_to_config(&mut config);
                    Client::try_from(config)?
                }
            }
        };
        Ok(client)
    }

    fn apply_tls_to_config(&self, cfg: &mut kube::Config) {
        if self.tls.accept_invalid_certs {
            cfg.accept_invalid_certs = true;
        }
        cfg.connect_timeout = Some(std::time::Duration::from_secs(self.tls.timeout_secs));
        cfg.read_timeout = Some(std::time::Duration::from_secs(self.tls.timeout_secs));
        cfg.write_timeout = Some(std::time::Duration::from_secs(self.tls.timeout_secs));
    }

    pub async fn health_check(&self, client: &Client) -> Result<HealthStatus> {
        let api: kube::Api<k8s_openapi::api::core::v1::Namespace> =
            kube::Api::all(client.clone());
        let check = tokio::time::timeout(
            std::time::Duration::from_secs(self.tls.timeout_secs),
            api.list(&Default::default()),
        )
        .await;
        match check {
            Ok(Ok(list)) => Ok(HealthStatus {
                reachable: true,
                namespace_count: list.items.len(),
                message: "集群连接正常".to_string(),
            }),
            Ok(Err(e)) => Ok(HealthStatus {
                reachable: false,
                namespace_count: 0,
                message: format!("连接失败: {:#}", e),
            }),
            Err(_) => Ok(HealthStatus {
                reachable: false,
                namespace_count: 0,
                message: format!(
                    "连接超时 ({}s)，可通过 --timeout 调整",
                    self.tls.timeout_secs
                ),
            }),
        }
    }

    pub fn describe_context(&self) -> String {
        let mut parts = Vec::new();
        match &self.context_name {
            Some(c) => parts.push(format!("上下文: {}", c)),
            None => parts.push("未指定上下文，使用当前默认上下文".to_string()),
        }
        if self.tls.accept_invalid_certs {
            parts.push("TLS: 跳过证书验证".to_string());
        }
        parts.join(" | ")
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct HealthStatus {
    pub reachable: bool,
    pub namespace_count: usize,
    pub message: String,
}
