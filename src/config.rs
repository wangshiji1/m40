use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterContext {
    pub name: String,
    pub server: String,
    pub namespace: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub current_context: Option<String>,
    pub kubeconfig: Option<PathBuf>,
    pub contexts: Vec<ClusterContext>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            current_context: None,
            kubeconfig: default_kubeconfig_path(),
            contexts: Vec::new(),
        }
    }
}

fn default_kubeconfig_path() -> Option<PathBuf> {
    if let Ok(home) = std::env::var("USERPROFILE") {
        let p = Path::new(&home).join(".kube").join("config");
        if p.exists() {
            return Some(p);
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let p = Path::new(&home).join(".kube").join("config");
        if p.exists() {
            return Some(p);
        }
    }
    None
}

impl AppConfig {
    pub fn load_from_path(path: Option<&Path>) -> anyhow::Result<Self> {
        if let Some(p) = path {
            if p.exists() {
                let content = std::fs::read_to_string(p)?;
                let cfg: AppConfig = serde_yaml::from_str(&content)?;
                return Ok(cfg);
            }
        }
        Ok(Self::default())
    }

    pub fn save_to_path(&self, path: &Path) -> anyhow::Result<()> {
        let content = serde_yaml::to_string(self)?;
        std::fs::write(path, content)?;
        Ok(())
    }

    pub fn set_context(&mut self, name: &str) -> anyhow::Result<()> {
        if self.contexts.iter().any(|c| c.name == name) {
            self.current_context = Some(name.to_string());
            Ok(())
        } else {
            anyhow::bail!("未找到集群上下文: {}", name)
        }
    }

    pub fn current(&self) -> Option<&ClusterContext> {
        self.current_context
            .as_ref()
            .and_then(|name| self.contexts.iter().find(|c| c.name == *name))
    }
}

pub fn list_kubeconfig_contexts(kubeconfig: Option<&Path>) -> anyhow::Result<Vec<ClusterContext>> {
    let kc_path = kubeconfig
        .cloned()
        .or_else(|| default_kubeconfig_path())
        .ok_or_else(|| anyhow::anyhow!("未找到 kubeconfig 文件"))?;

    let content = std::fs::read_to_string(&kc_path)?;
    let parsed: serde_yaml::Value = serde_yaml::from_str(&content)?;

    let mut out = Vec::new();
    if let Some(contexts) = parsed.get("contexts").and_then(|v| v.as_sequence()) {
        if let Some(clusters) = parsed.get("clusters").and_then(|v| v.as_sequence()) {
            for ctx in contexts {
                let name = ctx
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let cluster_name = ctx
                    .get("context")
                    .and_then(|c| c.get("cluster"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let namespace = ctx
                    .get("context")
                    .and_then(|c| c.get("namespace"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let server = clusters
                    .iter()
                    .find(|cl| cl.get("name").and_then(|v| v.as_str()) == Some(cluster_name))
                    .and_then(|cl| cl.get("cluster"))
                    .and_then(|cl| cl.get("server"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                out.push(ClusterContext {
                    name,
                    server,
                    namespace,
                });
            }
        }
    }
    Ok(out)
}
