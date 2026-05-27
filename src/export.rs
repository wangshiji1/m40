use anyhow::{Context, Result};
use k8s_openapi::api::apps::v1::Deployment;
use k8s_openapi::api::core::v1::{ConfigMap, Namespace, Pod, Secret, Service};
use k8s_openapi::api::rbac::v1::{ClusterRole, ClusterRoleBinding, Role, RoleBinding};
use kube::api::{Api, ListParams};
use kube::Client;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::Semaphore;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    Yaml,
    Json,
}

impl ExportFormat {
    pub fn parse(s: &str) -> Self {
        match s.to_ascii_lowercase().as_str() {
            "json" => ExportFormat::Json,
            _ => ExportFormat::Yaml,
        }
    }

    pub fn extension(&self) -> &str {
        match self {
            ExportFormat::Yaml => "yaml",
            ExportFormat::Json => "json",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ExportOptions {
    pub output_dir: PathBuf,
    pub format: ExportFormat,
    pub namespace: Option<String>,
    pub kinds: Vec<String>,
    pub sanitize: bool,
    pub separate_files: bool,
    pub max_concurrent: usize,
    pub label_selector: Option<String>,
}

impl Default for ExportOptions {
    fn default() -> Self {
        Self {
            output_dir: PathBuf::from("k8s-export"),
            format: ExportFormat::Yaml,
            namespace: None,
            kinds: vec![
                "namespace".to_string(),
                "pod".to_string(),
                "deployment".to_string(),
                "configmap".to_string(),
                "secret".to_string(),
                "service".to_string(),
                "role".to_string(),
                "rolebinding".to_string(),
                "clusterrole".to_string(),
                "clusterrolebinding".to_string(),
            ],
            sanitize: true,
            separate_files: true,
            max_concurrent: 4,
            label_selector: None,
        }
    }
}

pub struct ResourceExporter {
    client: Client,
    options: ExportOptions,
}

impl ResourceExporter {
    pub fn new(client: Client, options: ExportOptions) -> Self {
        Self { client, options }
    }

    pub async fn export(&self) -> Result<ExportSummary> {
        fs::create_dir_all(&self.options.output_dir).with_context(|| {
            format!(
                "无法创建输出目录: {}",
                self.options.output_dir.display()
            )
        })?;

        let semaphore = Arc::new(Semaphore::new(self.options.max_concurrent));
        let mut handles = Vec::new();
        let kinds = self.options.kinds.clone();

        for kind in &kinds {
            let client = self.client.clone();
            let opts = self.options.clone();
            let sem = semaphore.clone();
            let kind = kind.clone();

            handles.push(tokio::spawn(async move {
                let _permit = sem.acquire().await?;
                Self::export_kind(&client, &opts, &kind).await
            }));
        }

        let mut results = Vec::new();
        for handle in handles {
            match handle.await {
                Ok(Ok(count)) => results.push(count),
                Ok(Err(e)) => {
                    tracing::warn!("导出部分失败: {:#}", e);
                }
                Err(e) => {
                    tracing::warn!("导出任务异常: {:#}", e);
                }
            }
        }

        let total: usize = results.iter().map(|r| r.count).sum();
        Ok(ExportSummary {
            output_dir: self.options.output_dir.clone(),
            format: self.options.format.extension().to_string(),
            kinds,
            total_resources: total,
            details: results,
        })
    }

    async fn export_kind(
        client: &Client,
        opts: &ExportOptions,
        kind: &str,
    ) -> Result<KindExportResult> {
        let lp = if let Some(ref ls) = opts.label_selector {
            ListParams::default().labels(ls)
        } else {
            ListParams::default()
        };

        let result = match kind.to_ascii_lowercase().as_str() {
            "namespace" | "namespaces" => {
                Self::export_namespaced_resource::<Namespace>(client, opts, None, "namespace", &lp).await
            }
            "pod" | "pods" => {
                Self::export_namespaced_resource::<Pod>(client, opts, opts.namespace.as_deref(), "pod", &lp).await
            }
            "deployment" | "deployments" => {
                Self::export_namespaced_resource::<Deployment>(client, opts, opts.namespace.as_deref(), "deployment", &lp).await
            }
            "configmap" | "configmaps" => {
                Self::export_namespaced_resource::<ConfigMap>(client, opts, opts.namespace.as_deref(), "configmap", &lp).await
            }
            "secret" | "secrets" => {
                Self::export_namespaced_resource::<Secret>(client, opts, opts.namespace.as_deref(), "secret", &lp).await
            }
            "service" | "services" | "svc" => {
                Self::export_namespaced_resource::<Service>(client, opts, opts.namespace.as_deref(), "service", &lp).await
            }
            "role" | "roles" => {
                Self::export_namespaced_resource::<Role>(client, opts, opts.namespace.as_deref(), "role", &lp).await
            }
            "rolebinding" | "rolebindings" => {
                Self::export_namespaced_resource::<RoleBinding>(client, opts, opts.namespace.as_deref(), "rolebinding", &lp).await
            }
            "clusterrole" | "clusterroles" => {
                Self::export_cluster_resource::<ClusterRole>(client, opts, "clusterrole", &lp).await
            }
            "clusterrolebinding" | "clusterrolebindings" => {
                Self::export_cluster_resource::<ClusterRoleBinding>(client, opts, "clusterrolebinding", &lp).await
            }
            _ => {
                anyhow::bail!("不支持的资源类型: {}", kind)
            }
        };

        result
    }

    async fn export_namespaced_resource<K>(
        client: &Client,
        opts: &ExportOptions,
        namespace: Option<&str>,
        kind_name: &str,
        lp: &ListParams,
    ) -> Result<KindExportResult>
    where
        K: kube::Resource
            + Clone
            + serde::Serialize
            + serde::de::DeserializeOwned
            + Send
            + Sync
            + 'static,
        <K as kube::Resource>::DynamicType: Default,
    {
        let api: Api<K> = if let Some(ns) = namespace {
            Api::namespaced(client.clone(), ns)
        } else {
            Api::all(client.clone())
        };

        let list = api.list(lp).await?;
        let count = list.items.len();

        if count == 0 {
            return Ok(KindExportResult {
                kind: kind_name.to_string(),
                count: 0,
                files: Vec::new(),
            });
        }

        let mut files = Vec::new();
        if opts.separate_files {
            let kind_dir = opts.output_dir.join(kind_name);
            fs::create_dir_all(&kind_dir)?;

            for item in &list.items {
                let meta = item.meta();
                let name = meta.name.as_deref().unwrap_or("unknown");
                let item_ns = meta.namespace.as_deref().unwrap_or("cluster");

                let sanitized = Self::sanitize_resource(item, opts.sanitize);
                let filename = format!("{}-{}.{}", item_ns, name, opts.format.extension());
                let file_path = kind_dir.join(&filename);

                Self::write_resource_file(&file_path, &sanitized, opts.format)?;
                files.push(file_path);
            }
        } else {
            let filename = format!("{}.{}", kind_name, opts.format.extension());
            let file_path = opts.output_dir.join(&filename);
            let items: Vec<_> = list
                .items
                .iter()
                .map(|i| Self::sanitize_resource(i, opts.sanitize))
                .collect();
            Self::write_resources_file(&file_path, &items, opts.format)?;
            files.push(file_path);
        }

        Ok(KindExportResult {
            kind: kind_name.to_string(),
            count,
            files,
        })
    }

    async fn export_cluster_resource<K>(
        client: &Client,
        opts: &ExportOptions,
        kind_name: &str,
        lp: &ListParams,
    ) -> Result<KindExportResult>
    where
        K: kube::Resource
            + Clone
            + serde::Serialize
            + serde::de::DeserializeOwned
            + Send
            + Sync
            + 'static,
        <K as kube::Resource>::DynamicType: Default,
    {
        let api: Api<K> = Api::all(client.clone());
        let list = api.list(lp).await?;
        let count = list.items.len();

        if count == 0 {
            return Ok(KindExportResult {
                kind: kind_name.to_string(),
                count: 0,
                files: Vec::new(),
            });
        }

        let mut files = Vec::new();
        if opts.separate_files {
            let kind_dir = opts.output_dir.join(kind_name);
            fs::create_dir_all(&kind_dir)?;

            for item in &list.items {
                let meta = item.meta();
                let name = meta.name.as_deref().unwrap_or("unknown");

                let sanitized = Self::sanitize_resource(item, opts.sanitize);
                let filename = format!("{}.{}", name, opts.format.extension());
                let file_path = kind_dir.join(&filename);

                Self::write_resource_file(&file_path, &sanitized, opts.format)?;
                files.push(file_path);
            }
        } else {
            let filename = format!("{}.{}", kind_name, opts.format.extension());
            let file_path = opts.output_dir.join(&filename);
            let items: Vec<_> = list
                .items
                .iter()
                .map(|i| Self::sanitize_resource(i, opts.sanitize))
                .collect();
            Self::write_resources_file(&file_path, &items, opts.format)?;
            files.push(file_path);
        }

        Ok(KindExportResult {
            kind: kind_name.to_string(),
            count,
            files,
        })
    }

    fn sanitize_resource<K>(resource: &K, enabled: bool) -> serde_json::Value
    where
        K: serde::Serialize,
    {
        let mut val = serde_json::to_value(resource).unwrap_or_else(|_| serde_json::Value::Null);
        if !enabled {
            return val;
        }

        if let Some(meta) = val.get_mut("metadata") {
            if let Some(obj) = meta.as_object_mut() {
                obj.remove("resourceVersion");
                obj.remove("uid");
                obj.remove("creationTimestamp");
                obj.remove("managedFields");
                obj.remove("selfLink");
                obj.remove("generation");
                if let Some(ann) = obj.get_mut("annotations") {
                    if let Some(a) = ann.as_object_mut() {
                        a.retain(|k, _| !k.starts_with("kubectl.kubernetes.io/"));
                    }
                }
            }
        }

        if let Some(status) = val.get_mut("status") {
            *status = serde_json::Value::Null;
        }

        if let Some(kind) = val.get("kind").and_then(|k| k.as_str()) {
            if kind == "Secret" {
                if let Some(data) = val.get_mut("data") {
                    if let Some(obj) = data.as_object_mut() {
                        for (_k, v) in obj.iter_mut() {
                            *v = serde_json::Value::String("[REDACTED]".to_string());
                        }
                    }
                }
            }
        }

        val
    }

    fn write_resource_file(
        path: &Path,
        resource: &serde_json::Value,
        format: ExportFormat,
    ) -> Result<()> {
        let content = match format {
            ExportFormat::Yaml => serde_yaml::to_string(resource)?,
            ExportFormat::Json => serde_json::to_string_pretty(resource)?,
        };
        fs::write(path, content)?;
        Ok(())
    }

    fn write_resources_file(
        path: &Path,
        resources: &[serde_json::Value],
        format: ExportFormat,
    ) -> Result<()> {
        let content = match format {
            ExportFormat::Yaml => {
                let mut out = String::new();
                for r in resources {
                    out.push_str("---\n");
                    out.push_str(&serde_yaml::to_string(r)?);
                }
                out
            }
            ExportFormat::Json => serde_json::to_string_pretty(resources)?,
        };
        fs::write(path, content)?;
        Ok(())
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ExportSummary {
    pub output_dir: PathBuf,
    pub format: String,
    pub kinds: Vec<String>,
    pub total_resources: usize,
    pub details: Vec<KindExportResult>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct KindExportResult {
    pub kind: String,
    pub count: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<PathBuf>,
}
