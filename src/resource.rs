use anyhow::{Context, Result};
use futures::future::join_all;
use k8s_openapi::api::apps::v1::Deployment;
use k8s_openapi::api::core::v1::{ConfigMap, Namespace, Pod, Secret};
use k8s_openapi::api::rbac::v1::{ClusterRole, ClusterRoleBinding, Role, RoleBinding};
use kube::api::{Api, ListParams};
use kube::Client;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::time::Duration;
use tokio::time::timeout;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum ResourceKind {
    Namespace,
    Pod,
    Deployment,
    ConfigMap,
    Secret,
    Role,
    RoleBinding,
    ClusterRole,
    ClusterRoleBinding,
}

impl ResourceKind {
    pub fn all() -> HashSet<ResourceKind> {
        vec![
            ResourceKind::Namespace,
            ResourceKind::Pod,
            ResourceKind::Deployment,
            ResourceKind::ConfigMap,
            ResourceKind::Secret,
            ResourceKind::Role,
            ResourceKind::RoleBinding,
            ResourceKind::ClusterRole,
            ResourceKind::ClusterRoleBinding,
        ]
        .into_iter()
        .collect()
    }

    pub fn minimal() -> HashSet<ResourceKind> {
        vec![
            ResourceKind::Namespace,
            ResourceKind::Pod,
            ResourceKind::Deployment,
        ]
        .into_iter()
        .collect()
    }
}

#[derive(Debug, Clone)]
pub struct ParseOptions {
    pub kinds: HashSet<ResourceKind>,
    pub namespace: Option<String>,
    pub timeout_secs: u64,
    pub label_selector: Option<String>,
    pub field_selector: Option<String>,
    pub limit: Option<u32>,
}

impl Default for ParseOptions {
    fn default() -> Self {
        Self {
            kinds: ResourceKind::all(),
            namespace: None,
            timeout_secs: 60,
            label_selector: None,
            field_selector: None,
            limit: None,
        }
    }
}

impl ParseOptions {
    pub fn for_audit() -> Self {
        Self::default()
    }

    pub fn quick() -> Self {
        Self {
            kinds: ResourceKind::minimal(),
            timeout_secs: 15,
            ..Default::default()
        }
    }

    pub fn with_namespace(mut self, ns: &str) -> Self {
        self.namespace = Some(ns.to_string());
        self
    }

    pub fn with_timeout(mut self, secs: u64) -> Self {
        self.timeout_secs = secs;
        self
    }

    pub fn with_kinds(mut self, kinds: HashSet<ResourceKind>) -> Self {
        self.kinds = kinds;
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterResources {
    pub namespaces: Vec<NamespaceInfo>,
    pub pods: Vec<PodInfo>,
    pub deployments: Vec<DeploymentInfo>,
    pub configmaps: Vec<ConfigMapInfo>,
    pub secrets: Vec<SecretInfo>,
    pub roles: Vec<RoleInfo>,
    pub role_bindings: Vec<RoleBindingInfo>,
    pub cluster_roles: Vec<ClusterRoleInfo>,
    pub cluster_role_bindings: Vec<ClusterRoleBindingInfo>,
}

impl Default for ClusterResources {
    fn default() -> Self {
        Self {
            namespaces: Vec::new(),
            pods: Vec::new(),
            deployments: Vec::new(),
            configmaps: Vec::new(),
            secrets: Vec::new(),
            roles: Vec::new(),
            role_bindings: Vec::new(),
            cluster_roles: Vec::new(),
            cluster_role_bindings: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NamespaceInfo {
    pub name: String,
    pub status: String,
    pub labels: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PodInfo {
    pub name: String,
    pub namespace: String,
    pub phase: String,
    pub host_ip: Option<String>,
    pub pod_ip: Option<String>,
    pub restart_count: i32,
    pub images: Vec<String>,
    pub service_account: Option<String>,
    pub requests_cpu: Option<String>,
    pub requests_memory: Option<String>,
    pub limits_cpu: Option<String>,
    pub limits_memory: Option<String>,
    pub ready: bool,
    pub age_seconds: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeploymentInfo {
    pub name: String,
    pub namespace: String,
    pub replicas: i32,
    pub ready_replicas: i32,
    pub available_replicas: i32,
    pub unavailable_replicas: i32,
    pub images: Vec<String>,
    pub strategy: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigMapInfo {
    pub name: String,
    pub namespace: String,
    pub data_keys: Vec<String>,
    pub contains_secret_like: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretInfo {
    pub name: String,
    pub namespace: String,
    pub secret_type: String,
    pub keys: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleInfo {
    pub api_groups: Vec<String>,
    pub resources: Vec<String>,
    pub verbs: Vec<String>,
    pub resource_names: Vec<String>,
    pub non_resource_urls: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoleInfo {
    pub name: String,
    pub namespace: String,
    pub rules: Vec<RuleInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterRoleInfo {
    pub name: String,
    pub rules: Vec<RuleInfo>,
    pub is_default: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubjectInfo {
    pub kind: String,
    pub name: String,
    pub namespace: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoleBindingInfo {
    pub name: String,
    pub namespace: String,
    pub role_name: String,
    pub role_kind: String,
    pub subjects: Vec<SubjectInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterRoleBindingInfo {
    pub name: String,
    pub role_name: String,
    pub subjects: Vec<SubjectInfo>,
}

pub struct ResourceParser {
    client: Client,
}

impl ResourceParser {
    pub fn new(client: Client) -> Self {
        Self { client }
    }

    pub async fn parse(&self) -> Result<ClusterResources> {
        self.parse_with_options(ParseOptions::default()).await
    }

    pub async fn parse_with_options(&self, opts: ParseOptions) -> Result<ClusterResources> {
        let dur = Duration::from_secs(opts.timeout_secs.max(5));
        timeout(dur, self.parse_inner(opts))
            .await
            .context("资源解析超时，可通过 --timeout 增加等待时间或使用 --quick 仅拉取核心资源")?
    }

    async fn parse_inner(&self, opts: ParseOptions) -> Result<ClusterResources> {
        let mut resources = ClusterResources::default();
        let mut handles = Vec::new();

        if opts.kinds.contains(&ResourceKind::Namespace) {
            handles.push(tokio::spawn({
                let client = self.client.clone();
                async move { Self::list_namespaces(&client).await }
            }));
        }

        let ns_filter = opts.namespace.clone();
        let lp = build_list_params(&opts);

        if opts.kinds.contains(&ResourceKind::Pod) {
            handles.push(tokio::spawn({
                let client = self.client.clone();
                let lp = lp.clone();
                let ns = ns_filter.clone();
                async move { Self::list_pods(&client, &ns, &lp).await }
            }));
        }

        if opts.kinds.contains(&ResourceKind::Deployment) {
            handles.push(tokio::spawn({
                let client = self.client.clone();
                let lp = lp.clone();
                let ns = ns_filter.clone();
                async move { Self::list_deployments(&client, &ns, &lp).await }
            }));
        }

        if opts.kinds.contains(&ResourceKind::ConfigMap) {
            handles.push(tokio::spawn({
                let client = self.client.clone();
                let lp = lp.clone();
                let ns = ns_filter.clone();
                async move { Self::list_configmaps(&client, &ns, &lp).await }
            }));
        }

        if opts.kinds.contains(&ResourceKind::Secret) {
            handles.push(tokio::spawn({
                let client = self.client.clone();
                let lp = lp.clone();
                let ns = ns_filter.clone();
                async move { Self::list_secrets(&client, &ns, &lp).await }
            }));
        }

        if opts.kinds.contains(&ResourceKind::Role) {
            handles.push(tokio::spawn({
                let client = self.client.clone();
                let lp = lp.clone();
                let ns = ns_filter.clone();
                async move { Self::list_roles(&client, &ns, &lp).await }
            }));
        }

        if opts.kinds.contains(&ResourceKind::RoleBinding) {
            handles.push(tokio::spawn({
                let client = self.client.clone();
                let lp = lp.clone();
                let ns = ns_filter.clone();
                async move { Self::list_role_bindings(&client, &ns, &lp).await }
            }));
        }

        if opts.kinds.contains(&ResourceKind::ClusterRole) {
            handles.push(tokio::spawn({
                let client = self.client.clone();
                async move { Self::list_cluster_roles(&client).await }
            }));
        }

        if opts.kinds.contains(&ResourceKind::ClusterRoleBinding) {
            handles.push(tokio::spawn({
                let client = self.client.clone();
                async move { Self::list_cluster_role_bindings(&client).await }
            }));
        }

        let results = join_all(handles).await;
        for res in results {
            match res {
                Ok(Ok(ParsedData::Namespaces(v))) => resources.namespaces = v,
                Ok(Ok(ParsedData::Pods(v))) => resources.pods = v,
                Ok(Ok(ParsedData::Deployments(v))) => resources.deployments = v,
                Ok(Ok(ParsedData::ConfigMaps(v))) => resources.configmaps = v,
                Ok(Ok(ParsedData::Secrets(v))) => resources.secrets = v,
                Ok(Ok(ParsedData::Roles(v))) => resources.roles = v,
                Ok(Ok(ParsedData::RoleBindings(v))) => resources.role_bindings = v,
                Ok(Ok(ParsedData::ClusterRoles(v))) => resources.cluster_roles = v,
                Ok(Ok(ParsedData::ClusterRoleBindings(v))) => {
                    resources.cluster_role_bindings = v
                }
                Ok(Err(e)) => {
                    tracing::warn!("资源拉取部分失败: {:#}", e);
                }
                Err(e) => {
                    tracing::warn!("资源拉取任务异常: {:#}", e);
                }
            }
        }

        Ok(resources)
    }

    async fn list_namespaces(client: &Client) -> Result<ParsedData> {
        let api: Api<Namespace> = Api::all(client.clone());
        let list = api.list(&ListParams::default()).await?;
        Ok(ParsedData::Namespaces(
            list.items
                .into_iter()
                .map(|ns| {
                    let meta = ns.metadata;
                    let status = ns
                        .status
                        .and_then(|s| s.phase)
                        .unwrap_or_else(|| "Unknown".to_string());
                    NamespaceInfo {
                        name: meta.name.unwrap_or_default(),
                        status,
                        labels: meta.labels.unwrap_or_default(),
                    }
                })
                .collect(),
        ))
    }

    async fn list_pods(
        client: &Client,
        namespace: &Option<String>,
        lp: &ListParams,
    ) -> Result<ParsedData> {
        let api: Api<Pod> = if let Some(ns) = namespace {
            Api::namespaced(client.clone(), ns)
        } else {
            Api::all(client.clone())
        };
        let list = api.list(lp).await?;
        let now_secs = chrono::Utc::now().timestamp();
        let mut out = Vec::with_capacity(list.items.len());
        for pod in list.items {
            let meta = pod.metadata.clone();
            let spec = pod.spec.clone();
            let status = pod.status.clone();
            let phase = status
                .as_ref()
                .and_then(|s| s.phase.clone())
                .unwrap_or_else(|| "Unknown".to_string());
            let host_ip = status.as_ref().and_then(|s| s.host_ip.clone());
            let pod_ip = status.as_ref().and_then(|s| s.pod_ip.clone());
            let service_account = spec
                .as_ref()
                .and_then(|s| s.service_account_name.clone());
            let container_statuses = status
                .as_ref()
                .and_then(|s| s.container_statuses.clone())
                .unwrap_or_default();
            let restart_count: i32 = container_statuses.iter().map(|c| c.restart_count).sum();
            let ready = container_statuses.iter().all(|c| c.ready);
            let images: Vec<String> = spec
                .as_ref()
                .map(|s| {
                    s.containers
                        .iter()
                        .map(|c| c.image.clone().unwrap_or_default())
                        .collect()
                })
                .unwrap_or_default();

            let (req_cpu, req_mem, lim_cpu, lim_mem) = spec
                .as_ref()
                .map(|s| {
                    let mut rc = None;
                    let mut rm = None;
                    let mut lc = None;
                    let mut lm = None;
                    for c in &s.containers {
                        if let Some(res) = &c.resources {
                            if let Some(reqs) = &res.requests {
                                if rc.is_none() {
                                    if let Some(q) = reqs.get("cpu") {
                                        rc = Some(q.0.clone());
                                    }
                                }
                                if rm.is_none() {
                                    if let Some(q) = reqs.get("memory") {
                                        rm = Some(q.0.clone());
                                    }
                                }
                            }
                            if let Some(lims) = &res.limits {
                                if lc.is_none() {
                                    if let Some(q) = lims.get("cpu") {
                                        lc = Some(q.0.clone());
                                    }
                                }
                                if lm.is_none() {
                                    if let Some(q) = lims.get("memory") {
                                        lm = Some(q.0.clone());
                                    }
                                }
                            }
                        }
                    }
                    (rc, rm, lc, lm)
                })
                .unwrap_or((None, None, None, None));

            let age = meta
                .creation_timestamp
                .as_ref()
                .map(|t| now_secs - t.0.timestamp());

            out.push(PodInfo {
                name: meta.name.unwrap_or_default(),
                namespace: meta.namespace.unwrap_or_default(),
                phase,
                host_ip,
                pod_ip,
                restart_count,
                images,
                service_account,
                requests_cpu: rc,
                requests_memory: rm,
                limits_cpu: lim_cpu,
                limits_memory: lim_mem,
                ready,
                age_seconds: age,
            });
        }
        Ok(ParsedData::Pods(out))
    }

    async fn list_deployments(
        client: &Client,
        namespace: &Option<String>,
        lp: &ListParams,
    ) -> Result<ParsedData> {
        let api: Api<Deployment> = if let Some(ns) = namespace {
            Api::namespaced(client.clone(), ns)
        } else {
            Api::all(client.clone())
        };
        let list = api.list(lp).await?;
        let mut out = Vec::with_capacity(list.items.len());
        for dep in list.items {
            let meta = dep.metadata;
            let spec = dep.spec;
            let status = dep.status;
            let replicas = spec.as_ref().and_then(|s| s.replicas).unwrap_or(0);
            let ready_replicas = status.as_ref().and_then(|s| s.ready_replicas).unwrap_or(0);
            let available_replicas =
                status.as_ref().and_then(|s| s.available_replicas).unwrap_or(0);
            let unavailable_replicas = status
                .as_ref()
                .and_then(|s| s.unavailable_replicas)
                .unwrap_or(0);
            let images = spec
                .as_ref()
                .map(|s| {
                    s.template
                        .spec
                        .as_ref()
                        .map(|ts| {
                            ts.containers
                                .iter()
                                .map(|c| c.image.clone().unwrap_or_default())
                                .collect()
                        })
                        .unwrap_or_default()
                })
                .unwrap_or_default();
            let strategy = spec
                .as_ref()
                .and_then(|s| s.strategy.as_ref())
                .and_then(|st| st.type_.clone())
                .unwrap_or_else(|| "RollingUpdate".to_string());

            out.push(DeploymentInfo {
                name: meta.name.unwrap_or_default(),
                namespace: meta.namespace.unwrap_or_default(),
                replicas,
                ready_replicas,
                available_replicas,
                unavailable_replicas,
                images,
                strategy,
            });
        }
        Ok(ParsedData::Deployments(out))
    }

    async fn list_configmaps(
        client: &Client,
        namespace: &Option<String>,
        lp: &ListParams,
    ) -> Result<ParsedData> {
        let api: Api<ConfigMap> = if let Some(ns) = namespace {
            Api::namespaced(client.clone(), ns)
        } else {
            Api::all(client.clone())
        };
        let list = api.list(lp).await?;
        let secret_like_regex =
            regex::Regex::new(r"(?i)(password|passwd|secret|token|apikey|api_key|access_key|private_key|credential|auth)")
                .unwrap_or_else(|_| regex::Regex::new(r"").unwrap());
        Ok(ParsedData::ConfigMaps(
            list.items
                .into_iter()
                .map(|cm| {
                    let meta = cm.metadata;
                    let data = cm.data.unwrap_or_default();
                    let keys: Vec<String> = data.keys().cloned().collect();
                    let contains_secret_like =
                        keys.iter().any(|k| secret_like_regex.is_match(k));
                    ConfigMapInfo {
                        name: meta.name.unwrap_or_default(),
                        namespace: meta.namespace.unwrap_or_default(),
                        data_keys: keys,
                        contains_secret_like,
                    }
                })
                .collect(),
        ))
    }

    async fn list_secrets(
        client: &Client,
        namespace: &Option<String>,
        lp: &ListParams,
    ) -> Result<ParsedData> {
        let api: Api<Secret> = if let Some(ns) = namespace {
            Api::namespaced(client.clone(), ns)
        } else {
            Api::all(client.clone())
        };
        let list = api.list(lp).await?;
        Ok(ParsedData::Secrets(
            list.items
                .into_iter()
                .map(|s| {
                    let meta = s.metadata;
                    let secret_type = s.type_.unwrap_or_else(|| "Opaque".to_string());
                    let keys: Vec<String> = s
                        .data
                        .map(|d| d.keys().cloned().collect())
                        .unwrap_or_default();
                    SecretInfo {
                        name: meta.name.unwrap_or_default(),
                        namespace: meta.namespace.unwrap_or_default(),
                        secret_type,
                        keys,
                    }
                })
                .collect(),
        ))
    }

    fn convert_policy_rules(
        rules: &[k8s_openapi::api::rbac::v1::PolicyRule],
    ) -> Vec<RuleInfo> {
        rules
            .iter()
            .map(|r| RuleInfo {
                api_groups: r.api_groups.clone().unwrap_or_default(),
                resources: r.resources.clone().unwrap_or_default(),
                verbs: r.verbs.clone(),
                resource_names: r.resource_names.clone().unwrap_or_default(),
                non_resource_urls: r.non_resource_urls.clone().unwrap_or_default(),
            })
            .collect()
    }

    async fn list_roles(
        client: &Client,
        namespace: &Option<String>,
        lp: &ListParams,
    ) -> Result<ParsedData> {
        let api: Api<Role> = if let Some(ns) = namespace {
            Api::namespaced(client.clone(), ns)
        } else {
            Api::all(client.clone())
        };
        let list = api.list(lp).await?;
        Ok(ParsedData::Roles(
            list.items
                .into_iter()
                .map(|r| {
                    let meta = r.metadata;
                    let rules = Self::convert_policy_rules(&r.rules.unwrap_or_default());
                    RoleInfo {
                        name: meta.name.unwrap_or_default(),
                        namespace: meta.namespace.unwrap_or_default(),
                        rules,
                    }
                })
                .collect(),
        ))
    }

    async fn list_role_bindings(
        client: &Client,
        namespace: &Option<String>,
        lp: &ListParams,
    ) -> Result<ParsedData> {
        let api: Api<RoleBinding> = if let Some(ns) = namespace {
            Api::namespaced(client.clone(), ns)
        } else {
            Api::all(client.clone())
        };
        let list = api.list(lp).await?;
        Ok(ParsedData::RoleBindings(
            list.items
                .into_iter()
                .map(|rb| {
                    let meta = rb.metadata;
                    let role_name = rb.role_ref.name;
                    let role_kind = rb.role_ref.kind;
                    let subjects = rb
                        .subjects
                        .unwrap_or_default()
                        .into_iter()
                        .map(|s| SubjectInfo {
                            kind: s.kind,
                            name: s.name,
                            namespace: s.namespace,
                        })
                        .collect();
                    RoleBindingInfo {
                        name: meta.name.unwrap_or_default(),
                        namespace: meta.namespace.unwrap_or_default(),
                        role_name,
                        role_kind,
                        subjects,
                    }
                })
                .collect(),
        ))
    }

    async fn list_cluster_roles(client: &Client) -> Result<ParsedData> {
        let api: Api<ClusterRole> = Api::all(client.clone());
        let list = api.list(&ListParams::default()).await?;
        Ok(ParsedData::ClusterRoles(
            list.items
                .into_iter()
                .map(|cr| {
                    let meta = cr.metadata;
                    let name = meta.name.unwrap_or_default();
                    let is_default = name.starts_with("system:")
                        || name == "cluster-admin"
                        || name == "admin"
                        || name == "edit"
                        || name == "view";
                    let rules = Self::convert_policy_rules(&cr.rules.unwrap_or_default());
                    ClusterRoleInfo {
                        name,
                        rules,
                        is_default,
                    }
                })
                .collect(),
        ))
    }

    async fn list_cluster_role_bindings(client: &Client) -> Result<ParsedData> {
        let api: Api<ClusterRoleBinding> = Api::all(client.clone());
        let list = api.list(&ListParams::default()).await?;
        Ok(ParsedData::ClusterRoleBindings(
            list.items
                .into_iter()
                .map(|crb| {
                    let meta = crb.metadata;
                    let role_name = crb.role_ref.name;
                    let subjects = crb
                        .subjects
                        .unwrap_or_default()
                        .into_iter()
                        .map(|s| SubjectInfo {
                            kind: s.kind,
                            name: s.name,
                            namespace: s.namespace,
                        })
                        .collect();
                    ClusterRoleBindingInfo {
                        name: meta.name.unwrap_or_default(),
                        role_name,
                        subjects,
                    }
                })
                .collect(),
        ))
    }
}

enum ParsedData {
    Namespaces(Vec<NamespaceInfo>),
    Pods(Vec<PodInfo>),
    Deployments(Vec<DeploymentInfo>),
    ConfigMaps(Vec<ConfigMapInfo>),
    Secrets(Vec<SecretInfo>),
    Roles(Vec<RoleInfo>),
    RoleBindings(Vec<RoleBindingInfo>),
    ClusterRoles(Vec<ClusterRoleInfo>),
    ClusterRoleBindings(Vec<ClusterRoleBindingInfo>),
}

fn build_list_params(opts: &ParseOptions) -> ListParams {
    let mut lp = ListParams::default();
    if let Some(ref ls) = opts.label_selector {
        lp = lp.labels(ls);
    }
    if let Some(ref fs) = opts.field_selector {
        lp = lp.fields(fs);
    }
    if let Some(lim) = opts.limit {
        lp = lp.limit(lim);
    }
    lp
}
