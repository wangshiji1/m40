use crate::audit::AuditFinding;
use crate::audit::AuditSeverity;
use crate::resource::{ClusterResources, ConfigMapInfo, DeploymentInfo, PodInfo};
use regex::Regex;
use std::collections::HashSet;
use std::sync::OnceLock;

fn latest_tag_regex() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| Regex::new(r":latest$").unwrap())
}

fn no_tag_regex() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| Regex::new(r"^[^/:]+$").unwrap())
}

fn digest_regex() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| Regex::new(r"@sha256:").unwrap())
}

#[derive(Debug, Clone)]
pub struct DetectOptions {
    pub restart_threshold: i32,
    pub pending_age_secs: i64,
    pub skip_system_namespaces: bool,
    pub skip_namespaces: HashSet<String>,
    pub skip_image_patterns: Vec<String>,
    pub skip_latest_tag: bool,
    pub skip_resource_limit_check: bool,
    pub skip_configmap_sensitive: bool,
    pub skip_vulnerable_registry: bool,
    pub include_severities: HashSet<AuditSeverity>,
}

impl Default for DetectOptions {
    fn default() -> Self {
        Self {
            restart_threshold: 10,
            pending_age_secs: 300,
            skip_system_namespaces: true,
            skip_namespaces: HashSet::new(),
            skip_image_patterns: Vec::new(),
            skip_latest_tag: false,
            skip_resource_limit_check: false,
            skip_configmap_sensitive: false,
            skip_vulnerable_registry: true,
            include_severities: vec![
                AuditSeverity::Critical,
                AuditSeverity::High,
                AuditSeverity::Medium,
                AuditSeverity::Low,
            ]
            .into_iter()
            .collect(),
        }
    }
}

impl DetectOptions {
    pub fn strict() -> Self {
        Self {
            restart_threshold: 3,
            pending_age_secs: 60,
            skip_system_namespaces: false,
            skip_latest_tag: false,
            skip_resource_limit_check: false,
            skip_vulnerable_registry: false,
            ..Default::default()
        }
    }

    pub fn relaxed() -> Self {
        Self {
            restart_threshold: 20,
            pending_age_secs: 600,
            skip_system_namespaces: true,
            skip_latest_tag: true,
            skip_resource_limit_check: true,
            skip_vulnerable_registry: true,
            ..Default::default()
        }
    }

    pub fn with_skip_ns(mut self, ns: &str) -> Self {
        self.skip_namespaces.insert(ns.to_string());
        self
    }
}

fn is_system_namespace(ns: &str) -> bool {
    ns == "kube-system"
        || ns == "kube-public"
        || ns == "kube-node-lease"
        || ns == "kube-proxy"
        || ns == "default"
        || ns.starts_with("openshift-")
        || ns.starts_with("calico-")
        || ns.starts_with("cilium-")
        || ns.starts_with("istio-")
        || ns.starts_with("monitoring-")
        || ns.starts_with("ingress-")
        || ns.starts_with("cert-manager")
        || ns.starts_with("longhorn-")
}

fn should_skip_namespace(ns: &str, opts: &DetectOptions) -> bool {
    if opts.skip_namespaces.contains(ns) {
        return true;
    }
    if opts.skip_system_namespaces && is_system_namespace(ns) {
        return true;
    }
    false
}

fn should_skip_image(image: &str, opts: &DetectOptions) -> bool {
    for pat in &opts.skip_image_patterns {
        if let Ok(re) = Regex::new(pat) {
            if re.is_match(image) {
                return true;
            }
        }
    }
    false
}

pub struct AnomalyDetector;

impl AnomalyDetector {
    pub fn detect(resources: &ClusterResources) -> Vec<AuditFinding> {
        Self::detect_with_options(resources, &DetectOptions::default())
    }

    pub fn detect_with_options(
        resources: &ClusterResources,
        opts: &DetectOptions,
    ) -> Vec<AuditFinding> {
        let mut findings = Vec::new();
        for pod in &resources.pods {
            if should_skip_namespace(&pod.namespace, opts) {
                continue;
            }
            findings.extend(Self::detect_pod_issues(pod, opts));
        }
        for dep in &resources.deployments {
            if should_skip_namespace(&dep.namespace, opts) {
                continue;
            }
            findings.extend(Self::detect_deployment_issues(dep, opts));
        }
        for cm in &resources.configmaps {
            if should_skip_namespace(&cm.namespace, opts) {
                continue;
            }
            findings.extend(Self::detect_configmap_issues(cm, opts));
        }
        findings
            .into_iter()
            .filter(|f| opts.include_severities.contains(&f.severity))
            .collect()
    }

    fn detect_pod_issues(pod: &PodInfo, opts: &DetectOptions) -> Vec<AuditFinding> {
        let mut findings = Vec::new();

        if pod.phase == "Failed" {
            findings.push(AuditFinding {
                category: "Pod".to_string(),
                severity: AuditSeverity::High,
                title: format!("Pod '{}' 处于 Failed 状态", pod.name),
                description: "Pod 已失败退出，需要排查具体原因（资源、探针、应用错误等）。"
                    .to_string(),
                related_object: format!("{}/Pod/{}", pod.namespace, pod.name),
                namespace: Some(pod.namespace.clone()),
            });
        }

        if pod.phase == "Pending" {
            if let Some(age) = pod.age_seconds {
                if age > opts.pending_age_secs {
                    findings.push(AuditFinding {
                        category: "Pod".to_string(),
                        severity: AuditSeverity::Medium,
                        title: format!(
                            "Pod '{}' 长时间 Pending ({}s)",
                            pod.name, age
                        ),
                        description: format!(
                            "Pod Pending 超过 {} 秒阈值，可能存在资源不足或调度问题。",
                            opts.pending_age_secs
                        ),
                        related_object: format!("{}/Pod/{}", pod.namespace, pod.name),
                        namespace: Some(pod.namespace.clone()),
                    });
                }
            }
        }

        if pod.restart_count >= opts.restart_threshold {
            findings.push(AuditFinding {
                category: "Pod".to_string(),
                severity: if pod.restart_count >= opts.restart_threshold * 3 {
                    AuditSeverity::Critical
                } else {
                    AuditSeverity::High
                },
                title: format!(
                    "Pod '{}' 重启次数过多: {} (阈值: {})",
                    pod.name, pod.restart_count, opts.restart_threshold
                ),
                description: "频繁重启通常意味着容器探针失败、OOMKilled 或应用异常。"
                    .to_string(),
                related_object: format!("{}/Pod/{}", pod.namespace, pod.name),
                namespace: Some(pod.namespace.clone()),
            });
        }

        if !pod.ready && pod.phase == "Running" {
            if let Some(age) = pod.age_seconds {
                if age > opts.pending_age_secs {
                    findings.push(AuditFinding {
                        category: "Pod".to_string(),
                        severity: AuditSeverity::Medium,
                        title: format!(
                            "Pod '{}' 长时间 Running 但未就绪 ({}s)",
                            pod.name, age
                        ),
                        description: "Readiness 探针持续未通过，可能影响服务流量接入。"
                            .to_string(),
                        related_object: format!("{}/Pod/{}", pod.namespace, pod.name),
                        namespace: Some(pod.namespace.clone()),
                    });
                }
            }
        }

        for image in &pod.images {
            if should_skip_image(image, opts) {
                continue;
            }
            if !opts.skip_latest_tag && Self::image_has_latest_tag(image) {
                findings.push(AuditFinding {
                    category: "Image".to_string(),
                    severity: AuditSeverity::Low,
                    title: format!("Pod '{}' 使用 latest 标签镜像: {}", pod.name, image),
                    description: "使用 latest 标签会导致镜像不可追溯，建议使用固定版本或 digest。"
                        .to_string(),
                    related_object: format!("{}/Pod/{}", pod.namespace, pod.name),
                    namespace: Some(pod.namespace.clone()),
                });
            }
            if !opts.skip_vulnerable_registry && Self::image_matches_vulnerable_registry(image) {
                findings.push(AuditFinding {
                    category: "Image".to_string(),
                    severity: AuditSeverity::Medium,
                    title: format!(
                        "Pod '{}' 使用公共基础镜像 (建议扫描): {}",
                        pod.name, image
                    ),
                    description: "镜像来自公共 registry，建议在 CI/CD 中接入镜像漏洞扫描流水线。"
                        .to_string(),
                    related_object: format!("{}/Pod/{}", pod.namespace, pod.name),
                    namespace: Some(pod.namespace.clone()),
                });
            }
        }

        if !opts.skip_resource_limit_check
            && (pod.limits_cpu.is_none() || pod.limits_memory.is_none())
        {
            findings.push(AuditFinding {
                category: "ResourceLimit".to_string(),
                severity: AuditSeverity::Low,
                title: format!("Pod '{}' 未设置完整资源 limits", pod.name),
                description: "缺少 CPU 或 Memory limits 可能导致资源抢占，建议在 QoS Guaranteed/Burstable 模式下运行。"
                    .to_string(),
                related_object: format!("{}/Pod/{}", pod.namespace, pod.name),
                namespace: Some(pod.namespace.clone()),
            });
        }

        findings
    }

    fn detect_deployment_issues(dep: &DeploymentInfo, opts: &DetectOptions) -> Vec<AuditFinding> {
        let mut findings = Vec::new();
        if dep.replicas > 0 && dep.unavailable_replicas > 0 {
            findings.push(AuditFinding {
                category: "Deployment".to_string(),
                severity: AuditSeverity::High,
                title: format!(
                    "Deployment '{}' 有 {} 个副本不可用",
                    dep.name, dep.unavailable_replicas
                ),
                description: format!(
                    "期望副本 {}，就绪 {}，可用 {}，不可用 {}。",
                    dep.replicas,
                    dep.ready_replicas,
                    dep.available_replicas,
                    dep.unavailable_replicas
                ),
                related_object: format!("{}/Deployment/{}", dep.namespace, dep.name),
                namespace: Some(dep.namespace.clone()),
            });
        }
        if dep.replicas > 0 && dep.ready_replicas == 0 {
            findings.push(AuditFinding {
                category: "Deployment".to_string(),
                severity: AuditSeverity::Critical,
                title: format!("Deployment '{}' 无可用副本", dep.name),
                description: "期望副本大于 0 但就绪副本为 0，服务可能完全不可用。"
                    .to_string(),
                related_object: format!("{}/Deployment/{}", dep.namespace, dep.name),
                namespace: Some(dep.namespace.clone()),
            });
        }
        for image in &dep.images {
            if should_skip_image(image, opts) {
                continue;
            }
            if !opts.skip_latest_tag && Self::image_has_latest_tag(image) {
                findings.push(AuditFinding {
                    category: "Image".to_string(),
                    severity: AuditSeverity::Low,
                    title: format!(
                        "Deployment '{}' 使用 latest 标签镜像: {}",
                        dep.name, image
                    ),
                    description: "Deployment 模板镜像使用 latest，发布不可追溯。"
                        .to_string(),
                    related_object: format!("{}/Deployment/{}", dep.namespace, dep.name),
                    namespace: Some(dep.namespace.clone()),
                });
            }
        }
        findings
    }

    fn detect_configmap_issues(cm: &ConfigMapInfo, opts: &DetectOptions) -> Vec<AuditFinding> {
        let mut findings = Vec::new();
        if !opts.skip_configmap_sensitive && cm.contains_secret_like {
            findings.push(AuditFinding {
                category: "ConfigMap".to_string(),
                severity: AuditSeverity::Medium,
                title: format!("ConfigMap '{}' 包含疑似敏感信息的 key", cm.name),
                description: "ConfigMap 中 key 名称包含 password/secret/token 等关键词，建议迁移至 Secret。"
                    .to_string(),
                related_object: format!("{}/ConfigMap/{}", cm.namespace, cm.name),
                namespace: Some(cm.namespace.clone()),
            });
        }
        findings
    }

    fn image_has_latest_tag(image: &str) -> bool {
        if digest_regex().is_match(image) {
            return false;
        }
        if no_tag_regex().is_match(image) {
            return true;
        }
        latest_tag_regex().is_match(image)
    }

    fn image_matches_vulnerable_registry(image: &str) -> bool {
        let lower = image.to_lowercase();
        if lower.starts_with("docker.io/library/")
            || lower.starts_with("library/")
            || lower.starts_with("docker.io/")
        {
            let common_public =
                ["redis", "nginx", "mysql", "node", "python", "java", "golang", "alpine", "ubuntu"];
            for name in &common_public {
                if lower.contains(name) {
                    return true;
                }
            }
        }
        false
    }
}
