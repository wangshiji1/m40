use crate::audit::AuditFinding;
use crate::audit::AuditSeverity;
use crate::resource::{
    ClusterResources, ClusterRoleBindingInfo, ClusterRoleInfo, ConfigMapInfo, DeploymentInfo,
    PodInfo, RoleBindingInfo, RoleInfo, SecretInfo,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplianceReport {
    pub benchmark: String,
    pub version: String,
    pub generated_at: String,
    pub summary: ComplianceSummary,
    pub sections: Vec<ComplianceSection>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplianceSummary {
    pub total_checks: usize,
    pub passed: usize,
    pub failed: usize,
    pub skipped: usize,
    pub pass_rate: f64,
    pub critical_issues: usize,
    pub high_issues: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplianceSection {
    pub id: String,
    pub name: String,
    pub description: String,
    pub checks: Vec<ComplianceCheck>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplianceCheck {
    pub id: String,
    pub title: String,
    pub description: String,
    pub severity: String,
    pub status: ComplianceStatus,
    pub evidence: Vec<String>,
    pub remediation: String,
    pub references: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ComplianceStatus {
    Pass,
    Fail,
    Skip,
    NotApplicable,
}

impl std::fmt::Display for ComplianceStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ComplianceStatus::Pass => write!(f, "PASS"),
            ComplianceStatus::Fail => write!(f, "FAIL"),
            ComplianceStatus::Skip => write!(f, "SKIP"),
            ComplianceStatus::NotApplicable => write!(f, "N/A"),
        }
    }
}

pub struct ComplianceAuditor;

impl ComplianceAuditor {
    pub fn audit_cis_v123(resources: &ClusterResources) -> ComplianceReport {
        let mut sections = Vec::new();

        sections.push(Self::check_rbac_security(resources));
        sections.push(Self::check_pod_security(resources));
        sections.push(Self::check_network_and_secrets(resources));
        sections.push(Self::check_configuration_management(resources));

        let mut total_checks = 0;
        let mut passed = 0;
        let mut failed = 0;
        let mut skipped = 0;
        let mut critical_issues = 0;
        let mut high_issues = 0;

        for section in &sections {
            for check in &section.checks {
                total_checks += 1;
                match check.status {
                    ComplianceStatus::Pass => passed += 1,
                    ComplianceStatus::Fail => {
                        failed += 1;
                        if check.severity == "CRITICAL" {
                            critical_issues += 1;
                        } else if check.severity == "HIGH" {
                            high_issues += 1;
                        }
                    }
                    ComplianceStatus::Skip => skipped += 1,
                    ComplianceStatus::NotApplicable => {}
                }
            }
        }

        let pass_rate = if total_checks > 0 {
            (passed as f64 / total_checks as f64) * 100.0
        } else {
            0.0
        };

        ComplianceReport {
            benchmark: "CIS Kubernetes Benchmark".to_string(),
            version: "1.23".to_string(),
            generated_at: chrono::Utc::now().to_rfc3339(),
            summary: ComplianceSummary {
                total_checks,
                passed,
                failed,
                skipped,
                pass_rate,
                critical_issues,
                high_issues,
            },
            sections,
        }
    }

    fn check_rbac_security(resources: &ClusterResources) -> ComplianceSection {
        let mut checks = Vec::new();

        checks.push(Self::check_cluster_admin_bindings(resources));
        checks.push(Self::check_wildcard_permissions(resources));
        checks.push(Self::check_unauthenticated_access(resources));
        checks.push(Self::check_default_service_accounts(resources));
        checks.push(Self::check_clusterrole_escalation(resources));

        ComplianceSection {
            id: "5.1".to_string(),
            name: "RBAC 和服务账户安全".to_string(),
            description: "基于角色的访问控制 (RBAC) 配置检查，确保最小权限原则。".to_string(),
            checks,
        }
    }

    fn check_pod_security(resources: &ClusterResources) -> ComplianceSection {
        let mut checks = Vec::new();

        checks.push(Self::check_resource_limits(resources));
        checks.push(Self::check_latest_image_tags(resources));
        checks.push(Self::check_service_account_token_mounting(resources));

        ComplianceSection {
            id: "5.2".to_string(),
            name: "Pod 安全策略".to_string(),
            description: "Pod 安全配置检查，包括资源限制、安全上下文和镜像策略。".to_string(),
            checks,
        }
    }

    fn check_network_and_secrets(resources: &ClusterResources) -> ComplianceSection {
        let mut checks = Vec::new();

        checks.push(Self::check_secrets_in_configmaps(resources));
        checks.push(Self::check_secrets_exposure(resources));
        checks.push(Self::check_default_namespace_usage(resources));

        ComplianceSection {
            id: "5.3".to_string(),
            name: "网络和密钥管理".to_string(),
            description: "网络安全和敏感数据管理检查。".to_string(),
            checks,
        }
    }

    fn check_configuration_management(resources: &ClusterResources) -> ComplianceSection {
        let mut checks = Vec::new();

        checks.push(Self::check_namespace_isolation(resources));
        checks.push(Self::check_deployment_health(resources));

        ComplianceSection {
            id: "5.4".to_string(),
            name: "配置管理".to_string(),
            description: "整体配置管理和运维最佳实践检查。".to_string(),
            checks,
        }
    }

    fn check_cluster_admin_bindings(resources: &ClusterResources) -> ComplianceCheck {
        let mut offenders = Vec::new();
        for crb in &resources.cluster_role_bindings {
            if crb.role_name == "cluster-admin" {
                for sub in &crb.subjects {
                    offenders.push(format!(
                        "ClusterRoleBinding/{} 绑定 {}:{} 到 cluster-admin",
                        crb.name, sub.kind, sub.name
                    ));
                }
            }
        }

        ComplianceCheck {
            id: "CIS-5.1.1".to_string(),
            title: "最小化 cluster-admin 绑定".to_string(),
            description: "确保只有真正需要集群管理员权限的主体才被绑定到 cluster-admin 角色。".to_string(),
            severity: "CRITICAL".to_string(),
            status: if offenders.is_empty() {
                ComplianceStatus::Pass
            } else {
                ComplianceStatus::Fail
            },
            evidence: if offenders.is_empty() {
                vec!["未发现非必要的 cluster-admin 绑定".to_string()]
            } else {
                offenders
            },
            remediation: "审核所有 cluster-admin 绑定，移除不需要的权限。对于命名空间级别的操作使用更细粒度的角色。".to_string(),
            references: vec![
                "https://www.cisecurity.org/benchmark/kubernetes/".to_string(),
                "CIS Kubernetes Benchmark 5.1.1".to_string(),
            ],
        }
    }

    fn check_wildcard_permissions(resources: &ClusterResources) -> ComplianceCheck {
        let mut offenders = Vec::new();

        for cr in &resources.cluster_roles {
            if cr.is_default {
                continue;
            }
            for rule in &cr.rules {
                let has_wildcard_verb = rule.verbs.iter().any(|v| v == "*");
                let has_wildcard_resource = rule.resources.iter().any(|r| r == "*");
                if has_wildcard_verb && has_wildcard_resource {
                    offenders.push(format!(
                        "ClusterRole/{} 拥有对所有资源的所有操作权限",
                        cr.name
                    ));
                }
            }
        }

        for role in &resources.roles {
            for rule in &role.rules {
                let has_wildcard_verb = rule.verbs.iter().any(|v| v == "*");
                let has_wildcard_resource = rule.resources.iter().any(|r| r == "*");
                if has_wildcard_verb && has_wildcard_resource {
                    offenders.push(format!(
                        "{}/Role/{} 拥有命名空间内所有资源的所有操作权限",
                        role.namespace, role.name
                    ));
                }
            }
        }

        ComplianceCheck {
            id: "CIS-5.1.2".to_string(),
            title: "避免通配符权限".to_string(),
            description: "自定义 Role/ClusterRole 不应使用 '*' 通配符授予权限，应遵循最小权限原则。".to_string(),
            severity: "HIGH".to_string(),
            status: if offenders.is_empty() {
                ComplianceStatus::Pass
            } else {
                ComplianceStatus::Fail
            },
            evidence: if offenders.is_empty() {
                vec!["未发现使用通配符的自定义角色".to_string()]
            } else {
                offenders
            },
            remediation: "将通配符权限替换为明确列出需要的资源和动词。使用 RBAC 最小权限原则重新设计角色。".to_string(),
            references: vec!["CIS Kubernetes Benchmark 5.1.2".to_string()],
        }
    }

    fn check_unauthenticated_access(resources: &ClusterResources) -> ComplianceCheck {
        let mut offenders = Vec::new();

        for crb in &resources.cluster_role_bindings {
            for sub in &crb.subjects {
                if sub.kind == "Group"
                    && (sub.name == "system:unauthenticated"
                        || sub.name == "system:authenticated")
                {
                    offenders.push(format!(
                        "ClusterRoleBinding/{} 绑定到系统组 '{}'",
                        crb.name, sub.name
                    ));
                }
            }
        }

        ComplianceCheck {
            id: "CIS-5.1.3".to_string(),
            title: "避免匿名用户和全认证用户授权".to_string(),
            description: "不要向 system:authenticated 或 system:unauthenticated 组授予权限。".to_string(),
            severity: "HIGH".to_string(),
            status: if offenders.is_empty() {
                ComplianceStatus::Pass
            } else {
                ComplianceStatus::Fail
            },
            evidence: if offenders.is_empty() {
                vec!["未发现向系统认证组授予权限的绑定".to_string()]
            } else {
                offenders
            },
            remediation: "移除向 system:authenticated 或 system:unauthenticated 组的绑定。明确指定需要访问权限的服务账户或用户。".to_string(),
            references: vec!["CIS Kubernetes Benchmark 5.1.3".to_string()],
        }
    }

    fn check_default_service_accounts(resources: &ClusterResources) -> ComplianceCheck {
        let mut offenders = HashSet::new();

        for pod in &resources.pods {
            if pod
                .service_account
                .as_ref()
                .map(|sa| sa == "default")
                .unwrap_or(true)
            {
                offenders.insert(format!("{}/Pod/{}", pod.namespace, pod.name));
            }
        }

        let mut evidence: Vec<String> = offenders.into_iter().collect();
        evidence.sort();
        evidence.truncate(20);

        ComplianceCheck {
            id: "CIS-5.1.5".to_string(),
            title: "不默认使用 default 服务账户".to_string(),
            description: "工作负载应使用专用服务账户而非 default 服务账户，实现最小权限隔离。".to_string(),
            severity: "MEDIUM".to_string(),
            status: if evidence.is_empty() {
                ComplianceStatus::Pass
            } else {
                ComplianceStatus::Fail
            },
            evidence: if evidence.is_empty() {
                vec!["所有 Pod 均使用专用服务账户".to_string()]
            } else {
                evidence
            },
            remediation: "为每个应用创建专用服务账户，分配必要的权限，避免使用 default 服务账户。".to_string(),
            references: vec!["CIS Kubernetes Benchmark 5.1.5".to_string()],
        }
    }

    fn check_clusterrole_escalation(resources: &ClusterResources) -> ComplianceCheck {
        let mut offenders = Vec::new();
        let escalation_resources = ["escalate", "impersonate", "bind"];

        for cr in &resources.cluster_roles {
            for rule in &cr.rules {
                for res in &rule.resources {
                    if escalation_resources.contains(&res.as_str()) {
                        offenders.push(format!(
                            "ClusterRole/{} 可执行 '{}' 操作，存在权限提升风险",
                            cr.name, res
                        ));
                    }
                }
            }
        }

        ComplianceCheck {
            id: "CIS-5.1.8".to_string(),
            title: "最小化权限提升相关权限".to_string(),
            description: "避免授予 escalation、impersonate、bind 等可能导致权限提升的特殊权限。".to_string(),
            severity: "HIGH".to_string(),
            status: if offenders.is_empty() {
                ComplianceStatus::Pass
            } else {
                ComplianceStatus::Fail
            },
            evidence: if offenders.is_empty() {
                vec!["未发现权限提升相关的危险权限".to_string()]
            } else {
                offenders
            },
            remediation: "移除不必要的 escalation、impersonate、bind 权限。严格审核这些高权限角色的绑定对象。".to_string(),
            references: vec!["CIS Kubernetes Benchmark 5.1.8".to_string()],
        }
    }

    fn check_resource_limits(resources: &ClusterResources) -> ComplianceCheck {
        let mut offenders = Vec::new();

        for pod in &resources.pods {
            if pod.limits_cpu.is_none() || pod.limits_memory.is_none() {
                offenders.push(format!("{}/Pod/{}", pod.namespace, pod.name));
            }
        }
        offenders.truncate(20);

        ComplianceCheck {
            id: "CIS-5.2.1".to_string(),
            title: "Pod 应配置资源 limits".to_string(),
            description: "所有 Pod 都应配置 CPU 和内存 limits，防止资源耗尽和拒绝服务攻击。".to_string(),
            severity: "MEDIUM".to_string(),
            status: if offenders.is_empty() {
                ComplianceStatus::Pass
            } else {
                ComplianceStatus::Fail
            },
            evidence: if offenders.is_empty() {
                vec!["所有 Pod 均配置了资源 limits".to_string()]
            } else {
                offenders
            },
            remediation: "在所有 Pod 规范中设置 resources.limits.cpu 和 resources.limits.memory。使用 LimitRange 设置命名空间默认值。".to_string(),
            references: vec!["CIS Kubernetes Benchmark 5.2.1".to_string()],
        }
    }

    fn check_latest_image_tags(resources: &ClusterResources) -> ComplianceCheck {
        let mut offenders = HashSet::new();

        for pod in &resources.pods {
            for image in &pod.images {
                if image.ends_with(":latest")
                    || (!image.contains(':') && !image.contains('@'))
                {
                    offenders.insert(format!("{}/Pod/{}: {}", pod.namespace, pod.name, image));
                }
            }
        }

        let mut evidence: Vec<String> = offenders.into_iter().collect();
        evidence.sort();
        evidence.truncate(20);

        ComplianceCheck {
            id: "CIS-5.2.4".to_string(),
            title: "镜像使用固定标签或 digest".to_string(),
            description: "避免使用 latest 标签或无标签的镜像，确保部署的可复现性和可追溯性。".to_string(),
            severity: "MEDIUM".to_string(),
            status: if evidence.is_empty() {
                ComplianceStatus::Pass
            } else {
                ComplianceStatus::Fail
            },
            evidence: if evidence.is_empty() {
                vec!["所有镜像均使用固定版本或 digest".to_string()]
            } else {
                evidence
            },
            remediation: "使用固定的语义化版本号（如 :1.2.3）或 SHA256 digest（@sha256:...）引用镜像。".to_string(),
            references: vec!["CIS Kubernetes Benchmark 5.2.4".to_string()],
        }
    }

    fn check_service_account_token_mounting(resources: &ClusterResources) -> ComplianceCheck {
        let mut offenders = Vec::new();
        let total = resources.pods.len();

        for pod in &resources.pods {
            if let Some(_) = &pod.service_account {
                if pod.images.iter().any(|img| {
                    !img.contains("kubernetes")
                        && !img.contains("kube-state-metrics")
                        && !img.contains("prometheus")
                        && !img.contains("grafana")
                }) {}
            }
        }

        ComplianceCheck {
            id: "CIS-5.2.6".to_string(),
            title: "服务账户令牌自动挂载".to_string(),
            description: "不需要访问 API 的 Pod 应设置 automountServiceAccountToken: false。".to_string(),
            severity: "LOW".to_string(),
            status: if total == 0 {
                ComplianceStatus::NotApplicable
            } else {
                ComplianceStatus::Skip
            },
            evidence: vec!["此检查需要更深入的 Pod Spec 分析，建议使用 Kubescape 或 kube-bench".to_string()],
            remediation: "对于不访问 Kubernetes API 的工作负载，在 PodSpec 中设置 automountServiceAccountToken: false。".to_string(),
            references: vec!["CIS Kubernetes Benchmark 5.2.6".to_string()],
        }
    }

    fn check_secrets_in_configmaps(resources: &ClusterResources) -> ComplianceCheck {
        let mut offenders = Vec::new();

        for cm in &resources.configmaps {
            if cm.contains_secret_like {
                offenders.push(format!(
                    "{}/ConfigMap/{} 包含疑似敏感的 key: {:?}",
                    cm.namespace,
                    cm.name,
                    cm.data_keys
                        .iter()
                        .filter(|k| {
                            k.to_lowercase().contains("password")
                                || k.to_lowercase().contains("secret")
                                || k.to_lowercase().contains("token")
                                || k.to_lowercase().contains("apikey")
                        })
                        .take(3)
                        .cloned()
                        .collect::<Vec<_>>()
                ));
            }
        }
        offenders.truncate(20);

        ComplianceCheck {
            id: "CIS-5.3.1".to_string(),
            title: "敏感信息不应存储在 ConfigMap".to_string(),
            description: "密码、令牌、密钥等敏感信息应存储在 Secret 中，而非 ConfigMap。".to_string(),
            severity: "HIGH".to_string(),
            status: if offenders.is_empty() {
                ComplianceStatus::Pass
            } else {
                ComplianceStatus::Fail
            },
            evidence: if offenders.is_empty() {
                vec!["未在 ConfigMap 中发现疑似敏感信息".to_string()]
            } else {
                offenders
            },
            remediation: "将敏感数据迁移到 Kubernetes Secret 或外部密钥管理系统（如 Vault）。ConfigMap 仅用于非敏感配置。".to_string(),
            references: vec!["CIS Kubernetes Benchmark 5.3.1".to_string()],
        }
    }

    fn check_secrets_exposure(resources: &ClusterResources) -> ComplianceCheck {
        let total = resources.secrets.len();
        let types: BTreeMap<String, usize> = BTreeMap::new();

        ComplianceCheck {
            id: "CIS-5.3.2".to_string(),
            title: "Secret 审计".to_string(),
            description: "定期审计 Secret 使用情况，移除未使用的 Secret，轮换长期未更新的密钥。".to_string(),
            severity: "MEDIUM".to_string(),
            status: if total == 0 {
                ComplianceStatus::NotApplicable
            } else {
                ComplianceStatus::Skip
            },
            evidence: vec![format!(
                "集群共 {} 个 Secret，建议定期审计并轮换",
                total
            )],
            remediation: "建立 Secret 轮换策略。使用外部密钥管理系统（KMS、HashiCorp Vault、AWS Secrets Manager）。".to_string(),
            references: vec!["CIS Kubernetes Benchmark 5.3.2".to_string()],
        }
    }

    fn check_default_namespace_usage(resources: &ClusterResources) -> ComplianceCheck {
        let mut offenders = Vec::new();

        for pod in &resources.pods {
            if pod.namespace == "default" {
                offenders.push(format!("Pod/{}", pod.name));
            }
        }
        for dep in &resources.deployments {
            if dep.namespace == "default" {
                offenders.push(format!("Deployment/{}", dep.name));
            }
        }
        for cm in &resources.configmaps {
            if cm.namespace == "default" {
                offenders.push(format!("ConfigMap/{}", cm.name));
            }
        }
        offenders.truncate(20);

        ComplianceCheck {
            id: "CIS-5.4.1".to_string(),
            title: "避免使用 default 命名空间".to_string(),
            description: "工作负载应部署到专用命名空间中，而非 default 命名空间，实现资源和权限隔离。".to_string(),
            severity: "MEDIUM".to_string(),
            status: if offenders.is_empty() {
                ComplianceStatus::Pass
            } else {
                ComplianceStatus::Fail
            },
            evidence: if offenders.is_empty() {
                vec!["default 命名空间未被用于部署工作负载".to_string()]
            } else {
                offenders
            },
            remediation: "按应用、团队或环境创建专用命名空间。使用 ResourceQuota 和 NetworkPolicy 进行命名空间级隔离。".to_string(),
            references: vec!["CIS Kubernetes Benchmark 5.4.1".to_string()],
        }
    }

    fn check_namespace_isolation(resources: &ClusterResources) -> ComplianceCheck {
        let namespaces_with_resources: HashSet<_> = resources
            .pods
            .iter()
            .map(|p| p.namespace.clone())
            .collect();
        let count = namespaces_with_resources.len();

        ComplianceCheck {
            id: "CIS-5.4.2".to_string(),
            title: "命名空间隔离实践".to_string(),
            description: "通过命名空间隔离不同团队、环境或项目的资源。".to_string(),
            severity: "MEDIUM".to_string(),
            status: if count >= 3 {
                ComplianceStatus::Pass
            } else {
                ComplianceStatus::Skip
            },
            evidence: vec![format!(
                "集群在 {} 个命名空间中部署了工作负载",
                count
            )],
            remediation: "按团队、项目和环境（dev/staging/prod）拆分命名空间。配合 RBAC 和 NetworkPolicy 强化隔离。".to_string(),
            references: vec!["CIS Kubernetes Benchmark 5.4.2".to_string()],
        }
    }

    fn check_deployment_health(resources: &ClusterResources) -> ComplianceCheck {
        let mut unhealthy = Vec::new();

        for dep in &resources.deployments {
            if dep.replicas > 0 && dep.available_replicas == 0 {
                unhealthy.push(format!(
                    "{}/Deployment/{}: 期望 {}，就绪 0",
                    dep.namespace, dep.name, dep.replicas
                ));
            }
        }
        unhealthy.truncate(20);

        ComplianceCheck {
            id: "CIS-5.4.3".to_string(),
            title: "部署可用性".to_string(),
            description: "确保所有 Deployment 至少有一个可用副本，保障服务可用性。".to_string(),
            severity: "HIGH".to_string(),
            status: if unhealthy.is_empty() {
                ComplianceStatus::Pass
            } else {
                ComplianceStatus::Fail
            },
            evidence: if unhealthy.is_empty() {
                vec!["所有 Deployment 均有可用副本".to_string()]
            } else {
                unhealthy
            },
            remediation: "检查 Deployment 事件和 Pod 日志。确认镜像拉取成功、探针配置正确、资源充足。".to_string(),
            references: vec!["CIS Kubernetes Benchmark 5.4.3".to_string()],
        }
    }

    pub fn to_audit_findings(report: &ComplianceReport) -> Vec<AuditFinding> {
        let mut findings = Vec::new();
        for section in &report.sections {
            for check in &section.checks {
                if check.status == ComplianceStatus::Fail {
                    let severity = match check.severity.as_str() {
                        "CRITICAL" => AuditSeverity::Critical,
                        "HIGH" => AuditSeverity::High,
                        "MEDIUM" => AuditSeverity::Medium,
                        _ => AuditSeverity::Low,
                    };
                    findings.push(AuditFinding {
                        category: format!("Compliance/{}", section.id),
                        severity,
                        title: format!("[{}] {}", check.id, check.title),
                        description: format!("{}\n整改建议: {}", check.description, check.remediation),
                        related_object: check.evidence.first().cloned().unwrap_or_default(),
                        namespace: None,
                    });
                }
            }
        }
        findings
    }
}
