use crate::resource::{
    ClusterResources, ClusterRoleBindingInfo, ClusterRoleInfo, RoleBindingInfo, RoleInfo,
    RuleInfo, SubjectInfo,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum AuditSeverity {
    Critical,
    High,
    Medium,
    Low,
}

impl std::fmt::Display for AuditSeverity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AuditSeverity::Critical => write!(f, "CRITICAL"),
            AuditSeverity::High => write!(f, "HIGH"),
            AuditSeverity::Medium => write!(f, "MEDIUM"),
            AuditSeverity::Low => write!(f, "LOW"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditFinding {
    pub category: String,
    pub severity: AuditSeverity,
    pub title: String,
    pub description: String,
    pub related_object: String,
    pub namespace: Option<String>,
}

pub struct PermissionAuditor;

const WILDCARD_VERBS: &[&str] = &["*"];
const WILDCARD_RESOURCES: &[&str] = &["*"];
const PRIVILEGED_RESOURCES: &[&str] = &[
    "pods/exec",
    "pods/attach",
    "secrets",
    "serviceaccounts/token",
    "persistentvolumes",
    "nodes/proxy",
    "pods/portforward",
];

impl PermissionAuditor {
    pub fn audit(resources: &ClusterResources) -> Vec<AuditFinding> {
        let mut findings = Vec::new();

        for cr in &resources.cluster_roles {
            findings.extend(Self::audit_cluster_role(cr));
        }
        for r in &resources.roles {
            findings.extend(Self::audit_role(r));
        }
        for crb in &resources.cluster_role_bindings {
            findings.extend(Self::audit_cluster_role_binding(crb, &resources.cluster_roles));
        }
        for rb in &resources.role_bindings {
            findings.extend(Self::audit_role_binding(rb, &resources.roles, &resources.cluster_roles));
        }

        findings
    }

    fn audit_cluster_role(cr: &ClusterRoleInfo) -> Vec<AuditFinding> {
        let mut findings = Vec::new();
        for rule in &cr.rules {
            if Self::rule_has_wildcard_verb(rule) && Self::rule_has_wildcard_resource(rule) {
                findings.push(AuditFinding {
                    category: "RBAC".to_string(),
                    severity: if cr.is_default {
                        AuditSeverity::Medium
                    } else {
                        AuditSeverity::Critical
                    },
                    title: format!(
                        "ClusterRole 拥有全资源全动作权限: {}",
                        cr.name
                    ),
                    description: format!(
                        "ClusterRole '{}' 的规则中同时出现 '*' 动词和 '*' 资源，可能存在越权风险。",
                        cr.name
                    ),
                    related_object: format!("ClusterRole/{}", cr.name),
                    namespace: None,
                });
            }
            if Self::rule_grants_verb(rule, &["delete", "deletecollection"])
                && Self::rule_has_wildcard_resource(rule)
            {
                findings.push(AuditFinding {
                    category: "RBAC".to_string(),
                    severity: AuditSeverity::High,
                    title: format!(
                        "ClusterRole '{}' 拥有对所有资源的删除权限",
                        cr.name
                    ),
                    description: format!(
                        "规则允许对任意资源执行删除操作，风险较高。",
                    ),
                    related_object: format!("ClusterRole/{}", cr.name),
                    namespace: None,
                });
            }
            for res in &rule.resources {
                if PRIVILEGED_RESOURCES.contains(&res.as_str()) {
                    findings.push(AuditFinding {
                        category: "RBAC".to_string(),
                        severity: AuditSeverity::High,
                        title: format!(
                            "ClusterRole '{}' 被授予高权限资源访问: {}",
                            cr.name, res
                        ),
                        description: format!(
                            "规则授予对敏感资源 '{}' 的访问权限 (verbs: {:?})",
                            res, rule.verbs
                        ),
                        related_object: format!("ClusterRole/{}", cr.name),
                        namespace: None,
                    });
                }
            }
        }
        findings
    }

    fn audit_role(role: &RoleInfo) -> Vec<AuditFinding> {
        let mut findings = Vec::new();
        for rule in &role.rules {
            if Self::rule_has_wildcard_verb(rule) && Self::rule_has_wildcard_resource(rule) {
                findings.push(AuditFinding {
                    category: "RBAC".to_string(),
                    severity: AuditSeverity::Critical,
                    title: format!("Role '{}' 拥有命名空间内全资源全动作权限", role.name),
                    description: format!(
                        "Role 位于命名空间 '{}'，规则中出现 '*' 动词与 '*' 资源。",
                        role.namespace
                    ),
                    related_object: format!("{}/Role/{}", role.namespace, role.name),
                    namespace: Some(role.namespace.clone()),
                });
            }
        }
        findings
    }

    fn audit_cluster_role_binding(
        crb: &ClusterRoleBindingInfo,
        cluster_roles: &[ClusterRoleInfo],
    ) -> Vec<AuditFinding> {
        let mut findings = Vec::new();
        if let Some(cr) = cluster_roles.iter().find(|c| c.name == crb.role_name) {
            if cr.name == "cluster-admin" {
                for sub in &crb.subjects {
                    findings.push(AuditFinding {
                        category: "RBAC".to_string(),
                        severity: AuditSeverity::Critical,
                        title: format!(
                            "主体 '{}' 通过 ClusterRoleBinding '{}' 被授予 cluster-admin 权限",
                            sub.name, crb.name
                        ),
                        description: format!(
                            "主体类型 {} (名称 {}) 被绑定到 cluster-admin ClusterRole，拥有集群最高权限。",
                            sub.kind, sub.name
                        ),
                        related_object: format!("ClusterRoleBinding/{}", crb.name),
                        namespace: None,
                    });
                }
            }
        }
        for sub in &crb.subjects {
            if sub.kind == "Group" && (sub.name == "system:unauthenticated" || sub.name == "system:authenticated") {
                findings.push(AuditFinding {
                    category: "RBAC".to_string(),
                    severity: AuditSeverity::High,
                    title: format!("ClusterRoleBinding '{}' 绑定到了系统认证组 '{}'", crb.name, sub.name),
                    description: "将角色绑定到所有认证或未认证用户可能导致权限泄露。".to_string(),
                    related_object: format!("ClusterRoleBinding/{}", crb.name),
                    namespace: None,
                });
            }
        }
        findings
    }

    fn audit_role_binding(
        rb: &RoleBindingInfo,
        roles: &[RoleInfo],
        cluster_roles: &[ClusterRoleInfo],
    ) -> Vec<AuditFinding> {
        let mut findings = Vec::new();
        if rb.role_kind == "ClusterRole" {
            if let Some(cr) = cluster_roles.iter().find(|c| c.name == rb.role_name) {
                if cr.name == "cluster-admin" {
                    for sub in &rb.subjects {
                        findings.push(AuditFinding {
                            category: "RBAC".to_string(),
                            severity: AuditSeverity::Critical,
                            title: format!(
                                "主体 '{}' 在命名空间 '{}' 通过 RoleBinding '{}' 被授予 cluster-admin",
                                sub.name, rb.namespace, rb.name
                            ),
                            description: "使用 RoleBinding 授予 cluster-admin 会导致命名空间级别的集群管理员权限。"
                                .to_string(),
                            related_object: format!("{}/RoleBinding/{}", rb.namespace, rb.name),
                            namespace: Some(rb.namespace.clone()),
                        });
                    }
                }
            }
        }
        if rb.role_kind == "Role" {
            if let Some(role) = roles.iter().find(|r| r.name == rb.role_name && r.namespace == rb.namespace) {
                for rule in &role.rules {
                    if Self::rule_has_wildcard_verb(rule) && Self::rule_has_wildcard_resource(rule) {
                        for sub in &rb.subjects {
                            findings.push(AuditFinding {
                                category: "RBAC".to_string(),
                                severity: AuditSeverity::High,
                                title: format!(
                                    "主体 '{}' 被授予命名空间 '{}' 内全权限",
                                    sub.name, rb.namespace
                                ),
                                description: format!(
                                    "通过 RoleBinding '{}' 绑定到通配权限 Role '{}'。",
                                    rb.name, role.name
                                ),
                                related_object: format!("{}/RoleBinding/{}", rb.namespace, rb.name),
                                namespace: Some(rb.namespace.clone()),
                            });
                        }
                    }
                }
            }
        }
        findings
    }

    fn rule_has_wildcard_verb(rule: &RuleInfo) -> bool {
        rule.verbs
            .iter()
            .any(|v| WILDCARD_VERBS.contains(&v.as_str()))
    }

    fn rule_has_wildcard_resource(rule: &RuleInfo) -> bool {
        rule.resources
            .iter()
            .any(|r| WILDCARD_RESOURCES.contains(&r.as_str()))
    }

    fn rule_grants_verb(rule: &RuleInfo, verbs: &[&str]) -> bool {
        if Self::rule_has_wildcard_verb(rule) {
            return true;
        }
        rule.verbs.iter().any(|v| verbs.contains(&v.as_str()))
    }

    pub fn _has_privileged_subject(subjects: &[SubjectInfo]) -> bool {
        subjects.iter().any(|s| {
            s.kind == "Group" && (s.name == "system:masters" || s.name == "system:unauthenticated")
        })
    }
}
