use crate::audit::{AuditFinding, AuditSeverity};
use crate::resource::ClusterResources;
use chrono::Utc;
use serde::Serialize;
use std::io::Write;

#[derive(Debug, Clone, Serialize)]
pub struct ReportSummary {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub generated_at: String,
    pub cluster_context: String,
    pub summary: ReportSummary,
    pub stats: ClusterStats,
    pub findings: Vec<AuditFinding>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClusterStats {
    pub namespaces: usize,
    pub pods: usize,
    pub deployments: usize,
    pub configmaps: usize,
    pub secrets: usize,
    pub roles: usize,
    pub role_bindings: usize,
    pub cluster_roles: usize,
    pub cluster_role_bindings: usize,
}

impl Report {
    pub fn build(
        context: &str,
        resources: &ClusterResources,
        findings: Vec<AuditFinding>,
    ) -> Self {
        let mut summary = ReportSummary {
            critical: 0,
            high: 0,
            medium: 0,
            low: 0,
        };
        for f in &findings {
            match f.severity {
                AuditSeverity::Critical => summary.critical += 1,
                AuditSeverity::High => summary.high += 1,
                AuditSeverity::Medium => summary.medium += 1,
                AuditSeverity::Low => summary.low += 1,
            }
        }
        let stats = ClusterStats {
            namespaces: resources.namespaces.len(),
            pods: resources.pods.len(),
            deployments: resources.deployments.len(),
            configmaps: resources.configmaps.len(),
            secrets: resources.secrets.len(),
            roles: resources.roles.len(),
            role_bindings: resources.role_bindings.len(),
            cluster_roles: resources.cluster_roles.len(),
            cluster_role_bindings: resources.cluster_role_bindings.len(),
        };
        Self {
            generated_at: Utc::now().to_rfc3339(),
            cluster_context: context.to_string(),
            summary,
            stats,
            findings,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportFormat {
    Text,
    Json,
}

impl ReportFormat {
    pub fn parse(s: &str) -> Self {
        match s.to_ascii_lowercase().as_str() {
            "json" => ReportFormat::Json,
            _ => ReportFormat::Text,
        }
    }
}

pub fn render(report: &Report, format: ReportFormat, use_color: bool) -> String {
    match format {
        ReportFormat::Json => render_json(report),
        ReportFormat::Text => render_text(report, use_color),
    }
}

pub fn render_json(report: &Report) -> String {
    match serde_json::to_string_pretty(report) {
        Ok(s) => s,
        Err(e) => format!("{{\"error\": \"{}\"}}", e),
    }
}

pub fn render_text(report: &Report, use_color: bool) -> String {
    use colored::Colorize;
    let mut out = String::new();
    out.push_str(&format!(
        "=== K8s 审计报告 ===\n生成时间: {}\n集群上下文: {}\n\n",
        report.generated_at, report.cluster_context
    ));
    out.push_str(&format!(
        "资源统计:\n  Namespace: {} | Pod: {} | Deployment: {} | ConfigMap: {} | Secret: {}\n  Role: {} | RoleBinding: {} | ClusterRole: {} | ClusterRoleBinding: {}\n\n",
        report.stats.namespaces,
        report.stats.pods,
        report.stats.deployments,
        report.stats.configmaps,
        report.stats.secrets,
        report.stats.roles,
        report.stats.role_bindings,
        report.stats.cluster_roles,
        report.stats.cluster_role_bindings
    ));

    let sum = &report.summary;
    let crit = if use_color {
        sum.critical.to_string().red().bold().to_string()
    } else {
        sum.critical.to_string()
    };
    let high = if use_color {
        sum.high.to_string().yellow().bold().to_string()
    } else {
        sum.high.to_string()
    };
    let med = if use_color {
        sum.medium.to_string().blue().to_string()
    } else {
        sum.medium.to_string()
    };
    let low = sum.low.to_string();

    out.push_str(&format!(
        "严重级别统计: CRITICAL={} | HIGH={} | MEDIUM={} | LOW={}\n\n",
        crit, high, med, low
    ));

    if report.findings.is_empty() {
        out.push_str("未发现异常问题。\n");
        return out;
    }

    let mut sorted = report.findings.clone();
    sorted.sort_by(|a, b| severity_weight(&b.severity).cmp(&severity_weight(&a.severity)));

    out.push_str("发现列表:\n");
    for (idx, f) in sorted.iter().enumerate() {
        let sev = if use_color {
            match f.severity {
                AuditSeverity::Critical => "CRITICAL".red().bold().to_string(),
                AuditSeverity::High => "HIGH".yellow().bold().to_string(),
                AuditSeverity::Medium => "MEDIUM".blue().to_string(),
                AuditSeverity::Low => "LOW".green().to_string(),
            }
        } else {
            format!("{}", f.severity)
        };
        out.push_str(&format!(
            "\n[{}] {} | [{}] {} | {}\n  -> {}\n",
            idx + 1,
            sev,
            f.category,
            f.title,
            f.related_object,
            f.description
        ));
        if let Some(ns) = &f.namespace {
            out.push_str(&format!("  namespace: {}\n", ns));
        }
    }
    out
}

fn severity_weight(sev: &AuditSeverity) -> u8 {
    match sev {
        AuditSeverity::Critical => 4,
        AuditSeverity::High => 3,
        AuditSeverity::Medium => 2,
        AuditSeverity::Low => 1,
    }
}

pub fn write_report(report: &Report, format: ReportFormat, output: Option<&str>, use_color: bool) -> anyhow::Result<()> {
    let content = render(report, format, use_color && output.is_none());
    if let Some(path) = output {
        let mut file = std::fs::File::create(path)?;
        file.write_all(content.as_bytes())?;
    } else {
        let stdout = std::io::stdout();
        let mut lock = stdout.lock();
        lock.write_all(content.as_bytes())?;
        lock.write_all(b"\n")?;
    }
    Ok(())
}
