use clap::{Parser, Subcommand};
use k8sops::audit::PermissionAuditor;
use k8sops::compliance::ComplianceAuditor;
use k8sops::config::{list_kubeconfig_contexts, AppConfig};
use k8sops::connector::{ClusterConnector, TlsOptions};
use k8sops::detector::{AnomalyDetector, DetectOptions};
use k8sops::export::{ExportFormat, ExportOptions, ResourceExporter};
use k8sops::report::{write_report, Report, ReportFormat};
use k8sops::resource::{ParseOptions, ResourceKind, ResourceParser};
use k8sops::trend::TrendAnalyzer;
use std::collections::HashSet;
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "k8sops",
    version,
    about = "Kubernetes 集群运维审计 CLI 工具",
    long_about = None
)]
struct Cli {
    #[arg(
        long,
        short = 'c',
        global = true,
        help = "指定 kubeconfig 路径 (默认: ~/.kube/config)"
    )]
    kubeconfig: Option<PathBuf>,

    #[arg(long, short = 'x', global = true, help = "指定上下文名称")]
    context: Option<String>,

    #[arg(long, global = true, help = "启用调试日志", default_value_t = false)]
    debug: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// 列出所有集群上下文
    Contexts {
        #[arg(long, short = 'j', help = "以 JSON 输出")]
        json: bool,
    },
    /// 切换当前使用的集群上下文
    Use {
        context: String,
        #[arg(long, help = "保存到配置文件的路径")]
        config_file: Option<PathBuf>,
    },
    /// 测试当前集群连接与健康状态
    Ping {
        #[arg(long, help = "超时秒数", default_value_t = 30)]
        timeout: u64,
        #[arg(long, help = "跳过 TLS 证书验证 (不安全)", default_value_t = false)]
        insecure: bool,
        #[arg(long, help = "自定义 CA 证书路径")]
        ca_cert: Option<PathBuf>,
        #[arg(long, help = "TLS Server Name (SNI)")]
        tls_server_name: Option<String>,
        #[arg(long, help = "HTTP/HTTPS 代理 URL")]
        proxy: Option<String>,
    },
    /// 列出指定命名空间或全部的资源摘要
    Resources {
        #[arg(long, short = 'n', help = "指定命名空间")]
        namespace: Option<String>,
        #[arg(long, help = "输出 JSON 格式")]
        json: bool,
        #[arg(long, help = "快速模式：仅拉取 Namespace/Pod/Deployment", default_value_t = false)]
        quick: bool,
        #[arg(long, help = "资源拉取超时秒数", default_value_t = 60)]
        timeout: u64,
        #[arg(long, help = "仅拉取指定资源类型 (逗号分隔: pod,deployment,configmap)")]
        kinds: Option<String>,
        #[arg(long, help = "Label selector 过滤资源")]
        label_selector: Option<String>,
        #[arg(long, help = "Field selector 过滤资源")]
        field_selector: Option<String>,
        #[arg(long, help = "限制返回资源数量")]
        limit: Option<u32>,
    },
    /// 批量导出集群资源清单
    Export {
        #[arg(
            long,
            short = 'd',
            help = "输出目录",
            default_value = "k8s-export"
        )]
        output_dir: PathBuf,
        #[arg(long, short = 'f', help = "输出格式: yaml|json", default_value = "yaml")]
        format: String,
        #[arg(long, short = 'n', help = "仅导出指定命名空间")]
        namespace: Option<String>,
        #[arg(
            long,
            help = "导出的资源类型 (逗号分隔)",
            default_value = "namespace,pod,deployment,configmap,secret,service,role,rolebinding,clusterrole,clusterrolebinding"
        )]
        kinds: String,
        #[arg(long, help = "不清除敏感字段", default_value_t = false)]
        no_sanitize: bool,
        #[arg(long, help = "合并输出到单一文件", default_value_t = false)]
        single_file: bool,
        #[arg(long, help = "并发数", default_value_t = 4)]
        concurrent: usize,
        #[arg(long, help = "Label selector 过滤")]
        label_selector: Option<String>,
        #[arg(long, help = "资源拉取超时秒数", default_value_t = 120)]
        timeout: u64,
    },
    /// 资源使用趋势分析与瓶颈预测
    Trend {
        #[arg(long, help = "输出 JSON 格式")]
        json: bool,
        #[arg(long, short = 'n', help = "仅分析指定命名空间")]
        namespace: Option<String>,
        #[arg(long, help = "历史趋势预测天数", default_value_t = 7)]
        history_days: u32,
        #[arg(long, help = "资源拉取超时秒数", default_value_t = 60)]
        timeout: u64,
    },
    /// CIS 合规基线检查
    Compliance {
        #[arg(long, help = "输出 JSON 格式")]
        json: bool,
        #[arg(long, short = 'n', help = "仅检查指定命名空间")]
        namespace: Option<String>,
        #[arg(long, help = "资源拉取超时秒数", default_value_t = 120)]
        timeout: u64,
        #[arg(
            long,
            help = "仅输出指定级别以上的未通过项: critical|high|medium|low",
            default_value = "low"
        )]
        min_severity: String,
        #[arg(
            long,
            help = "CI 模式：存在 HIGH/CRITICAL 未通过项时非零退出",
            default_value_t = false
        )]
        ci: bool,
    },
    /// 执行完整审计：权限、资源、镜像、健康、合规、趋势
    Audit {
        #[arg(long, short = 'o', help = "输出格式: text|json", default_value = "text")]
        format: String,
        #[arg(long, short = 'f', help = "输出到文件 (默认 stdout)")]
        output: Option<PathBuf>,
        #[arg(
            long,
            help = "CI/CD 模式：当发现 Critical 级别问题时以非零退出码结束",
            default_value_t = false
        )]
        ci: bool,
        #[arg(long, help = "禁用彩色输出 (适合 CI/CD 或管道)", default_value_t = false)]
        no_color: bool,
        #[arg(long, help = "资源拉取超时秒数", default_value_t = 120)]
        timeout: u64,
        #[arg(long, short = 'n', help = "仅审计指定命名空间")]
        namespace: Option<String>,
        #[arg(long, help = "快速模式：仅拉取核心资源，跳过 RBAC/Secret 等", default_value_t = false)]
        quick: bool,
        #[arg(long, help = "检测级别: strict|default|relaxed", default_value = "default")]
        level: String,
        #[arg(long, help = "跳过系统命名空间 (kube-system 等)", default_value_t = true)]
        skip_system_ns: bool,
        #[arg(long, help = "跳过指定命名空间 (逗号分隔)")]
        skip_ns: Option<String>,
        #[arg(long, help = "重启次数告警阈值", default_value_t = 10)]
        restart_threshold: i32,
        #[arg(long, help = "Pending 状态告警秒数阈值", default_value_t = 300)]
        pending_age_secs: i64,
        #[arg(long, help = "跳过 latest 标签镜像告警", default_value_t = false)]
        skip_latest: bool,
        #[arg(long, help = "跳过资源 limits 检查", default_value_t = false)]
        skip_limits: bool,
        #[arg(long, help = "跳过 ConfigMap 敏感信息检查", default_value_t = false)]
        skip_cm_sensitive: bool,
        #[arg(long, help = "跳过公共镜像建议扫描提示", default_value_t = true)]
        skip_public_image: bool,
        #[arg(long, help = "仅输出指定级别以上的问题: critical|high|medium|low", default_value = "low")]
        min_severity: String,
        #[arg(long, help = "包含合规基线检查 (CIS)", default_value_t = true)]
        include_compliance: bool,
        #[arg(long, help = "包含趋势分析", default_value_t = true)]
        include_trend: bool,
        #[arg(long, help = "跳过 TLS 证书验证 (不安全)", default_value_t = false)]
        insecure: bool,
        #[arg(long, help = "自定义 CA 证书路径")]
        ca_cert: Option<PathBuf>,
        #[arg(long, help = "TLS Server Name (SNI)")]
        tls_server_name: Option<String>,
        #[arg(long, help = "HTTP/HTTPS 代理 URL")]
        proxy: Option<String>,
    },
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    if cli.debug {
        tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("debug")),
            )
            .init();
    } else {
        tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
            )
            .init();
    }

    let result = run(cli).await;
    if let Err(e) = result {
        eprintln!("错误: {:#}", e);
        std::process::exit(2);
    }
}

async fn run(cli: Cli) -> anyhow::Result<()> {
    match cli.command {
        Command::Contexts { json } => {
            let ctxs = list_kubeconfig_contexts(cli.kubeconfig.as_deref())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&ctxs)?);
            } else {
                println!("{:<40} {:<40} {:<20}", "CONTEXT", "SERVER", "NAMESPACE");
                for c in &ctxs {
                    println!(
                        "{:<40} {:<40} {:<20}",
                        c.name,
                        c.server,
                        c.namespace.as_deref().unwrap_or("-")
                    );
                }
            }
        }
        Command::Use {
            context,
            config_file,
        } => {
            let path = config_file.unwrap_or_else(dirs_config_path);
            let mut cfg = AppConfig::load_from_path(Some(&path)).unwrap_or_default();
            let available = list_kubeconfig_contexts(cli.kubeconfig.as_deref())?;
            cfg.contexts = available;
            cfg.set_context(&context)?;
            cfg.kubeconfig = cli.kubeconfig.clone();
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            cfg.save_to_path(&path)?;
            println!("已切换到上下文: {}", context);
        }
        Command::Ping {
            timeout,
            insecure,
            ca_cert,
            tls_server_name,
            proxy,
        } => {
            let context = resolve_context(cli.context.as_deref(), cli.kubeconfig.as_deref())?;
            let tls = TlsOptions {
                ca_cert,
                accept_invalid_certs: insecure,
                tls_server_name,
                proxy_url: proxy,
                timeout_secs: timeout,
                ..Default::default()
            };
            let connector = ClusterConnector::new(
                context.clone(),
                cli.kubeconfig.as_ref().map(|p| p.to_string_lossy().to_string()),
            )
            .with_tls(tls);
            let client = connector.connect().await?;
            let status = connector.health_check(&client).await?;
            println!("{}", connector.describe_context());
            println!(
                "reachable={}, namespaces={}, message={}",
                status.reachable, status.namespace_count, status.message
            );
            if !status.reachable {
                std::process::exit(1);
            }
        }
        Command::Resources {
            namespace,
            json,
            quick,
            timeout,
            kinds,
            label_selector,
            field_selector,
            limit,
        } => {
            let context = resolve_context(cli.context.as_deref(), cli.kubeconfig.as_deref())?;
            let connector = ClusterConnector::new(
                context.clone(),
                cli.kubeconfig.as_ref().map(|p| p.to_string_lossy().to_string()),
            );
            let client = connector.connect().await?;
            let parser = ResourceParser::new(client);

            let kinds_set = if let Some(ref k) = kinds {
                parse_kinds(k)
            } else if quick {
                ResourceKind::minimal()
            } else {
                ResourceKind::all()
            };

            let mut opts = ParseOptions::default()
                .with_kinds(kinds_set)
                .with_timeout(timeout);
            if let Some(ref ns) = namespace {
                opts = opts.with_namespace(ns);
            }
            opts.label_selector = label_selector;
            opts.field_selector = field_selector;
            opts.limit = limit;

            let resources = parser.parse_with_options(opts).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&resources)?);
            } else {
                println!("集群上下文: {}", context.as_deref().unwrap_or("default"));
                println!("命名空间: {}", namespace.as_deref().unwrap_or("<all>"));
                println!("Pod 数量: {}", resources.pods.len());
                println!("Deployment 数量: {}", resources.deployments.len());
                println!("ConfigMap 数量: {}", resources.configmaps.len());
                println!("Secret 数量: {}", resources.secrets.len());
                println!("Role 数量: {}", resources.roles.len());
                println!("ClusterRole 数量: {}", resources.cluster_roles.len());
            }
        }
        Command::Export {
            output_dir,
            format,
            namespace,
            kinds,
            no_sanitize,
            single_file,
            concurrent,
            label_selector,
            timeout,
        } => {
            let context = resolve_context(cli.context.as_deref(), cli.kubeconfig.as_deref())?;
            let connector = ClusterConnector::new(
                context.clone(),
                cli.kubeconfig.as_ref().map(|p| p.to_string_lossy().to_string()),
            );
            let client = connector.connect().await?;

            let fmt = ExportFormat::parse(&format);
            let kinds_list: Vec<String> = kinds
                .split(',')
                .map(|k| k.trim().to_string())
                .filter(|k| !k.is_empty())
                .collect();

            let export_opts = ExportOptions {
                output_dir: output_dir.clone(),
                format: fmt,
                namespace: namespace.clone(),
                kinds: kinds_list,
                sanitize: !no_sanitize,
                separate_files: !single_file,
                max_concurrent: concurrent,
                label_selector,
            };

            let exporter = ResourceExporter::new(client, export_opts);
            let summary = exporter.export().await?;

            println!("=== 导出完成 ===");
            println!("输出目录: {}", output_dir.display());
            println!("格式: {}", format);
            println!("总资源数: {}", summary.total_resources);
            println!("\n各类资源明细:");
            for detail in &summary.details {
                println!("  {:<20} {} 个", detail.kind, detail.count);
            }
        }
        Command::Trend {
            json,
            namespace,
            history_days,
            timeout,
        } => {
            let context = resolve_context(cli.context.as_deref(), cli.kubeconfig.as_deref())?;
            let connector = ClusterConnector::new(
                context.clone(),
                cli.kubeconfig.as_ref().map(|p| p.to_string_lossy().to_string()),
            );
            let client = connector.connect().await?;
            let parser = ResourceParser::new(client);

            let mut parse_opts = ParseOptions::default().with_timeout(timeout);
            if let Some(ref ns) = namespace {
                parse_opts = parse_opts.with_namespace(ns);
            }

            let resources = parser.parse_with_options(parse_opts).await?;
            let analysis = TrendAnalyzer::analyze(&resources, Some(history_days));

            if json {
                println!("{}", serde_json::to_string_pretty(&analysis)?);
            } else {
                println!("=== 资源使用趋势分析 ===");
                println!("集群上下文: {}", context.as_deref().unwrap_or("default"));
                println!("\n集群摘要:");
                let s = &analysis.cluster_summary;
                println!(
                    "  Pod: 总={}, 运行={}, Pending={}, Failed={}",
                    s.total_pods, s.running_pods, s.pending_pods, s.failed_pods
                );
                println!("  总重启次数: {}", s.total_restarts);
                println!("  无 limits Pod: {}", s.pods_without_limits);
                println!("  平均 CPU 请求: {:.0}m", s.avg_cpu_request_m);
                println!("  平均内存请求: {:.0}MB", s.avg_memory_request_mb);

                println!("\n节点压力分析:");
                let np = &analysis.node_pressure;
                println!("  预估节点数: {}", np.estimated_nodes);
                println!("  Pod 密度: {:.1} Pod/节点", np.pod_density_score);
                println!("  压力级别: {}", np.pressure_level);
                for d in &np.details {
                    println!("    - {}", d);
                }

                println!("\n资源预测 ({} 天):", history_days);
                for p in &analysis.predictions {
                    println!(
                        "  [{}] {}: {:.0} -> {:.0} (增长 {:.1}%, {})",
                        p.category, p.metric, p.current_value, p.projected_value, p.growth_rate_pct, p.confidence
                    );
                }

                println!("\n瓶颈警告:");
                for b in &analysis.bottlenecks {
                    println!("  [{}] {}: {}", b.severity, b.category, b.title);
                    println!("    描述: {}", b.description);
                    if !b.affected_namespaces.is_empty() {
                        println!("    影响命名空间: {}", b.affected_namespaces.join(", "));
                    }
                    println!("    建议: {}", b.recommendation);
                }

                println!("\n优化建议:");
                for (i, r) in analysis.recommendations.iter().enumerate() {
                    println!("  {}. {}", i + 1, r);
                }
            }
        }
        Command::Compliance {
            json,
            namespace,
            timeout,
            min_severity,
            ci,
        } => {
            let context = resolve_context(cli.context.as_deref(), cli.kubeconfig.as_deref())?;
            let connector = ClusterConnector::new(
                context.clone(),
                cli.kubeconfig.as_ref().map(|p| p.to_string_lossy().to_string()),
            );
            let client = connector.connect().await?;
            let parser = ResourceParser::new(client);

            let mut parse_opts = ParseOptions::default().with_timeout(timeout);
            if let Some(ref ns) = namespace {
                parse_opts = parse_opts.with_namespace(ns);
            }

            let resources = parser.parse_with_options(parse_opts).await?;
            let report = ComplianceAuditor::audit_cis_v123(&resources);

            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("=== CIS Kubernetes 合规基线报告 ===");
                println!("基准: {} v{}", report.benchmark, report.version);
                println!("生成时间: {}", report.generated_at);
                println!("\n摘要:");
                let s = &report.summary;
                println!(
                    "  通过: {} / {} (通过率: {:.1}%)",
                    s.passed,
                    s.total_checks,
                    s.pass_rate
                );
                println!(
                    "  未通过: {}, 跳过: {}",
                    s.failed, s.skipped
                );
                println!(
                    "  严重问题: CRITICAL={}, HIGH={}",
                    s.critical_issues, s.high_issues
                );

                let severity_filter = parse_severity_filter(&min_severity);
                for section in &report.sections {
                    println!("\n--- [{}] {} ---", section.id, section.name);
                    for check in &section.checks {
                        if check.status == k8sops::compliance::ComplianceStatus::Fail {
                            let check_sev = match check.severity.as_str() {
                                "CRITICAL" => k8sops::audit::AuditSeverity::Critical,
                                "HIGH" => k8sops::audit::AuditSeverity::High,
                                "MEDIUM" => k8sops::audit::AuditSeverity::Medium,
                                _ => k8sops::audit::AuditSeverity::Low,
                            };
                            if !severity_filter.contains(&check_sev) {
                                continue;
                            }
                            println!(
                                "  [{}] [{}] {}",
                                check.id, check.severity, check.title
                            );
                            println!("    描述: {}", check.description);
                            if !check.evidence.is_empty() {
                                println!("    证据:");
                                for e in &check.evidence {
                                    println!("      - {}", e);
                                }
                            }
                            println!("    整改: {}", check.remediation);
                        }
                    }
                }
            }

            if ci && (report.summary.critical_issues > 0 || report.summary.high_issues > 0) {
                std::process::exit(1);
            }
        }
        Command::Audit {
            format,
            output,
            ci,
            no_color,
            timeout,
            namespace,
            quick,
            level,
            skip_system_ns,
            skip_ns,
            restart_threshold,
            pending_age_secs,
            skip_latest,
            skip_limits,
            skip_cm_sensitive,
            skip_public_image,
            min_severity,
            include_compliance,
            include_trend,
            insecure,
            ca_cert,
            tls_server_name,
            proxy,
        } => {
            let context = resolve_context(cli.context.as_deref(), cli.kubeconfig.as_deref())?;
            let tls = TlsOptions {
                ca_cert,
                accept_invalid_certs: insecure,
                tls_server_name,
                proxy_url: proxy,
                timeout_secs: timeout,
                ..Default::default()
            };
            let connector = ClusterConnector::new(
                context.clone(),
                cli.kubeconfig.as_ref().map(|p| p.to_string_lossy().to_string()),
            )
            .with_tls(tls);
            let client = connector.connect().await?;
            let parser = ResourceParser::new(client);

            let kinds_set = if quick {
                ResourceKind::minimal()
            } else {
                ResourceKind::all()
            };

            let mut parse_opts = ParseOptions::default()
                .with_kinds(kinds_set)
                .with_timeout(timeout);
            if let Some(ref ns) = namespace {
                parse_opts = parse_opts.with_namespace(ns);
            }

            let resources = parser.parse_with_options(parse_opts).await?;

            let mut detect_opts = match level.as_str() {
                "strict" => DetectOptions::strict(),
                "relaxed" => DetectOptions::relaxed(),
                _ => DetectOptions::default(),
            };
            detect_opts.restart_threshold = restart_threshold;
            detect_opts.pending_age_secs = pending_age_secs;
            detect_opts.skip_system_namespaces = skip_system_ns;
            detect_opts.skip_latest_tag = skip_latest;
            detect_opts.skip_resource_limit_check = skip_limits;
            detect_opts.skip_configmap_sensitive = skip_cm_sensitive;
            detect_opts.skip_vulnerable_registry = skip_public_image;

            if let Some(ref ns_list) = skip_ns {
                for ns in ns_list.split(',') {
                    let ns = ns.trim();
                    if !ns.is_empty() {
                        detect_opts.skip_namespaces.insert(ns.to_string());
                    }
                }
            }

            let severities = parse_severity_filter(&min_severity);
            detect_opts.include_severities = severities.clone();

            let mut findings = PermissionAuditor::audit(&resources);
            findings.extend(AnomalyDetector::detect_with_options(&resources, &detect_opts));

            if include_compliance {
                let compliance = ComplianceAuditor::audit_cis_v123(&resources);
                let compliance_findings = ComplianceAuditor::to_audit_findings(&compliance);
                findings.extend(compliance_findings.into_iter().filter(|f| severities.contains(&f.severity)));
            }

            if include_trend {
                let _trend = TrendAnalyzer::analyze(&resources, Some(7));
            }

            let report = Report::build(
                context.as_deref().unwrap_or("default"),
                &resources,
                findings,
            );

            let fmt = ReportFormat::parse(&format);
            let output_str = output.as_ref().map(|p| p.to_string_lossy().to_string());
            write_report(&report, fmt, output_str.as_deref(), !no_color)?;

            if ci && report.summary.critical > 0 {
                std::process::exit(1);
            }
        }
    }
    Ok(())
}

fn parse_kinds(s: &str) -> HashSet<ResourceKind> {
    let mut set = HashSet::new();
    for k in s.split(',') {
        match k.trim().to_ascii_lowercase().as_str() {
            "namespace" | "namespaces" => set.insert(ResourceKind::Namespace),
            "pod" | "pods" => set.insert(ResourceKind::Pod),
            "deployment" | "deployments" => set.insert(ResourceKind::Deployment),
            "configmap" | "configmaps" => set.insert(ResourceKind::ConfigMap),
            "secret" | "secrets" => set.insert(ResourceKind::Secret),
            "role" | "roles" => set.insert(ResourceKind::Role),
            "rolebinding" | "rolebindings" => set.insert(ResourceKind::RoleBinding),
            "clusterrole" | "clusterroles" => set.insert(ResourceKind::ClusterRole),
            "clusterrolebinding" | "clusterrolebindings" => {
                set.insert(ResourceKind::ClusterRoleBinding)
            }
            _ => continue,
        };
    }
    if set.is_empty() {
        ResourceKind::all()
    } else {
        set
    }
}

fn parse_severity_filter(min: &str) -> HashSet<k8sops::audit::AuditSeverity> {
    use k8sops::audit::AuditSeverity;
    match min.to_ascii_lowercase().as_str() {
        "critical" => vec![AuditSeverity::Critical].into_iter().collect(),
        "high" => vec![AuditSeverity::Critical, AuditSeverity::High]
            .into_iter()
            .collect(),
        "medium" => vec![
            AuditSeverity::Critical,
            AuditSeverity::High,
            AuditSeverity::Medium,
        ]
        .into_iter()
        .collect(),
        _ => vec![
            AuditSeverity::Critical,
            AuditSeverity::High,
            AuditSeverity::Medium,
            AuditSeverity::Low,
        ]
        .into_iter()
        .collect(),
    }
}

fn resolve_context(
    cli_ctx: Option<&str>,
    kubeconfig: Option<&std::path::Path>,
) -> anyhow::Result<Option<String>> {
    if let Some(c) = cli_ctx {
        return Ok(Some(c.to_string()));
    }
    let cfg_path = dirs_config_path();
    if let Ok(cfg) = AppConfig::load_from_path(Some(&cfg_path)) {
        if let Some(c) = cfg.current_context {
            return Ok(Some(c));
        }
    }
    let _ = kubeconfig;
    Ok(None)
}

fn dirs_config_path() -> PathBuf {
    if let Ok(home) = std::env::var("USERPROFILE") {
        return PathBuf::from(home).join(".k8sops").join("config.yaml");
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".k8sops").join("config.yaml");
    }
    PathBuf::from(".k8sops").join("config.yaml")
}
