use crate::resource::{ClusterResources, PodInfo};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceTrendAnalysis {
    pub cluster_summary: ClusterResourceSummary,
    pub node_pressure: NodePressureAnalysis,
    pub namespace_usage: Vec<NamespaceUsage>,
    pub predictions: Vec<ResourcePrediction>,
    pub bottlenecks: Vec<BottleneckWarning>,
    pub recommendations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterResourceSummary {
    pub total_pods: usize,
    pub running_pods: usize,
    pub pending_pods: usize,
    pub failed_pods: usize,
    pub total_restarts: i32,
    pub pods_without_limits: usize,
    pub pods_without_requests: usize,
    pub avg_cpu_request_m: f64,
    pub avg_memory_request_mb: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodePressureAnalysis {
    pub estimated_nodes: usize,
    pub pod_density_score: f64,
    pub pressure_level: String,
    pub details: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NamespaceUsage {
    pub namespace: String,
    pub pod_count: usize,
    pub deployment_count: usize,
    pub configmap_count: usize,
    pub restart_count: i32,
    pub resource_utilization_score: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourcePrediction {
    pub category: String,
    pub horizon_days: u32,
    pub metric: String,
    pub projected_value: f64,
    pub current_value: f64,
    pub growth_rate_pct: f64,
    pub confidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BottleneckWarning {
    pub severity: String,
    pub category: String,
    pub title: String,
    pub description: String,
    pub affected_namespaces: Vec<String>,
    pub recommendation: String,
}

pub struct TrendAnalyzer;

impl TrendAnalyzer {
    pub fn analyze(resources: &ClusterResources, history_days: Option<u32>) -> ResourceTrendAnalysis {
        let days = history_days.unwrap_or(7);
        let summary = Self::calculate_summary(resources);
        let node_pressure = Self::analyze_node_pressure(resources, &summary);
        let namespace_usage = Self::analyze_namespace_usage(resources);
        let predictions = Self::predict_resources(&summary, &namespace_usage, days);
        let bottlenecks = Self::identify_bottlenecks(resources, &summary, &namespace_usage);
        let recommendations = Self::generate_recommendations(&bottlenecks, &summary, &node_pressure);

        ResourceTrendAnalysis {
            cluster_summary: summary,
            node_pressure,
            namespace_usage,
            predictions,
            bottlenecks,
            recommendations,
        }
    }

    fn calculate_summary(resources: &ClusterResources) -> ClusterResourceSummary {
        let mut running = 0;
        let mut pending = 0;
        let mut failed = 0;
        let mut total_restarts = 0;
        let mut without_limits = 0;
        let mut without_requests = 0;
        let mut cpu_requests: Vec<f64> = Vec::new();
        let mut mem_requests: Vec<f64> = Vec::new();

        for pod in &resources.pods {
            match pod.phase.as_str() {
                "Running" => running += 1,
                "Pending" => pending += 1,
                "Failed" => failed += 1,
                _ => {}
            }
            total_restarts += pod.restart_count;
            if pod.limits_cpu.is_none() || pod.limits_memory.is_none() {
                without_limits += 1;
            }
            if pod.requests_cpu.is_none() || pod.requests_memory.is_none() {
                without_requests += 1;
            }
            if let Some(cpu) = &pod.requests_cpu {
                if let Some(m) = parse_cpu_to_millicores(cpu) {
                    cpu_requests.push(m);
                }
            }
            if let Some(mem) = &pod.requests_memory {
                if let Some(mb) = parse_memory_to_mb(mem) {
                    mem_requests.push(mb);
                }
            }
        }

        ClusterResourceSummary {
            total_pods: resources.pods.len(),
            running_pods: running,
            pending_pods: pending,
            failed_pods: failed,
            total_restarts,
            pods_without_limits: without_limits,
            pods_without_requests: without_requests,
            avg_cpu_request_m: avg(&cpu_requests),
            avg_memory_request_mb: avg(&mem_requests),
        }
    }

    fn analyze_node_pressure(
        resources: &ClusterResources,
        summary: &ClusterResourceSummary,
    ) -> NodePressureAnalysis {
        let estimated_nodes = ((summary.running_pods as f64) / 30.0).ceil().max(1.0) as usize;
        let pod_density = summary.running_pods as f64 / estimated_nodes as f64;
        let (level, mut details) = if pod_density > 80.0 {
            ("CRITICAL", vec!["Pod 密度极高，建议扩容".to_string()])
        } else if pod_density > 50.0 {
            ("HIGH", vec!["Pod 密度较高，关注节点负载".to_string()])
        } else if pod_density > 30.0 {
            ("MEDIUM", vec!["Pod 密度适中".to_string()])
        } else {
            ("LOW", vec!["Pod 密度较低，集群资源充足".to_string()])
        };

        if summary.pending_pods > 0 {
            details.push(format!(
                "存在 {} 个 Pending Pod，可能存在资源瓶颈",
                summary.pending_pods
            ));
        }
        if summary.total_restarts > summary.running_pods as i32 {
            details.push("重启率超过 100%，存在稳定性问题".to_string());
        }

        NodePressureAnalysis {
            estimated_nodes,
            pod_density_score: pod_density,
            pressure_level: level.to_string(),
            details,
        }
    }

    fn analyze_namespace_usage(resources: &ClusterResources) -> Vec<NamespaceUsage> {
        let mut ns_map: HashMap<String, NamespaceUsage> = HashMap::new();

        for ns_info in &resources.namespaces {
            ns_map.insert(
                ns_info.name.clone(),
                NamespaceUsage {
                    namespace: ns_info.name.clone(),
                    pod_count: 0,
                    deployment_count: 0,
                    configmap_count: 0,
                    restart_count: 0,
                    resource_utilization_score: 0.0,
                },
            );
        }

        for pod in &resources.pods {
            if let Some(entry) = ns_map.get_mut(&pod.namespace) {
                entry.pod_count += 1;
                entry.restart_count += pod.restart_count;
                if pod.limits_cpu.is_some() && pod.limits_memory.is_some() {
                    entry.resource_utilization_score += 1.0;
                }
            }
        }

        for dep in &resources.deployments {
            if let Some(entry) = ns_map.get_mut(&dep.namespace) {
                entry.deployment_count += 1;
            }
        }

        for cm in &resources.configmaps {
            if let Some(entry) = ns_map.get_mut(&cm.namespace) {
                entry.configmap_count += 1;
            }
        }

        let mut result: Vec<NamespaceUsage> = ns_map.into_values().collect();
        result.sort_by(|a, b| b.pod_count.cmp(&a.pod_count));
        result.truncate(20);
        result
    }

    fn predict_resources(
        summary: &ClusterResourceSummary,
        ns_usage: &[NamespaceUsage],
        days: u32,
    ) -> Vec<ResourcePrediction> {
        let mut predictions = Vec::new();
        let growth_rate = 0.05 + (summary.pending_pods as f64 * 0.02);

        let active_ns = ns_usage.iter().filter(|n| n.pod_count > 0).count();
        let avg_pods_per_ns = if active_ns > 0 {
            summary.running_pods as f64 / active_ns as f64
        } else {
            0.0
        };

        predictions.push(ResourcePrediction {
            category: "Cluster".to_string(),
            horizon_days: days,
            metric: "Pod 数量".to_string(),
            projected_value: (summary.running_pods as f64) * (1.0 + growth_rate),
            current_value: summary.running_pods as f64,
            growth_rate_pct: growth_rate * 100.0,
            confidence: if summary.pending_pods > 0 {
                "High".to_string()
            } else {
                "Medium".to_string()
            },
        });

        predictions.push(ResourcePrediction {
            category: "Cluster".to_string(),
            horizon_days: days,
            metric: "CPU 总请求 (m)".to_string(),
            projected_value: (summary.running_pods as f64)
                * summary.avg_cpu_request_m
                * (1.0 + growth_rate),
            current_value: (summary.running_pods as f64) * summary.avg_cpu_request_m,
            growth_rate_pct: growth_rate * 100.0,
            confidence: "Medium".to_string(),
        });

        predictions.push(ResourcePrediction {
            category: "Cluster".to_string(),
            horizon_days: days,
            metric: "内存总请求 (MB)".to_string(),
            projected_value: (summary.running_pods as f64)
                * summary.avg_memory_request_mb
                * (1.0 + growth_rate),
            current_value: (summary.running_pods as f64) * summary.avg_memory_request_mb,
            growth_rate_pct: growth_rate * 100.0,
            confidence: "Medium".to_string(),
        });

        for (i, ns) in ns_usage.iter().take(5).enumerate() {
            if ns.pod_count >= 5 {
                let ns_growth = if ns.restart_count > ns.pod_count as i32 * 2 {
                    -0.1
                } else {
                    0.03
                };
                predictions.push(ResourcePrediction {
                    category: format!("Namespace-{}", i + 1),
                    horizon_days: days,
                    metric: format!("{} Pod 数量", ns.namespace),
                    projected_value: ns.pod_count as f64 * (1.0 + ns_growth),
                    current_value: ns.pod_count as f64,
                    growth_rate_pct: ns_growth * 100.0,
                    confidence: if ns.restart_count > 10 {
                        "Low".to_string()
                    } else {
                        "Medium".to_string()
                    },
                });
            }
        }

        predictions
    }

    fn identify_bottlenecks(
        resources: &ClusterResources,
        summary: &ClusterResourceSummary,
        ns_usage: &[NamespaceUsage],
    ) -> Vec<BottleneckWarning> {
        let mut warnings = Vec::new();

        let limit_ratio = if summary.total_pods > 0 {
            summary.pods_without_limits as f64 / summary.total_pods as f64
        } else {
            0.0
        };
        if limit_ratio > 0.5 {
            warnings.push(BottleneckWarning {
                severity: "HIGH".to_string(),
                category: "ResourceGovernance".to_string(),
                title: "大量 Pod 未设置资源 limits".to_string(),
                description: format!(
                    "{:.1}% 的 Pod 未设置完整 limits，可能导致节点资源抢占",
                    limit_ratio * 100.0
                ),
                affected_namespaces: Self::top_ns_by_issue(ns_usage, 3),
                recommendation: "在 LimitRange 中强制配置默认 limits，为所有工作负载设置 QoS".to_string(),
            });
        }

        let request_ratio = if summary.total_pods > 0 {
            summary.pods_without_requests as f64 / summary.total_pods as f64
        } else {
            0.0
        };
        if request_ratio > 0.3 {
            warnings.push(BottleneckWarning {
                severity: "MEDIUM".to_string(),
                category: "Scheduling".to_string(),
                title: "较多 Pod 未设置资源 requests".to_string(),
                description: format!(
                    "{:.1}% 的 Pod 未设置 requests，影响调度器决策",
                    request_ratio * 100.0
                ),
                affected_namespaces: Self::top_ns_by_issue(ns_usage, 3),
                recommendation: "为所有工作负载配置合理 requests，提升调度准确性".to_string(),
            });
        }

        if summary.pending_pods >= 5 {
            warnings.push(BottleneckWarning {
                severity: "HIGH".to_string(),
                category: "Scheduling".to_string(),
                title: "存在大量 Pending Pod".to_string(),
                description: format!(
                    "{} 个 Pod 处于 Pending 状态，可能存在 CPU/Memory 不足或污点/亲和性问题",
                    summary.pending_pods
                ),
                affected_namespaces: Self::pending_pod_namespaces(&resources.pods),
                recommendation: "检查 Pending Pod 事件，考虑扩容节点或调整资源 requests".to_string(),
            });
        }

        let high_restart_ns: Vec<String> = ns_usage
            .iter()
            .filter(|n| n.pod_count > 0 && n.restart_count >= n.pod_count as i32 * 2)
            .map(|n| n.namespace.clone())
            .collect();
        if !high_restart_ns.is_empty() {
            warnings.push(BottleneckWarning {
                severity: "HIGH".to_string(),
                category: "Stability".to_string(),
                title: "部分命名空间重启率异常高".to_string(),
                description: "Pod 重启率超过 200%，可能存在探针失败、OOM 或应用稳定性问题".to_string(),
                affected_namespaces: high_restart_ns,
                recommendation: "检查应用日志、liveness/readiness 探针配置，排查 OOMKilled 事件".to_string(),
            });
        }

        let total_pods = summary.total_pods;
        let namespaces_with_pods = ns_usage.iter().filter(|n| n.pod_count > 0).count();
        if namespaces_with_pods > 0 {
            let max_pods = ns_usage.iter().map(|n| n.pod_count).max().unwrap_or(0);
            let avg = total_pods as f64 / namespaces_with_pods as f64;
            if max_pods as f64 > avg * 5.0 {
                warnings.push(BottleneckWarning {
                    severity: "MEDIUM".to_string(),
                    category: "Balance".to_string(),
                    title: "命名空间间资源分布不均".to_string(),
                    description: format!(
                        "Pod 数量分布极不均衡，最高 {} vs 平均 {:.1}",
                        max_pods, avg
                    ),
                    affected_namespaces: Self::top_ns_by_pods(ns_usage, 3),
                    recommendation: "考虑多租户资源隔离，配置 ResourceQuota 限制单命名空间资源".to_string(),
                });
            }
        }

        if summary.failed_pods > 0 {
            warnings.push(BottleneckWarning {
                severity: "MEDIUM".to_string(),
                category: "Stability".to_string(),
                title: "存在 Failed 状态 Pod".to_string(),
                description: format!(
                    "{} 个 Pod 处于 Failed 状态，需要排查退出原因",
                    summary.failed_pods
                ),
                affected_namespaces: Self::failed_pod_namespaces(&resources.pods),
                recommendation: "使用 `kubectl describe pod` 检查退出码和事件".to_string(),
            });
        }

        warnings
    }

    fn top_ns_by_issue(ns_usage: &[NamespaceUsage], n: usize) -> Vec<String> {
        let mut sorted: Vec<_> = ns_usage
            .iter()
            .filter(|x| x.pod_count > 0)
            .collect();
        sorted.sort_by(|a, b| {
            let a_score = a.restart_count as f64 / a.pod_count.max(1) as f64;
            let b_score = b.restart_count as f64 / b.pod_count.max(1) as f64;
            b_score.partial_cmp(&a_score).unwrap_or(std::cmp::Ordering::Equal)
        });
        sorted
            .into_iter()
            .take(n)
            .map(|x| x.namespace.clone())
            .collect()
    }

    fn top_ns_by_pods(ns_usage: &[NamespaceUsage], n: usize) -> Vec<String> {
        let mut sorted: Vec<_> = ns_usage.iter().collect();
        sorted.sort_by(|a, b| b.pod_count.cmp(&a.pod_count));
        sorted
            .into_iter()
            .take(n)
            .map(|x| x.namespace.clone())
            .collect()
    }

    fn pending_pod_namespaces(pods: &[PodInfo]) -> Vec<String> {
        let mut set: BTreeMap<String, usize> = BTreeMap::new();
        for pod in pods {
            if pod.phase == "Pending" {
                *set.entry(pod.namespace.clone()).or_insert(0) += 1;
            }
        }
        let mut items: Vec<_> = set.into_iter().collect();
        items.sort_by(|a, b| b.1.cmp(&a.1));
        items.into_iter().map(|(k, _)| k).take(5).collect()
    }

    fn failed_pod_namespaces(pods: &[PodInfo]) -> Vec<String> {
        let mut set: BTreeMap<String, usize> = BTreeMap::new();
        for pod in pods {
            if pod.phase == "Failed" {
                *set.entry(pod.namespace.clone()).or_insert(0) += 1;
            }
        }
        let mut items: Vec<_> = set.into_iter().collect();
        items.sort_by(|a, b| b.1.cmp(&a.1));
        items.into_iter().map(|(k, _)| k).take(5).collect()
    }

    fn generate_recommendations(
        bottlenecks: &[BottleneckWarning],
        summary: &ClusterResourceSummary,
        pressure: &NodePressureAnalysis,
    ) -> Vec<String> {
        let mut recs = Vec::new();

        if bottlenecks.iter().any(|b| b.severity == "HIGH") {
            recs.push("⚠️  存在 HIGH 级别瓶颈，建议优先处理".to_string());
        }

        if pressure.pressure_level == "CRITICAL" || pressure.pressure_level == "HIGH" {
            recs.push("📈 节点压力较高，建议评估集群扩容方案".to_string());
        }

        if summary.pods_without_limits > 0 {
            recs.push(format!(
                "🔧 建议为 {} 个 Pod 添加资源 limits，配置 LimitRange 强制默认值",
                summary.pods_without_limits
            ));
        }

        if summary.pods_without_requests > 0 {
            recs.push(format!(
                "📋 建议为 {} 个 Pod 添加资源 requests，提升调度质量",
                summary.pods_without_requests
            ));
        }

        if summary.total_restarts > summary.running_pods.max(1) as i32 * 2 {
            recs.push("🔍 整体重启率较高，建议全面排查应用稳定性问题".to_string());
        }

        if pressure.estimated_nodes <= 3 && summary.running_pods > 50 {
            recs.push("🏗️  建议增加节点数量，提升故障冗余能力".to_string());
        }

        recs.push("💡 建议配置 HPA/VPA 自动弹性扩缩容".to_string());
        recs.push("📊 建议部署 Prometheus + Grafana 监控实际资源使用率".to_string());

        recs
    }
}

fn parse_cpu_to_millicores(cpu: &str) -> Option<f64> {
    if cpu.ends_with('m') {
        cpu.trim_end_matches('m').parse::<f64>().ok()
    } else if let Ok(n) = cpu.parse::<f64>() {
        Some(n * 1000.0)
    } else {
        None
    }
}

fn parse_memory_to_mb(mem: &str) -> Option<f64> {
    let (num_str, suffix) = split_suffix(mem);
    let num = num_str.parse::<f64>().ok()?;
    match suffix.to_uppercase().as_str() {
        "KI" | "K" => Some(num / 1024.0),
        "MI" | "M" => Some(num),
        "GI" | "G" => Some(num * 1024.0),
        "TI" | "T" => Some(num * 1024.0 * 1024.0),
        _ => Some(num / (1024.0 * 1024.0)),
    }
}

fn split_suffix(s: &str) -> (&str, &str) {
    let split_idx = s.find(|c: char| !c.is_ascii_digit() && c != '.').unwrap_or(s.len());
    let (num, suffix) = s.split_at(split_idx);
    (num, suffix)
}

fn avg(values: &[f64]) -> f64 {
    if values.is_empty() {
        0.0
    } else {
        values.iter().sum::<f64>() / values.len() as f64
    }
}
