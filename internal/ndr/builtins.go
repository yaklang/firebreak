// Package ndr coordinates passive live interface capture, offline PCAP/PCAPNG
// replay, Suricata 8 rule management, pluggable threat analyzers, multi-DB
// telemetry batch persistence, and response/AI integration for FireBreak.
package ndr

import (
	"embed"
)

//go:embed builtin_rules/*.rules
var builtinRulesFS embed.FS

type builtinSpec struct {
	ID          string
	Name        string
	Description string
	File        string
	Priority    int
}

var builtinRulesetSpecs = []builtinSpec{
	{
		ID:          "builtin-recon-scan",
		Name:        "内置 · 网络探测与服务扫描",
		Description: "覆盖常见主机探测、服务指纹扫描器（Amap/Masscan/Nuclei）及敏感配置文件枚举流量。",
		File:        "builtin_rules/recon_scan.rules",
		Priority:    10,
	},
	{
		ID:          "builtin-web-c2",
		Name:        "内置 · Webshell 与远控木马通信",
		Description: "覆盖常见 PHP 后门、CobaltStrike 远控模块回显、远程脚本拉取及异常系统命令回显。",
		File:        "builtin_rules/web_c2.rules",
		Priority:    20,
	},
	{
		ID:          "builtin-dns-mining",
		Name:        "内置 · 恶意矿池与外带 DNS 域名",
		Description: "识别主机向公共加密货币矿池及常见带外回显（OOB）平台的异常 DNS 查询。",
		File:        "builtin_rules/dns_mining.rules",
		Priority:    30,
	},
	{
		ID:          "builtin-lateral-protocol",
		Name:        "内置 · 内网服务滥用与横向探测",
		Description: "识别未授权 Redis 写文件/主从复制利用、MySQL 越权连接拒绝及遗留 SMB1 协议协商。",
		File:        "builtin_rules/lateral_protocol.rules",
		Priority:    40,
	},
}
