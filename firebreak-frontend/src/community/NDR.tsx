import { builtInLabel, categoryName } from "@/i18n/labels";
import { msg, perLocale } from "@/i18n";
import { useCallback, useEffect, useRef, useState, type ChangeEvent } from "react";
import {
  Activity,
  Bot,
  Check,
  Cpu,
  Database,
  FileArchive,
  FileCode2,
  FlaskConical,
  Layers,
  Network,
  Play,
  Plus,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Square,
  Trash2,
  Upload,
  Waypoints,
} from "lucide-react";
import {
  Button,
  DetailDrawer,
  Field,
  Input,
  Meter,
  Metric,
  NativeSelect,
  Panel,
  Stack,
  Status,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
  Timeline,
  Toggle,
  Toolbar,
  WorkspaceModal,
  WorkspaceNotice,
  type Tone,
} from "@/components/density";
import { BanIP } from "./Access";
import { api, num, pct } from "./api";
import {
  defaultTrialRule,
  formatBytes,
  formatEndpoint,
  formatNs,
  type NDRCapturePrivilege,
  type NDRDetectionAlert,
  type NDRFlowRecord,
  type NDRHostAsset,
  type NDROverview,
  type NDRPage,
  type NDRPcapJob,
  type NDRProtocolEvent,
  type NDRRulesetTrialResult,
  type NDRRuntimeStatus,
  type NDRSensorConfig,
  type NDRSuricataRuleset,
  type NDRTopologyResponse,
} from "./ndr-api";
import { Empty, Heading, KV, Note, Switcher, useEdge, useTask } from "./ui";
import "./ndr.css";

const ndrTabs = perLocale(() => ({
  overview: msg("态势概览"),
  alerts: msg("威胁告警"),
  flows: msg("流与协议"),
  topology: msg("资产与拓扑"),
  rules: msg("规则管理"),
}));

const periodLabels = perLocale(() => ({
  "1h": msg("近 1 小时"),
  "6h": msg("近 6 小时"),
  "24h": msg("近 24 小时"),
  "7d": msg("近 7 天"),
}));

function severityTone(level: string): Tone {
  switch (level) {
    case "critical":
    case "high":
      return "danger";
    case "medium":
      return "warning";
    case "low":
      return "info";
    default:
      return "neutral";
  }
}

function severityText(level: string): string {
  switch (level) {
    case "critical":
      return msg("严重");
    case "high":
      return msg("高危");
    case "medium":
      return msg("中危");
    case "low":
      return msg("低危");
    default:
      return level;
  }
}

function alertStatusTone(st: string): Tone {
  switch (st) {
    case "open":
      return "danger";
    case "mitigated":
      return "success";
    case "acknowledged":
      return "info";
    default:
      return "neutral";
  }
}

function alertStatusText(st: string): string {
  switch (st) {
    case "open":
      return msg("待处置");
    case "acknowledged":
      return msg("已确认");
    case "false_positive":
      return msg("误报");
    case "mitigated":
      return msg("已处置");
    default:
      return st;
  }
}

function directionText(dir: string): string {
  switch (dir) {
    case "inbound":
      return msg("入向访问");
    case "outbound":
      return msg("出向外联");
    case "east_west":
      return msg("内网东西向");
    default:
      return msg("外部会话");
  }
}

function jobStatusText(st: NDRPcapJob["status"]): string {
  switch (st) {
    case "queued":
      return msg("排队中");
    case "running":
      return msg("解析中");
    case "completed":
      return msg("已完成");
    case "failed":
      return msg("失败");
  }
}

function formatCaptureSetupCommand(p: NDRCapturePrivilege): string {
  if (p.serviceManaged || p.noNewPrivs) {
    return msg(
      "受限服务环境（NoNewPrivs）：请启用独立采集服务 sudo systemctl enable --now firebreak-cap.service",
    );
  }
  if (p.binaryPath) {
    return msg(
      "单机赋权（组隔离 0750 + 最小抓包能力）：sudo chmod 0750 {0} && sudo setcap cap_net_raw=eip {1}",
      p.binaryPath,
      p.binaryPath,
    );
  }
  return msg(
    "请先构建并赋权：make build && sudo chmod 0750 ./bin/firebreak-cap && sudo setcap cap_net_raw=eip ./bin/firebreak-cap",
  );
}

export function NDRPage({ tab = "" }: { tab?: string }) {
  const { admin, at, toast, ask } = useEdge();
  const [subPage] = tab.split("?");
  const activeTab = Object.hasOwn(ndrTabs(), subPage) ? subPage : "overview";

  const [sourceId, setSourceId] = useState("live");
  const [runtime, setRuntime] = useState<NDRRuntimeStatus>();
  const [jobs, setJobs] = useState<NDRPcapJob[]>([]);
  const [loadErr, setLoadErr] = useState("");
  const [refreshTick, setRefreshTick] = useState(0);

  const [showEngineDrawer, setShowEngineDrawer] = useState(false);
  const [showConfigModal, setShowConfigModal] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const uploadTask = useTask();
  const sensorTask = useTask();

  const loadBase = useCallback(async (signal?: AbortSignal) => {
    try {
      const [st, jobList] = await Promise.all([
        api<NDRRuntimeStatus>("ndr/status", undefined, signal),
        api<NDRPcapJob[]>("ndr/pcaps", undefined, signal),
      ]);
      if (!signal?.aborted) {
        setRuntime(st);
        setJobs(jobList);
        setLoadErr("");
      }
    } catch (e) {
      if (!signal?.aborted) {
        setLoadErr(e instanceof Error ? e.message : String(e));
      }
    }
  }, []);

  useEffect(() => {
    const ctl = new AbortController();
    void loadBase(ctl.signal);
    return () => ctl.abort();
  }, [loadBase, at, refreshTick]);

  // Poll faster while an offline PCAP replay job is queued or running.
  useEffect(() => {
    const hasPending = jobs.some(
      (j) => j.status === "queued" || j.status === "running",
    );
    if (!hasPending) return;
    const timer = setInterval(() => {
      setRefreshTick((v) => v + 1);
    }, 1500);
    return () => clearInterval(timer);
  }, [jobs]);

  const bump = () => setRefreshTick((v) => v + 1);

  async function onUploadFile(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    await uploadTask.run(async () => {
      const fd = new FormData();
      fd.append("file", file);
      const created = await api<NDRPcapJob>("ndr/pcaps", fd);
      setSourceId(created.id);
      toast(msg("已导入抓包任务：{0}", created.filename));
      bump();
    });
  }

  async function onToggleLiveCapture() {
    if (!runtime) return;
    await sensorTask.run(async () => {
      const next: NDRSensorConfig = {
        ...runtime.config,
        enabled: !runtime.liveRunning,
      };
      if (next.enabled && !next.interface && runtime.interfaces[0]) {
        next.interface = runtime.interfaces[0].name;
      }
      await api<NDRSensorConfig>("ndr/config", next);
      toast(
        next.enabled
          ? msg("已启动实时旁路抓包")
          : msg("已停止实时旁路抓包"),
      );
      bump();
    });
  }

  const activeJob =
    sourceId !== "live" ? jobs.find((j) => j.id === sourceId) : undefined;
  const liveCaptureBlocked =
    !!runtime && !runtime.capturePrivilege.canLiveCapture;

  return (
    <>
      <Heading
        title={msg("网络检测 (NDR)")}
        tag={
          runtime && (
            <Status tone={runtime.liveRunning ? "success" : "neutral"}>
              {runtime.liveRunning
                ? msg("旁路捕获运行中")
                : msg("旁路捕获未启用")}
            </Status>
          )
        }
      >
        <NativeSelect
          aria-label={msg("选择流量数据源")}
          value={sourceId}
          onChange={(e) => setSourceId(e.target.value)}
        >
          <option value="live">
            {runtime?.liveRunning && runtime.liveInterface
              ? msg("数据源：实时旁路 ({0})", runtime.liveInterface)
              : msg("数据源：实时旁路传感器")}
          </option>
          {jobs.map((j) => (
            <option key={j.id} value={j.id}>
              {msg("离线任务：{0}", j.filename) +
                " (" +
                jobStatusText(j.status) +
                ")"}
            </option>
          ))}
        </NativeSelect>

        {admin && (
          <>
            <input
              ref={fileInputRef}
              type="file"
              accept=".pcap,.pcapng,.cap"
              className="sr-only"
              onChange={(e) => void onUploadFile(e)}
            />
            <Button
              variant="outline"
              disabled={uploadTask.busy}
              onClick={() => fileInputRef.current?.click()}
            >
              {uploadTask.busy ? (
                <RefreshCw className="animate-spin" />
              ) : (
                <Upload />
              )}
              {msg("导入抓包文件")}
            </Button>
            {runtime && (
              <Button
                variant={runtime.liveRunning ? "destructive" : "default"}
                disabled={
                  sensorTask.busy ||
                  (!runtime.liveRunning && liveCaptureBlocked)
                }
                title={
                  !runtime.liveRunning && liveCaptureBlocked
                    ? msg(
                        "特权分离辅助采集程序 firebreak-cap 尚未具备 CAP_NET_RAW，无法启动实时捕获",
                      )
                    : undefined
                }
                onClick={() =>
                  !runtime.liveRunning && !runtime.config.interface
                    ? setShowConfigModal(true)
                    : void onToggleLiveCapture()
                }
              >
                {sensorTask.busy ? (
                  <RefreshCw className="animate-spin" />
                ) : runtime.liveRunning ? (
                  <Square />
                ) : (
                  <Play />
                )}
                {runtime.liveRunning ? msg("停止捕获") : msg("启动捕获")}
              </Button>
            )}
            <Button
              variant="outline"
              onClick={() => setShowConfigModal(true)}
              disabled={!runtime}
            >
              <SlidersHorizontal />
              {msg("传感器配置")}
            </Button>
          </>
        )}

        <Button variant="outline" onClick={() => setShowEngineDrawer(true)}>
          <Cpu />
          {msg("引擎状态")}
        </Button>
      </Heading>

      {(loadErr || uploadTask.error || sensorTask.error || runtime?.lastError) && (
        <Note
          error={
            loadErr ||
            uploadTask.error ||
            sensorTask.error ||
            runtime?.lastError
          }
          retry={loadErr ? bump : undefined}
        />
      )}

      {activeJob && activeJob.status !== "completed" && (
        <Note error={activeJob.status === "failed" ? activeJob.errorMessage : undefined}>
          {activeJob.status !== "failed" &&
            msg(
              "离线抓包任务 {0} 当前状态：{1}，分析完成后数据将自动刷新。",
              activeJob.filename,
              jobStatusText(activeJob.status),
            )}
        </Note>
      )}

      <Switcher
        value={activeTab}
        items={ndrTabs()}
        onChange={(next) => (location.hash = "ndr/" + next)}
      >
        {activeTab === "overview" ? (
          <OverviewTab
            sourceId={sourceId}
            runtime={runtime}
            jobs={jobs}
            tick={refreshTick}
            onSelectSource={setSourceId}
            onRefresh={bump}
          />
        ) : activeTab === "alerts" ? (
          <AlertsTab
            sourceId={sourceId}
            tick={refreshTick}
            onRefresh={bump}
            onAskAI={ask}
          />
        ) : activeTab === "flows" ? (
          <FlowsTab sourceId={sourceId} tick={refreshTick} />
        ) : activeTab === "topology" ? (
          <TopologyTab sourceId={sourceId} tick={refreshTick} />
        ) : (
          <RulesTab
            jobs={jobs}
            tick={refreshTick}
            onRefresh={bump}
          />
        )}
      </Switcher>

      {showEngineDrawer && runtime && (
        <DetailDrawer
          title={msg("引擎与存储运行状态")}
          description={msg(
            "展示本机 Shark 单遍解析管线、Suricata 状态化引擎、分析器总线与存储仓储实时指标。",
          )}
          onClose={() => setShowEngineDrawer(false)}
        >
          <KV
            items={[
              [msg("存储抽象驱动"), <code>{runtime.driver}</code>],
              [
                msg("实时捕获状态"),
                runtime.liveRunning ? (
                  <Status tone="success">{msg("运行中")}</Status>
                ) : (
                  <Status tone="neutral">{msg("已停止")}</Status>
                ),
              ],
              [
                msg("监听网卡"),
                runtime.liveInterface || runtime.config.interface || msg("未配置"),
              ],
              [
                msg("生效 BPF 过滤"),
                <code>{runtime.effectiveBpf || runtime.config.bpfFilter || msg("无")}</code>,
              ],
              [
                msg("已启用 Suricata 规则"),
                msg("{0} 条", runtime.activeRules),
              ],
              [msg("规则热重载次数"), num(runtime.ruleReloads)],
              [
                msg("单遍捕获物理包"),
                num(runtime.suricataStats.PhysicalPackets),
              ],
              [
                msg("预过滤跳过规则数"),
                num(runtime.suricataStats.RulesSkipped),
              ],
              [msg("批写队列水位"), num(runtime.queueDepth)],
              [msg("遥测队列丢弃"), num(runtime.droppedTelemetry)],
            ]}
          />
          <Panel title={msg("特权分离采集器状态")} icon={<ShieldCheck />}>
            <KV
              items={[
                [
                  msg("采集器运行模式"),
                  <code>
                    {runtime.capturePrivilege.mode || "unavailable"}
                  </code>,
                ],
                [
                  msg("CAP_NET_RAW 就绪"),
                  runtime.capturePrivilege.canLiveCapture ? (
                    <Status tone="success">{msg("已就绪")}</Status>
                  ) : (
                    <Status tone="warning">{msg("未就绪")}</Status>
                  ),
                ],
                [
                  msg("主进程零特权 (CapEff = 0)"),
                  runtime.capturePrivilege.mainProcessZeroPrivilege ? (
                    <Status tone="success">{msg("是")}</Status>
                  ) : (
                    <Status tone="danger">{msg("否")}</Status>
                  ),
                ],
                [
                  msg("有效能力位 (CapEff)"),
                  <code>
                    {runtime.capturePrivilege.effectiveCapsHex || "—"}
                  </code>,
                ],
                [
                  msg("辅助采集程序路径"),
                  runtime.capturePrivilege.binaryPath ||
                    msg("未发现或由系统服务托管"),
                ],
                [
                  msg("Broker 套接字"),
                  runtime.capturePrivilege.socketPath || "—",
                ],
                [
                  msg("服务托管模式"),
                  runtime.capturePrivilege.serviceManaged
                    ? msg("受 systemd 托管")
                    : msg("独立进程"),
                ],
              ]}
            />
            {!runtime.capturePrivilege.canLiveCapture && (
              <WorkspaceNotice error>
                <code>
                  {formatCaptureSetupCommand(runtime.capturePrivilege)}
                </code>
              </WorkspaceNotice>
            )}
            {runtime.capturePrivilege.error && (
              <Note error={runtime.capturePrivilege.error} />
            )}
          </Panel>
          <Panel
            title={msg("已接入数据源底座 (Ingestion SPI)")}
            icon={<Database />}
            flush
          >
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{msg("数据源")}</TableHead>
                  <TableHead>{msg("类型")}</TableHead>
                  <TableHead>{msg("能力")}</TableHead>
                  <TableHead>{msg("状态")}</TableHead>
                  <TableHead>{msg("入站包 / 字节")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {(runtime.dataSources || []).map((source) => (
                  <TableRow key={source.id}>
                    <TableCell>
                      <strong>{source.name}</strong>
                      <small className="ce-muted">
                        <code>{source.id}</code>
                      </small>
                    </TableCell>
                    <TableCell>
                      <code>{source.kind}</code>
                    </TableCell>
                    <TableCell>
                      {(source.capabilities || []).join(", ") || "—"}
                    </TableCell>
                    <TableCell>
                      <Toolbar>
                        <Status
                          tone={source.running ? "success" : "neutral"}
                        >
                          {source.running
                            ? msg("运行中")
                            : msg("已停止")}
                        </Status>
                        {source.privilegedHelper && (
                          <Status tone="info">{msg("特权助手")}</Status>
                        )}
                      </Toolbar>
                    </TableCell>
                    <TableCell>
                      {num(source.packetsIn)} / {formatBytes(source.bytesIn)}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
            <div className="fb-panel-body">
              <Toolbar>
                <span className="ce-muted">
                  {msg("已注册数据源类型")}
                </span>
                {(runtime.supportedSourceKinds || []).map((kind) => (
                  <Status key={kind} tone="info">
                    {kind}
                  </Status>
                ))}
              </Toolbar>
            </div>
          </Panel>
          <Panel title={msg("已挂载分析器 (Analyzer SPI)")} icon={<Layers />} flush>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{msg("分析器标识")}</TableHead>
                  <TableHead>{msg("累计评估")}</TableHead>
                  <TableHead>{msg("触发信号")}</TableHead>
                  <TableHead>{msg("繁忙跳过")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                <TableRow>
                  <TableCell>
                    <code>suricata</code>
                  </TableCell>
                  <TableCell>{num(runtime.suricataStats.Events)}</TableCell>
                  <TableCell>{num(runtime.suricataStats.Alerts)}</TableCell>
                  <TableCell>{num(runtime.suricataStats.Suppressed)}</TableCell>
                </TableRow>
                {runtime.analyzers.map((an) => (
                  <TableRow key={an.id}>
                    <TableCell>
                      <code>{an.id}</code>
                    </TableCell>
                    <TableCell>{num(an.evaluated)}</TableCell>
                    <TableCell>{num(an.emitted)}</TableCell>
                    <TableCell>{num(an.skipped)}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </Panel>
        </DetailDrawer>
      )}

      {showConfigModal && runtime && admin && (
        <SensorConfigModal
          initial={runtime.config}
          interfaces={runtime.interfaces}
          interfaceError={runtime.interfaceError}
          capturePrivilege={runtime.capturePrivilege}
          onClose={() => setShowConfigModal(false)}
          onSaved={() => {
            setShowConfigModal(false);
            toast(msg("传感器配置已更新"));
            bump();
          }}
        />
      )}
    </>
  );
}

// ---------------------------------------------------------------------------
// Sensor Configuration Modal
// ---------------------------------------------------------------------------

function SensorConfigModal({
  initial,
  interfaces,
  interfaceError,
  capturePrivilege,
  onClose,
  onSaved,
}: {
  initial: NDRSensorConfig;
  interfaces: NDRRuntimeStatus["interfaces"];
  interfaceError?: string;
  capturePrivilege: NDRCapturePrivilege;
  onClose: () => void;
  onSaved: () => void;
}) {
  const canLiveCapture = capturePrivilege.canLiveCapture;
  const [iface, setIface] = useState(
    initial.interface || interfaces[0]?.name || "",
  );
  const [bpf, setBpf] = useState(initial.bpfFilter);
  const [homeNets, setHomeNets] = useState(initial.homeNets.join(", "));
  const [enabled, setEnabled] = useState(
    initial.enabled && capturePrivilege.canLiveCapture,
  );
  const [suri, setSuri] = useState(initial.enableSuricata);
  const [secvec, setSecvec] = useState(initial.enableSecVec);
  const [autoBan, setAutoBan] = useState(initial.autoBanEnabled);
  const [minSev, setMinSev] = useState(initial.autoBanMinSeverity);
  const [banMins, setBanMins] = useState(String(initial.autoBanMinutes || 30));
  const [retention, setRetention] = useState(
    String(initial.retentionDays || 7),
  );
  const task = useTask();

  async function submit() {
    await task.run(async () => {
      const nets = homeNets
        .split(/[,\n]/)
        .map((s) => s.trim())
        .filter(Boolean);
      await api<NDRSensorConfig>("ndr/config", {
        ...initial,
        enabled: canLiveCapture ? enabled : false,
        interface: iface.trim(),
        bpfFilter: bpf.trim(),
        homeNets: nets,
        enableSuricata: suri,
        enableSecVec: secvec,
        autoBanEnabled: autoBan,
        autoBanMinSeverity: minSev,
        autoBanMinutes: Number(banMins) || 30,
        retentionDays: Number(retention) || 7,
      });
      onSaved();
    });
  }

  return (
    <WorkspaceModal
      wide
      title={msg("旁路传感器与联动策略配置")}
      description={msg(
        "配置实时抓包网卡、内网资产网段、首期双检测引擎开关与外部高危 IP 自动封禁策略。",
      )}
      onClose={onClose}
    >
      <Stack>
        {interfaceError && <Note error={interfaceError} />}
        {!canLiveCapture && (
          <WorkspaceNotice error>
            <div className="fb-ndr-privilege-alert">
              <strong>{msg("特权分离采集器未就绪，实时旁路捕获暂不可用")}</strong>
              <span>
                {msg(
                  "主进程保持零特权（CapEff = 0）：{0} · 采集器模式：{1}",
                  capturePrivilege.mainProcessZeroPrivilege
                    ? msg("是")
                    : msg("否"),
                  capturePrivilege.mode || "unavailable",
                )}
              </span>
              <span>
                {msg(
                  "请仅向独立 firebreak-cap 辅助采集程序授予 CAP_NET_RAW，切勿向 firebreak-community 主进程授予任何特权。",
                )}
              </span>
              <code>{formatCaptureSetupCommand(capturePrivilege)}</code>
              {capturePrivilege.error && (
                <small>{capturePrivilege.error}</small>
              )}
            </div>
          </WorkspaceNotice>
        )}
        <div className="fb-ndr-grid-2">
          <Field
            label={msg("监听网卡")}
            hint={msg(
              "主进程保持零特权（CapEff = 0），实时抓包由独立 firebreak-cap 助手持有 CAP_NET_RAW；离线抓包无需网卡权限。",
            )}
          >
            {(props) =>
              interfaces.length > 0 ? (
                <NativeSelect
                  {...props}
                  value={iface}
                  onChange={(e) => setIface(e.target.value)}
                >
                  <option value="">{msg("请选择网卡")}</option>
                  {interfaces.map((item) => (
                    <option key={item.name} value={item.name}>
                      {item.name +
                        (item.addresses.length
                          ? " (" + item.addresses.slice(0, 2).join(", ") + ")"
                          : "")}
                    </option>
                  ))}
                </NativeSelect>
              ) : (
                <Input
                  {...props}
                  value={iface}
                  placeholder="eth0"
                  onChange={(e) => setIface(e.target.value)}
                />
              )
            }
          </Field>

          <Field
            label={msg("附加 BPF 过滤表达式")}
            hint={msg("系统会自动拼接排除本机管理端口的保护规则。")}
          >
            {(props) => (
              <Input
                {...props}
                value={bpf}
                placeholder="tcp or udp"
                onChange={(e) => setBpf(e.target.value)}
              />
            )}
          </Field>
        </div>

        <Field
          label={msg("内网资产网段 (HOME_NET)")}
          hint={msg("多个 CIDR 以逗号分隔，用于 Suricata $HOME_NET 变量及内外网通信方向分类。")}
        >
          {(props) => (
            <Input
              {...props}
              value={homeNets}
              onChange={(e) => setHomeNets(e.target.value)}
            />
          )}
        </Field>

        <Toolbar>
          <Toggle
            checked={canLiveCapture && enabled}
            disabled={!canLiveCapture}
            onCheckedChange={setEnabled}
            label={msg("保存后立即启用实时旁路捕获")}
          />
          <Toggle
            checked={suri}
            onCheckedChange={setSuri}
            label={msg("启用 Suricata 8 规则引擎")}
          />
          <Toggle
            checked={secvec}
            onCheckedChange={setSecvec}
            label={msg("启用旁路 HTTP SecVec 研判")}
          />
        </Toolbar>

        <div className="fb-ndr-grid-2">
          <Field
            label={msg("外部高危 IP 自动封禁联动")}
            hint={msg("仅针对非 HOME_NET 的公网单播来源 IP 生效，内网资产强制豁免。")}
          >
            {() => (
              <Toolbar>
                <Toggle
                  checked={autoBan}
                  onCheckedChange={setAutoBan}
                  label={msg("启用自动限时封禁")}
                />
                <NativeSelect
                  aria-label={msg("最低触发等级")}
                  value={minSev}
                  disabled={!autoBan}
                  onChange={(e) =>
                    setMinSev(
                      e.target.value as NDRSensorConfig["autoBanMinSeverity"],
                    )
                  }
                >
                  <option value="critical">{msg("仅严重告警")}</option>
                  <option value="high">{msg("高危及以上")}</option>
                  <option value="medium">{msg("中危及以上")}</option>
                </NativeSelect>
                <Input
                  type="number"
                  min={1}
                  max={43200}
                  disabled={!autoBan}
                  value={banMins}
                  aria-label={msg("封禁分钟数")}
                  onChange={(e) => setBanMins(e.target.value)}
                  style={{ width: 96 }}
                />
              </Toolbar>
            )}
          </Field>

          <Field
            label={msg("遥测数据保留天数")}
            hint={msg("超出保留期或单表容量上限的实时记录将由后台定时清理。")}
          >
            {(props) => (
              <Input
                {...props}
                type="number"
                min={1}
                max={365}
                value={retention}
                onChange={(e) => setRetention(e.target.value)}
              />
            )}
          </Field>
        </div>

        {task.error && <Note error={task.error} />}

        <Toolbar style={{ justifyContent: "flex-end" }}>
          <Button variant="outline" onClick={onClose} disabled={task.busy}>
            {msg("取消")}
          </Button>
          <Button onClick={() => void submit()} disabled={task.busy}>
            {task.busy ? <RefreshCw className="animate-spin" /> : <Check />}
            {msg("保存配置")}
          </Button>
        </Toolbar>
      </Stack>
    </WorkspaceModal>
  );
}

// ---------------------------------------------------------------------------
// Tab 1: Overview
// ---------------------------------------------------------------------------

function OverviewTab({
  sourceId,
  runtime,
  jobs,
  tick,
  onSelectSource,
  onRefresh,
}: {
  sourceId: string;
  runtime?: NDRRuntimeStatus;
  jobs: NDRPcapJob[];
  tick: number;
  onSelectSource: (id: string) => void;
  onRefresh: () => void;
}) {
  const { admin, at, toast } = useEdge();
  const [period, setPeriod] = useState("24h");
  const [overview, setOverview] = useState<NDROverview>();
  const [err, setErr] = useState("");
  const removeTask = useTask();

  useEffect(() => {
    const ctl = new AbortController();
    api<NDROverview>("ndr/overview", { sourceId, period }, ctl.signal)
      .then((res) => {
        if (!ctl.signal.aborted) {
          setOverview(res);
          setErr("");
        }
      })
      .catch((e) => {
        if (!ctl.signal.aborted)
          setErr(e instanceof Error ? e.message : String(e));
      });
    return () => ctl.abort();
  }, [sourceId, period, tick, at]);

  const maxProtoFlows = Math.max(
    1,
    ...(overview?.protocols.map((p) => p.flows) || [1]),
  );
  const maxDetAlerts = Math.max(
    1,
    ...(overview?.detectors.map((d) => d.alerts) || [1]),
  );

  async function removeJob(job: NDRPcapJob) {
    await removeTask.run(async () => {
      await api("ndr/pcap-delete", { id: job.id });
      if (sourceId === job.id) onSelectSource("live");
      toast(msg("已删除离线抓包任务：{0}", job.filename));
      onRefresh();
    });
  }

  return (
    <Stack>
      {sourceId === "live" && (
        <Toolbar style={{ justifyContent: "space-between" }}>
          <span className="ce-muted">
            {msg("统计聚合来源于 1 分钟预聚合时序表，按整分钟对齐。")}
          </span>
          <NativeSelect
            aria-label={msg("统计时间范围")}
            value={period}
            onChange={(e) => setPeriod(e.target.value)}
          >
            {Object.entries(periodLabels()).map(([k, v]) => (
              <option key={k} value={k}>
                {v}
              </option>
            ))}
          </NativeSelect>
        </Toolbar>
      )}

      {err && <Note error={err} />}
      {removeTask.error && <Note error={removeTask.error} />}

      <div className="fb-ndr-metrics">
        <Metric
          label={msg("已解析流记录")}
          value={num(overview?.flowsTotal)}
          hint={msg("传输总流量 {0}", formatBytes(overview?.bytesTotal))}
        />
        <Metric
          label={msg("L7 协议事件")}
          value={num(overview?.eventsTotal)}
          hint={msg(
            "识别协议 {0} 类",
            overview ? overview.protocols.length : 0,
          )}
        />
        <Metric
          label={msg("观测主机资产")}
          value={num(overview?.hostsTotal)}
          hint={msg(
            "内网 {0} · 外部 {1}",
            overview?.internalHosts ?? 0,
            overview?.externalHosts ?? 0,
          )}
        />
        <Metric
          label={msg("NDR 威胁告警")}
          value={num(overview?.alertsTotal)}
          hint={msg(
            "待处置 {0} · 高危及以上 {1}",
            overview?.alertsOpen ?? 0,
            overview?.alertsHighPlus ?? 0,
          )}
        />
        <Metric
          label={msg("生效 Suricata 规则")}
          value={num(runtime?.activeRules)}
          hint={msg("热重载 {0} 次", runtime?.ruleReloads ?? 0)}
        />
      </div>

      <div className="fb-ndr-grid-2">
        <Panel title={msg("应用层协议分布 (Shark L7)")} icon={<Layers />}>
          {!overview || overview.protocols.length === 0 ? (
            <span className="ce-muted">
              {msg("当前时间范围或数据源下暂无协议流统计。")}
            </span>
          ) : (
            overview.protocols.map((p) => (
              <div key={p.appProtocol} className="fb-ndr-bar-row">
                <strong>{p.appProtocol.toUpperCase()}</strong>
                <Meter
                  label={p.appProtocol}
                  value={p.flows}
                  max={maxProtoFlows}
                  tone="info"
                />
                <span>{num(p.flows)}</span>
              </div>
            ))
          )}
        </Panel>

        <Panel title={msg("检测分析器与严重级别分布")} icon={<ShieldAlert />}>
          {!overview || overview.detectors.length === 0 ? (
            <span className="ce-muted">
              {msg("当前时间范围或数据源下未触发威胁告警。")}
            </span>
          ) : (
            <>
              {overview.detectors.map((d) => (
                <div key={d.detector} className="fb-ndr-bar-row">
                  <strong>{d.detector.toUpperCase()}</strong>
                  <Meter
                    label={d.detector}
                    value={d.alerts}
                    max={maxDetAlerts}
                    tone="danger"
                  />
                  <span>{msg("{0} 条", d.alerts)}</span>
                </div>
              ))}
              <Toolbar>
                {overview.severities.map((s) => (
                  <Status key={s.severity} tone={severityTone(s.severity)}>
                    {severityText(s.severity) + " " + num(s.alerts)}
                  </Status>
                ))}
              </Toolbar>
            </>
          )}
        </Panel>
      </div>

      {jobs.length > 0 && (
        <Panel title={msg("离线抓包回放任务")} icon={<FileArchive />} flush>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{msg("文件名")}</TableHead>
                <TableHead>{msg("大小")}</TableHead>
                <TableHead>{msg("状态")}</TableHead>
                <TableHead>{msg("解析流数")}</TableHead>
                <TableHead>{msg("协议事件")}</TableHead>
                <TableHead>{msg("告警数")}</TableHead>
                <TableHead>{msg("导入时间")}</TableHead>
                <TableHead>{msg("操作")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {jobs.map((j) => (
                <TableRow
                  key={j.id}
                  data-state={sourceId === j.id ? "selected" : undefined}
                >
                  <TableCell>
                    <strong>{j.filename}</strong>
                  </TableCell>
                  <TableCell>{formatBytes(j.sizeBytes)}</TableCell>
                  <TableCell>
                    <Status
                      tone={
                        j.status === "completed"
                          ? "success"
                          : j.status === "failed"
                            ? "danger"
                            : "info"
                      }
                    >
                      {jobStatusText(j.status)}
                    </Status>
                  </TableCell>
                  <TableCell>{num(j.flowsTotal)}</TableCell>
                  <TableCell>{num(j.eventsTotal)}</TableCell>
                  <TableCell>{num(j.alertsTotal)}</TableCell>
                  <TableCell>{formatNs(j.createdAtNs)}</TableCell>
                  <TableCell>
                    <Toolbar>
                      <Button
                        size="sm"
                        variant={sourceId === j.id ? "default" : "outline"}
                        onClick={() => onSelectSource(j.id)}
                      >
                        {sourceId === j.id ? msg("当前查看") : msg("切换查看")}
                      </Button>
                      {admin && j.status !== "running" && (
                        <Button
                          size="icon-sm"
                          variant="ghost"
                          aria-label={msg("删除任务")}
                          title={msg("删除任务")}
                          disabled={removeTask.busy}
                          onClick={() => void removeJob(j)}
                        >
                          <Trash2 />
                        </Button>
                      )}
                    </Toolbar>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </Panel>
      )}
    </Stack>
  );
}

// ---------------------------------------------------------------------------
// Tab 2: Threat Alerts (Suricata + SecVec + Future SPI)
// ---------------------------------------------------------------------------

function AlertsTab({
  sourceId,
  tick,
  onRefresh,
  onAskAI,
}: {
  sourceId: string;
  tick: number;
  onRefresh: () => void;
  onAskAI: (seed: string) => void;
}) {
  const { admin, at, toast } = useEdge();
  const [detector, setDetector] = useState("");
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("");
  const [search, setSearch] = useState("");

  const [rows, setRows] = useState<NDRDetectionAlert[]>([]);
  const [nextCursor, setNextCursor] = useState<string>();
  const [total, setTotal] = useState(0);
  const [selectedId, setSelectedId] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const disposeTask = useTask();

  const fetchAlerts = useCallback(
    async (cursor?: string, signal?: AbortSignal) => {
      setBusy(true);
      try {
        const page = await api<NDRPage<NDRDetectionAlert>>(
          "ndr/alerts",
          {
            sourceId,
            detector,
            severity,
            status,
            search: search.trim(),
            cursor,
            limit: 40,
          },
          signal,
        );
        if (signal?.aborted) return;
        setRows((prev) => (cursor ? prev.concat(page.items) : page.items));
        setNextCursor(page.next);
        setTotal(page.total);
        setErr("");
        if (!cursor && page.items[0]) {
          setSelectedId((cur) =>
            page.items.some((x) => x.id === cur) ? cur : page.items[0].id,
          );
        } else if (!cursor && page.items.length === 0) {
          setSelectedId("");
        }
      } catch (e) {
        if (!signal?.aborted)
          setErr(e instanceof Error ? e.message : String(e));
      } finally {
        if (!signal?.aborted) setBusy(false);
      }
    },
    [sourceId, detector, severity, status, search],
  );

  useEffect(() => {
    const ctl = new AbortController();
    void fetchAlerts(undefined, ctl.signal);
    return () => ctl.abort();
  }, [fetchAlerts, tick, at]);

  const selected = rows.find((r) => r.id === selectedId) || rows[0];

  async function updateAlertStatus(
    alert: NDRDetectionAlert,
    nextStatus: NDRDetectionAlert["status"],
  ) {
    await disposeTask.run(async () => {
      const updated = await api<NDRDetectionAlert>("ndr/alert-dispose", {
        id: alert.id,
        status: nextStatus,
      });
      setRows((prev) =>
        prev.map((item) => (item.id === updated.id ? updated : item)),
      );
      toast(msg("告警状态已更新"));
      onRefresh();
    });
  }

  return (
    <Stack>
      <Toolbar>
        <NativeSelect
          aria-label={msg("按分析器筛选")}
          value={detector}
          onChange={(e) => setDetector(e.target.value)}
        >
          <option value="">{msg("全部分析器")}</option>
          <option value="suricata">Suricata</option>
          <option value="secvec">SecVec</option>
        </NativeSelect>
        <NativeSelect
          aria-label={msg("按严重级别筛选")}
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
        >
          <option value="">{msg("全部级别")}</option>
          <option value="critical">{msg("严重")}</option>
          <option value="high">{msg("高危")}</option>
          <option value="medium">{msg("中危")}</option>
          <option value="low">{msg("低危")}</option>
        </NativeSelect>
        <NativeSelect
          aria-label={msg("按处置状态筛选")}
          value={status}
          onChange={(e) => setStatus(e.target.value)}
        >
          <option value="">{msg("全部状态")}</option>
          <option value="open">{msg("待处置")}</option>
          <option value="acknowledged">{msg("已确认")}</option>
          <option value="mitigated">{msg("已处置")}</option>
          <option value="false_positive">{msg("误报")}</option>
        </NativeSelect>
        <Input
          value={search}
          placeholder={msg("搜索标题、规则 ID 或 IP")}
          onChange={(e) => setSearch(e.target.value)}
          style={{ width: 230 }}
        />
        <span className="ce-muted" style={{ marginLeft: "auto" }}>
          {msg("{0} 条", total)}
        </span>
      </Toolbar>

      {err && <Note error={err} />}
      {disposeTask.error && <Note error={disposeTask.error} />}

      {rows.length === 0 && !busy ? (
        <Empty
          kind="ids"
          title={msg("暂无威胁告警")}
          description={msg(
            "当前筛选条件下未检出 Suricata 规则命中或旁路 HTTP SecVec 威胁。",
          )}
        />
      ) : (
        <div className="fb-ndr-split">
          <Panel title={msg("威胁告警队列")} icon={<ShieldAlert />} flush>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{msg("告警标题")}</TableHead>
                  <TableHead>{msg("分析器")}</TableHead>
                  <TableHead>{msg("级别")}</TableHead>
                  <TableHead>{msg("命中")}</TableHead>
                  <TableHead>{msg("状态")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {rows.map((a) => (
                  <TableRow
                    key={a.id}
                    className="fb-ndr-clickable-row"
                    aria-selected={selected?.id === a.id}
                    onClick={() => setSelectedId(a.id)}
                  >
                    <TableCell>
                      <div>
                        <strong>{a.title}</strong>
                      </div>
                      <small className="ce-muted">
                        <code>
                          {formatEndpoint(a.srcIp, a.srcPort)} {"->"}{" "}
                          {formatEndpoint(a.dstIp, a.dstPort)}
                        </code>
                      </small>
                    </TableCell>
                    <TableCell>
                      <code>{a.detector}</code>
                    </TableCell>
                    <TableCell>
                      <Status tone={severityTone(a.severity)}>
                        {severityText(a.severity)}
                      </Status>
                    </TableCell>
                    <TableCell>{num(a.hitCount)}</TableCell>
                    <TableCell>
                      <Status tone={alertStatusTone(a.status)}>
                        {alertStatusText(a.status)}
                      </Status>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
            {nextCursor && (
              <div className="fb-panel-body">
                <Button
                  variant="outline"
                  disabled={busy}
                  onClick={() => void fetchAlerts(nextCursor)}
                >
                  {msg("加载更多")}
                </Button>
              </div>
            )}
          </Panel>

          {selected && (
            <Panel
              title={msg("告警证据与处置详情")}
              icon={<Activity />}
              actions={
                <Status tone={severityTone(selected.severity)}>
                  {severityText(selected.severity)}
                </Status>
              }
            >
              <strong>{selected.title}</strong>
              <KV
                items={[
                  [
                    msg("检测分析器"),
                    <>
                      <code>{selected.detector}</code> ·{" "}
                      <code>{selected.ruleId}</code> (rev {selected.ruleRev})
                    </>,
                  ],
                  [
                    msg("威胁分类"),
                    categoryName(selected.category) || msg("规则签名命中"),
                  ],
                  [msg("置信度"), pct(selected.confidence)],
                  [
                    msg("源与目的端点"),
                    <code>
                      {formatEndpoint(selected.srcIp, selected.srcPort)} {"->"}{" "}
                      {formatEndpoint(selected.dstIp, selected.dstPort)}
                    </code>,
                  ],
                  [
                    msg("承载协议"),
                    <code>
                      {(
                        selected.appProtocol ||
                        selected.transport ||
                        "tcp"
                      ).toUpperCase()}
                    </code>,
                  ],
                  [msg("CommunityID"), <code>{selected.communityId || "—"}</code>],
                  [
                    msg("聚合命中次数"),
                    msg("{0} 次命中", selected.hitCount),
                  ],
                  [msg("最近观测时间"), formatNs(selected.lastSeenNs)],
                ]}
              />

              <div>
                <small className="ce-muted">{msg("结构化检测证据载荷")}</small>
                <pre className="fb-ndr-code">
                  {JSON.stringify(selected.evidence, null, 2)}
                </pre>
              </div>

              {admin && (
                <Toolbar>
                  <BanIP
                    ip={selected.srcIp}
                    source="ndr"
                    reason={selected.title}
                  />
                  {selected.status !== "acknowledged" && (
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={disposeTask.busy}
                      onClick={() =>
                        void updateAlertStatus(selected, "acknowledged")
                      }
                    >
                      <Check />
                      {msg("确认告警")}
                    </Button>
                  )}
                  {selected.status !== "false_positive" && (
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={disposeTask.busy}
                      onClick={() =>
                        void updateAlertStatus(selected, "false_positive")
                      }
                    >
                      {msg("标记误报")}
                    </Button>
                  )}
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() =>
                      onAskAI(
                        msg(
                          "请分析 NDR 告警（分析器：{0}，规则：{1}，分类：{2}，协议：{3}）的成因、误报排查方法与处置建议。",
                          selected.detector,
                          selected.ruleId,
                          selected.category || selected.title,
                          selected.appProtocol || selected.transport,
                        ),
                      )
                    }
                  >
                    <Bot />
                    {msg("AI 研判建议")}
                  </Button>
                </Toolbar>
              )}
            </Panel>
          )}
        </div>
      )}
    </Stack>
  );
}

// ---------------------------------------------------------------------------
// Tab 3: Flows & Shark L7 Protocol Events
// ---------------------------------------------------------------------------

function FlowsTab({ sourceId, tick }: { sourceId: string; tick: number }) {
  const { at } = useEdge();
  const [ip, setIp] = useState("");
  const [proto, setProto] = useState("");
  const [direction, setDirection] = useState("");

  const [rows, setRows] = useState<NDRFlowRecord[]>([]);
  const [nextCursor, setNextCursor] = useState<string>();
  const [total, setTotal] = useState(0);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");

  const [activeFlow, setActiveFlow] = useState<NDRFlowRecord>();
  const [events, setEvents] = useState<NDRProtocolEvent[]>([]);
  const [detailBusy, setDetailBusy] = useState(false);

  const loadFlows = useCallback(
    async (cursor?: string, signal?: AbortSignal) => {
      setBusy(true);
      try {
        const page = await api<NDRPage<NDRFlowRecord>>(
          "ndr/flows",
          {
            sourceId,
            ip: ip.trim(),
            appProtocol: proto.trim().toLowerCase(),
            direction,
            cursor,
            limit: 50,
          },
          signal,
        );
        if (signal?.aborted) return;
        setRows((prev) => (cursor ? prev.concat(page.items) : page.items));
        setNextCursor(page.next);
        setTotal(page.total);
        setErr("");
      } catch (e) {
        if (!signal?.aborted)
          setErr(e instanceof Error ? e.message : String(e));
      } finally {
        if (!signal?.aborted) setBusy(false);
      }
    },
    [sourceId, ip, proto, direction],
  );

  useEffect(() => {
    const ctl = new AbortController();
    void loadFlows(undefined, ctl.signal);
    return () => ctl.abort();
  }, [loadFlows, tick, at]);

  async function inspectFlow(flow: NDRFlowRecord) {
    setActiveFlow(flow);
    setEvents([]);
    setDetailBusy(true);
    try {
      const detail = await api<{
        flows: NDRFlowRecord[];
        events: NDRProtocolEvent[];
      }>("ndr/flow-detail", {
        sourceId,
        communityId: flow.communityId,
        limit: 120,
      });
      setEvents(detail.events || []);
    } catch {
      setEvents([]);
    } finally {
      setDetailBusy(false);
    }
  }

  return (
    <Stack>
      <Toolbar>
        <Input
          value={ip}
          placeholder={msg("筛选源或目的 IP")}
          onChange={(e) => setIp(e.target.value)}
          style={{ width: 200 }}
        />
        <Input
          value={proto}
          placeholder={msg("应用层协议 (如 http / dns / tls / smb)")}
          onChange={(e) => setProto(e.target.value)}
          style={{ width: 240 }}
        />
        <NativeSelect
          aria-label={msg("通信方向")}
          value={direction}
          onChange={(e) => setDirection(e.target.value)}
        >
          <option value="">{msg("全部方向")}</option>
          <option value="inbound">{msg("入向访问")}</option>
          <option value="outbound">{msg("出向外联")}</option>
          <option value="east_west">{msg("内网东西向")}</option>
          <option value="external">{msg("外部会话")}</option>
        </NativeSelect>
        <span className="ce-muted" style={{ marginLeft: "auto" }}>
          {msg("{0} 条", total)}
        </span>
      </Toolbar>

      {err && <Note error={err} />}

      <Panel title={msg("网络连接流记录 (FlowRecord)")} icon={<Waypoints />} flush>
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{msg("源端点")}</TableHead>
              <TableHead>{msg("目的端点")}</TableHead>
              <TableHead>{msg("协议")}</TableHead>
              <TableHead>{msg("域方向")}</TableHead>
              <TableHead>{msg("双向包数")}</TableHead>
              <TableHead>{msg("双向字节")}</TableHead>
              <TableHead>{msg("关闭原因")}</TableHead>
              <TableHead>{msg("最近观测")}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {rows.length === 0 ? (
              <TableRow>
                <TableCell colSpan={8} className="ce-muted">
                  {busy ? msg("正在加载…") : msg("暂无匹配的连接流记录。")}
                </TableCell>
              </TableRow>
            ) : (
              rows.map((f) => (
                <TableRow
                  key={f.id}
                  className="fb-ndr-clickable-row"
                  onClick={() => void inspectFlow(f)}
                >
                  <TableCell>
                    <code>{formatEndpoint(f.srcIp, f.srcPort)}</code>
                  </TableCell>
                  <TableCell>
                    <code>{formatEndpoint(f.dstIp, f.dstPort)}</code>
                  </TableCell>
                  <TableCell>
                    <Status tone="info">
                      {(f.appProtocol || f.transport).toUpperCase()}
                    </Status>
                  </TableCell>
                  <TableCell>{directionText(f.direction)}</TableCell>
                  <TableCell>
                    {num(f.packetsC2S)} / {num(f.packetsS2C)}
                  </TableCell>
                  <TableCell>
                    {formatBytes(f.bytesC2S)} / {formatBytes(f.bytesS2C)}
                  </TableCell>
                  <TableCell>
                    <code>{f.closeReason || "—"}</code>
                  </TableCell>
                  <TableCell>{formatNs(f.lastSeenNs)}</TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
        {nextCursor && (
          <div className="fb-panel-body">
            <Button
              variant="outline"
              disabled={busy}
              onClick={() => void loadFlows(nextCursor)}
            >
              {msg("加载更多")}
            </Button>
          </div>
        )}
      </Panel>

      {activeFlow && (
        <DetailDrawer
          title={msg("连接流详情与 L7 协议事件时间线")}
          description={
            formatEndpoint(activeFlow.srcIp, activeFlow.srcPort) +
            " -> " +
            formatEndpoint(activeFlow.dstIp, activeFlow.dstPort)
          }
          onClose={() => setActiveFlow(undefined)}
        >
          <KV
            items={[
              [msg("CommunityID"), <code>{activeFlow.communityId}</code>],
              [
                msg("传输与应用协议"),
                <code>
                  {activeFlow.transport.toUpperCase()} /{" "}
                  {(activeFlow.appProtocol || "unknown").toUpperCase()}
                </code>,
              ],
              [msg("域方向"), directionText(activeFlow.direction)],
              [
                msg("发起端 -> 响应端"),
                `${num(activeFlow.packetsC2S)} pkt · ${formatBytes(activeFlow.bytesC2S)}`,
              ],
              [
                msg("响应端 -> 发起端"),
                `${num(activeFlow.packetsS2C)} pkt · ${formatBytes(activeFlow.bytesS2C)}`,
              ],
              [msg("持续时间"), `${num(activeFlow.durationMs)} ms`],
            ]}
          />

          <Panel
            title={msg("Shark L7 协议解码事件")}
            icon={<Layers />}
          >
            {detailBusy ? (
              <span className="ce-muted">{msg("正在加载…")}</span>
            ) : events.length === 0 ? (
              <span className="ce-muted">
                {msg("该连接流无已落盘的应用层协议消息摘要。")}
              </span>
            ) : (
              <Timeline
                items={events.map((ev) => ({
                  time: formatNs(ev.timestampNs),
                  title:
                    `[${ev.protocol.toUpperCase()}] ` +
                    (ev.summary || ev.status),
                  detail:
                    ev.attributes && Object.keys(ev.attributes).length > 0 ? (
                      <pre className="fb-ndr-code">
                        {JSON.stringify(ev.attributes, null, 2)}
                      </pre>
                    ) : undefined,
                }))}
              />
            )}
          </Panel>
        </DetailDrawer>
      )}
    </Stack>
  );
}

// ---------------------------------------------------------------------------
// Tab 4: Host Assets & East-West / North-South Topology
// ---------------------------------------------------------------------------

function TopologyTab({ sourceId, tick }: { sourceId: string; tick: number }) {
  const { at } = useEdge();
  const [alertsOnly, setAlertsOnly] = useState(false);
  const [search, setSearch] = useState("");
  const [data, setData] = useState<NDRTopologyResponse>();
  const [focusIp, setFocusIp] = useState("");
  const [err, setErr] = useState("");

  useEffect(() => {
    const ctl = new AbortController();
    api<NDRTopologyResponse>(
      "ndr/topology",
      {
        sourceId,
        alertsOnly,
        search: search.trim(),
        limit: 80,
      },
      ctl.signal,
    )
      .then((res) => {
        if (!ctl.signal.aborted) {
          setData(res);
          setErr("");
        }
      })
      .catch((e) => {
        if (!ctl.signal.aborted)
          setErr(e instanceof Error ? e.message : String(e));
      });
    return () => ctl.abort();
  }, [sourceId, alertsOnly, search, tick, at]);

  const nodes = data?.graph.nodes || [];
  const edges = data?.graph.edges || [];
  const externalNodes = nodes.filter((n) => !n.isInternal).slice(0, 8);
  const internalNodes = nodes.filter((n) => n.isInternal).slice(0, 10);

  // Compute deterministic two-zone coordinates for SVG topology rendering.
  const coords = new Map<string, { x: number; y: number }>();
  const canvasHeight = Math.max(
    260,
    Math.max(externalNodes.length, internalNodes.length) * 48 + 64,
  );
  externalNodes.forEach((n, idx) => {
    const step = (canvasHeight - 60) / Math.max(1, externalNodes.length);
    coords.set(n.ip, { x: 116, y: Math.round(48 + idx * step + step / 2) });
  });
  internalNodes.forEach((n, idx) => {
    const col = idx % 2;
    const row = Math.floor(idx / 2);
    const rowsTotal = Math.max(1, Math.ceil(internalNodes.length / 2));
    const step = (canvasHeight - 60) / rowsTotal;
    coords.set(n.ip, {
      x: col === 0 ? 365 : 595,
      y: Math.round(48 + row * step + step / 2),
    });
  });

  const maxEdgeBytes = Math.max(1, ...edges.map((e) => e.byteCount));
  const focusedAsset =
    data?.assets.items.find((a) => a.ip === focusIp) ||
    nodes.find((a) => a.ip === focusIp);

  return (
    <Stack>
      <Toolbar>
        <Input
          value={search}
          placeholder={msg("搜索主机 IP、协议或地区")}
          onChange={(e) => setSearch(e.target.value)}
          style={{ width: 240 }}
        />
        <Toggle
          checked={alertsOnly}
          onCheckedChange={setAlertsOnly}
          label={msg("仅显示含告警的通信边")}
        />
        {focusIp && (
          <Button size="sm" variant="outline" onClick={() => setFocusIp("")}>
            {msg("清除节点聚焦：{0}", focusIp)}
          </Button>
        )}
      </Toolbar>

      {err && <Note error={err} />}

      <Panel
        title={msg("域间与内网通信拓扑")}
        icon={<Network />}
        actions={
          <Status tone="danger">{msg("告警路径高亮")}</Status>
        }
      >
        {nodes.length === 0 ? (
          <span className="ce-muted">{msg("当前数据源下暂无通信拓扑节点。")}</span>
        ) : (
          <svg
            viewBox={`0 0 740 ${canvasHeight}`}
            className="fb-ndr-topo-canvas"
            role="img"
            aria-label={msg("域间与内网通信拓扑")}
          >
            <rect
              x={14}
              y={14}
              width={204}
              height={canvasHeight - 28}
              rx={7}
              fill="var(--diagram-zone-danger)"
              stroke="var(--border-strong)"
              strokeDasharray="4 3"
            />
            <text
              x={116}
              y={34}
              textAnchor="middle"
              fontSize={11}
              fontWeight={600}
              fill="var(--attack)"
            >
              EXTERNAL
            </text>

            <rect
              x={236}
              y={14}
              width={490}
              height={canvasHeight - 28}
              rx={7}
              fill="var(--diagram-zone-protected)"
              stroke="var(--border-strong)"
              strokeDasharray="4 3"
            />
            <text
              x={481}
              y={34}
              textAnchor="middle"
              fontSize={11}
              fontWeight={600}
              fill="var(--primary)"
            >
              HOME_NET
            </text>

            {edges.map((edge) => {
              const p1 = coords.get(edge.srcIp);
              const p2 = coords.get(edge.dstIp);
              if (!p1 || !p2) return null;
              const dimmed =
                focusIp && edge.srcIp !== focusIp && edge.dstIp !== focusIp;
              const width =
                1.3 + Math.min(2.4, (edge.byteCount / maxEdgeBytes) * 2.4);
              return (
                <line
                  key={`${edge.srcIp}-${edge.dstIp}-${edge.dstPort}-${edge.appProtocol}`}
                  x1={p1.x}
                  y1={p1.y}
                  x2={p2.x}
                  y2={p2.y}
                  stroke={
                    edge.alertCount > 0 ? "var(--attack)" : "var(--offline)"
                  }
                  strokeWidth={width}
                  strokeOpacity={dimmed ? 0.18 : 0.78}
                />
              );
            })}

            {[...externalNodes, ...internalNodes].map((node) => {
              const pos = coords.get(node.ip);
              if (!pos) return null;
              const isSelected = focusIp === node.ip;
              const stroke =
                node.alertCount > 0
                  ? "var(--attack)"
                  : node.isInternal
                    ? "var(--primary)"
                    : "var(--border-strong)";
              return (
                <g
                  key={node.ip}
                  style={{ cursor: "pointer" }}
                  onClick={() =>
                    setFocusIp((cur) => (cur === node.ip ? "" : node.ip))
                  }
                >
                  <rect
                    x={pos.x - 74}
                    y={pos.y - 17}
                    width={148}
                    height={34}
                    rx={6}
                    fill="var(--card)"
                    stroke={stroke}
                    strokeWidth={isSelected ? 2.4 : 1.4}
                  />
                  <text
                    x={pos.x}
                    y={pos.y - 2}
                    textAnchor="middle"
                    fontSize={11}
                    fontWeight={600}
                    fill="var(--foreground)"
                  >
                    {node.ip}
                  </text>
                  <text
                    x={pos.x}
                    y={pos.y + 11}
                    textAnchor="middle"
                    fontSize={9.5}
                    fill="var(--muted-foreground)"
                  >
                    {(node.appProtocols.slice(0, 2).join("/").toUpperCase() ||
                      "IP") +
                      (node.alertCount > 0 ? ` · !${node.alertCount}` : "")}
                  </text>
                </g>
              );
            })}
          </svg>
        )}
      </Panel>

      {focusedAsset && (
        <Panel
          title={msg("选中主机资产画像")}
          icon={<Search />}
          actions={
            !focusedAsset.isInternal ? (
              <BanIP ip={focusedAsset.ip} source="ndr" />
            ) : undefined
          }
        >
          <KV
            items={[
              [msg("主机地址"), <code>{focusedAsset.ip}</code>],
              [
                msg("资产域归属"),
                focusedAsset.isInternal
                  ? msg("内网资产 (HOME_NET)")
                  : msg("外部通信节点"),
              ],
              [
                msg("观测开放端口"),
                focusedAsset.openPorts.length > 0 ? (
                  <code>{focusedAsset.openPorts.join(", ")}</code>
                ) : (
                  msg("未观测到监听响应")
                ),
              ],
              [
                msg("承载应用协议"),
                focusedAsset.appProtocols.length > 0
                  ? focusedAsset.appProtocols.join(", ").toUpperCase()
                  : "—",
              ],
              [
                msg("累计入出流量"),
                `${formatBytes(focusedAsset.bytesInbound)} / ${formatBytes(focusedAsset.bytesOutbound)}`,
              ],
              [msg("关联告警数"), num(focusedAsset.alertCount)],
            ]}
          />
        </Panel>
      )}

      <Panel title={msg("观测主机资产清单")} icon={<Layers />} flush>
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{msg("主机 IP")}</TableHead>
              <TableHead>{msg("资产归属")}</TableHead>
              <TableHead>{msg("开放端口")}</TableHead>
              <TableHead>{msg("应用协议")}</TableHead>
              <TableHead>{msg("入向 / 出向流量")}</TableHead>
              <TableHead>{msg("关联告警")}</TableHead>
              <TableHead>{msg("操作")}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {!data || data.assets.items.length === 0 ? (
              <TableRow>
                <TableCell colSpan={7} className="ce-muted">
                  {msg("暂无主机资产记录。")}
                </TableCell>
              </TableRow>
            ) : (
              data.assets.items.map((a) => (
                <TableRow
                  key={a.ip}
                  className="fb-ndr-clickable-row"
                  aria-selected={focusIp === a.ip}
                  onClick={() =>
                    setFocusIp((cur) => (cur === a.ip ? "" : a.ip))
                  }
                >
                  <TableCell>
                    <code>{a.ip}</code>
                  </TableCell>
                  <TableCell>
                    <Status tone={a.isInternal ? "info" : "neutral"}>
                      {a.isInternal ? "HOME_NET" : a.country || "EXTERNAL"}
                    </Status>
                  </TableCell>
                  <TableCell>
                    <code>
                      {a.openPorts.slice(0, 6).join(", ") || "—"}
                    </code>
                  </TableCell>
                  <TableCell>
                    {a.appProtocols.slice(0, 4).join(", ").toUpperCase() || "—"}
                  </TableCell>
                  <TableCell>
                    {formatBytes(a.bytesInbound)} /{" "}
                    {formatBytes(a.bytesOutbound)}
                  </TableCell>
                  <TableCell>
                    {a.alertCount > 0 ? (
                      <Status tone="danger">{num(a.alertCount)}</Status>
                    ) : (
                      "0"
                    )}
                  </TableCell>
                  <TableCell onClick={(e) => e.stopPropagation()}>
                    {!a.isInternal && a.alertCount > 0 && (
                      <BanIP ip={a.ip} source="ndr" />
                    )}
                  </TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
      </Panel>
    </Stack>
  );
}

// ---------------------------------------------------------------------------
// Tab 5: Suricata 8 Ruleset Management & Sandbox Trial
// ---------------------------------------------------------------------------

function RulesTab({
  jobs,
  tick,
  onRefresh,
}: {
  jobs: NDRPcapJob[];
  tick: number;
  onRefresh: () => void;
}) {
  const { admin, at, toast } = useEdge();
  const [rulesets, setRulesets] = useState<NDRSuricataRuleset[]>([]);
  const [err, setErr] = useState("");
  const [editing, setEditing] = useState<NDRSuricataRuleset | "new">();

  const [trialText, setTrialText] = useState(defaultTrialRule);
  const [trialJobId, setTrialJobId] = useState("");
  const [trialOut, setTrialOut] = useState<NDRRulesetTrialResult>();

  const ruleTask = useTask();
  const trialTask = useTask();

  const loadRules = useCallback(async (signal?: AbortSignal) => {
    try {
      const list = await api<NDRSuricataRuleset[]>(
        "ndr/rulesets",
        undefined,
        signal,
      );
      if (!signal?.aborted) {
        setRulesets(list);
        setErr("");
      }
    } catch (e) {
      if (!signal?.aborted)
        setErr(e instanceof Error ? e.message : String(e));
    }
  }, []);

  useEffect(() => {
    const ctl = new AbortController();
    void loadRules(ctl.signal);
    return () => ctl.abort();
  }, [loadRules, tick, at]);

  async function toggleRuleset(rs: NDRSuricataRuleset, enabled: boolean) {
    await ruleTask.run(async () => {
      await api("ndr/ruleset", {
        action: "toggle",
        id: rs.id,
        enabled,
      });
      toast(
        enabled ? msg("已启用规则集并完成热重载") : msg("已停用规则集并完成热重载"),
      );
      await loadRules();
      onRefresh();
    });
  }

  async function deleteRuleset(rs: NDRSuricataRuleset) {
    await ruleTask.run(async () => {
      await api("ndr/ruleset", { action: "delete", id: rs.id });
      toast(msg("已删除自定义规则集"));
      await loadRules();
      onRefresh();
    });
  }

  async function hotReload() {
    await ruleTask.run(async () => {
      await api("ndr/ruleset", { action: "reload" });
      toast(msg("已执行 Suricata 引擎原子热重载"));
      onRefresh();
    });
  }

  async function executeTrial() {
    await trialTask.run(async () => {
      const res = await api<NDRRulesetTrialResult>("ndr/ruleset-trial", {
        content: trialText,
        pcapJobId: trialJobId,
      });
      setTrialOut(res);
    });
  }

  return (
    <Stack>
      {(err || ruleTask.error) && <Note error={err || ruleTask.error} />}

      <div className="fb-ndr-split">
        <Panel
          title={msg("Suricata 8 规则集管理")}
          icon={<FileCode2 />}
          flush
          actions={
            admin && (
              <>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={ruleTask.busy}
                  onClick={() => void hotReload()}
                >
                  <RefreshCw className={ruleTask.busy ? "animate-spin" : ""} />
                  {msg("热重载")}
                </Button>
                <Button size="sm" onClick={() => setEditing("new")}>
                  <Plus />
                  {msg("新建规则集")}
                </Button>
              </>
            )
          }
        >
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{msg("规则集")}</TableHead>
                <TableHead>{msg("类型")}</TableHead>
                <TableHead>{msg("编译有效 / 总数")}</TableHead>
                <TableHead>{msg("启用")}</TableHead>
                {admin && <TableHead>{msg("操作")}</TableHead>}
              </TableRow>
            </TableHeader>
            <TableBody>
              {rulesets.map((rs) => (
                <TableRow key={rs.id}>
                  <TableCell>
                    <div>
                      <strong>{builtInLabel(rs.name)}</strong>
                    </div>
                    {rs.description && (
                      <small className="ce-muted">
                        {builtInLabel(rs.description)}
                      </small>
                    )}
                  </TableCell>
                  <TableCell>
                    <code>{rs.kind}</code>
                  </TableCell>
                  <TableCell>
                    <code>
                      {rs.validRules} / {rs.totalRules}
                    </code>
                  </TableCell>
                  <TableCell>
                    {admin ? (
                      <Toggle
                        hideLabel
                        label={rs.name}
                        checked={rs.enabled}
                        disabled={ruleTask.busy}
                        onCheckedChange={(v) => void toggleRuleset(rs, v)}
                      />
                    ) : (
                      <Status tone={rs.enabled ? "success" : "neutral"}>
                        {rs.enabled ? msg("已启用") : msg("已停用")}
                      </Status>
                    )}
                  </TableCell>
                  {admin && (
                    <TableCell>
                      {rs.kind !== "builtin" ? (
                        <Toolbar>
                          <Button
                            size="sm"
                            variant="outline"
                            onClick={() => setEditing(rs)}
                          >
                            {msg("编辑")}
                          </Button>
                          <Button
                            size="icon-sm"
                            variant="ghost"
                            aria-label={msg("删除")}
                            onClick={() => void deleteRuleset(rs)}
                          >
                            <Trash2 />
                          </Button>
                        </Toolbar>
                      ) : (
                        <span className="ce-muted">{msg("内置只读")}</span>
                      )}
                    </TableCell>
                  )}
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </Panel>

        <Panel title={msg("规则语法校验与隔离沙箱试跑")} icon={<FlaskConical />}>
          <Field
            label={msg("Suricata 规则文本")}
            hint={msg("支持在隔离引擎中针对内置合成流量或已导入的离线 PCAP 进行零副作用验证。")}
          >
            {(props) => (
              <textarea
                {...props}
                className="fb-ndr-textarea"
                value={trialText}
                onChange={(e) => setTrialText(e.target.value)}
              />
            )}
          </Field>

          <Toolbar>
            <NativeSelect
              aria-label={msg("选择回放样本")}
              value={trialJobId}
              onChange={(e) => setTrialJobId(e.target.value)}
            >
              <option value="">{msg("样本：内置合成流量 (DNS + HTTP)")}</option>
              {jobs
                .filter((j) => j.status === "completed")
                .map((j) => (
                  <option key={j.id} value={j.id}>
                    {msg("样本：{0}", j.filename)}
                  </option>
                ))}
            </NativeSelect>
            <Button
              disabled={trialTask.busy || !trialText.trim()}
              onClick={() => void executeTrial()}
            >
              {trialTask.busy ? (
                <RefreshCw className="animate-spin" />
              ) : (
                <Play />
              )}
              {msg("校验并试跑")}
            </Button>
          </Toolbar>

          {trialTask.error && <Note error={trialTask.error} />}

          {trialOut && (
            <Stack>
              <Toolbar>
                <Status tone={trialOut.validRules > 0 ? "success" : "warning"}>
                  {msg("有效规则 {0} 条", trialOut.validRules)}
                </Status>
                {trialOut.invalidRules > 0 && (
                  <Status tone="danger">
                    {msg("拒绝规则 {0} 条", trialOut.invalidRules)}
                  </Status>
                )}
                <Status tone="info">
                  {msg(
                    "扫描 {0} 包 · {1} ms · 命中 {2} 条",
                    trialOut.packets,
                    trialOut.durationMs,
                    trialOut.alerts.length,
                  )}
                </Status>
              </Toolbar>

              {trialOut.diagnostics.length > 0 && (
                <pre className="fb-ndr-code">
                  {trialOut.diagnostics
                    .map(
                      (d) =>
                        `Line ${d.line || "?"} [${d.stage}] ${d.keyword ? d.keyword + ": " : ""}${d.message}`,
                    )
                    .join("\n")}
                </pre>
              )}

              {trialOut.alerts.length > 0 && (
                <pre className="fb-ndr-code">
                  {trialOut.alerts
                    .map(
                      (a) =>
                        `[${a.ruleId}] ${a.title} | ${formatEndpoint(a.srcIp, a.srcPort)} -> ${formatEndpoint(a.dstIp, a.dstPort)}`,
                    )
                    .join("\n")}
                </pre>
              )}
            </Stack>
          )}
        </Panel>
      </div>

      {editing && admin && (
        <RulesetEditorModal
          initial={editing === "new" ? undefined : editing}
          onClose={() => setEditing(undefined)}
          onSaved={async () => {
            setEditing(undefined);
            toast(msg("规则集已保存并完成热重载"));
            await loadRules();
            onRefresh();
          }}
        />
      )}
    </Stack>
  );
}

function RulesetEditorModal({
  initial,
  onClose,
  onSaved,
}: {
  initial?: NDRSuricataRuleset;
  onClose: () => void;
  onSaved: () => void;
}) {
  const [name, setName] = useState(initial?.name || "");
  const [desc, setDesc] = useState(initial?.description || "");
  const [enabled, setEnabled] = useState(initial ? initial.enabled : true);
  const [content, setContent] = useState(initial?.content || defaultTrialRule);
  const task = useTask();

  async function save() {
    await task.run(async () => {
      await api("ndr/ruleset", {
        action: "upsert",
        id: initial?.id || "",
        name: name.trim(),
        description: desc.trim(),
        kind: "custom",
        enabled,
        content,
      });
      onSaved();
    });
  }

  return (
    <WorkspaceModal
      wide
      title={initial ? msg("编辑自定义 Suricata 规则集") : msg("新建自定义 Suricata 规则集")}
      description={msg(
        "提交时将执行 Suricata 8 语法与关键字能力校验，通过后自动原子热重载生效。",
      )}
      onClose={onClose}
    >
      <Stack>
        <div className="fb-ndr-grid-2">
          <Field label={msg("规则集名称")}>
            {(props) => (
              <Input
                {...props}
                value={name}
                placeholder={msg("例如：业务内网横向防护规则")}
                onChange={(e) => setName(e.target.value)}
              />
            )}
          </Field>
          <Field label={msg("用途说明")}>
            {(props) => (
              <Input
                {...props}
                value={desc}
                placeholder={msg("选填，便于审计与交接")}
                onChange={(e) => setDesc(e.target.value)}
              />
            )}
          </Field>
        </div>

        <Field label={msg("Suricata .rules 规则正文")}>
          {(props) => (
            <textarea
              {...props}
              className="fb-ndr-textarea"
              style={{ minHeight: 200 }}
              value={content}
              onChange={(e) => setContent(e.target.value)}
            />
          )}
        </Field>

        <Toggle
          checked={enabled}
          onCheckedChange={setEnabled}
          label={msg("保存后立即启用该规则集")}
        />

        {task.error && <Note error={task.error} />}

        <Toolbar style={{ justifyContent: "flex-end" }}>
          <Button variant="outline" onClick={onClose} disabled={task.busy}>
            {msg("取消")}
          </Button>
          <Button
            onClick={() => void save()}
            disabled={task.busy || !name.trim() || !content.trim()}
          >
            {task.busy ? <RefreshCw className="animate-spin" /> : <Check />}
            {msg("校验并保存")}
          </Button>
        </Toolbar>
      </Stack>
    </WorkspaceModal>
  );
}
