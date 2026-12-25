import { msg } from "@/i18n";
import { useState } from "react";
import { FlaskConical, Play, ShieldBan } from "lucide-react";
import {
  Button,
  NativeSelect,
  Panel,
  Status,
  Toggle,
} from "@/components/density";
import { api, type TrapPolicy, type Mount } from "./api";
import {
  triggerTitle,
  templateName,
  clueTitle,
  importantClue,
  highSeverity,
  reportTriggers,
  duration,
  request,
  signals,
  trialSignals,
  type Clue,
  type Template,
  type Outcome,
} from "./traps";
import { Note, useEdge, useTask } from "./ui";

type PolicyProps = {
  value?: TrapPolicy;
  onChange: (v?: TrapPolicy) => void;
};
export function PolicyFields({ value, onChange }: PolicyProps) {
  const byReport = !value?.signals.some((v) => signals.includes(v));
  const triggers = byReport ? reportTriggers : signals;
  return (
    <div className="ce-stack ce-trigger">
      <div className="ce-line">
        <Toggle
          label={msg("敏感线索立即封禁")}
          checked={!!value}
          onCheckedChange={(on) =>
            onChange(
              on
                ? {
                    minutes: 60,
                    signals: byReport
                      ? ["anomaly", "high"]
                      : signals.slice(0, 2),
                  }
                : undefined,
            )
          }
        />
        <span className="ce-spacer" />
        {value ? (
          <NativeSelect
            aria-label={msg("自动封禁时长")}
            value={value.minutes}
            onChange={(e) =>
              onChange({ ...value, minutes: Number(e.target.value) })
            }
          >
            {Array.from(
              new Set([1, 15, 60, 360, 1440, 10080, 43200, value.minutes]),
            ).map((m) => (
              <option key={m} value={m}>
                {duration(m)}
              </option>
            ))}
          </NativeSelect>
        ) : (
          <Status>{msg("仅记录")}</Status>
        )}
      </div>
      {value && (
        <>
          <div
            role="group"
            aria-label={msg("触发封禁的线索")}
            className="ce-line ce-signal-options"
          >
            {triggers.map((v) => (
              <label className="ce-check" key={v}>
                <input
                  type="checkbox"
                  checked={value.signals.includes(v)}
                  onChange={(e) =>
                    onChange({
                      ...value,
                      signals: e.target.checked
                        ? [...value.signals, v]
                        : value.signals.filter((x) => x !== v),
                    })
                  }
                />
                {triggerTitle(v)}
              </label>
            ))}
          </div>
          {!value.signals.length ? (
            <Note error={msg("至少选择一种触发线索")} />
          ) : (
            <small>
              {byReport
                ? msg(
                    "命中任一勾选项时封禁，高风险指脚本标记 severity 为 high 或 critical。",
                  )
                : msg("兼容规则需要脚本上报认证尝试并命中所选字段。")}{" "}
              {msg(
                "本次请求返回 403，当前来源 IP 加入本站黑名单。白名单和回环地址豁免。",
              )}
            </small>
          )}
        </>
      )}
    </div>
  );
}

export function Reports({ reports }: { reports: Clue[] }) {
  return (
    <div className="ce-yak-reports">
      {reports.map((r, i) => {
        const title = clueTitle(r);
        const entries = Object.entries(r.fields || {}).filter(
          ([, v]) => v !== "",
        );
        return (
          <article key={i}>
            <div className="ce-line">
              <Status tone={importantClue(r) ? "warning" : "info"}>
                {triggerTitle(r.kind)}
              </Status>
              {title !== triggerTitle(r.kind) && <b>{title}</b>}
              <code>{r.kind}</code>
            </div>
            {r.notes && r.notes !== title && <span>{r.notes}</span>}
            {!!entries.length && (
              <dl>
                {entries.map(([key, value]) => (
                  <div key={key}>
                    <dt>{key}</dt>
                    <dd>{value}</dd>
                  </div>
                ))}
              </dl>
            )}
          </article>
        );
      })}
      {!reports.length && <small>{msg("本次访问没有 Yak 上报。")}</small>}
    </div>
  );
}

type TrialProps = { source?: string; policy?: TrapPolicy; preview?: Outcome };
export function Trial({ source, policy, preview }: TrialProps) {
  const task = useTask();
  const [method, setMethod] = useState(preview ? "GET" : "POST");
  const [hint, choose] = useState(preview ? "" : signals[0]);
  const [last, show] = useState<{ signature: string; result: Outcome }>();
  const signature = JSON.stringify([method, hint, source]);
  const result =
    last?.signature === signature
      ? last.result
      : method === "GET" && !hint
        ? preview
        : undefined;
  const labels = hint ? hint.split("、") : [];
  const eligible = result?.reports.some(importantClue);
  const matches =
    policy &&
    result?.reports.some(
      (r) =>
        policy.signals.includes(r.kind) ||
        (highSeverity(r) && policy.signals.includes("high")) ||
        (r.kind === "credential" &&
          labels.some((v) => policy.signals.includes(v))),
    )
      ? policy
      : undefined;
  function run() {
    void task.run(async () => {
      const r = await api<Outcome>("trap", {
        action: "test",
        source,
        trial: { method, signals: labels },
      });
      show({ signature, result: r });
    });
  }
  return (
    <Panel
      icon={<FlaskConical />}
      title={source ? msg("离线试跑") : msg("诱导响应")}
      className="ce-trial"
      actions={<small>{source ? msg("不写入捕获与名单") : "GET"}</small>}
    >
      {source && (
        <div className="ce-line ce-trial-form">
          <NativeSelect
            aria-label={msg("试跑方法")}
            value={method}
            onChange={(e) => {
              setMethod(e.target.value);
              task.clear();
            }}
          >
            {["GET", "POST", "HEAD", "PUT", "PATCH", "DELETE", "OPTIONS"].map(
              (m) => (
                <option key={m}>{m}</option>
              ),
            )}
          </NativeSelect>
          <NativeSelect
            aria-label={msg("模拟线索")}
            value={hint}
            onChange={(e) => {
              choose(e.target.value);
              task.clear();
            }}
          >
            <option value="">{msg("无敏感字段")}</option>
            {trialSignals.map((v) => (
              <option key={v} value={v}>
                {v.split("、").map(triggerTitle).join(msg("、"))}
              </option>
            ))}
          </NativeSelect>
          <Button
            variant="outline"
            size="sm"
            onClick={run}
            disabled={task.busy || !source.trim()}
          >
            <Play />
            {task.busy ? msg("试跑中") : msg("试跑")}
          </Button>
        </div>
      )}
      <Note error={task.error} />
      {!task.error && result ? (
        <div className="ce-stack ce-trial-result" aria-live="polite">
          <div className="ce-line">
            <Status
              tone={
                matches ? "danger" : result.code >= 400 ? "neutral" : "success"
              }
            >
              {method} · HTTP {matches ? 403 : result.code}
            </Status>
            {matches ? (
              <strong className="ce-warn">
                {msg("将封禁 ")}
                {duration(matches.minutes)}
              </strong>
            ) : (
              <small>{result.mime.split(";")[0]}</small>
            )}
          </div>
          <Reports reports={result.reports} />
          <pre className="ce-trap-wire ce-json-reply">
            {method === "HEAD"
              ? msg("只返回响应头")
              : matches
                ? "Forbidden"
                : result.reply || msg("无响应正文")}
          </pre>
          {source && (
            <small>
              {matches
                ? msg("模拟非豁免来源，封禁将覆盖脚本响应。")
                : eligible
                  ? policy
                    ? msg("本次线索未勾选，不触发封禁。")
                    : msg("脚本已上报重点线索，挂载时可设置自动封禁。")
                  : msg("本次没有可触发封禁的上报。")}
            </small>
          )}
        </div>
      ) : (
        !task.error && (
          <small>
            {msg("选择模拟场景后点击试跑，查看响应和脚本上报的线索。")}
          </small>
        )
      )}
    </Panel>
  );
}

export function MountedPolicy({
  mount,
  template,
}: {
  mount: Mount;
  template?: Template;
}) {
  const { s, admin, toast, reload } = useEdge();
  const [policy, set] = useState(mount.auto);
  const task = useTask();
  const dirty = JSON.stringify(policy) !== JSON.stringify(mount.auto);
  function save() {
    void task.run(async () => {
      await request(s, mount, "policy", policy);
      await reload();
      toast(
        policy
          ? msg("已启用敏感线索封禁")
          : msg("已改为仅记录，已生效的名单保留至到期"),
      );
    });
  }
  return (
    <div className={template?.bundle ? "ce-stack" : "ce-mount-setup"}>
      <Panel
        icon={<ShieldBan />}
        title={msg("封禁联动")}
        actions={<small>{template && templateName(template)}</small>}
      >
        {admin ? (
          <>
            <PolicyFields value={policy} onChange={set} />
            {!policy && (
              <small>
                {msg(
                  "当前仅记录交互和脚本上报。开启后由本站黑名单统一管理，关闭联动不会解除已生效的封禁。",
                )}
              </small>
            )}
            <Note error={task.error} />
            <div className="ce-line">
              <Button
                disabled={!dirty || task.busy || policy?.signals.length === 0}
                onClick={save}
              >
                {dirty && policy ? msg("确认启用封禁") : msg("保存设置")}
              </Button>
              {dirty ? (
                <Button
                  variant="ghost"
                  onClick={() => {
                    set(mount.auto);
                    task.clear();
                  }}
                >
                  {msg("取消修改")}
                </Button>
              ) : (
                <a className="ce-link" href="#access">
                  {msg("查看黑白名单")}
                </a>
              )}
            </div>
          </>
        ) : (
          <p>
            {policy
              ? policy.signals.map(triggerTitle).join(msg("、")) +
                msg(" · 封禁 ") +
                duration(policy.minutes)
              : msg("仅记录")}
          </p>
        )}
      </Panel>
      {template && !template.bundle && (
        <Trial
          source={template.source}
          preview={template.preview}
          policy={policy}
        />
      )}
    </div>
  );
}
