import { useState } from "react";
import { ArrowLeftRight } from "lucide-react";
import { Button, Status, WorkspaceModal } from "@/components/density";
import { api, current, type Plan } from "./api";
import { Note, useEdge, useTask } from "./ui";

// A status describes the live site. Historical actions never change with it.
export function ProtectionMode({ engine = false }: { engine?: boolean }) {
  const { s, admin } = useEdge();
  const { host, active, trap, enforce } = current(s);
  if (engine && !s.engine?.enabled)
    return <Status tone="neutral">引擎未启用</Status>;
  if (!active || trap || s.plan?.observation === "nginx-log")
    return (
      <Status tone="neutral">{engine ? "未接入 WAF" : "仅日志观察"}</Status>
    );
  const label = (engine ? "SecVec " : "") + (enforce ? "拦截中" : "仅观察");
  const status = <Status tone={enforce ? "success" : "info"}>{label}</Status>;
  if (!admin) return status;
  return (
    <ModeSwitch
      key={[
        host,
        s.edge.policy.revision,
        s.plan?.id,
        s.plan?.updatedAt,
        enforce,
      ].join("/")}
      label={label}
    >
      {status}
    </ModeSwitch>
  );
}

function ModeSwitch({
  label,
  children,
}: {
  label: string;
  children: React.ReactNode;
}) {
  const { s, reload, toast } = useEdge();
  const { host, enforce } = current(s);
  const [open, show] = useState(false);
  const task = useTask();
  const target = enforce ? "仅观察" : "拦截模式";
  const close = () => {
    if (!task.busy) show(false);
  };
  const apply = () =>
    void task.run(async () => {
      const result = await api<Plan>("admission", {
        action: "mode",
        domain: host,
        revision: s.edge.policy.revision,
        planId: s.plan?.id,
        updatedAt: s.plan?.updatedAt,
        enforce: !enforce,
        confirm: true,
      });
      if (result.error) throw Error(result.error);
      show(false);
      toast(host + " 已切换为" + target);
      reload();
    });
  return (
    <>
      <button
        type="button"
        className="ce-mode-switch"
        aria-haspopup="dialog"
        aria-label={label + "，切换防护模式"}
        title={"切换为" + target}
        onClick={() => {
          task.clear();
          show(true);
        }}
      >
        {children}
        <ArrowLeftRight size={13} />
      </button>
      {open && (
        <WorkspaceModal
          title={"切换为" + target + "？"}
          description={
            host + " · " + (enforce ? "拦截模式" : "仅观察") + " → " + target
          }
          onClose={close}
        >
          <div className="ce-stack ce-protection-confirm fb-density">
            <p>
              {enforce
                ? "新请求仍会检测并记录。SecVec 和已启用的自定义规则将停止拦截。"
                : "SecVec 将拦截达到门槛的高可信攻击。已启用的自定义规则按各自配置执行。"}
              手动 IP 封禁保持生效，历史记录不变。
            </p>
            <Note error={task.error} />
            <div className="ce-line">
              <Button variant="outline" disabled={task.busy} onClick={close}>
                取消
              </Button>
              <Button
                variant={enforce ? "destructive" : "default"}
                disabled={task.busy}
                onClick={apply}
              >
                {task.busy ? "切换中…" : "确认切换为" + target}
              </Button>
            </div>
          </div>
        </WorkspaceModal>
      )}
    </>
  );
}
