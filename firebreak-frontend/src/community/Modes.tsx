import { useWebSettings, WebSettings, webName } from "./WebEntry";
import { useState } from "react";
import {
  ArrowLeft,
  ArrowRight,
  ArrowRightLeft,
  Check,
  ChevronRight,
  Globe2,
  Hexagon,
  Network,
  ShieldCheck,
  Waypoints,
} from "lucide-react";
import { msg } from "@/i18n";
import {
  Button,
  Input,
  Panel,
  Status,
  Toggle,
  WorkspaceModal,
} from "@/components/density";
import { current, api, type Site } from "./api";
import { Action, Heading, Note, useEdge, useTask } from "./ui";
import { modeView, type WorkMode } from "./mode";
import { Path } from "./ModePath";

const modes = ["waf", "honeypot"] as const;
const modeName = (mode: WorkMode) =>
  mode === "waf" ? msg("防护模式") : msg("纯蜜罐模式");
const modeDesc = (mode: WorkMode) =>
  mode === "waf"
    ? msg("检测进入网站的请求，按策略拦截，正常访问转发到业务上游。")
    : msg("只需选择监听端口，无需域名或上游。记录访问来源、会话与行为线索。");

export function ModeSwitch({ route }: { route: string }) {
  const { s } = useEdge();
  const { live, selected } = modeView(s, route);
  return (
    <nav aria-label={msg("运行模式")} className="ce-mode-switch">
      {modes.map((m) => {
        const Icon = m === "waf" ? ShieldCheck : Hexagon;
        return (
          <a
            href={live === m ? "#site" : "#site/" + m}
            key={m}
            aria-current={selected === m ? "page" : undefined}
            title={
              live === m ? msg("当前运行 · {0}", modeName(m)) : modeDesc(m)
            }
          >
            <Icon size={15} />
            {modeName(m)}
            {live === m && (
              <span className="ce-mode-dot" aria-label={msg("当前运行")} />
            )}
          </a>
        );
      })}
    </nav>
  );
}

export function ModeLink() {
  const { admin } = useEdge();
  return (
    <Button variant="outline" asChild>
      <a href="#site/modes">
        <ArrowRightLeft />
        {admin ? msg("切换模式") : msg("查看模式")}
      </a>
    </Button>
  );
}

export function ChooseMode() {
  const { s, admin } = useEdge();
  const { live } = modeView(s, "site");
  return (
    <div className="ce-mode-welcome ce-stack">
      <Heading
        title={msg("选择运行模式")}
        tag={
          live ? (
            <Status tone="success">
              {msg("当前运行 · {0}", modeName(live))}
            </Status>
          ) : (
            <Status tone="neutral">{msg("待配置")}</Status>
          )
        }
      >
        {live ? (
          <Button variant="outline" asChild>
            <a href="#site">
              <ArrowLeft />
              {msg("返回当前模式")}
            </a>
          </Button>
        ) : (
          <small className="ce-muted">
            {msg("业务入口")} <code>{s.listen}</code>
          </small>
        )}
      </Heading>
      <div className="ce-mode-choices">
        {modes.map((mode) => {
          const waf = mode === "waf",
            Icon = waf ? ShieldCheck : Hexagon;
          const running = live === mode;
          return (
            <a
              key={mode}
              href={running ? "#site" : "#site/" + mode}
              className="ce-mode-card"
              data-active={running}
            >
              <div className="ce-line">
                <Icon size={18} />
                <h2>{modeName(mode)}</h2>
                {running && <Status tone="success">{msg("当前运行")}</Status>}
              </div>
              <p>{modeDesc(mode)}</p>
              <Path mode={mode} active={running} />
              <div className="ce-mode-features">
                {(waf
                  ? [
                      msg("Nginx 自动接入"),
                      msg("手动反向代理"),
                      msg("SecVec 攻击检测"),
                    ]
                  : [
                      msg("本机 IP 即可启动"),
                      msg("全路径隔离"),
                      msg("会话追踪"),
                    ]
                ).map((f) => (
                  <span key={f}>
                    <Check size={14} />
                    {f}
                  </span>
                ))}
              </div>
              <strong>
                {running
                  ? waf
                    ? msg("防御态势")
                    : msg("蜜罐态势")
                  : !admin
                    ? msg("查看模式")
                    : live
                      ? msg("切换为{0}", modeName(mode))
                      : waf
                        ? msg("接入网站")
                        : msg("设置蜜罐入口")}
                <ArrowRight size={16} />
              </strong>
            </a>
          );
        })}
      </div>
      <Note>
        {admin
          ? msg(
              "单台 Edge 同时运行一种模式。在防护模式下，也可以为网站挂载局部蜜罐。",
            )
          : msg("请联系管理员设置运行模式。")}
      </Note>
    </div>
  );
}

export function ModeSetup({
  mode,
  manage,
}: {
  mode: WorkMode;
  manage: () => void;
}) {
  const { s, admin, reload, toast } = useEdge();
  const { host, active, trap } = current(s);
  const pure = mode === "honeypot";
  const web = useWebSettings(s);
  const nextListen = pure ? web.listen : s.defaultListen || s.listen;
  const firstSite = trap && host === "*";
  const [entry, setEntry] = useState(firstSite ? "" : host);
  const [origin, setOrigin] = useState(s.pausedWaf?.origin || "");
  const [enforce, setEnforce] = useState(s.pausedWaf?.enforce ?? true);
  const [check, setCheck] = useState<{ status?: number } | null>(null);
  const task = useTask();
  const hasMounts =
    s.mounts?.some((m) => m.path !== "/*" || !!m.auto || m.fault) ||
    s.edge.policy.decoyPath;
  const blocked = !!s.plan || !!hasMounts;
  const domain = pure ? "" : entry.trim();
  const target = modeName(mode);
  const params = {
    revision: s.edge.policy.revision,
    domain,
    mode,
    enforce: !pure && enforce,
    origin: pure ? "" : origin.trim(),
    ...(pure ? web.params : {}),
  };
  function probe() {
    void task.run(async () => {
      const r = await api<{ status?: number } | true>("admission", {
        action: "probe",
        ...params,
      });
      setCheck(r === true ? {} : r);
    });
  }
  function apply() {
    void task.run(async () => {
      const result = await api<Site>("admission", {
        action: "manual",
        ...params,
        confirm: true,
      });
      if (result.mode !== mode) throw Error(msg("未确认新模式，请刷新检查。"));
      await reload();
      setCheck(null);
      location.hash = "site";
      toast(msg("已启用{0}", target));
    });
  }
  const help = pure
    ? msg(
        "接受任意域名或 IP 的 HTTP 请求。已挂载的蜜罐包优先，其余路径由默认页面响应。",
      )
    : msg("先验证业务上游，再恢复请求转发。原有捕获记录保留。");
  return (
    <>
      <Heading
        title={active ? msg("切换为{0}", target) : msg("设置蜜罐入口")}
        tag={
          active ? (
            <Status tone="info">
              {msg("当前运行 · {0}", modeName(trap ? "honeypot" : "waf"))}
            </Status>
          ) : (
            <Status tone="neutral">{msg("未启用")}</Status>
          )
        }
      >
        <Button variant="outline" asChild>
          <a href="#site">
            <ArrowLeft />
            {active ? msg("返回当前模式") : msg("返回")}
          </a>
        </Button>
      </Heading>
      <div className="ce-mode-setup">
        <Panel
          title={pure ? msg("蜜罐入口") : msg("网站接入")}
          icon={<Globe2 />}
        >
          <div className="ce-stack ce-mode-form">
            {s.plan ? (
              <Note>
                {msg(
                  "Nginx 正在管理网站入口。请先结束接入计划或恢复原配置，再启用独立蜜罐。",
                )}
              </Note>
            ) : hasMounts ? (
              <Note>
                {msg("请先卸载额外挂载并关闭入口自动封禁，再切换模式。")}
              </Note>
            ) : null}
            {!pure && (
              <label>
                {msg("入口 IP 或域名")}
                <Input
                  readOnly={active && !firstSite}
                  disabled={!admin || task.busy}
                  value={entry}
                  onChange={(e) => {
                    setEntry(e.target.value);
                    task.clear();
                  }}
                  maxLength={253}
                />
              </label>
            )}
            {pure && (
              <WebSettings
                web={web}
                disabled={!admin || task.busy || blocked}
                onEdit={task.clear}
              />
            )}
            {!pure && admin && (
              <>
                <label>
                  {msg("业务上游")}
                  <Input
                    type="url"
                    value={origin}
                    disabled={task.busy || blocked}
                    onChange={(e) => {
                      setOrigin(e.target.value);
                      task.clear();
                    }}
                    placeholder="http://127.0.0.1:8080"
                  />
                </label>
                <Toggle
                  label={msg("拦截高可信攻击")}
                  checked={enforce}
                  disabled={task.busy || blocked}
                  onCheckedChange={setEnforce}
                />
                {s.pausedWaf && (
                  <small>{msg("已填入上次的上游和防护设置。")}</small>
                )}
              </>
            )}
            {active && pure && !blocked && (
              <Note>
                {msg(
                  "切换后，本站将停止回源，正常访客也会收到蜜罐响应。原防护配置将在本机保留。",
                )}
              </Note>
            )}
            {active && !pure && admin && !firstSite && (
              <small>
                {msg("需要更换域名或接入 Nginx 时，请先停用纯蜜罐。")}
              </small>
            )}
            {!check && <Note error={task.error} />}
            <div className="ce-line">
              {!admin ? (
                <Status tone="neutral">{msg("仅管理员可切换")}</Status>
              ) : blocked ? (
                s.plan ? (
                  active ? (
                    <Button variant="outline" onClick={manage}>
                      {msg("接入管理")}
                      <ChevronRight />
                    </Button>
                  ) : (
                    <Action to="site">{msg("处理接入计划")}</Action>
                  )
                ) : (
                  <Action to="trap/deploy">{msg("部署管理")}</Action>
                )
              ) : (
                <Button
                  disabled={
                    task.busy || (pure ? !web.valid : !domain || !origin.trim())
                  }
                  onClick={probe}
                >
                  {task.busy
                    ? msg("验证中…")
                    : pure
                      ? active
                        ? msg("检查并切换")
                        : msg("启动纯蜜罐")
                      : msg("验证业务上游")}
                  <ArrowRight />
                </Button>
              )}
              {admin && trap && (
                <Button variant="outline" onClick={manage}>
                  {msg("蜜罐入口管理")}
                </Button>
              )}
            </div>
          </div>
        </Panel>
        <Panel title={msg("请求去向")} icon={<Waypoints />}>
          <div className="ce-mode-illustration">
            <Path mode={mode} />
          </div>
          <div className="ce-mode-target">
            <Network size={15} />
            <span>{msg("业务入口")}</span>
            <code>{nextListen}</code>
          </div>
          {pure && (
            <div className="ce-mode-target">
              <ShieldCheck size={15} />
              <span>{msg("管理端 · 仅本机")}</span>
              <code>{location.host}</code>
            </div>
          )}
          <p className="ce-muted">{help}</p>
        </Panel>
      </div>
      {check && (
        <WorkspaceModal
          title={active ? msg("切换为{0}？", target) : msg("启动纯蜜罐？")}
          description={
            pure
              ? nextListen + " · " + webName(web.page)
              : domain + " · " + nextListen
          }
          onClose={() => {
            if (!task.busy) {
              setCheck(null);
              task.clear();
            }
          }}
        >
          <div className="ce-stack fb-density">
            {nextListen !== s.listen && (
              <Note>{msg("切换后监听 {0}，管理端保持不变。", nextListen)}</Note>
            )}
            {check.status !== undefined && (
              <Status tone={check.status >= 400 ? "warning" : "info"}>
                {msg("上游响应")} HTTP {check.status}
              </Status>
            )}
            {check.status !== undefined && check.status >= 400 && (
              <Note>
                {msg(
                  "已连接到上游，根路径返回非成功状态，请确认符合业务预期。",
                )}
              </Note>
            )}
            <p>
              {pure
                ? active
                  ? msg(
                      "此操作将停止向原网站转发请求，所有路径改由隔离蜜罐响应。请确认当前入口允许中断业务。",
                    )
                  : msg(
                      "启动后接受任意域名或 IP 的 HTTP 请求，管理端仅限本机访问。",
                    )
                : msg(
                    "匹配该入口的请求将转发至 {0}，防护状态为{1}。",
                    origin.trim(),
                    enforce ? msg("拦截模式") : msg("仅观察"),
                  )}
            </p>
            <Note error={task.error} />
            <div className="ce-line">
              <Button
                variant="outline"
                disabled={task.busy}
                onClick={() => {
                  setCheck(null);
                  task.clear();
                }}
              >
                {msg("取消")}
              </Button>
              <Button
                variant={pure && active ? "destructive" : "default"}
                disabled={task.busy || !admin || blocked}
                onClick={apply}
              >
                <ArrowRightLeft />
                {task.busy
                  ? msg("切换中…")
                  : active
                    ? msg("确认切换为{0}", target)
                    : msg("确认启动")}
              </Button>
            </div>
          </div>
        </WorkspaceModal>
      )}
    </>
  );
}
