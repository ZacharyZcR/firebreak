import { WebEntry, webName } from "./WebEntry";
import { lazy, Suspense, useRef, useState } from "react";
import {
  Activity,
  ChevronRight,
  ClipboardCopy,
  Hexagon,
  Route,
  Terminal,
} from "lucide-react";
import {
  Button,
  Panel,
  Status,
  WorkspaceModal,
  Meter,
} from "@/components/density";
import { msg, locale } from "@/i18n";
import { current, date, num } from "./api";
import { Heading, Metrics, useEdge, useLoad, Note, useTask } from "./ui";
import { Captures } from "./Captures";
import { ModeLink } from "./Modes";
import { Path } from "./ModePath";
import { verificationTargets, type Template } from "./traps";

import { Range, type Period, type Analysis, type Group } from "./insights";
const LocalMap = lazy(() => import("./LocalMap"));

type Overview = Pick<Analysis, "places" | "geo"> & {
  period: Period;
  topPaths: Group[];
  total: number;
  sources: number;
  sessions: number;
  paths: number;
  last: number;
  important: number;
  buckets: { start: number; hits: number; important: number }[];
};
function VerifyEntry({ close }: { close: () => void }) {
  const { s, toast } = useEdge(),
    task = useTask();
  const command = verificationTargets(
    current(s).host,
    "/*",
    s.listen,
    undefined,
    { localProxy: s.localProxy },
  ).find((t) => t.id === "local")?.command;
  return (
    <WorkspaceModal
      title={msg("验证入口")}
      description={s.listen}
      onClose={close}
    >
      <div className="ce-stack fb-density">
        <Path mode="honeypot" active />
        <div className="ce-mode-target">
          <span>{msg("默认响应")}</span>
          <a className="ce-link" href="#trap/mounts?mount=%2F*">
            {webName(s.edge.policy.webPage)} · {msg("所有路径 · 不回源")}
            <ChevronRight size={14} />
          </a>
        </div>
        <p>
          {msg(
            "在 Edge 本机执行以下命令，随后刷新捕获记录。该请求会留下一条真实访问记录。",
          )}
        </p>
        <code className="ce-mode-command">{command}</code>
        <Note error={task.error} />
        <div className="ce-line">
          <Button
            disabled={!command || task.busy}
            onClick={() =>
              void task.run(async () => {
                await navigator.clipboard.writeText(command!);
                toast(msg("已复制 cURL"));
                close();
              })
            }
          >
            <ClipboardCopy />
            {msg("复制 cURL")}
          </Button>
          <Button variant="outline" asChild>
            <a href="#trap/sessions">{msg("查看捕获记录")}</a>
          </Button>
        </div>
      </div>
    </WorkspaceModal>
  );
}

function CaptureTrend({
  data,
  verify,
}: {
  data?: Overview;
  verify: () => void;
}) {
  const [hover, focus] = useState<number>();
  if (!data) return null;
  if (!data.total)
    return (
      <div className="ce-mode-wait">
        <Activity size={22} />
        <strong>{msg("当前时段暂无捕获")}</strong>
        <small>{msg("可扩大时间范围，或验证蜜罐入口。")}</small>
        <Button variant="outline" onClick={verify}>
          <Terminal />
          {msg("验证入口")}
        </Button>
      </div>
    );
  const max = Math.max(1, ...data.buckets.map((v) => v.hits));
  const cap = Math.max(4, Math.ceil(max / 4) * 4);
  const b = hover === undefined ? undefined : data.buckets[hover];
  const tickEvery =
    data.period === "7d" ? 8 : Math.ceil(data.buckets.length / 4);
  const format = (start: number) =>
    new Date(start).toLocaleString(
      locale(),
      data.period === "7d"
        ? { month: "2-digit", day: "2-digit" }
        : { hour: "2-digit", minute: "2-digit", hour12: false },
    );
  const describe = (v: Overview["buckets"][number]) =>
    msg(
      "{0} 起 · 捕获 {1} · 重点 {2}",
      new Date(v.start).toLocaleString(locale(), {
        month: "2-digit",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
        hour12: false,
      }),
      num(v.hits),
      num(v.important),
    );
  return (
    <div className="ce-capture-trend">
      <div className="ce-mode-legend">
        <span>{msg("捕获次数")}</span>
        <span>{msg("重点线索")}</span>
        <small>
          {b ? describe(b) : msg("最近捕获 · {0}", date(data.last))}
        </small>
      </div>
      <div className="ce-mode-chart">
        <div className="ce-mode-axis">
          {[4, 3, 2, 1, 0].map((i) => (
            <span key={i}>{num((cap * i) / 4)}</span>
          ))}
        </div>
        <div
          className="ce-mode-bars"
          onMouseLeave={() => focus(undefined)}
          onBlur={() => focus(undefined)}
        >
          {data.buckets.map((v, i) => (
            <div
              key={i}
              tabIndex={i === 0 ? 0 : -1}
              role="img"
              aria-label={describe(v)}
              onFocus={() => focus(i)}
              onMouseEnter={() => focus(i)}
              onKeyDown={(e) => {
                if (e.key === "ArrowLeft" || e.key === "ArrowRight") {
                  e.preventDefault();
                  const node =
                    e.key === "ArrowLeft"
                      ? e.currentTarget.previousElementSibling
                      : e.currentTarget.nextElementSibling;
                  if (node instanceof HTMLElement) node.focus();
                }
              }}
            >
              <svg viewBox="0 0 20 100" preserveAspectRatio="none" aria-hidden>
                <rect
                  x="3"
                  y={100 - (100 * v.hits) / cap}
                  width="14"
                  height={(100 * v.hits) / cap}
                  rx="1.5"
                />
                <rect
                  x="3"
                  y={100 - (100 * v.important) / cap}
                  width="14"
                  height={(100 * v.important) / cap}
                  rx="1.5"
                />
              </svg>
              {i % tickEvery === 0 && <small>{format(v.start)}</small>}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

export function TrapHome({ manage }: { manage: () => void }) {
  const { s, at } = useEdge(),
    { host } = current(s);
  const [verify, setVerify] = useState(false);
  const [period, range] = useState<Period>("7d");
  const [path, selectPath] = useState("");
  const records = useRef<HTMLDivElement>(null);
  const {
    data: overview,
    notice,
    reload,
  } = useLoad<Overview>(
    "trap-overview?site=" + encodeURIComponent(host) + "&period=" + period,
    at,
  );
  const data = overview?.period === period ? overview : undefined;
  const located =
    data?.places?.reduce(
      (sum, p) => sum + (p.country.length === 2 ? p.requests : 0),
      0,
    ) ?? 0;
  const mapData = data && {
    places: data.places,
    geo: data.geo,
    requests: data.total,
  };
  const interval =
    period === "7d"
      ? msg("每 6 小时")
      : period === "24h"
        ? msg("每 30 分钟")
        : msg("每分钟");
  const templates = useLoad<Template[]>("traps");
  const mounts = s.mounts || [];
  const faults = mounts.filter((m) => m.fault);
  return (
    <>
      <Heading
        title={msg("蜜罐态势")}
        tag={
          <>
            <Status tone={faults.length ? "warning" : "success"}>
              {faults.length ? msg("配置需核对") : msg("全路径隔离")}
            </Status>
            <span className="ce-site-name">{msg("任意 IP / 域名")}</span>
          </>
        }
      >
        <small className="ce-optional">
          {msg("{0} 更新", new Date(at).toLocaleTimeString(locale()))}
        </small>
        <Range
          value={period}
          change={(v) => {
            range(v);
            selectPath("");
          }}
        />
        <ModeLink />
        <Button variant="outline" onClick={() => setVerify(true)}>
          <Terminal />
          {msg("验证入口")}
        </Button>
        <Button asChild>
          <a href="#trap/deploy">
            <Hexagon />
            {msg("部署管理")}
          </a>
        </Button>
      </Heading>
      <WebEntry manage={manage} verify={() => setVerify(true)} />
      {notice}
      <Metrics
        items={[
          [
            msg("捕获次数"),
            num(data?.total),
            msg("GeoIP 已定位 {0}", num(located)),
          ],
          [msg("来源 IP 数"), num(data?.sources), msg("按来源去重")],
          [msg("交互会话"), num(data?.sessions), msg("按会话去重")],
          [msg("访问路径"), num(data?.paths), msg("按路径去重")],
          [msg("重点线索"), num(data?.important), msg("含重点线索的记录")],
        ]}
      />
      <div className="ce-board ce-honey-board">
        <Suspense
          fallback={
            <div className="ce-map-loading">{msg("正在加载本地地图…")}</div>
          }
        >
          <LocalMap key={host} data={mapData} host={s.listen} honeypot />
        </Suspense>
        <div className="ce-board-actions">
          <Panel
            title={msg("捕获趋势")}
            icon={<Activity />}
            actions={<small>{interval}</small>}
          >
            <CaptureTrend data={data} verify={() => setVerify(true)} />
          </Panel>
          <Panel
            className="ce-paths"
            title={msg("高频路径")}
            icon={<Route />}
            actions={
              <a className="ce-link" href="#trap/deploy">
                <Hexagon size={13} />
                {msg("已挂载 ")}
                {num(mounts.length)} / 3 <ChevronRight size={14} />
              </a>
            }
          >
            {data?.topPaths.map((row) => (
              <button
                key={row.name}
                aria-pressed={path === row.name}
                title={msg("查看 {0} 的捕获记录", row.name)}
                onClick={() => {
                  const next = path === row.name ? "" : row.name;
                  selectPath(next);
                  if (next)
                    records.current?.scrollIntoView({ block: "nearest" });
                }}
              >
                <code className="ce-ellipsis">{row.name}</code>
                <Meter
                  label={row.name}
                  value={row.hits}
                  max={data.topPaths[0].hits}
                  tone="warning"
                />
                <b>{num(row.hits)}</b>
                <small>{((100 * row.hits) / data.total).toFixed(1)}%</small>
                <ChevronRight size={13} />
              </button>
            ))}
            {data && !data.total && (
              <div className="ce-mode-wait">
                <Path mode="honeypot" active />
                <small>
                  {msg(
                    "接受任意域名或 IP 的 HTTP 请求。已挂载的蜜罐包优先，其余路径由默认页面响应。",
                  )}
                </small>
              </div>
            )}
          </Panel>
        </div>
      </div>
      {templates.notice}
      <div ref={records} className="ce-stack ce-home-records">
        {templates.data && (
          <Captures
            mountPath=""
            all={templates.data}
            home={{
              period,
              path,
              clear: () => selectPath(""),
              refresh: reload,
            }}
          />
        )}
      </div>
      {verify && <VerifyEntry close={() => setVerify(false)} />}
    </>
  );
}
