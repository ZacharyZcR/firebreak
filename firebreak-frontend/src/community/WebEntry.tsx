import { useState } from "react";
import { Check, Copy, ExternalLink, Globe2, Settings2 } from "lucide-react";
import { Button, Input, NativeSelect } from "@/components/density";
import { msg } from "@/i18n";
import type { Snapshot, WebPage } from "./api";
import { portOf, webTarget, initialBind } from "./mode";
import { useEdge } from "./ui";

const pages = ["spring", "php", "docs"] as const;
export function webName(page: WebPage = "docs") {
  return page === "spring"
    ? "Spring Whitelabel"
    : page === "php"
      ? "PHP Info"
      : msg("文档维护");
}
function response(page: WebPage) {
  return page === "spring" ? "HTTP 404" : "HTTP 200";
}
export function useWebSettings(s: Snapshot) {
  const base = s.defaultListen || s.listen;
  const policy = s.edge.policy;
  // Keep existing JSON deployments unchanged until an admin opts in.
  const initial =
    policy.mode === "honeypot" ? policy.webPage || "docs" : "spring";
  const [page, setPage] = useState<WebPage>(initial);
  const baseBind = base.slice(0, base.lastIndexOf(":"));
  const [bind, setBind] = useState(initialBind(s));
  const [port, setPort] = useState(portOf(s.listen));
  const valid = /^[1-9]\d{0,4}$/.test(port) && Number(port) <= 65535;
  const listen = (bind || baseBind) + ":" + (valid ? port : "—");
  return {
    page,
    setPage,
    bind,
    setBind,
    baseBind,
    port,
    setPort,
    valid,
    listen,
    dirty: page !== initial || listen !== s.listen,
    params: {
      webBind: bind,
      webPage: page,
      webPort: port === portOf(base) ? 0 : Number(port),
    },
  };
}

export function WebSettings({
  web,
  disabled,
  onEdit,
}: {
  web: ReturnType<typeof useWebSettings>;
  disabled: boolean;
  onEdit: () => void;
}) {
  const { s } = useEdge();
  const target = webTarget(web.listen, s.localProxy);
  return (
    <div className="ce-web-form">
      <div className="ce-web-port">
        <label>
          {msg("监听范围")}
          <NativeSelect
            value={web.bind}
            disabled={disabled || s.localProxy}
            onChange={(e) => {
              web.setBind(e.target.value as typeof web.bind);
              onEdit();
            }}
          >
            {s.localProxy ? (
              <option value="">{msg("本机代理")}</option>
            ) : (
              <>
                <option value="0.0.0.0">{msg("全部 IPv4 接口")}</option>
                <option value="127.0.0.1">{msg("仅本机")}</option>
                {web.baseBind !== "127.0.0.1" && web.baseBind !== "0.0.0.0" && (
                  <option value="">
                    {msg("启动配置")} · {web.baseBind}
                  </option>
                )}
              </>
            )}
          </NativeSelect>
        </label>
        <label>
          {msg("监听端口")}
          <Input
            value={web.port}
            inputMode="numeric"
            maxLength={5}
            disabled={disabled}
            aria-invalid={!web.valid}
            onChange={(e) => {
              web.setPort(e.target.value);
              onEdit();
            }}
          />
        </label>
        <div>
          <span>{msg("监听地址")}</span>
          <code>{web.listen}</code>
        </div>
      </div>
      {!web.valid && (
        <span role="alert">{msg("监听端口应为 1 到 65535 的整数")}</span>
      )}
      <p>
        {s.localProxy
          ? msg("由本机反向代理转发，更换端口后需同步调整代理配置。")
          : target.restricted
            ? msg("仅本机可连接，接受任意 Host。")
            : msg(
                "无需绑定域名。通过服务器 IP 或指向它的域名访问，管理端仍仅限本机。",
              )}
      </p>
      <fieldset disabled={disabled}>
        <legend>{msg("默认响应页面")}</legend>
        <div className="ce-web-options">
          {pages.map((id) => (
            <label key={id} data-active={web.page === id}>
              <input
                type="radio"
                name="web-page"
                value={id}
                checked={web.page === id}
                onChange={() => {
                  web.setPage(id);
                  onEdit();
                }}
              />
              <span aria-hidden className={"ce-web-mini ce-mini-" + id}>
                {id === "spring" ? (
                  <>
                    <b>Whitelabel Error Page</b>
                    <i />
                    <i />
                  </>
                ) : id === "php" ? (
                  <>
                    <b>PHP Version 8.2.24</b>
                    <i />
                    <i />
                    <i />
                  </>
                ) : (
                  <code>
                    {
                      '{\n  "service": "documentation",\n  "status": "maintenance"\n}'
                    }
                  </code>
                )}
              </span>
              <strong>{webName(id)}</strong>
              <span>
                {response(id)} · {id === "docs" ? "JSON" : "HTML"}
              </span>
              {web.page === id && <Check aria-hidden size={14} />}
            </label>
          ))}
        </div>
      </fieldset>
      <p>
        {web.page === "spring"
          ? msg("模拟 Spring 默认错误页，返回 404 表示蜜罐正常响应。")
          : web.page === "php"
            ? msg("模拟 phpinfo() 信息页，内容为固定示例，不读取本机配置。")
            : msg("以 JSON 返回文档服务维护状态。")}
      </p>
      {web.valid && target.direct && (
        <div className="ce-web-url">
          <Globe2 size={14} />
          <span>{msg("本机验证地址")}</span>
          <code>{target.url}</code>
        </div>
      )}
      <p>{msg("已挂载的蜜罐包优先响应，其他路径使用默认页面。")}</p>
    </div>
  );
}

export function WebEntry({
  manage,
  verify,
}: {
  manage: () => void;
  verify: () => void;
}) {
  const { s, admin, toast } = useEdge();
  const page = s.edge.policy.webPage || "docs";
  const { url, restricted, direct } = webTarget(s.listen, s.localProxy);
  return (
    <div className="ce-web-entry">
      <strong>
        <Globe2 size={16} />
        {msg("Web 蜜罐")}
      </strong>
      {direct ? (
        <div className="ce-web-open">
          <a
            className="ce-link"
            href={url}
            title={msg("访问蜜罐并记录本次请求")}
            target="_blank"
            rel="noreferrer"
          >
            <code>{url}</code>
            <ExternalLink size={13} />
          </a>
          <Button
            variant="ghost"
            size="icon-sm"
            title={msg("复制访问地址")}
            aria-label={msg("复制访问地址")}
            onClick={async () => {
              try {
                await navigator.clipboard.writeText(url);
                toast(msg("已复制访问地址"));
              } catch {
                toast(msg("请手动复制访问地址"));
              }
            }}
          >
            <Copy />
          </Button>
        </div>
      ) : (
        <button type="button" className="ce-link" onClick={verify}>
          {msg("在本机验证")}
        </button>
      )}
      <span className="ce-web-bind">
        {s.localProxy
          ? msg("本机代理")
          : restricted
            ? msg("本机监听")
            : msg("监听地址")}{" "}
        <code>{s.listen}</code>
      </span>
      <span className="ce-web-default">
        {msg("默认响应")} <b>{webName(page)}</b>
        <code>{response(page)}</code>
      </span>
      {admin && (
        <Button variant="outline" onClick={manage}>
          <Settings2 />
          {msg("入口设置")}
        </Button>
      )}
    </div>
  );
}
