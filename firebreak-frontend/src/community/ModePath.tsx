import { msg } from "@/i18n";
import { IconDevice } from "./ui";
import type { WorkMode } from "./mode";
export function Path({
  mode,
  active = false,
}: {
  mode: WorkMode | "nginx";
  active?: boolean;
}) {
  return (
    <div className={"ce-path" + (active ? " connected" : "")}>
      <div>
        <IconDevice kind="internet" />
        <b>{msg("客户端")}</b>
      </div>
      <span />
      <div>
        <IconDevice kind={mode === "nginx" ? "nginx" : "edge"} />
        <b>{mode === "nginx" ? "Nginx" : "Edge"}</b>
      </div>
      <span />
      <div>
        <IconDevice
          kind={
            mode === "honeypot" ? "honeypot" : mode === "nginx" ? "edge" : "web"
          }
        />
        <b>
          {mode === "honeypot"
            ? msg("隔离响应")
            : mode === "nginx"
              ? "Edge"
              : msg("业务服务")}
        </b>
      </div>
      {mode === "nginx" && (
        <>
          <span />
          <div>
            <IconDevice kind="web" />
            <b>{msg("原站")}</b>
          </div>
        </>
      )}
    </div>
  );
}
