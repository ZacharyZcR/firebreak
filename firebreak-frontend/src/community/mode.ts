import type { Snapshot } from "./api";
export type WorkMode = "waf" | "honeypot";

export function modeView(s: Snapshot, route: string) {
  const active = s.plan ? s.plan.state === "active" : !!s.edge.policy.site;
  const live: WorkMode | undefined = !active
    ? undefined
    : !s.plan && s.edge.policy.mode === "honeypot"
      ? "honeypot"
      : "waf";
  const selected =
    route === "site/honeypot"
      ? "honeypot"
      : route === "site/waf" ||
          route === "site/manual" ||
          route === "site/nginx"
        ? "waf"
        : live;
  return { live, selected };
}

// A wildcard bind address is not a destination. Use loopback on the Edge.
export function listenerHost(listen: string) {
  const host = listen
    .substring(0, listen.lastIndexOf(":"))
    .replace(/^\[|\]$/g, "");
  if (host === "::") return "::1";
  return !host || host === "0.0.0.0" ? "127.0.0.1" : host;
}

export function portOf(listen: string) {
  return listen.slice(listen.lastIndexOf(":") + 1);
}

export function webTarget(listen: string, proxy = false) {
  const bind = listen.slice(0, listen.lastIndexOf(":"));
  const port = portOf(listen);
  const host = listenerHost(listen);
  const authority = host.includes(":") ? "[" + host + "]" : host;
  return {
    restricted: /^(127\.|\[::1\]$)/.test(bind),
    direct: !proxy,
    url: "http://" + authority + (port === "80" ? "" : ":" + port) + "/",
  };
}

export function initialBind(s: Snapshot) {
  if (s.localProxy) return "";
  if (s.edge.policy.mode !== "honeypot") return "0.0.0.0";
  const bind = s.listen.slice(0, s.listen.lastIndexOf(":"));
  return bind === "127.0.0.1" || bind === "0.0.0.0" ? bind : "";
}
