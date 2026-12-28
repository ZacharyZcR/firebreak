import { locale, msg } from "@/i18n";
import { useId, useMemo, useState } from "react";
import { ChevronDown, Globe2, LocateFixed, MapPin, X } from "lucide-react";
import {
  Button,
  Input,
  Panel,
  Tabs,
  TabsList,
  TabsTrigger,
} from "@/components/density";
import { countryOptions, geographyProjection } from "@/map-geography";
import {
  currentTrafficRegion,
  expandTrafficRegions,
  trafficRegionName,
  chinaRegions,
} from "@/traffic-regions";
import { projectLocations } from "@/TrafficLocations";
import { GeoCredit, geoName, type Analysis } from "./insights";
import { num } from "./api";
import { IconDevice } from "./ui";

// Keep district names in hover text and the record table, off the basemap.
const mapCity = (city: string) => city.split(/\s+\(/, 1)[0] || city;

const currentRegion = currentTrafficRegion(navigator.language);
const width = 690,
  height = 332;

export default function LocalMap({
  data,
  host,
  honeypot = false,
}: {
  data?: Pick<Analysis, "places" | "geo" | "requests">;
  host: string;
  honeypot?: boolean;
}) {
  const pattern = useId();
  const countText = (n: number) =>
    honeypot ? msg("{0} 次捕获", num(n)) : msg("{0} 次访问", num(n));
  const hitText = (n?: number) =>
    honeypot ? msg("{0} 条重点线索", num(n)) : msg("{0} 次命中", num(n));
  const [mode, select] = useState("world");
  const [country, setCountry] = useState("");
  const [open, pick] = useState(false);
  const [filter, search] = useState("");
  const [hover, highlight] = useState("");
  const scope =
    mode === "world" ? "" : mode === "current" ? currentRegion : country;
  const selection = new Set(expandTrafficRegions(scope));
  const language = locale();
  const map = useMemo(
    () => geographyProjection(scope, width, height),
    [scope, language],
  );
  const places = data?.places || [];
  const mapped = places.filter(
    (p) => p.country.length === 2 && (!scope || selection.has(p.country)),
  );
  const pins = projectLocations(
    mapped
      .filter((p) => p.lat !== 0 || p.lon !== 0)
      .slice(0, 48)
      .map((p) => ({
        ...p,
        id: [p.country, p.city, p.lat, p.lon].join("/"),
        source: {
          country: p.country,
          city: mapCity(p.city),
          longitude: p.lon,
          latitude: p.lat,
        },
      })),
    map.project,
    width,
    height,
    hover,
  );
  const selected = pins.find((p) => p.id === hover);
  const choose = (code: string) => {
    select("region");
    setCountry(code);
    pick(false);
    highlight("");
    search("");
  };
  const count = mapped.reduce((s, p) => s + p.requests, 0);
  const local = places
    .filter((v) => v.country === "LOCAL")
    .reduce((a, p) => a + p.requests, 0);
  const missing = places
    .filter((v) => v.country === "UNKNOWN")
    .reduce((a, p) => a + p.requests, 0);
  const label = scope ? trafficRegionName(scope) : msg("全球");
  const hits = new Set(mapped.filter((v) => v.hits).map((v) => v.country));
  const countries = new Set(mapped.map((p) => p.country));
  const options = open
    ? countryOptions().filter((p) =>
        (p.name + " " + p.id)
          .toLowerCase()
          .includes(filter.trim().toLowerCase()),
      )
    : [];
  return (
    <Panel
      className={honeypot ? "ce-geomap ce-honey-map" : "ce-geomap"}
      title={honeypot ? msg("捕获地图") : msg("流量地图")}
      icon={<Globe2 />}
      flush
      actions={
        <Tabs
          value={mode}
          onValueChange={(v) => {
            if (v === "region") {
              pick(true);
              return;
            }
            highlight("");
            select(v);
            pick(false);
          }}
        >
          <TabsList aria-label={msg("流量地图范围")}>
            <TabsTrigger value="world">
              <Globe2 size={13} />
              {msg("全球")}
            </TabsTrigger>
            <TabsTrigger
              value="current"
              title={
                msg("按界面语言定位到 ") + trafficRegionName(currentRegion)
              }
            >
              <LocateFixed size={13} />
              {msg("当前")}
            </TabsTrigger>
            <TabsTrigger
              value="region"
              onClick={() => pick(true)}
              aria-expanded={open}
            >
              {mode === "region" ? label : msg("选择国家")}{" "}
              <ChevronDown size={13} />
            </TabsTrigger>
          </TabsList>
        </Tabs>
      }
    >
      <div className="ce-map-body">
        <div className="ce-map-stat">
          <span>
            <i />
            {label} ·{" "}
            {data
              ? honeypot
                ? msg("{0} 次已定位捕获", num(count))
                : msg("{0} 次已定位访问", num(count))
              : msg("加载中")}
          </span>
          <span>
            <i />
            {hitText(data && mapped.reduce((n, p) => n + p.hits, 0))}
          </span>
        </div>
        <svg
          className="ce-atlas"
          viewBox="0 0 808 332"
          aria-label={
            honeypot
              ? msg("{0}来源与蜜罐接入点", label)
              : msg("{0}来源与网站接入点", label)
          }
          role="img"
        >
          {honeypot && (
            <>
              <defs>
                <pattern
                  id={pattern}
                  patternUnits="userSpaceOnUse"
                  width="24"
                  height="13.856"
                >
                  <path
                    d="M0 0H8L12 6.928L8 13.856H0M12 6.928H20L24 0M20 6.928L24 13.856"
                    fill="none"
                    className="ce-map-comb"
                  />
                </pattern>
              </defs>
              <rect
                x="0"
                y="0"
                width="808"
                height="332"
                fill={`url(#${pattern})`}
                pointerEvents="none"
              />
            </>
          )}
          <path
            d={map.grid}
            fill="none"
            className="ce-geo-grid"
            strokeWidth=".55"
          />
          {map.paths.map((p) => (
            <path
              key={p.code}
              className="ce-land"
              data-active={selection.has(p.code) || countries.has(p.code)}
              data-dim={!!scope && !selection.has(p.code)}
              data-hit={hits.has(p.code)}
              d={p.path}
              onClick={() =>
                choose(chinaRegions.includes(p.code) ? "CN" : p.code)
              }
            >
              <title>{p.name}</title>
            </path>
          ))}
          <path d={map.maritime} className="ce-maritime" />
          {pins
            .filter((p, i) => i < 18 || p.id === hover)
            .map((p) => {
              const d =
                "M" +
                p.x +
                "," +
                p.y +
                " Q" +
                (p.x + (735 - p.x) * 0.47) +
                " " +
                Math.max(18, Math.min(p.y, 162) - (735 - p.x) * 0.16) +
                " 734 163";
              return (
                <g
                  key={p.id}
                  className="ce-geo-line"
                  data-hit={!!p.hits}
                  opacity={selected && selected.id !== p.id ? 0.15 : 1}
                >
                  <path d={d} opacity=".44" />
                  <path d={d} className="ce-trail" />
                </g>
              );
            })}
          {pins.map((p) => (
            <g
              key={p.id}
              className="ce-geo-pin"
              data-hit={!!p.hits}
              onMouseEnter={() => highlight(p.id)}
              onMouseLeave={() => highlight("")}
              onClick={() =>
                choose(chinaRegions.includes(p.country) ? "CN" : p.country)
              }
            >
              <title>
                {geoName(p) +
                  " · " +
                  countText(p.requests) +
                  " · " +
                  hitText(p.hits)}
              </title>
              {honeypot && p.hits > 0 && (
                <circle cx={p.x} cy={p.y} r={10} className="ce-clue-ring" />
              )}
              <circle
                cx={p.x}
                cy={p.y}
                r={
                  hover === p.id ? 13 : Math.min(11, 6 + Math.log1p(p.requests))
                }
                opacity=".22"
              />
              <circle
                cx={p.x}
                cy={p.y}
                r={3.7}
                stroke="var(--card)"
                strokeWidth="1.2"
              />
              {p.label && (
                <text x={p.x + p.label.dx} y={p.y + p.label.dy}>
                  {p.label.text}
                </text>
              )}
            </g>
          ))}
          {honeypot && (
            <g
              transform="translate(734 162)"
              className="ce-map-hive"
              aria-hidden
            >
              <path d="M0 -39L34 -19.5V19.5L0 39L-34 19.5V-19.5Z" />
              <path
                d="M0 -46L40 -23V23L0 46L-40 23V-23Z"
                strokeDasharray="3 4"
              />
            </g>
          )}
          <foreignObject x="664" y="127" width="140" height="134">
            <div
              className="ce-map-dest"
              title={host + msg(" · 接入点示意，不代表地理位置")}
            >
              <IconDevice kind={honeypot ? "honeypot" : "edge"} />
              <strong>{host}</strong>
              <small>{honeypot ? msg("蜜罐接入点") : msg("网站接入点")}</small>
            </div>
          </foreignObject>
        </svg>
        {data && !pins.length && (
          <span className="ce-geo-empty">
            {data.geo === "loading"
              ? msg("正在准备离线 GeoIP")
              : data.geo === "unavailable"
                ? msg("离线 GeoIP 不可用")
                : scope
                  ? msg("该地区暂无可定位流量")
                  : data.requests
                    ? msg("当前访问尚无可定位的公网来源")
                    : honeypot
                      ? msg("等待首次捕获")
                      : msg("等待网站访问")}
          </span>
        )}
        {open && (
          <div
            className="ce-geo-picker"
            onKeyDown={(e) => {
              if (e.key === "Escape") pick(false);
            }}
          >
            <div className="ce-line">
              <Input
                aria-label={msg("搜索国家或地区")}
                autoFocus
                placeholder={msg("国家、地区或代码")}
                value={filter}
                onChange={(e) => search(e.target.value)}
              />
              <Button
                aria-label={msg("关闭国家选择")}
                variant="ghost"
                size="icon-sm"
                onClick={() => pick(false)}
              >
                <X />
              </Button>
            </div>
            <div>
              {!options.length && (
                <small className="ce-quiet">
                  {msg("未找到匹配的国家或地区")}
                </small>
              )}
              {options.map((p) => (
                <button
                  key={p.id}
                  onClick={() => choose(p.id)}
                  aria-pressed={scope === p.id}
                >
                  {p.name}
                  <small>{p.id}</small>
                </button>
              ))}
            </div>
          </div>
        )}
        <div className="ce-map-meta">
          <span>
            <MapPin size={13} />
            {selected
              ? honeypot
                ? geoName(selected) +
                  " · " +
                  countText(selected.requests) +
                  " · " +
                  hitText(selected.hits)
                : geoName(selected) +
                  msg(" · 访问 ") +
                  num(selected.requests) +
                  msg(" / 命中 ") +
                  num(selected.hits)
              : msg("本机 / 内网 ") +
                num(local) +
                msg(" · 未定位 ") +
                num(missing)}
          </span>
          <GeoCredit />
        </div>
      </div>
      <div className="ce-geo-rank">
        <small>{msg("来源地")}</small>
        {pins
          .filter((p) => p.requests > 0)
          .slice(0, 4)
          .map((p, i) => (
            <button
              key={p.id}
              title={geoName(p)}
              onMouseEnter={() => highlight(p.id)}
              onMouseLeave={() => highlight("")}
              onFocus={() => highlight(p.id)}
              onBlur={() => highlight("")}
              onClick={() =>
                choose(chinaRegions.includes(p.country) ? "CN" : p.country)
              }
            >
              <i>{i + 1}</i>
              <span>{mapCity(p.city) || geoName(p)}</span>
              <b>{num(p.requests)}</b>
            </button>
          ))}
        {!pins.length && <small>{msg("本机与未定位的请求仅计入总览")}</small>}
        <small className="ce-spacer">
          <a
            href="https://www.naturalearthdata.com/downloads/50m-cultural-vectors/"
            rel="noreferrer"
            target="_blank"
          >
            Natural Earth
          </a>{" "}
          ·{" "}
          <a
            href="https://datav.aliyun.com/portal/school/atlas/area_selector"
            rel="noreferrer"
            target="_blank"
          >
            DataV
          </a>
        </small>
      </div>
    </Panel>
  );
}
