"use client";
import { useState } from "react";
import type { ScanData, AttackFinding, AttackCategory, MLResult } from "../page";

type Sev = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

const SEV_COLOR: Record<Sev, string> = {
  CRITICAL: "#f43f5e", HIGH: "#f87171", MEDIUM: "#fbbf24", LOW: "#34d399", INFO: "#60a5fa",
};
const SEV_BG: Record<Sev, string> = {
  CRITICAL: "rgba(244,63,94,0.1)", HIGH: "rgba(248,113,113,0.1)",
  MEDIUM: "rgba(251,191,36,0.1)", LOW: "rgba(52,211,153,0.1)", INFO: "rgba(96,165,250,0.1)",
};

export default function ScanResults({ data, onReset }: { data: ScanData; onReset: () => void }) {
  const [activeTab, setActiveTab] = useState<string>("overview");

  const { summary, attack_categories, ml_results, url, timestamp, scan_duration_ms } = data;
  const overallSev: Sev = summary.critical > 0 ? "CRITICAL"
    : summary.high > 0 ? "HIGH"
    : summary.medium > 0 ? "MEDIUM"
    : summary.low > 0 ? "LOW" : "INFO";

  interface Tab { id: string; label: string; icon: string; count?: number; color?: string; }
  const tabs: Tab[] = [
    { id: "overview", label: "Overview", icon: "📊" },
    ...attack_categories.map(c => ({ id: c.id, label: c.label, icon: c.icon, count: c.findings.length, color: c.color })),
    { id: "ai", label: "AI Analysis", icon: "🤖" },
  ];

  return (
    <div style={{ maxWidth: 1140, margin: "0 auto", padding: "0 20px 60px" }}>
      {/* ── Top bar ── */}
      <div style={{ display:"flex", alignItems:"center", justifyContent:"space-between",
        padding:"22px 0 16px", gap:16, flexWrap:"wrap" }}>
        <div>
          <div style={{ fontSize:11, fontFamily:"var(--font-mono)", color:"var(--text-muted)",
            letterSpacing:"0.08em", marginBottom:4 }}>
            SCAN COMPLETE · {scan_duration_ms}ms · {new Date(timestamp).toLocaleString()}
          </div>
          <h2 style={{ fontSize:"clamp(1rem, 3vw, 1.3rem)", fontWeight:700,
            color:"var(--text-primary)", letterSpacing:"-0.02em", wordBreak:"break-all" }}>
            {url}
          </h2>
        </div>
        <button onClick={onReset} style={{ background:"var(--bg-card)", border:"1px solid var(--border-glow)",
          borderRadius:8, padding:"9px 18px", color:"var(--cyan)", fontSize:13,
          fontFamily:"var(--font-mono)", cursor:"pointer" }}
          onMouseOver={e => (e.currentTarget.style.background="var(--bg-card-hover)")}
          onMouseOut={e => (e.currentTarget.style.background="var(--bg-card)")}>
          ← New Scan
        </button>
      </div>

      {/* ── Summary stat row ── */}
      <div style={{ display:"grid", gridTemplateColumns:"repeat(auto-fit, minmax(130px, 1fr))",
        gap:10, marginBottom:24 }}>
        <StatCard label="Overall" value={overallSev} color={SEV_COLOR[overallSev]} icon={
          overallSev==="CRITICAL"?"🔴":overallSev==="HIGH"?"🟠":overallSev==="MEDIUM"?"🟡":"🟢"} />
        <StatCard label="Total Findings" value={String(summary.total)} color="var(--text-primary)" icon="🔍" />
        <StatCard label="Critical" value={String(summary.critical)} color={SEV_COLOR.CRITICAL} icon="🚨" />
        <StatCard label="High" value={String(summary.high)} color={SEV_COLOR.HIGH} icon="🔴" />
        <StatCard label="Medium" value={String(summary.medium)} color={SEV_COLOR.MEDIUM} icon="🟡" />
        <StatCard label="Low" value={String(summary.low)} color={SEV_COLOR.LOW} icon="🟢" />
        <StatCard label="JS Snippets" value={String(ml_results.length)} color="var(--cyan)" icon="📜" />
      </div>

      {/* ── Tab bar ── */}
      <div style={{ display:"flex", gap:6, marginBottom:20, flexWrap:"wrap", overflowX:"auto",
        paddingBottom:4, borderBottom:"1px solid var(--border)" }}>
        {tabs.map(t => {
          const active = activeTab === t.id;
          const badgeCount = (t as Tab).count;
          return (
            <button key={t.id} onClick={() => setActiveTab(t.id)}
              style={{ display:"flex", alignItems:"center", gap:6, padding:"8px 14px",
                borderRadius:8, border:`1px solid ${active ? ("color" in t ? (t as typeof tabs[1]).color : "var(--cyan)") : "var(--border)"}`,
                background: active ? `${"color" in t ? (t as typeof tabs[1]).color : "var(--cyan)"}20` : "transparent",
                color: active ? ("color" in t ? (t as typeof tabs[1]).color : "var(--cyan)") : "var(--text-secondary)",
                fontSize:13, fontWeight: active ? 600 : 400, cursor:"pointer",
                fontFamily:"var(--font-mono)", whiteSpace:"nowrap", transition:"all 0.15s" }}>
              <span>{t.icon}</span>
              <span>{t.label}</span>
              {badgeCount !== undefined && (
                <span style={{ background: badgeCount > 0 ? ("color" in t ? (t as typeof tabs[1]).color+"30" : "var(--cyan-dim)") : "var(--bg-deep)",
                  color: badgeCount > 0 ? ("color" in t ? (t as typeof tabs[1]).color : "var(--cyan)") : "var(--text-muted)",
                  borderRadius:999, fontSize:11, padding:"1px 7px", minWidth:20, textAlign:"center" }}>
                  {badgeCount}
                </span>
              )}
            </button>
          );
        })}
      </div>

      {/* ── Tab content ── */}
      {activeTab === "overview" && (
        <OverviewTab categories={attack_categories} summary={summary} onSelect={setActiveTab} />
      )}
      {attack_categories.map(cat => activeTab === cat.id && (
        <AttackTab key={cat.id} category={cat} />
      ))}
      {activeTab === "ai" && <AITab results={ml_results} />}
    </div>
  );
}

/* ── Overview tab ── */
function OverviewTab({ categories, summary, onSelect }: {
  categories: AttackCategory[];
  summary: ScanData["summary"];
  onSelect: (id: string) => void;
}) {
  return (
    <div>
      {/* Attack vector grid */}
      <h3 style={{ fontSize:14, fontWeight:600, color:"var(--text-primary)", marginBottom:14 }}>
        Attack Vector Summary
      </h3>
      <div style={{ display:"grid", gridTemplateColumns:"repeat(auto-fit, minmax(200px, 1fr))",
        gap:12, marginBottom:28 }}>
        {categories.map(cat => {
          const critical = cat.findings.filter(f => f.severity==="CRITICAL").length;
          const high     = cat.findings.filter(f => f.severity==="HIGH").length;
          const hasCrit  = critical > 0;
          return (
            <div key={cat.id} onClick={() => onSelect(cat.id)}
              style={{ background:"var(--bg-card)", border:`1px solid ${cat.findings.length > 0 ? cat.color+"40" : "var(--border)"}`,
                borderRadius:12, padding:"16px 18px", cursor:"pointer",
                transition:"transform 0.15s, border-color 0.15s" }}
              onMouseOver={e => { e.currentTarget.style.transform="translateY(-2px)"; e.currentTarget.style.borderColor=cat.color; }}
              onMouseOut={e => { e.currentTarget.style.transform="translateY(0)"; e.currentTarget.style.borderColor=cat.findings.length>0?cat.color+"40":"var(--border)"; }}>
              <div style={{ display:"flex", alignItems:"center", justifyContent:"space-between", marginBottom:10 }}>
                <div style={{ display:"flex", alignItems:"center", gap:8 }}>
                  <span style={{ fontSize:20 }}>{cat.icon}</span>
                  <span style={{ fontSize:13, fontWeight:600, color:cat.color }}>{cat.label}</span>
                </div>
                <span style={{ fontSize:20, fontWeight:700, color:cat.findings.length > 0 ? cat.color : "var(--text-muted)",
                  fontFamily:"var(--font-mono)" }}>
                  {cat.findings.length}
                </span>
              </div>
              {/* mini severity bar */}
              {cat.findings.length > 0 ? (
                <div style={{ display:"flex", gap:6, flexWrap:"wrap" }}>
                  {hasCrit && <Pill label={`${critical} CRIT`} color={SEV_COLOR.CRITICAL} />}
                  {high > 0 && <Pill label={`${high} HIGH`} color={SEV_COLOR.HIGH} />}
                  {(cat.findings.length - critical - high) > 0 &&
                    <Pill label={`${cat.findings.length - critical - high} other`} color="var(--text-muted)" />}
                </div>
              ) : (
                <span style={{ fontSize:12, color:"var(--risk-low)", fontFamily:"var(--font-mono)" }}>✓ Clean</span>
              )}
            </div>
          );
        })}
      </div>

      {/* Severity breakdown bar */}
      {summary.total > 0 && (
        <div style={{ background:"var(--bg-card)", border:"1px solid var(--border)",
          borderRadius:12, padding:"16px 20px", marginBottom:20 }}>
          <div style={{ fontSize:13, fontWeight:600, color:"var(--text-primary)", marginBottom:12 }}>
            Severity distribution — {summary.total} findings
          </div>
          <div style={{ display:"flex", height:10, borderRadius:5, overflow:"hidden", marginBottom:10 }}>
            {(["critical","high","medium","low"] as const).map(k => {
              const count = summary[k];
              const pct = summary.total > 0 ? (count / summary.total) * 100 : 0;
              const colors = { critical:SEV_COLOR.CRITICAL, high:SEV_COLOR.HIGH, medium:SEV_COLOR.MEDIUM, low:SEV_COLOR.LOW };
              return pct > 0 ? (
                <div key={k} style={{ width:`${pct}%`, background:colors[k], transition:"width 0.6s ease" }} />
              ) : null;
            })}
          </div>
          <div style={{ display:"flex", gap:16, flexWrap:"wrap" }}>
            {(["critical","high","medium","low"] as const).map(k => {
              const colors = { critical:SEV_COLOR.CRITICAL, high:SEV_COLOR.HIGH, medium:SEV_COLOR.MEDIUM, low:SEV_COLOR.LOW };
              return (
                <div key={k} style={{ display:"flex", alignItems:"center", gap:5 }}>
                  <div style={{ width:8, height:8, borderRadius:2, background:colors[k] }} />
                  <span style={{ fontSize:12, color:"var(--text-secondary)", fontFamily:"var(--font-mono)", textTransform:"uppercase" }}>
                    {k}: {summary[k]}
                  </span>
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}

/* ── Individual attack tab ── */
function AttackTab({ category }: { category: AttackCategory }) {
  const [open, setOpen] = useState<string | null>(null);
  const sorted = [...category.findings].sort((a, b) => {
    const order = { CRITICAL:0, HIGH:1, MEDIUM:2, LOW:3, INFO:4 };
    return order[a.severity] - order[b.severity];
  });

  return (
    <div>
      <div style={{ display:"flex", alignItems:"center", gap:10, marginBottom:18 }}>
        <span style={{ fontSize:24 }}>{category.icon}</span>
        <div>
          <h3 style={{ fontSize:16, fontWeight:700, color:category.color, marginBottom:2 }}>
            {category.label} Detection
          </h3>
          <p style={{ fontSize:12, color:"var(--text-muted)" }}>
            {category.findings.length === 0
              ? "No findings — this attack vector appears clean."
              : `${category.findings.length} finding${category.findings.length>1?"s":""} detected`}
          </p>
        </div>
      </div>

      {sorted.length === 0 ? (
        <div style={{ background:"var(--bg-card)", border:"1px solid var(--border)", borderRadius:12,
          padding:32, textAlign:"center" }}>
          <div style={{ fontSize:32, marginBottom:10 }}>✅</div>
          <div style={{ color:"var(--risk-low)", fontFamily:"var(--font-mono)", fontSize:14 }}>
            No {category.label} patterns detected
          </div>
          <div style={{ color:"var(--text-muted)", fontSize:12, marginTop:6 }}>
            The scanner ran all {category.label} rules and found nothing suspicious.
          </div>
        </div>
      ) : (
        <div style={{ display:"flex", flexDirection:"column", gap:10 }}>
          {sorted.map(f => (
            <FindingCard key={`${f.id}-${f.line}`} finding={f}
              isOpen={open === `${f.id}-${f.line}`}
              onToggle={() => setOpen(open === `${f.id}-${f.line}` ? null : `${f.id}-${f.line}`)} />
          ))}
        </div>
      )}
    </div>
  );
}

/* ── Single finding card ── */
function FindingCard({ finding, isOpen, onToggle }: {
  finding: AttackFinding; isOpen: boolean; onToggle: () => void;
}) {
  const { severity, rule, message, evidence, line, remediation, attack_type } = finding;
  const color = SEV_COLOR[severity];
  const bg = SEV_BG[severity];

  return (
    <div style={{ border:`1px solid ${color}35`, borderRadius:10, overflow:"hidden" }}>
      {/* Header row */}
      <div onClick={onToggle} style={{ display:"flex", alignItems:"center", gap:12,
        padding:"12px 16px", cursor:"pointer",
        background: isOpen ? "var(--bg-card-hover)" : "transparent", transition:"background 0.15s" }}>
        {/* Severity badge */}
        <span style={{ fontSize:10, fontWeight:700, color, background:bg,
          border:`1px solid ${color}50`, borderRadius:5, padding:"3px 8px",
          fontFamily:"var(--font-mono)", minWidth:68, textAlign:"center", letterSpacing:"0.05em" }}>
          {severity}
        </span>
        {/* Rule */}
        <span style={{ flex:1, fontSize:12, fontFamily:"var(--font-mono)", color:"var(--text-secondary)",
          overflow:"hidden", textOverflow:"ellipsis", whiteSpace:"nowrap" }}>
          {rule}
        </span>
        <span style={{ fontSize:11, color:"var(--text-muted)", fontFamily:"var(--font-mono)",
          whiteSpace:"nowrap" }}>L{line}</span>
        <span style={{ fontSize:12, color:"var(--text-muted)",
          transform: isOpen ? "rotate(90deg)" : "rotate(0deg)", transition:"transform 0.2s" }}>›</span>
      </div>

      {/* Expanded detail */}
      {isOpen && (
        <div style={{ borderTop:`1px solid ${color}25`, background:"var(--bg-deep)" }}>
          {/* Message */}
          <div style={{ padding:"12px 16px 0" }}>
            <Label text="DESCRIPTION" />
            <p style={{ fontSize:13, color:"var(--text-secondary)", lineHeight:1.65, marginTop:6 }}>
              {message}
            </p>
          </div>
          {/* Evidence */}
          <div style={{ padding:"12px 16px 0" }}>
            <Label text="MATCHED EVIDENCE" />
            <pre style={{ margin:"6px 0 0", padding:"10px 12px", background:"var(--bg-card)",
              border:`1px solid ${color}30`, borderRadius:7, fontFamily:"var(--font-mono)",
              fontSize:11, color, whiteSpace:"pre-wrap", wordBreak:"break-all", lineHeight:1.6 }}>
              {evidence}
            </pre>
          </div>
          {/* Remediation */}
          <div style={{ padding:"12px 16px 14px" }}>
            <Label text="HOW TO FIX" />
            <div style={{ marginTop:6, padding:"10px 14px", background:"rgba(52,211,153,0.07)",
              border:"1px solid rgba(52,211,153,0.2)", borderRadius:7,
              fontSize:13, color:"var(--risk-low)", lineHeight:1.65 }}>
              🔧 {remediation}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

/* ── AI Analysis tab ── */
function AITab({ results }: { results: MLResult[] }) {
  const [open, setOpen] = useState<number | null>(null);
  if (results.length === 0)
    return (
      <div style={{ background:"var(--bg-card)", border:"1px solid var(--border)",
        borderRadius:12, padding:32, textAlign:"center", color:"var(--text-muted)",
        fontFamily:"var(--font-mono)", fontSize:13 }}>
        No JavaScript snippets found to analyse.
      </div>
    );

  return (
    <div>
      <div style={{ marginBottom:16 }}>
        <h3 style={{ fontSize:15, fontWeight:600, color:"var(--text-primary)", marginBottom:3 }}>
          🤖 CodeBERT AI Analysis
        </h3>
        <p style={{ fontSize:12, color:"var(--text-muted)" }}>
          Heuristic vulnerability probability per extracted JavaScript snippet. Click to expand.
        </p>
      </div>
      <div style={{ display:"flex", flexDirection:"column", gap:9 }}>
        {results.map((r, i) => {
          const prob = r.vuln_prob * 100;
          const isHigh = prob >= 70, isMed = prob >= 40;
          const color = isHigh ? SEV_COLOR.HIGH : isMed ? SEV_COLOR.MEDIUM : SEV_COLOR.LOW;
          const label = isHigh ? "HIGH" : isMed ? "MEDIUM" : "LOW";
          const isOpen = open === i;
          return (
            <div key={i} style={{ border:`1px solid ${isHigh?"rgba(248,113,113,0.25)":isMed?"rgba(251,191,36,0.2)":"var(--border)"}`,
              borderRadius:10, overflow:"hidden" }}>
              <div onClick={() => setOpen(isOpen ? null : i)}
                style={{ display:"flex", alignItems:"center", gap:12, padding:"11px 16px",
                  cursor:"pointer", background:isOpen?"var(--bg-card-hover)":"transparent" }}>
                <span style={{ fontSize:11, fontFamily:"var(--font-mono)", color:"var(--text-muted)", minWidth:28 }}>
                  #{String(i+1).padStart(2,"0")}
                </span>
                <div style={{ flex:1, height:6, background:"var(--bg-deep)", borderRadius:3, overflow:"hidden" }}>
                  <div style={{ height:"100%", width:`${prob}%`, background:color, borderRadius:3, transition:"width 0.6s" }} />
                </div>
                <span style={{ fontSize:12, fontFamily:"var(--font-mono)", color:"var(--text-secondary)",
                  minWidth:48, textAlign:"right" }}>{prob.toFixed(1)}%</span>
                <span style={{ fontSize:10, fontFamily:"var(--font-mono)", fontWeight:700, color,
                  background:`${color}20`, border:`1px solid ${color}50`,
                  borderRadius:4, padding:"2px 8px", minWidth:56, textAlign:"center", letterSpacing:"0.06em" }}>
                  {label}
                </span>
                <span style={{ fontSize:12, color:"var(--text-muted)",
                  transform:isOpen?"rotate(90deg)":"rotate(0deg)", transition:"transform 0.2s" }}>›</span>
              </div>
              {isOpen && (
                <div style={{ borderTop:"1px solid var(--border)", padding:"12px 16px",
                  background:"var(--bg-deep)" }}>
                  <Label text="SNIPPET" />
                  <pre style={{ fontFamily:"var(--font-mono)", fontSize:11, marginTop:6,
                    color: isHigh ? SEV_COLOR.HIGH : isMed ? SEV_COLOR.MEDIUM : "var(--text-secondary)",
                    whiteSpace:"pre-wrap", wordBreak:"break-all", lineHeight:1.6, margin:0 }}>
                    {r.code || "(empty snippet)"}
                  </pre>
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}

/* ── Small helpers ── */
function StatCard({ label, value, color, icon }: { label:string; value:string; color:string; icon:string }) {
  return (
    <div style={{ background:"var(--bg-card)", border:"1px solid var(--border)", borderRadius:12, padding:"14px 16px" }}>
      <div style={{ fontSize:18, marginBottom:4 }}>{icon}</div>
      <div style={{ fontSize:20, fontWeight:700, color, fontFamily:"var(--font-mono)", letterSpacing:"-0.02em" }}>{value}</div>
      <div style={{ fontSize:10, color:"var(--text-muted)", letterSpacing:"0.06em", textTransform:"uppercase", marginTop:2 }}>{label}</div>
    </div>
  );
}

function Pill({ label, color }: { label:string; color:string }) {
  return (
    <span style={{ fontSize:10, fontFamily:"var(--font-mono)", color, background:`${color}15`,
      border:`1px solid ${color}40`, borderRadius:4, padding:"2px 7px" }}>
      {label}
    </span>
  );
}

function Label({ text }: { text:string }) {
  return (
    <div style={{ fontSize:10, fontFamily:"var(--font-mono)", color:"var(--text-muted)",
      letterSpacing:"0.08em", marginBottom:2 }}>{text}</div>
  );
}
