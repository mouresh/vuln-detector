"use client";
import { useState, useRef } from "react";
import ScanResults from "./components/ScanResults";
import ScannerAnimation from "./components/ScannerAnimation";

export interface MLResult {
  code: string;
  vuln_prob: number;
}

export interface AttackFinding {
  id: string;
  attack_type: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
  rule: string;
  message: string;
  evidence: string;
  line: number;
  remediation: string;
}

export interface AttackCategory {
  id: string;
  label: string;
  icon: string;
  color: string;
  findings: AttackFinding[];
  scanned: boolean;
}

export interface ScanData {
  url: string;
  attack_categories: AttackCategory[];
  ml_results: MLResult[];
  summary: { total: number; critical: number; high: number; medium: number; low: number };
  error?: string;
  timestamp: string;
  scan_duration_ms: number;
}

export default function Home() {
  const [url, setUrl] = useState("");
  const [scanning, setScanning] = useState(false);
  const [scanData, setScanData] = useState<ScanData | null>(null);
  const [error, setError] = useState("");
  const inputRef = useRef<HTMLInputElement>(null);

  async function handleScan(e: React.FormEvent) {
    e.preventDefault();
    if (!url.trim()) return;
    let targetUrl = url.trim();
    if (!/^https?:\/\//i.test(targetUrl)) { targetUrl = "https://" + targetUrl; setUrl(targetUrl); }
    setScanning(true); setScanData(null); setError("");
    try {
      const res = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: targetUrl }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Scan failed");
      setScanData(data);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Unknown error occurred");
    } finally { setScanning(false); }
  }

  function handleReset() {
    setScanData(null); setError(""); setUrl("");
    setTimeout(() => inputRef.current?.focus(), 100);
  }

  return (
    <main style={{ position: "relative", zIndex: 1 }}>
      {/* NAV */}
      <nav style={{ display:"flex", alignItems:"center", justifyContent:"space-between",
        padding:"16px 40px", borderBottom:"1px solid var(--border)", backdropFilter:"blur(12px)",
        background:"rgba(8,12,20,0.7)", position:"sticky", top:0, zIndex:100 }}>
        <div style={{ display:"flex", alignItems:"center", gap:10 }}>
          <ShieldIcon />
          <span style={{ fontWeight:700, fontSize:18, letterSpacing:"-0.02em", color:"var(--text-primary)" }}>
            Vuln<span style={{ color:"var(--cyan)" }}>Scan</span>
          </span>
        </div>
        <div style={{ display:"flex", gap:8, fontFamily:"var(--font-mono)" }}>
          {[
            ["XSS","var(--risk-high)"],["SQL Inj","var(--orange)"],
            ["Cmd Inj","var(--violet)"],["Dir Trav","var(--risk-med)"],["SSRF","var(--cyan)"],
          ].map(([label, color]) => <Badge key={label} color={color}>{label}</Badge>)}
        </div>
      </nav>

      {!scanData && !scanning && (
        <HeroSection url={url} setUrl={setUrl} handleScan={handleScan} error={error} inputRef={inputRef} />
      )}
      {scanning && <ScannerAnimation url={url} />}
      {scanData && !scanning && <ScanResults data={scanData} onReset={handleReset} />}
    </main>
  );
}

/* ─── Hero ─── */
function HeroSection({ url, setUrl, handleScan, error, inputRef }: {
  url: string; setUrl: (v: string) => void; handleScan: (e: React.FormEvent) => void;
  error: string; inputRef: React.RefObject<HTMLInputElement>;
}) {
  const attacks = [
    { icon:"💉", label:"XSS", desc:"DOM-based, Reflected & Stored XSS via 12 rules", color:"var(--risk-high)" },
    { icon:"🗃️", label:"SQL Injection", desc:"Union, Blind & Error-based SQLi detection", color:"var(--orange)" },
    { icon:"💻", label:"Command Injection", desc:"OS command injection via shell APIs", color:"var(--violet)" },
    { icon:"📁", label:"Directory Traversal", desc:"Path traversal & LFI vulnerability patterns", color:"var(--risk-med)" },
    { icon:"🌐", label:"SSRF", desc:"Server-Side Request Forgery & open redirects", color:"var(--cyan)" },
  ];

  return (
    <section style={{ minHeight:"calc(100vh - 65px)", display:"flex", flexDirection:"column",
      alignItems:"center", justifyContent:"center", padding:"40px 24px", textAlign:"center" }}>

      <div style={{ display:"inline-flex", alignItems:"center", gap:8, background:"var(--cyan-dim)",
        border:"1px solid rgba(34,211,238,0.25)", borderRadius:999, padding:"5px 16px",
        fontSize:12, color:"var(--cyan)", fontFamily:"var(--font-mono)", marginBottom:28, letterSpacing:"0.05em" }}>
        <span style={{ width:6, height:6, borderRadius:"50%", background:"var(--cyan)",
          display:"inline-block", animation:"pulse 2s infinite" }} />
        5 ATTACK VECTORS · AI-POWERED · REAL-TIME
      </div>

      <h1 style={{ fontSize:"clamp(2rem, 5.5vw, 3.8rem)", fontWeight:700, letterSpacing:"-0.03em",
        lineHeight:1.1, maxWidth:780, marginBottom:18 }}>
        Detect attacks<br />
        <span style={{ background:"linear-gradient(135deg, var(--cyan) 0%, var(--blue) 40%, var(--violet) 100%)",
          WebkitBackgroundClip:"text", WebkitTextFillColor:"transparent" }}>
          before they strike
        </span>
      </h1>

      <p style={{ fontSize:"clamp(0.9rem, 2vw, 1.05rem)", color:"var(--text-secondary)",
        maxWidth:560, marginBottom:44, lineHeight:1.75 }}>
        Scan any URL for <strong style={{ color:"var(--text-primary)" }}>XSS, SQL Injection, Command Injection,
        Directory Traversal & SSRF</strong> using 40+ security rules and CodeBERT AI analysis.
      </p>

      {/* Scan bar */}
      <form onSubmit={handleScan} style={{ width:"100%", maxWidth:600, marginBottom:14 }}>
        <div style={{ display:"flex", background:"var(--bg-card)", border:"1px solid var(--border-glow)",
          borderRadius:14, overflow:"hidden", boxShadow:"0 0 40px rgba(34,211,238,0.08)" }}>
          <div style={{ padding:"0 16px", display:"flex", alignItems:"center",
            color:"var(--text-muted)", borderRight:"1px solid var(--border)" }}>
            <GlobeIcon />
          </div>
          <input ref={inputRef} type="text" value={url} onChange={e => setUrl(e.target.value)}
            placeholder="https://target-website.com" autoFocus
            style={{ flex:1, background:"transparent", border:"none", outline:"none",
              padding:"16px 14px", fontSize:15, color:"var(--text-primary)", fontFamily:"var(--font-mono)" }} />
          <button type="submit" style={{ background:"linear-gradient(135deg, var(--cyan) 0%, var(--blue) 100%)",
            border:"none", padding:"0 28px", fontSize:14, fontWeight:600, color:"#080c14",
            cursor:"pointer", letterSpacing:"0.03em", whiteSpace:"nowrap" }}
            onMouseOver={e => (e.currentTarget.style.opacity="0.88")}
            onMouseOut={e => (e.currentTarget.style.opacity="1")}>
            Scan Now →
          </button>
        </div>
        {error && (
          <div style={{ marginTop:10, padding:"10px 16px", background:"var(--risk-high-bg)",
            border:"1px solid rgba(248,113,113,0.3)", borderRadius:8, color:"var(--risk-high)",
            fontSize:13, textAlign:"left", fontFamily:"var(--font-mono)" }}>
            ⚠ {error}
          </div>
        )}
      </form>
      <p style={{ fontSize:12, color:"var(--text-muted)", fontFamily:"var(--font-mono)", marginBottom:60 }}>
        Try: https://testphp.vulnweb.com · https://example.com
      </p>

      {/* Attack cards */}
      <div style={{ display:"grid", gridTemplateColumns:"repeat(auto-fit, minmax(190px, 1fr))",
        gap:14, width:"100%", maxWidth:1000 }}>
        {attacks.map(a => (
          <div key={a.label} style={{ background:"var(--bg-card)", border:"1px solid var(--border)",
            borderRadius:12, padding:"18px 16px", textAlign:"left",
            transition:"border-color 0.2s, transform 0.2s" }}
            onMouseOver={e => { e.currentTarget.style.borderColor=a.color; e.currentTarget.style.transform="translateY(-2px)"; }}
            onMouseOut={e => { e.currentTarget.style.borderColor="var(--border)"; e.currentTarget.style.transform="translateY(0)"; }}>
            <div style={{ fontSize:22, marginBottom:10 }}>{a.icon}</div>
            <div style={{ fontWeight:600, fontSize:13, color:a.color, marginBottom:5 }}>{a.label}</div>
            <div style={{ fontSize:12, color:"var(--text-secondary)", lineHeight:1.5 }}>{a.desc}</div>
          </div>
        ))}
      </div>
      <style>{`@keyframes pulse{0%,100%{opacity:1}50%{opacity:.4}}`}</style>
    </section>
  );
}

function Badge({ children, color }: { children: React.ReactNode; color: string }) {
  return (
    <span style={{ padding:"3px 9px", borderRadius:999, border:`1px solid ${color}40`,
      color, background:`${color}12`, fontSize:11, fontWeight:500 }}>
      {children}
    </span>
  );
}
function ShieldIcon() {
  return (
    <svg width="22" height="22" viewBox="0 0 24 24" fill="none">
      <path d="M12 2L4 6v6c0 5.25 3.5 10.15 8 11.35C16.5 22.15 20 17.25 20 12V6l-8-4z" fill="var(--cyan)" opacity="0.9"/>
      <path d="M9 12l2 2 4-4" stroke="#080c14" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"/>
    </svg>
  );
}
function GlobeIcon() {
  return (
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
      <circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/>
      <path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/>
    </svg>
  );
}
