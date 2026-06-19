"use client";
import { useEffect, useState } from "react";

const STEPS = [
  { label: "Fetching page HTML…", icon: "🌐" },
  { label: "Extracting JavaScript snippets…", icon: "📜" },
  { label: "Running Semgrep static analysis…", icon: "🔎" },
  { label: "Tokenising code for CodeBERT…", icon: "🔤" },
  { label: "Running AI inference…", icon: "🤖" },
  { label: "Scoring vulnerabilities…", icon: "📊" },
  { label: "Building report…", icon: "📋" },
];

export default function ScannerAnimation({ url }: { url: string }) {
  const [step, setStep] = useState(0);
  const [dots, setDots] = useState("");

  useEffect(() => {
    const stepTimer = setInterval(() => {
      setStep((s) => Math.min(s + 1, STEPS.length - 1));
    }, 1400);
    const dotTimer = setInterval(() => {
      setDots((d) => (d.length >= 3 ? "" : d + "."));
    }, 400);
    return () => {
      clearInterval(stepTimer);
      clearInterval(dotTimer);
    };
  }, []);

  return (
    <section
      style={{
        minHeight: "calc(100vh - 65px)",
        display: "flex",
        flexDirection: "column",
        alignItems: "center",
        justifyContent: "center",
        padding: "40px 24px",
      }}
    >
      {/* Radar ring */}
      <div
        style={{
          position: "relative",
          width: 140,
          height: 140,
          marginBottom: 40,
        }}
      >
        {[1, 0.65, 0.35].map((scale, i) => (
          <div
            key={i}
            style={{
              position: "absolute",
              inset: 0,
              border: "1px solid var(--cyan)",
              borderRadius: "50%",
              opacity: scale * 0.5,
              transform: `scale(${scale})`,
              animation: `ping ${1.6 + i * 0.4}s cubic-bezier(0,0,0.2,1) infinite`,
            }}
          />
        ))}
        <div
          style={{
            position: "absolute",
            inset: "50%",
            transform: "translate(-50%,-50%)",
            width: 52,
            height: 52,
            background:
              "radial-gradient(circle, var(--cyan-dim) 0%, transparent 70%)",
            border: "2px solid var(--cyan)",
            borderRadius: "50%",
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            fontSize: 22,
          }}
        >
          🛡️
        </div>
      </div>

      <p
        style={{
          fontSize: 12,
          fontFamily: "var(--font-mono)",
          color: "var(--text-muted)",
          marginBottom: 8,
          letterSpacing: "0.08em",
        }}
      >
        SCANNING
      </p>
      <p
        style={{
          fontSize: 14,
          fontFamily: "var(--font-mono)",
          color: "var(--cyan)",
          marginBottom: 40,
          maxWidth: 480,
          textAlign: "center",
          wordBreak: "break-all",
        }}
      >
        {url}
      </p>

      {/* Step list */}
      <div
        style={{
          width: "100%",
          maxWidth: 460,
          display: "flex",
          flexDirection: "column",
          gap: 8,
        }}
      >
        {STEPS.map((s, i) => {
          const done = i < step;
          const active = i === step;
          return (
            <div
              key={i}
              style={{
                display: "flex",
                alignItems: "center",
                gap: 12,
                padding: "10px 16px",
                borderRadius: 10,
                background: active
                  ? "var(--cyan-dim)"
                  : done
                  ? "rgba(52,211,153,0.06)"
                  : "var(--bg-card)",
                border: `1px solid ${
                  active
                    ? "rgba(34,211,238,0.4)"
                    : done
                    ? "rgba(52,211,153,0.2)"
                    : "var(--border)"
                }`,
                opacity: i > step ? 0.35 : 1,
                transition: "all 0.4s ease",
              }}
            >
              <span style={{ fontSize: 16 }}>
                {done ? "✅" : active ? s.icon : s.icon}
              </span>
              <span
                style={{
                  flex: 1,
                  fontSize: 13,
                  fontFamily: "var(--font-mono)",
                  color: active
                    ? "var(--cyan)"
                    : done
                    ? "var(--risk-low)"
                    : "var(--text-muted)",
                }}
              >
                {s.label}
                {active && (
                  <span style={{ opacity: 0.7 }}>{dots}</span>
                )}
              </span>
              {done && (
                <span
                  style={{
                    fontSize: 11,
                    color: "var(--risk-low)",
                    fontFamily: "var(--font-mono)",
                  }}
                >
                  done
                </span>
              )}
            </div>
          );
        })}
      </div>

      <style>{`
        @keyframes ping {
          75%, 100% { transform: scale(2); opacity: 0; }
        }
      `}</style>
    </section>
  );
}
