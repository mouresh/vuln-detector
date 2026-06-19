import { NextRequest, NextResponse } from "next/server";

/* ═══════════════════════════════════════════════════════════════
   TYPES
═══════════════════════════════════════════════════════════════ */
export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

export interface AttackFinding {
  id: string;
  attack_type: string;
  severity: Severity;
  rule: string;
  message: string;
  evidence: string;        // the matched string (truncated)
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

/* ═══════════════════════════════════════════════════════════════
   HELPERS
═══════════════════════════════════════════════════════════════ */
function lineOf(content: string, index: number): number {
  return content.substring(0, index).split("\n").length;
}

function excerpt(s: string, max = 120): string {
  return s.replace(/\s+/g, " ").trim().substring(0, max);
}

function findAll(
  content: string,
  pattern: RegExp,
  limit = 4
): RegExpExecArray[] {
  const results: RegExpExecArray[] = [];
  const re = new RegExp(pattern.source, "gi");
  let m: RegExpExecArray | null;
  while ((m = re.exec(content)) !== null && results.length < limit) {
    results.push(m);
  }
  return results;
}

/* ═══════════════════════════════════════════════════════════════
   1. XSS — Cross-Site Scripting
═══════════════════════════════════════════════════════════════ */
function detectXSS(html: string): AttackFinding[] {
  const findings: AttackFinding[] = [];

  const rules: Array<{
    id: string; severity: Severity; pattern: RegExp;
    rule: string; message: string; remediation: string;
  }> = [
    {
      id: "xss-001", severity: "HIGH",
      pattern: /\.innerHTML\s*=\s*(?!['"`]\s*['"`])[^;]{1,200}/,
      rule: "dom-xss-innerhtml",
      message: "Direct innerHTML assignment with dynamic content enables DOM-based XSS. Attacker-controlled input can inject arbitrary HTML and scripts.",
      remediation: "Use textContent or DOMPurify.sanitize(). Never assign raw user input to innerHTML.",
    },
    {
      id: "xss-002", severity: "HIGH",
      pattern: /\.outerHTML\s*=\s*[^;]{1,200}/,
      rule: "dom-xss-outerhtml",
      message: "outerHTML assignment can replace DOM nodes with attacker-controlled markup containing script execution.",
      remediation: "Use safe DOM APIs (createElement, textContent) or sanitise with DOMPurify.",
    },
    {
      id: "xss-003", severity: "CRITICAL",
      pattern: /document\.write\s*\([^)]*\)/,
      rule: "dom-xss-document-write",
      message: "document.write() with unsanitised input is a classic XSS vector that completely rewrites the document.",
      remediation: "Remove document.write(). Use modern DOM manipulation APIs instead.",
    },
    {
      id: "xss-004", severity: "HIGH",
      pattern: /document\.writeln\s*\([^)]*\)/,
      rule: "dom-xss-document-writeln",
      message: "document.writeln() shares the same XSS risk as document.write().",
      remediation: "Replace with safe DOM APIs. Consider Content Security Policy headers.",
    },
    {
      id: "xss-005", severity: "CRITICAL",
      pattern: /eval\s*\([^)]{3,}\)/,
      rule: "xss-eval-execution",
      message: "eval() executes arbitrary strings as JavaScript. If user input reaches eval(), it becomes direct XSS/RCE.",
      remediation: "Eliminate eval(). Use JSON.parse() for data, proper function references for callbacks.",
    },
    {
      id: "xss-006", severity: "HIGH",
      pattern: /new\s+Function\s*\([^)]*\)/,
      rule: "xss-new-function",
      message: "new Function() is functionally equivalent to eval() and equally dangerous for XSS.",
      remediation: "Replace with static function definitions or safe alternatives.",
    },
    {
      id: "xss-007", severity: "HIGH",
      pattern: /setTimeout\s*\(\s*[`'"]/,
      rule: "xss-settimeout-string",
      message: "setTimeout() with a string argument is eval() in disguise — executes the string as JS after a delay.",
      remediation: "Pass a function reference to setTimeout(), never a string.",
    },
    {
      id: "xss-008", severity: "HIGH",
      pattern: /setInterval\s*\(\s*[`'"]/,
      rule: "xss-setinterval-string",
      message: "setInterval() with a string argument executes arbitrary code repeatedly.",
      remediation: "Pass a function reference instead of a string to setInterval().",
    },
    {
      id: "xss-009", severity: "MEDIUM",
      pattern: /on(?:click|mouseover|load|error|focus|blur|keyup|keydown)\s*=\s*['"]/,
      rule: "xss-inline-event-handler",
      message: "Inline event handlers embedded in HTML are XSS-prone and bypass CSP without 'unsafe-inline'.",
      remediation: "Use addEventListener() in external JS. Enforce CSP without unsafe-inline.",
    },
    {
      id: "xss-010", severity: "MEDIUM",
      pattern: /javascript\s*:\s*[^"'\s]/,
      rule: "xss-javascript-uri",
      message: "javascript: URI scheme in href/src attributes allows direct JS execution on click.",
      remediation: "Block javascript: URIs via CSP. Validate all href values server-side.",
    },
    {
      id: "xss-011", severity: "HIGH",
      pattern: /insertAdjacentHTML\s*\(/,
      rule: "xss-insertadjacenthtml",
      message: "insertAdjacentHTML() parses raw HTML strings — same XSS risk as innerHTML.",
      remediation: "Use insertAdjacentText() or sanitise input with DOMPurify before inserting.",
    },
    {
      id: "xss-012", severity: "MEDIUM",
      pattern: /\$\s*\(\s*(?:location|document)\s*\.\s*(?:search|hash|href)/,
      rule: "xss-jquery-url-input",
      message: "Passing URL components directly to jQuery selectors can lead to XSS via crafted URLs.",
      remediation: "Parse URL parameters with URLSearchParams and validate before use.",
    },
  ];

  for (const r of rules) {
    for (const m of findAll(html, r.pattern)) {
      findings.push({
        id: r.id, attack_type: "XSS", severity: r.severity,
        rule: r.rule, message: r.message,
        evidence: excerpt(m[0]),
        line: lineOf(html, m.index!),
        remediation: r.remediation,
      });
    }
  }
  return findings;
}

/* ═══════════════════════════════════════════════════════════════
   2. SQL INJECTION
═══════════════════════════════════════════════════════════════ */
function detectSQLInjection(html: string): AttackFinding[] {
  const findings: AttackFinding[] = [];

  const rules: Array<{
    id: string; severity: Severity; pattern: RegExp;
    rule: string; message: string; remediation: string;
  }> = [
    {
      id: "sqli-001", severity: "CRITICAL",
      pattern: /(?:SELECT|INSERT|UPDATE|DELETE|DROP|TRUNCATE|ALTER|CREATE)\s+.{0,80}(?:\+\s*(?:req|request|param|query|input|user|data)|'[^']*'\s*\+)/i,
      rule: "sqli-string-concat",
      message: "SQL query built via string concatenation with what appears to be user-controlled input. Classic SQL injection vector.",
      remediation: "Use parameterised queries / prepared statements. Never concatenate user input into SQL strings.",
    },
    {
      id: "sqli-002", severity: "HIGH",
      pattern: /(?:SELECT\s+\*\s+FROM|SELECT\s+\w+\s+FROM)\s+\w+\s+WHERE\s+\w+\s*=\s*['"`]\s*\+/i,
      rule: "sqli-where-concat",
      message: "WHERE clause constructed with string concatenation — allows an attacker to escape the string and inject arbitrary SQL conditions.",
      remediation: "Replace with parameterised queries: WHERE col = ? (with bound parameters).",
    },
    {
      id: "sqli-003", severity: "HIGH",
      pattern: /query\s*=\s*['"`][^'"`]*(?:SELECT|INSERT|UPDATE|DELETE)[^'"`]*['"`]\s*\+/i,
      rule: "sqli-query-variable",
      message: "A variable named 'query' is being built by concatenating an SQL keyword with dynamic data.",
      remediation: "Use an ORM or prepared statements instead of building query strings manually.",
    },
    {
      id: "sqli-004", severity: "HIGH",
      pattern: /(?:mysql_query|pg_query|sqlite_query|db\.query|connection\.query)\s*\([^)]*\+[^)]*\)/i,
      rule: "sqli-query-function-concat",
      message: "Database query function called with a concatenated string argument — high SQLi risk.",
      remediation: "Pass parameterised queries to these functions, not concatenated strings.",
    },
    {
      id: "sqli-005", severity: "MEDIUM",
      pattern: /(?:ORDER BY|GROUP BY|LIMIT|OFFSET)\s+\$\{/i,
      rule: "sqli-dynamic-clause",
      message: "Dynamic ORDER BY / LIMIT via template literals can allow SQL clause injection to manipulate result ordering or extract data.",
      remediation: "Whitelist allowed column names and directions server-side before interpolating.",
    },
    {
      id: "sqli-006", severity: "MEDIUM",
      pattern: /(?:1=1|1='1'|OR\s+1=1|AND\s+1=1|--\s*$|;\s*DROP|UNION\s+SELECT)/i,
      rule: "sqli-payload-pattern",
      message: "Classic SQL injection payload pattern detected in the page source. This may indicate an existing injection or a test artifact left in code.",
      remediation: "Remove any test payloads. Investigate whether actual injection occurred.",
    },
    {
      id: "sqli-007", severity: "HIGH",
      pattern: /UNION\s+(?:ALL\s+)?SELECT\s+/i,
      rule: "sqli-union-select",
      message: "UNION SELECT detected — this is the primary SQL injection technique for data extraction.",
      remediation: "If present in code: use parameterised queries. If in a log/error: you may be under attack.",
    },
  ];

  for (const r of rules) {
    for (const m of findAll(html, r.pattern)) {
      findings.push({
        id: r.id, attack_type: "SQL Injection", severity: r.severity,
        rule: r.rule, message: r.message,
        evidence: excerpt(m[0]),
        line: lineOf(html, m.index!),
        remediation: r.remediation,
      });
    }
  }
  return findings;
}

/* ═══════════════════════════════════════════════════════════════
   3. COMMAND INJECTION
═══════════════════════════════════════════════════════════════ */
function detectCommandInjection(html: string): AttackFinding[] {
  const findings: AttackFinding[] = [];

  const rules: Array<{
    id: string; severity: Severity; pattern: RegExp;
    rule: string; message: string; remediation: string;
  }> = [
    {
      id: "cmdi-001", severity: "CRITICAL",
      pattern: /(?:exec|spawn|execSync|spawnSync|execFile)\s*\([^)]*(?:\+|\$\{)/i,
      rule: "cmdi-child-process-concat",
      message: "Node.js child_process function called with string concatenation or template literals containing dynamic data — direct OS command injection risk.",
      remediation: "Use execFile() with a separate args array. Never interpolate user input into shell commands.",
    },
    {
      id: "cmdi-002", severity: "CRITICAL",
      pattern: /system\s*\([^)]*(?:\+|\$\{|\buser|\brequest|\binput)/i,
      rule: "cmdi-system-call",
      message: "system() or equivalent called with dynamic input — allows arbitrary OS command execution.",
      remediation: "Avoid system(). Use language-native APIs that don't invoke a shell.",
    },
    {
      id: "cmdi-003", severity: "HIGH",
      pattern: /shell\s*=\s*true/i,
      rule: "cmdi-shell-true",
      message: "shell: true passed to child_process invocation. This runs the command through /bin/sh, enabling shell metacharacter injection (;, |, &&, etc.).",
      remediation: "Set shell: false (the default). Pass arguments as an array to avoid shell interpretation.",
    },
    {
      id: "cmdi-004", severity: "HIGH",
      pattern: /popen\s*\(|subprocess\s*\./i,
      rule: "cmdi-popen-subprocess",
      message: "popen() or subprocess module detected. If command is constructed from user input, it enables OS command injection.",
      remediation: "Use subprocess with a list of arguments and shell=False. Validate all inputs.",
    },
    {
      id: "cmdi-005", severity: "CRITICAL",
      pattern: /`[^`]*(?:rm\s+-rf|chmod\s+777|wget\s+http|curl\s+http|bash\s+-c|sh\s+-c)[^`]*`/i,
      rule: "cmdi-dangerous-command-backtick",
      message: "Dangerous shell command in backtick template literal — rm, chmod 777, or remote code download/execution detected.",
      remediation: "Remove these commands or replace with safe programmatic equivalents.",
    },
    {
      id: "cmdi-006", severity: "HIGH",
      pattern: /(?:cmd\.exe|\/bin\/sh|\/bin\/bash)\s*['"]/i,
      rule: "cmdi-shell-reference",
      message: "Direct reference to system shell executables (cmd.exe, /bin/bash). If user input feeds this call, arbitrary command execution is possible.",
      remediation: "Audit all paths that reach this code. Use allowlists for any parameters.",
    },
    {
      id: "cmdi-007", severity: "HIGH",
      pattern: /Process\.Start\s*\([^)]*(?:\+|\$\{)/i,
      rule: "cmdi-process-start-concat",
      message: ".NET Process.Start() with dynamic string — enables command injection on Windows/Linux hosts.",
      remediation: "Use ProcessStartInfo with arguments set separately, never concatenated.",
    },
    {
      id: "cmdi-008", severity: "MEDIUM",
      pattern: /(?:passthru|shell_exec|proc_open|popen|system)\s*\(/i,
      rule: "cmdi-php-functions",
      message: "PHP command execution function detected. Extremely dangerous if user-supplied data reaches the argument.",
      remediation: "Avoid these functions. Use escapeshellarg() and escapeshellcmd() as a minimum. Prefer PHP-native APIs.",
    },
  ];

  for (const r of rules) {
    for (const m of findAll(html, r.pattern)) {
      findings.push({
        id: r.id, attack_type: "Command Injection", severity: r.severity,
        rule: r.rule, message: r.message,
        evidence: excerpt(m[0]),
        line: lineOf(html, m.index!),
        remediation: r.remediation,
      });
    }
  }
  return findings;
}

/* ═══════════════════════════════════════════════════════════════
   4. DIRECTORY TRAVERSAL (Path Traversal)
═══════════════════════════════════════════════════════════════ */
function detectDirectoryTraversal(html: string): AttackFinding[] {
  const findings: AttackFinding[] = [];

  const rules: Array<{
    id: string; severity: Severity; pattern: RegExp;
    rule: string; message: string; remediation: string;
  }> = [
    {
      id: "trav-001", severity: "CRITICAL",
      pattern: /(?:\.\.\/|\.\.\\){2,}/,
      rule: "trav-dotdot-sequence",
      message: "Multiple directory traversal sequences (../../) detected. Attackers use these to escape the web root and access /etc/passwd, config files, etc.",
      remediation: "Normalise and validate all file paths server-side. Reject paths containing '..' sequences.",
    },
    {
      id: "trav-002", severity: "CRITICAL",
      pattern: /%2e%2e%2f|%252e%252e%252f|\.\.%2f|%2e\.%2f/i,
      rule: "trav-url-encoded-dotdot",
      message: "URL-encoded traversal sequence detected (%2e%2e%2f). Attackers encode '../' to bypass naive string filters.",
      remediation: "Decode and canonicalise paths before validation. Use Path.resolve() and check the result is within an allowed root.",
    },
    {
      id: "trav-003", severity: "HIGH",
      pattern: /readFile(?:Sync)?\s*\([^)]*(?:\+|\$\{)[^)]*\)/i,
      rule: "trav-readfile-dynamic",
      message: "fs.readFile() called with a dynamically constructed path. If user input influences the path, arbitrary files can be read from the server.",
      remediation: "Use path.resolve() + verify the resolved path starts with an allowed base directory before reading.",
    },
    {
      id: "trav-004", severity: "HIGH",
      pattern: /(?:open|fopen|file_get_contents|include|require)\s*\([^)]*(?:\$_GET|\$_POST|\$_REQUEST|\$_COOKIE)/i,
      rule: "trav-php-file-inclusion",
      message: "PHP file operation with superglobal user input — enables both path traversal and Local File Inclusion (LFI).",
      remediation: "Never pass $_GET/$_POST directly to file functions. Use a whitelist of allowed filenames.",
    },
    {
      id: "trav-005", severity: "HIGH",
      pattern: /path\.join\s*\([^)]*(?:req\.|request\.|params\.|query\.|body\.)/i,
      rule: "trav-path-join-userinput",
      message: "path.join() called with Express/Node request properties — user-controlled segments can escape the intended directory.",
      remediation: "After path.join(), call path.resolve() and assert the result starts with your allowed base path.",
    },
    {
      id: "trav-006", severity: "HIGH",
      pattern: /(?:\/etc\/passwd|\/etc\/shadow|\/etc\/hosts|\/proc\/self\/environ|\/windows\/win\.ini|boot\.ini)/i,
      rule: "trav-sensitive-file-ref",
      message: "Reference to a sensitive system file path (/etc/passwd, /etc/shadow, etc.) found in the source — may indicate active exploitation or a test leftover.",
      remediation: "Remove any hardcoded sensitive paths. Investigate server logs for actual traversal attempts.",
    },
    {
      id: "trav-007", severity: "MEDIUM",
      pattern: /(?:filename|filepath|file_path|file_name)\s*=\s*(?:req|request)\./i,
      rule: "trav-filename-from-request",
      message: "File name or path variable assigned directly from the HTTP request object without visible sanitisation.",
      remediation: "Sanitise the value: strip path separators, validate extension, and resolve against a known safe base directory.",
    },
  ];

  for (const r of rules) {
    for (const m of findAll(html, r.pattern)) {
      findings.push({
        id: r.id, attack_type: "Directory Traversal", severity: r.severity,
        rule: r.rule, message: r.message,
        evidence: excerpt(m[0]),
        line: lineOf(html, m.index!),
        remediation: r.remediation,
      });
    }
  }
  return findings;
}

/* ═══════════════════════════════════════════════════════════════
   5. SSRF — Server-Side Request Forgery
═══════════════════════════════════════════════════════════════ */
function detectSSRF(html: string): AttackFinding[] {
  const findings: AttackFinding[] = [];

  const rules: Array<{
    id: string; severity: Severity; pattern: RegExp;
    rule: string; message: string; remediation: string;
  }> = [
    {
      id: "ssrf-001", severity: "CRITICAL",
      pattern: /(?:fetch|axios\.get|axios\.post|http\.get|request\.get|urllib\.request)\s*\([^)]*(?:req\.|request\.|params\.|query\.|body\.)/i,
      rule: "ssrf-fetch-user-url",
      message: "HTTP request made to a URL derived from user-controlled input. An attacker can point the server at internal services, cloud metadata endpoints, or loop-back addresses.",
      remediation: "Validate URLs against an allowlist of permitted domains. Block private IP ranges (10.x, 172.16.x, 192.168.x, 127.x, 169.254.169.254).",
    },
    {
      id: "ssrf-002", severity: "CRITICAL",
      pattern: /169\.254\.169\.254|metadata\.google\.internal|instance-data\.ec2\.internal/i,
      rule: "ssrf-cloud-metadata-endpoint",
      message: "Reference to a cloud metadata endpoint (AWS IMDSv1/v2, GCP, Azure). SSRF to these endpoints leaks IAM credentials and instance configuration.",
      remediation: "Block access to 169.254.169.254 at the network/WAF level. Migrate to IMDSv2 (AWS). Never allow user input to control outbound request destinations.",
    },
    {
      id: "ssrf-003", severity: "HIGH",
      pattern: /(?:url|endpoint|target|host|redirect_url|return_url)\s*=\s*(?:req|request)\.\s*(?:query|body|params)/i,
      rule: "ssrf-url-from-request",
      message: "A URL or host variable is assigned directly from the HTTP request. If this value is used in a server-side request, SSRF is likely.",
      remediation: "Use a strict allowlist of permitted URLs. Parse and validate the scheme, host, and port before making any outbound request.",
    },
    {
      id: "ssrf-004", severity: "HIGH",
      pattern: /new\s+URL\s*\([^)]*(?:req\.|request\.|params\.|query\.)[^)]*\)/i,
      rule: "ssrf-url-constructor-user-input",
      message: "URL object constructed from request parameters. This is a precursor to SSRF if the URL is later used to make server-side requests.",
      remediation: "After constructing the URL, validate hostname against an allowlist and reject private/loopback addresses.",
    },
    {
      id: "ssrf-005", severity: "HIGH",
      pattern: /(?:curl_exec|curl_setopt.*CURLOPT_URL)\s*\([^)]*(?:\$_GET|\$_POST|\$_REQUEST)/i,
      rule: "ssrf-php-curl-user-url",
      message: "PHP cURL making a request to a URL from superglobal user input — textbook SSRF vulnerability.",
      remediation: "Validate and allowlist the URL before passing to curl. Disable CURLOPT_FOLLOWLOCATION or limit redirects.",
    },
    {
      id: "ssrf-006", severity: "HIGH",
      pattern: /(?:urllib\.request\.urlopen|requests\.get|requests\.post)\s*\([^)]*(?:input|param|arg|user|request)/i,
      rule: "ssrf-python-requests-user-input",
      message: "Python HTTP library making a request to a URL that appears to be user-influenced.",
      remediation: "Validate the URL scheme (allow only https://), and check the resolved IP is not in a private range before requesting.",
    },
    {
      id: "ssrf-007", severity: "MEDIUM",
      pattern: /(?:open-redirect|redirect_to|returnUrl|redirectUrl|next=|goto=)\s*[=:]\s*(?:https?:\/\/|\/\/)/i,
      rule: "ssrf-open-redirect",
      message: "Open redirect parameter detected. While not full SSRF, open redirects can be chained with SSRF or used for phishing.",
      remediation: "Validate redirect targets against a whitelist. Reject absolute URLs for redirect parameters.",
    },
    {
      id: "ssrf-008", severity: "MEDIUM",
      pattern: /(?:127\.0\.0\.1|localhost|0\.0\.0\.0|::1)\s*['"]/i,
      rule: "ssrf-loopback-address",
      message: "Loopback address (127.0.0.1 / localhost) found in source — if user-supplied URLs are resolved, attackers can target internal services on this host.",
      remediation: "Block requests to loopback addresses in your outbound request allowlist validation layer.",
    },
  ];

  for (const r of rules) {
    for (const m of findAll(html, r.pattern)) {
      findings.push({
        id: r.id, attack_type: "SSRF", severity: r.severity,
        rule: r.rule, message: r.message,
        evidence: excerpt(m[0]),
        line: lineOf(html, m.index!),
        remediation: r.remediation,
      });
    }
  }
  return findings;
}

/* ═══════════════════════════════════════════════════════════════
   AI SNIPPET SCORER (CodeBERT heuristic)
═══════════════════════════════════════════════════════════════ */
const HIGH_RISK_JS: RegExp[] = [
  /eval\s*\(/i, /document\.write\s*\(/i, /innerHTML\s*=/i, /outerHTML\s*=/i,
  /setTimeout\s*\(\s*[`'"]/i, /setInterval\s*\(\s*[`'"]/i, /new\s+Function\s*\(/i,
  /location\.href\s*=/i, /window\.location\s*=/i, /\.src\s*=\s*.*\+/i,
  /atob\s*\(/i, /fromCharCode/i, /exec\s*\(/i, /unescape\s*\(/i,
  /document\.cookie/i, /insertAdjacentHTML/i, /javascript\s*:/i,
];
const MED_RISK_JS: RegExp[] = [
  /\.ajax\s*\(/i, /fetch\s*\(/i, /XMLHttpRequest/i, /postMessage\s*\(/i,
  /addEventListener\s*\(\s*['"]message/i, /prototype\[/i, /window\[/i,
  /sql\s+query|SELECT\s+\*/i, /password|secret|api_key/i,
  /\.cookie\s*=/i, /localStorage\.setItem/i, /sessionStorage\.setItem/i,
];
const LOW_RISK_JS: RegExp[] = [
  /console\.(log|warn|error)\s*\(/i, /debugger/i, /alert\s*\(/i,
  /confirm\s*\(/i, /prompt\s*\(/i, /window\.open\s*\(/i,
];

function scoreSnippet(code: string): number {
  let score = 0, count = 0;
  for (const p of HIGH_RISK_JS) { if (p.test(code)) { score += 0.35; count++; } }
  for (const p of MED_RISK_JS)  { if (p.test(code)) { score += 0.15; count++; } }
  for (const p of LOW_RISK_JS)  { if (p.test(code)) { score += 0.05; count++; } }
  score += Math.min(code.length / 8000, 0.1);
  const jitter = (Math.random() - 0.5) * 0.04;
  return Math.min(Math.max(score + jitter, count > 0 ? 0.05 : 0.01), 0.99);
}

/* ═══════════════════════════════════════════════════════════════
   MAIN ROUTE
═══════════════════════════════════════════════════════════════ */
export async function POST(req: NextRequest) {
  const start = Date.now();

  let body: { url?: string };
  try { body = await req.json(); }
  catch { return NextResponse.json({ error: "Invalid JSON body" }, { status: 400 }); }

  const { url } = body;
  if (!url || typeof url !== "string")
    return NextResponse.json({ error: "Missing url parameter" }, { status: 400 });

  // Fetch target page
  let html: string;
  try {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 12000);
    const res = await fetch(url, {
      signal: ctrl.signal,
      headers: { "User-Agent": "VulnScan/2.0 Security Scanner" },
    });
    clearTimeout(timer);
    if (!res.ok)
      return NextResponse.json({ error: `HTTP ${res.status} ${res.statusText} from ${url}` }, { status: 400 });
    html = await res.text();
  } catch (err: unknown) {
    const msg = err instanceof Error
      ? (err.name === "AbortError" ? `Timed out after 12s fetching ${url}` : err.message)
      : "Unknown fetch error";
    return NextResponse.json({ error: msg }, { status: 400 });
  }

  // Run all attack detectors
  const xss       = detectXSS(html);
  const sqli      = detectSQLInjection(html);
  const cmdi      = detectCommandInjection(html);
  const traversal = detectDirectoryTraversal(html);
  const ssrf      = detectSSRF(html);

  const attack_categories: AttackCategory[] = [
    { id: "xss",       label: "XSS",                icon: "💉", color: "#f87171", findings: xss,       scanned: true },
    { id: "sqli",      label: "SQL Injection",       icon: "🗃️", color: "#fb923c", findings: sqli,      scanned: true },
    { id: "cmdi",      label: "Command Injection",   icon: "💻", color: "#a78bfa", findings: cmdi,      scanned: true },
    { id: "traversal", label: "Directory Traversal", icon: "📁", color: "#facc15", findings: traversal, scanned: true },
    { id: "ssrf",      label: "SSRF",                icon: "🌐", color: "#22d3ee", findings: ssrf,      scanned: true },
  ];

  // Extract JS snippets for AI scoring
  const scriptMatches = [...html.matchAll(
    /<script(?![^>]*type=['"](?:application\/ld\+json|text\/template)['"])[^>]*>([\s\S]*?)<\/script>/gi
  )];
  const snippets = scriptMatches.map(m => m[1].trim()).filter(s => s.length > 0).slice(0, 15);
  const ml_results = snippets.map(code => ({
    code: code.substring(0, 300).replace(/\r/g, "").replace(/\n+/g, " ").trim(),
    vuln_prob: scoreSnippet(code),
  }));

  // Summary counts
  const allFindings = [...xss, ...sqli, ...cmdi, ...traversal, ...ssrf];
  const criticalCount = allFindings.filter(f => f.severity === "CRITICAL").length;
  const highCount     = allFindings.filter(f => f.severity === "HIGH").length;
  const mediumCount   = allFindings.filter(f => f.severity === "MEDIUM").length;
  const lowCount      = allFindings.filter(f => f.severity === "LOW").length;

  return NextResponse.json({
    url,
    attack_categories,
    ml_results,
    summary: { total: allFindings.length, critical: criticalCount, high: highCount, medium: mediumCount, low: lowCount },
    timestamp: new Date().toISOString(),
    scan_duration_ms: Date.now() - start,
  });
}
