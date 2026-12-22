import React from "react";
import { Link } from "react-router-dom";
import {
  ShieldCheck,
  ScanSearch,
  KeyRound,
  PackageCheck,
  Cpu,
  FileText,
  Lock,
  ArrowRight,
  Check,
} from "lucide-react";
import { useAuth } from "../contexts/AuthContext";

export const LandingPage: React.FC = () => {
  const { user } = useAuth();

  return (
    <div className="min-h-screen bg-[#090D16] text-slate-100">
      <header className="border-b border-[#1C2333] bg-[#090D16]/95 backdrop-blur-sm sticky top-0 z-30">
        <div className="max-w-6xl mx-auto px-6 h-14 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div className="flex h-7 w-7 items-center justify-center rounded-md bg-blue-600 text-white">
              <ShieldCheck className="h-4 w-4" />
            </div>
            <span className="font-semibold text-sm tracking-tight text-slate-100">
              SecureCode <span className="font-mono text-xs text-blue-400">AI</span>
            </span>
          </div>
          <div className="flex items-center gap-3">
            {user ? (
              <Link
                to="/dashboard"
                className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-blue-500 transition-colors"
              >
                Open Workspace <ArrowRight className="h-3.5 w-3.5" />
              </Link>
            ) : (
              <>
                <Link
                  to="/login"
                  className="rounded-md px-3 py-1.5 text-xs font-medium text-slate-300 hover:text-white transition-colors"
                >
                  Sign In
                </Link>
                <Link
                  to="/register"
                  className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-blue-500 transition-colors"
                >
                  Create Account
                </Link>
              </>
            )}
          </div>
        </div>
      </header>

      <main>
        <section className="border-b border-[#1C2333] py-16 px-6">
          <div className="max-w-6xl mx-auto grid grid-cols-1 lg:grid-cols-12 gap-10 items-center">
            <div className="lg:col-span-6">
              <p className="font-mono text-[11px] uppercase tracking-widest text-blue-400 mb-3">
                Static Analysis · Secret Scanning · Remediation
              </p>
              <h1 className="text-3xl sm:text-4xl font-semibold tracking-tight text-white leading-[1.18]">
                Automated code security analysis with verified patch guidance.
              </h1>
              <p className="mt-4 text-sm text-slate-400 leading-relaxed max-w-xl">
                SecureCode-AI integrates static analyzers, credential scanners, dependency CVE checks, and a TF-IDF CWE
                classifier with local or cloud LLM remediation—without executing untrusted code.
              </p>
              <div className="mt-7 flex flex-wrap items-center gap-3">
                <Link
                  to={user ? "/analysis" : "/register"}
                  className="inline-flex items-center gap-2 rounded-md bg-blue-600 px-4 py-2 text-xs font-medium text-white hover:bg-blue-500 transition-colors"
                >
                  Launch Workspace <ArrowRight className="h-3.5 w-3.5" />
                </Link>
                <Link
                  to={user ? "/lab" : "/login"}
                  className="inline-flex items-center gap-2 rounded-md border border-[#253047] bg-[#111622] px-4 py-2 text-xs font-medium text-slate-200 hover:border-slate-500 transition-colors"
                >
                  {user ? "Open Lab Benchmark" : "Sign In"}
                </Link>
              </div>
              <div className="mt-8 pt-6 border-t border-[#1C2333] grid grid-cols-3 gap-4 text-xs">
                <div>
                  <p className="font-mono font-semibold text-slate-200">SAST + ML</p>
                  <p className="text-slate-500 mt-0.5">Python &amp; Java rules</p>
                </div>
                <div>
                  <p className="font-mono font-semibold text-slate-200">NIST / OWASP</p>
                  <p className="text-slate-500 mt-0.5">Benchmark metrics</p>
                </div>
                <div>
                  <p className="font-mono font-semibold text-slate-200">ReportLab PDF</p>
                  <p className="text-slate-500 mt-0.5">Audit-ready export</p>
                </div>
              </div>
            </div>

            <div className="lg:col-span-6">
              <div className="rounded-lg border border-[#1E2636] bg-[#0D121D] overflow-hidden shadow-xl">
                <div className="flex items-center justify-between border-b border-[#1C2333] bg-[#111622] px-4 py-2.5">
                  <span className="font-mono text-[11px] text-slate-400">UserRepository.java · Line 4</span>
                  <span className="inline-flex items-center gap-1.5 rounded border border-red-500/30 bg-red-500/10 px-2 py-0.5 text-[10px] font-mono font-medium text-red-400">
                    CRITICAL · CWE-89
                  </span>
                </div>
                <div className="p-4 font-mono text-xs space-y-2 border-b border-[#1C2333]">
                  <div className="flex gap-3 text-slate-500">
                    <span>02</span>
                    <span>Statement stmt = conn.createStatement();</span>
                  </div>
                  <div className="flex gap-3 bg-red-500/10 -mx-4 px-4 py-1 text-red-300 border-l-2 border-red-500">
                    <span>03</span>
                    <span>String sql = &quot;SELECT * FROM users WHERE name = &apos;&quot; + user + &quot;&apos;&quot;;</span>
                  </div>
                  <div className="flex gap-3 bg-emerald-500/10 -mx-4 px-4 py-1 text-emerald-300 border-l-2 border-emerald-500">
                    <span>03</span>
                    <span>PreparedStatement ps = conn.prepareStatement(&quot;SELECT * FROM users WHERE name = ?&quot;);</span>
                  </div>
                </div>
                <div className="px-4 py-3 bg-[#111622] flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
                  <span>ML Classifier: CWE-89 (SQL Injection)</span>
                  <span className="text-emerald-400 font-medium inline-flex items-center gap-1">
                    <Check className="h-3.5 w-3.5" /> Syntax &amp; SAST Verified
                  </span>
                </div>
              </div>
            </div>
          </div>
        </section>

        <section className="max-w-6xl mx-auto px-6 py-14">
          <div className="mb-8">
            <h2 className="text-lg font-semibold text-white">Platform Capabilities</h2>
            <p className="text-xs text-slate-400 mt-1">
              Modular defensive tooling engineered for repeatable analysis and transparent evaluation.
            </p>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 border-t border-l border-[#1C2333]">
            {[
              {
                icon: <ScanSearch className="h-4 w-4 text-blue-400" />,
                title: "Multi-Language SAST",
                desc: "Combines Bandit, Semgrep, and built-in Java/Python pattern rules to locate SQLi, command injection, XSS, and weak crypto.",
              },
              {
                icon: <Cpu className="h-4 w-4 text-blue-400" />,
                title: "TF-IDF CWE Classifier",
                desc: "Token-feature machine learning model trained on curated NIST SARD and OWASP Benchmark cases with precision/recall metrics.",
              },
              {
                icon: <KeyRound className="h-4 w-4 text-blue-400" />,
                title: "Secret Detection & Redaction",
                desc: "Integrates Gitleaks and redacts API keys, JWTs, and database credentials before persistence or LLM prompting.",
              },
              {
                icon: <PackageCheck className="h-4 w-4 text-blue-400" />,
                title: "Dependency CVE Auditing",
                desc: "Inspects requirements.txt, package.json, pyproject.toml, and pom.xml via OSV-Scanner to surface patched versions.",
              },
              {
                icon: <Lock className="h-4 w-4 text-blue-400" />,
                title: "Hardened Archive Handling",
                desc: "Enforces extension allowlists, binary header checks, ZIP Slip path containment, symlink rejection, and non-execution.",
              },
              {
                icon: <FileText className="h-4 w-4 text-blue-400" />,
                title: "PDF Compliance Reports",
                desc: "Exports structured ReportLab audit reports containing severity breakdowns, CWE tags, remediation patterns, and limitations.",
              },
            ].map((item) => (
              <div key={item.title} className="border-r border-b border-[#1C2333] bg-[#0B0F1A] p-6">
                <div className="flex items-center gap-2.5 mb-2.5">
                  {item.icon}
                  <h3 className="text-sm font-semibold text-slate-100">{item.title}</h3>
                </div>
                <p className="text-xs text-slate-400 leading-relaxed">{item.desc}</p>
              </div>
            ))}
          </div>
        </section>

        <section className="border-t border-[#1C2333] bg-[#0B0F1A] py-12 px-6">
          <div className="max-w-6xl mx-auto grid grid-cols-1 lg:grid-cols-2 gap-8">
            <div>
              <h2 className="text-base font-semibold text-white">Analysis Pipeline</h2>
              <ol className="mt-4 space-y-2.5 text-xs text-slate-300">
                <li>1. Authenticate via JWT + Argon2id and register a target repository project.</li>
                <li>2. Upload a source file or ZIP archive with strict traversal and symlink checks.</li>
                <li>3. Run selected analyzers and group normalized findings by CWE and severity.</li>
                <li>4. Generate local Ollama or fallback remediation guidance, validate patches, and export PDF.</li>
              </ol>
            </div>
            <div className="rounded-lg border border-[#1E2636] bg-[#111622] p-5">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-3">
                Technical Architecture
              </h3>
              <div className="grid grid-cols-2 gap-2.5 text-xs">
                {[
                  ["API Framework", "FastAPI + Pydantic v2"],
                  ["Persistence", "PostgreSQL + SQLAlchemy + Alembic"],
                  ["Scanners", "Bandit, Pattern SAST, Semgrep, Gitleaks, OSV"],
                  ["ML & GenAI", "TF-IDF Classifier + Ollama / OpenAI"],
                  ["Reporting", "ReportLab PDF + Pytest verification"],
                  ["Client UI", "React 18 + TypeScript + Tailwind CSS"],
                ].map(([k, v]) => (
                  <div key={k} className="rounded border border-[#1E2636] bg-[#0D121D] px-3 py-2">
                    <p className="text-[11px] text-slate-500">{k}</p>
                    <p className="font-medium text-slate-200 mt-0.5">{v}</p>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </section>
      </main>
    </div>
  );
};
