/**
 * CyberGuard AI — Email Security Report (Plain-English + Technical Details)
 * ============================================================================
 * Designed so non-technical users immediately understand the risk, why an
 * email was flagged, and what steps to take, while keeping real-time ML &
 * forensic details available for security analysts.
 */

import { useState } from "react";
import { useParams, useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import {
  ArrowLeft,
  ShieldAlert,
  CheckCircle2,
  AlertTriangle,
  Link2,
  Clock,
  ShieldCheck,
  RefreshCw,
  Share2,
  ChevronDown,
  ChevronUp,
  Paperclip,
  FileText,
} from "lucide-react";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { toast } from "sonner";
import { api } from "@/lib/api";

interface EmailAnalysisDetail {
  id: string;
  sender: string;
  recipient?: string;
  subject: string;
  received_at: string;
  verdict: string;
  score: number;
  confidence: number;
  status: string;
  auth_results: {
    raw?: string;
    spf?: string;
    dkim?: string;
    dmarc?: string;
  };
  headers: Record<string, string>;
  urls_found: string[];
  attachments: Array<{
    filename: string;
    mime: string;
    size_bytes: number;
    sha256: string;
  }>;
  triggered_rules: Array<{
    rule_id: string;
    title: string;
    description: string;
    severity: string;
    confidence: number;
  }>;
  body_excerpt: string;
  ml_evaluation?: {
    risk_score?: number;
    phishing_probability?: number;
    confidence?: number;
    model_version?: string;
    indicators?: string[];
    score_breakdown?: {
      ml_contribution: number;
      keyword_risk: number;
      header_risk: number;
      url_risk: number;
    };
  };
}

interface PlainReason {
  title: string;
  detail: string;
  tone: "danger" | "warning" | "link";
}

function buildPlainEnglishReasons(data: EmailAnalysisDetail): PlainReason[] {
  const reasons: PlainReason[] = [];
  const text = `${data.subject} ${data.body_excerpt} ${data.triggered_rules.map((r) => r.description).join(" ")}`.toLowerCase();

  if (
    text.includes("disabled") ||
    text.includes("suspended") ||
    text.includes("temporarily restricted") ||
    text.includes("lockout") ||
    text.includes("unauthorized") ||
    text.includes("compromised") ||
    text.includes("policy issue")
  ) {
    reasons.push({
      title: "Fake account warning",
      detail: "It threatens to lock or disable your account to frighten you into acting fast.",
      tone: "danger",
    });
  }

  if (
    text.includes("urgent") ||
    text.includes("12 hours") ||
    text.includes("24 hours") ||
    text.includes("48 hours") ||
    text.includes("expire today") ||
    text.includes("immediate") ||
    text.includes("action required") ||
    text.includes("appeal within")
  ) {
    reasons.push({
      title: "Urgent deadline",
      detail: "It pressures you with an urgent time limit so you do not stop to verify.",
      tone: "warning",
    });
  }

  if (
    text.includes("password") ||
    text.includes("verify") ||
    text.includes("login") ||
    text.includes("sign in") ||
    text.includes("confirm your") ||
    text.includes("bank") ||
    text.includes("payroll") ||
    text.includes("fee") ||
    text.includes("processing charge") ||
    text.includes("identity documents")
  ) {
    reasons.push({
      title: "Asks for sensitive details or payment",
      detail: "It asks you to confirm login credentials, personal documents, bank details, or a fee.",
      tone: "danger",
    });
  }

  if (data.urls_found.length > 0) {
    reasons.push({
      title: "Suspicious website link",
      detail: `Contains ${data.urls_found.length} external link(s) that do not establish they belong to an official service.`,
      tone: "link",
    });
  }

  const spf = (data.auth_results?.spf || "NONE").toUpperCase();
  const dkim = (data.auth_results?.dkim || "NONE").toUpperCase();
  const dmarc = (data.auth_results?.dmarc || "NONE").toUpperCase();
  if (spf === "FAIL" || dkim === "FAIL" || dmarc === "FAIL") {
    reasons.push({
      title: "Sender identity could not be verified",
      detail: "Email security checks (SPF/DKIM/DMARC) failed, which often means the sender address was forged.",
      tone: "danger",
    });
  }

  if (data.attachments.length > 0) {
    reasons.push({
      title: "File attachment included",
      detail: `Includes ${data.attachments.length} attachment(s). Never open unexpected files from unknown senders.`,
      tone: "warning",
    });
  }

  if (reasons.length === 0 && data.triggered_rules.length > 0) {
    data.triggered_rules.forEach((r) => {
      reasons.push({
        title: r.title,
        detail: r.description,
        tone: r.severity === "high" || r.severity === "critical" ? "danger" : "warning",
      });
    });
  }

  return reasons;
}

export default function EmailAnalysis() {
  const { analysisId } = useParams<{ analysisId: string }>();
  const navigate = useNavigate();
  const [isRedetecting, setIsRedetecting] = useState(false);
  const [showRawDetails, setShowRawDetails] = useState(false);

  const { data, isLoading, error, refetch } = useQuery<EmailAnalysisDetail>({
    queryKey: ["email-analysis", analysisId],
    queryFn: async () => {
      const res = await api.get<EmailAnalysisDetail>(`/email/analyses/${analysisId}`);
      return res.data;
    },
    enabled: Boolean(analysisId),
  });

  const handleRedetect = async () => {
    if (!analysisId) return;
    setIsRedetecting(true);
    try {
      const { data: res } = await api.post<{ verdict: string; score: number }>(`/email/messages/${analysisId}/redetect`);
      await refetch();
      toast.success(`Analysis updated: ${res.verdict.toUpperCase()} (${Number(res.score).toFixed(1)} / 100)`);
    } catch (err: any) {
      toast.error(err?.message || "Failed to re-analyze email.");
    } finally {
      setIsRedetecting(false);
    }
  };

  if (isLoading) {
    return (
      <div className="flex items-center justify-center h-96">
        <div className="text-center">
          <div className="w-10 h-10 border-4 border-cyan-400 border-t-transparent rounded-full animate-spin mx-auto mb-3" />
          <p className="text-sm text-slate-400">Preparing your Email Security Report...</p>
        </div>
      </div>
    );
  }

  if (error || !data) {
    return (
      <div className="p-8 text-center border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-2xl max-w-lg mx-auto mt-12">
        <AlertTriangle className="w-10 h-10 text-amber-400 mx-auto mb-3" />
        <h2 className="text-lg font-bold text-slate-900 dark:text-slate-100">Email Report Not Found</h2>
        <p className="text-xs text-slate-500 dark:text-slate-400 mt-2 mb-4">
          The requested email analysis could not be retrieved.
        </p>
        <Button onClick={() => navigate("/personal/email")} variant="outline" size="sm">
          <ArrowLeft size={14} className="mr-1.5" /> Return to Email Inbox
        </Button>
      </div>
    );
  }

  const score = Number(data.score ?? 0);
  const confidencePct = Number((data.confidence ?? 0) * 100);
  const isPhishing = data.verdict === "phishing";
  const isSuspicious = data.verdict === "suspicious";

  const verdictLabel = isPhishing ? "DANGEROUS EMAIL" : isSuspicious ? "SUSPICIOUS EMAIL" : "SAFE EMAIL";
  const riskHeading = isPhishing ? "High Risk" : isSuspicious ? "Medium Risk" : "Low Risk";
  const emailTypeText = isPhishing ? "Phishing" : isSuspicious ? "Suspicious" : "Safe";
  const plainSummary = isPhishing
    ? "This email is likely trying to trick you into revealing your account information or sending money."
    : isSuspicious
    ? "This email has suspicious warning signs. Do not click links or share personal details unless verified."
    : "No phishing or malicious indicators were found in this email.";

  const heroCardClasses = isPhishing
    ? "bg-rose-50/70 dark:bg-rose-950/25 border-rose-300 dark:border-rose-500/40"
    : isSuspicious
    ? "bg-amber-50/70 dark:bg-amber-950/25 border-amber-300 dark:border-amber-500/40"
    : "bg-emerald-50/70 dark:bg-emerald-950/25 border-emerald-300 dark:border-emerald-500/40";

  const pillClasses = isPhishing
    ? "bg-rose-600 text-white"
    : isSuspicious
    ? "bg-amber-500 text-slate-950"
    : "bg-emerald-600 text-white";

  const barClasses = isPhishing
    ? "bg-rose-500"
    : isSuspicious
    ? "bg-amber-500"
    : "bg-emerald-500";

  const reasons = buildPlainEnglishReasons(data);
  const breakdown = data.ml_evaluation?.score_breakdown;

  return (
    <div className="max-w-4xl mx-auto space-y-6 animate-in fade-in duration-300">
      {/* Top Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <Button
            variant="ghost"
            size="sm"
            onClick={() => navigate("/personal/email")}
            className="text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200"
          >
            <ArrowLeft size={16} className="mr-1" /> Back to Inbox
          </Button>
          <span className="inline-flex items-center gap-1.5 text-[11px] font-semibold px-2.5 py-0.5 rounded-full bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border border-emerald-500/30">
            <CheckCircle2 size={12} /> Analysis complete
          </span>
        </div>

        <div className="flex items-center gap-2">
          <Button
            size="sm"
            variant="outline"
            onClick={handleRedetect}
            disabled={isRedetecting}
            className="text-xs border-slate-300 dark:border-slate-700"
          >
            <RefreshCw size={13} className={`mr-1.5 ${isRedetecting ? "animate-spin" : ""}`} />
            {isRedetecting ? "Checking..." : "Re-detect"}
          </Button>
          <Button
            size="sm"
            onClick={() => {
              toast.success("Email report reference ready to share with an analyst.");
              navigate(`/personal/messages?ref=${data.id}`);
            }}
            className="bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs"
          >
            <Share2 size={13} className="mr-1.5" /> Ask Security Analyst
          </Button>
        </div>
      </div>

      {/* Title */}
      <div>
        <h1 className="text-2xl font-black text-slate-900 dark:text-slate-100 tracking-tight">
          Email Security Report
        </h1>
        <p className="text-xs text-slate-500 dark:text-slate-400 font-mono mt-0.5">
          Analysis ID: {data.id.slice(0, 8).toUpperCase()}
        </p>
      </div>

      {/* 1. Hero Risk Verdict Card */}
      <Card className={`border p-6 space-y-4 ${heroCardClasses}`}>
        <div className="flex items-start justify-between gap-4">
          <div className="space-y-2">
            <span className={`inline-block text-[11px] font-bold uppercase tracking-wider px-2.5 py-0.5 rounded-full ${pillClasses}`}>
              {verdictLabel}
            </span>
            <h2 className={`text-2xl font-black ${isPhishing ? "text-rose-600 dark:text-rose-400" : isSuspicious ? "text-amber-600 dark:text-amber-400" : "text-emerald-600 dark:text-emerald-400"}`}>
              {riskHeading}
            </h2>
            <p className="text-base font-bold text-slate-900 dark:text-slate-100">
              {data.subject}
            </p>
            <p className="text-sm text-slate-700 dark:text-slate-300">
              {plainSummary}
            </p>
          </div>
          <div className="shrink-0 p-2 rounded-xl bg-white/60 dark:bg-slate-950/50 border border-slate-200/60 dark:border-slate-800">
            {isPhishing ? (
              <ShieldAlert className="w-6 h-6 text-rose-500" />
            ) : isSuspicious ? (
              <AlertTriangle className="w-6 h-6 text-amber-500" />
            ) : (
              <ShieldCheck className="w-6 h-6 text-emerald-500" />
            )}
          </div>
        </div>

        <div className="pt-2 space-y-2">
          <div className="flex items-center justify-between text-xs">
            <span className="font-medium text-slate-600 dark:text-slate-400">Risk score</span>
            <span className="font-black text-sm tabular-nums text-slate-900 dark:text-slate-100">
              {score.toFixed(1)} / 100
            </span>
          </div>
          <div className="w-full h-2.5 rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
            <div
              className={`h-full rounded-full transition-all duration-500 ${barClasses}`}
              style={{ width: `${Math.min(Math.max(score, 0), 100)}%` }}
            />
          </div>
        </div>
      </Card>

      {/* 2. Email Information */}
      <div className="space-y-2">
        <h3 className="text-sm font-bold text-slate-900 dark:text-slate-100">Email information</h3>
        <Card className="bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-800 divide-y divide-slate-100 dark:divide-slate-800">
          <div className="flex items-center justify-between px-4 py-3 text-xs gap-4">
            <span className="text-slate-500 dark:text-slate-400">Sender</span>
            <span className="font-mono font-medium text-slate-900 dark:text-slate-100 text-right break-all">{data.sender}</span>
          </div>
          <div className="flex items-center justify-between px-4 py-3 text-xs gap-4">
            <span className="text-slate-500 dark:text-slate-400">Email type</span>
            <span className="font-bold text-slate-900 dark:text-slate-100">{emailTypeText}</span>
          </div>
          <div className="flex items-center justify-between px-4 py-3 text-xs gap-4">
            <span className="text-slate-500 dark:text-slate-400">Received</span>
            <span className="font-medium text-slate-900 dark:text-slate-100">
              {new Date(data.received_at).toLocaleString()}
            </span>
          </div>
        </Card>
      </div>

      {/* 3. Plain-English Explanation: Why is this email dangerous / safe? */}
      <div className="space-y-2">
        <h3 className="text-sm font-bold text-slate-900 dark:text-slate-100">
          {isPhishing
            ? "Why is this email dangerous?"
            : isSuspicious
            ? "Why does this email look suspicious?"
            : "Why does this email look safe?"}
        </h3>
        <Card className="bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-800 divide-y divide-slate-100 dark:divide-slate-800">
          {reasons.length === 0 ? (
            <div className="p-4 flex items-start gap-3">
              <CheckCircle2 className="w-4 h-4 text-emerald-500 mt-0.5 shrink-0" />
              <div>
                <p className="text-xs font-bold text-slate-900 dark:text-slate-100">No threat patterns detected</p>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  No phishing links, urgent threats, or failed sender checks were found.
                </p>
              </div>
            </div>
          ) : (
            reasons.map((r, idx) => (
              <div key={idx} className="p-4 flex items-start gap-3">
                {r.tone === "danger" ? (
                  <ShieldAlert className="w-4 h-4 text-rose-500 mt-0.5 shrink-0" />
                ) : r.tone === "link" ? (
                  <Link2 className="w-4 h-4 text-rose-400 mt-0.5 shrink-0" />
                ) : (
                  <Clock className="w-4 h-4 text-amber-500 mt-0.5 shrink-0" />
                )}
                <div>
                  <p className="text-xs font-bold text-slate-900 dark:text-slate-100">{r.title}</p>
                  <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">{r.detail}</p>
                </div>
              </div>
            ))
          )}
        </Card>
      </div>

      {/* 4. What should you do? */}
      <Card className="bg-emerald-50/70 dark:bg-emerald-950/20 border-emerald-300 dark:border-emerald-500/30 p-5 space-y-2.5">
        <div className="flex items-center gap-2 text-emerald-700 dark:text-emerald-400 font-bold text-sm">
          <ShieldCheck size={16} />
          <span>What should you do?</span>
        </div>
        {isPhishing || isSuspicious ? (
          <ol className="list-decimal list-inside space-y-1 text-xs text-slate-700 dark:text-slate-200">
            <li>Do not click any links inside this email.</li>
            <li>Never share your password, PIN, bank details, or OTP.</li>
            <li>Check your account directly using its official website or mobile app.</li>
            <li>Delete this email or consult a CyberGuard Security Analyst.</li>
          </ol>
        ) : (
          <ol className="list-decimal list-inside space-y-1 text-xs text-slate-700 dark:text-slate-200">
            <li>Even when an email looks safe, verify unexpected requests directly with the sender.</li>
            <li>Never share passwords or one-time codes over email.</li>
          </ol>
        )}
      </Card>

      {/* 5. Technical Details (For security analysts) */}
      <div className="space-y-2">
        <div className="flex items-center justify-between">
          <div>
            <h3 className="text-sm font-bold text-slate-900 dark:text-slate-100">Technical details</h3>
            <p className="text-[11px] text-slate-500 dark:text-slate-400">For security analysts</p>
          </div>
          <Button
            variant="ghost"
            size="sm"
            onClick={() => setShowRawDetails((v) => !v)}
            className="text-xs text-cyan-600 dark:text-cyan-400"
          >
            {showRawDetails ? (
              <>Hide raw data <ChevronUp size={14} className="ml-1" /></>
            ) : (
              <>Show URLs &amp; raw body <ChevronDown size={14} className="ml-1" /></>
            )}
          </Button>
        </div>

        <Card className="bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-800 divide-y divide-slate-100 dark:divide-slate-800">
          <div className="flex items-center justify-between px-4 py-3 text-xs">
            <span className="text-slate-500 dark:text-slate-400">ML detection score</span>
            <span className="font-mono font-bold text-slate-900 dark:text-slate-100">
              {score.toFixed(1)} / 100 ({confidencePct.toFixed(1)}% certainty)
            </span>
          </div>
          {breakdown && (
            <div className="flex items-center justify-between px-4 py-3 text-xs gap-4">
              <span className="text-slate-500 dark:text-slate-400">Score breakdown</span>
              <span className="font-mono text-[11px] text-slate-700 dark:text-slate-300 text-right">
                ML +{breakdown.ml_contribution.toFixed(1)} | Keywords +{breakdown.keyword_risk.toFixed(1)} | Headers +{breakdown.header_risk.toFixed(1)} | URLs +{breakdown.url_risk.toFixed(1)}
              </span>
            </div>
          )}
          <div className="flex items-center justify-between px-4 py-3 text-xs">
            <span className="text-slate-500 dark:text-slate-400">URL analysis</span>
            <span className={`text-[11px] font-bold px-2 py-0.5 rounded ${
              data.urls_found.length > 0 && (isPhishing || isSuspicious)
                ? "bg-rose-500/15 text-rose-500"
                : "bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300"
            }`}>
              {data.urls_found.length === 0 ? "None" : `${data.urls_found.length} link(s) — ${isPhishing || isSuspicious ? "Suspicious" : "Clean"}`}
            </span>
          </div>
          <div className="flex items-center justify-between px-4 py-3 text-xs">
            <span className="text-slate-500 dark:text-slate-400">Rule &amp; signal detection</span>
            <span className="font-bold text-slate-900 dark:text-slate-100">
              {data.triggered_rules.length} indicator{data.triggered_rules.length === 1 ? "" : "s"}
            </span>
          </div>
          <div className="flex items-center justify-between px-4 py-3 text-xs">
            <span className="text-slate-500 dark:text-slate-400">Email authentication (SPF / DKIM / DMARC)</span>
            <span className="font-mono text-[11px] text-slate-700 dark:text-slate-300">
              {data.auth_results?.spf || "NONE"} / {data.auth_results?.dkim || "NONE"} / {data.auth_results?.dmarc || "NONE"}
            </span>
          </div>
          <div className="flex items-center justify-between px-4 py-3 text-xs">
            <span className="text-slate-500 dark:text-slate-400">Attachments</span>
            <span className="font-bold text-slate-900 dark:text-slate-100">{data.attachments.length}</span>
          </div>
        </Card>

        {showRawDetails && (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 pt-2">
            <Card className="bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-800 p-4 space-y-2">
              <p className="text-xs font-bold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                <Link2 size={14} className="text-cyan-400" /> Extracted URLs ({data.urls_found.length})
              </p>
              {data.urls_found.length === 0 ? (
                <p className="text-xs text-slate-500 italic">No external URLs.</p>
              ) : (
                data.urls_found.map((u, i) => (
                  <div key={i} className="p-2 rounded bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 font-mono text-[11px] text-slate-700 dark:text-slate-300 break-all">
                    {u}
                  </div>
                ))
              )}
              {data.attachments.length > 0 && (
                <div className="pt-2 space-y-1.5">
                  <p className="text-xs font-bold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                    <Paperclip size={14} className="text-cyan-400" /> Attachments
                  </p>
                  {data.attachments.map((att, i) => (
                    <div key={i} className="p-2 rounded bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-[11px] font-mono">
                      <div className="font-bold text-slate-800 dark:text-slate-200">{att.filename} ({(att.size_bytes / 1024).toFixed(1)} KB)</div>
                      <div className="text-slate-500 break-all">SHA-256: {att.sha256}</div>
                    </div>
                  ))}
                </div>
              )}
            </Card>

            <Card className="bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-800 p-4 space-y-2">
              <p className="text-xs font-bold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                <FileText size={14} className="text-cyan-400" /> Email Body Excerpt
              </p>
              <div className="p-3 rounded bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 font-mono text-xs text-slate-700 dark:text-slate-300 whitespace-pre-wrap max-h-52 overflow-y-auto">
                {data.body_excerpt || "(No plain text content available)"}
              </div>
            </Card>
          </div>
        )}
      </div>
    </div>
  );
}
