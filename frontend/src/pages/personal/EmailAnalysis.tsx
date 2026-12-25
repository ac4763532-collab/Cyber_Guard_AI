/**
 * CyberGuard AI — Email Forensic Report
 * ============================================================================
 * Real-time, zero-hardcode email threat report displaying continuous 0.0-100.0
 * ML scoring, SPF/DKIM/DMARC authentication checks, URL risk, and triggers.
 */

import { useState } from "react";
import { useParams, useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import {
  ArrowLeft,
  ShieldAlert,
  CheckCircle2,
  AlertTriangle,
  Paperclip,
  Globe,
  Cpu,
  FileText,
  Share2,
  RefreshCw,
  ShieldCheck,
} from "lucide-react";
import { Button } from "@/components/ui/Button";
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/Card";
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
    score_breakdown?: {
      ml_contribution: number;
      keyword_risk: number;
      header_risk: number;
      url_risk: number;
    };
  };
}

export default function EmailAnalysis() {
  const { analysisId } = useParams<{ analysisId: string }>();
  const navigate = useNavigate();
  const [isRedetecting, setIsRedetecting] = useState(false);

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
      toast.success(`Re-analyzed: ${res.verdict.toUpperCase()} (${Number(res.score).toFixed(1)}%)`);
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
          <p className="text-sm text-slate-400">Loading email forensic report...</p>
        </div>
      </div>
    );
  }

  if (error || !data) {
    return (
      <div className="p-8 text-center border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-2xl max-w-lg mx-auto mt-12">
        <AlertTriangle className="w-10 h-10 text-amber-400 mx-auto mb-3" />
        <h2 className="text-lg font-bold text-slate-900 dark:text-slate-100">Email Analysis Record Not Found</h2>
        <p className="text-xs text-slate-500 dark:text-slate-400 mt-2 mb-4">
          The requested email analysis ID could not be retrieved from the database.
        </p>
        <Button onClick={() => navigate("/personal/email")} variant="outline" size="sm">
          <ArrowLeft size={14} className="mr-1.5" /> Return to Email Inbox
        </Button>
      </div>
    );
  }

  const score = Number(data.score ?? 0);
  const confidencePct = Number((data.confidence ?? 0) * 100);
  const mlProbPct = Number((data.ml_evaluation?.phishing_probability ?? 0) * 100);
  const breakdown = data.ml_evaluation?.score_breakdown;

  const isPhishing = data.verdict === "phishing";
  const isSuspicious = data.verdict === "suspicious";

  const badgeStyle = isPhishing
    ? "text-rose-600 dark:text-rose-400 bg-rose-500/10 border-rose-500/30"
    : isSuspicious
    ? "text-amber-600 dark:text-amber-400 bg-amber-500/10 border-amber-500/30"
    : "text-emerald-600 dark:text-emerald-400 bg-emerald-500/10 border-emerald-500/30";

  const scoreTextColor = isPhishing
    ? "text-rose-500 dark:text-rose-400"
    : isSuspicious
    ? "text-amber-500 dark:text-amber-400"
    : "text-emerald-500 dark:text-emerald-400";

  const barColor = isPhishing
    ? "bg-rose-500"
    : isSuspicious
    ? "bg-amber-500"
    : "bg-emerald-500";

  const renderAuthBadge = (label: string, status?: string) => {
    const val = (status || "NONE").toUpperCase();
    const cls =
      val === "PASS"
        ? "text-emerald-500 bg-emerald-500/10 border-emerald-500/30"
        : val === "FAIL" || val === "SOFTFAIL"
        ? "text-rose-500 bg-rose-500/10 border-rose-500/30"
        : "text-slate-400 bg-slate-500/10 border-slate-500/30";
    return (
      <div className="flex items-center justify-between p-2 rounded-lg bg-slate-50 dark:bg-slate-950/70 border border-slate-200 dark:border-slate-800">
        <span className="text-[11px] font-semibold text-slate-600 dark:text-slate-300">{label}</span>
        <span className={`text-[10px] font-bold px-2 py-0.5 rounded border ${cls}`}>{val}</span>
      </div>
    );
  };

  return (
    <div className="space-y-6 animate-in fade-in duration-300">
      {/* Navigation */}
      <div className="flex items-center justify-between">
        <Button
          variant="ghost"
          size="sm"
          onClick={() => navigate("/personal/email")}
          className="text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200"
        >
          <ArrowLeft size={16} className="mr-1" /> Back to Inbox
        </Button>

        <div className="flex items-center gap-2">
          <Button
            size="sm"
            variant="outline"
            onClick={handleRedetect}
            disabled={isRedetecting}
            className="text-xs border-slate-300 dark:border-slate-700"
          >
            <RefreshCw size={13} className={`mr-1.5 ${isRedetecting ? "animate-spin" : ""}`} />
            {isRedetecting ? "Re-analyzing..." : "Re-detect"}
          </Button>
          <Button
            size="sm"
            onClick={() => {
              toast.success("Forensic evidence reference copied.");
              navigate(`/personal/messages?ref=${data.id}`);
            }}
            className="bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs"
          >
            <Share2 size={14} className="mr-1.5" /> Consult Security Analyst
          </Button>
        </div>
      </div>

      {/* Executive Verdict Card */}
      <Card className="bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-800 p-6">
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-6">
          <div className="space-y-2">
            <div className="flex items-center gap-2.5 flex-wrap">
              <span className={`inline-flex items-center gap-1.5 text-xs font-bold uppercase tracking-wider px-2.5 py-1 rounded-full border ${badgeStyle}`}>
                {isPhishing ? <ShieldAlert size={13} /> : isSuspicious ? <AlertTriangle size={13} /> : <CheckCircle2 size={13} />}
                {data.verdict.toUpperCase()}
              </span>
              <span className="text-xs text-slate-500 dark:text-slate-400 font-mono">
                Ingested {new Date(data.received_at).toLocaleString()}
              </span>
            </div>
            <h1 className="text-2xl font-black text-slate-900 dark:text-slate-100 tracking-tight">
              {data.subject}
            </h1>
            <p className="text-xs text-slate-500 dark:text-slate-400 font-mono">
              From: {data.sender} {data.recipient ? `→ To: ${data.recipient}` : ""}
            </p>
          </div>

          <div className="min-w-[240px] p-4 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 space-y-2">
            <div className="flex items-baseline justify-between">
              <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                Real-Time Threat Score
              </span>
              <span className={`text-2xl font-black tabular-nums ${scoreTextColor}`}>
                {score.toFixed(1)}%
              </span>
            </div>
            <div className="w-full h-2 rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
              <div
                className={`h-full rounded-full transition-all duration-500 ${barColor}`}
                style={{ width: `${Math.min(Math.max(score, 0), 100)}%` }}
              />
            </div>
            <div className="flex justify-between text-[11px] text-slate-500 dark:text-slate-400">
              <span>Model Certainty</span>
              <span className="font-mono font-semibold text-cyan-600 dark:text-cyan-400">
                {confidencePct.toFixed(1)}%
              </span>
            </div>
          </div>
        </div>
      </Card>

      {/* 4-Card Forensic Telemetry Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-5">
        {/* 1. ML Engine Breakdown */}
        <Card className="bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-800 p-5">
          <div className="flex items-center justify-between mb-3">
            <h3 className="text-xs font-bold uppercase text-cyan-600 dark:text-cyan-400 tracking-wider flex items-center gap-1.5">
              <Cpu size={14} /> ML Score Breakdown
            </h3>
            <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-cyan-500/10 text-cyan-500 border border-cyan-500/20">
              TF-IDF + NB
            </span>
          </div>
          <div className="space-y-2 text-[11px]">
            <div className="flex justify-between p-2 rounded-lg bg-slate-50 dark:bg-slate-950/70 border border-slate-200 dark:border-slate-800">
              <span className="text-slate-500 dark:text-slate-400">NLP Phishing Prob:</span>
              <span className="font-mono font-bold text-slate-900 dark:text-slate-100">{mlProbPct.toFixed(1)}%</span>
            </div>
            {breakdown && (
              <>
                <div className="flex justify-between px-2 py-1">
                  <span className="text-slate-500 dark:text-slate-400">ML Weight:</span>
                  <span className="font-mono text-slate-700 dark:text-slate-200">+{breakdown.ml_contribution.toFixed(1)}</span>
                </div>
                <div className="flex justify-between px-2 py-1">
                  <span className="text-slate-500 dark:text-slate-400">Keyword Signals:</span>
                  <span className="font-mono text-slate-700 dark:text-slate-200">+{breakdown.keyword_risk.toFixed(1)}</span>
                </div>
                <div className="flex justify-between px-2 py-1">
                  <span className="text-slate-500 dark:text-slate-400">Header / Auth Risk:</span>
                  <span className="font-mono text-slate-700 dark:text-slate-200">+{breakdown.header_risk.toFixed(1)}</span>
                </div>
                <div className="flex justify-between px-2 py-1">
                  <span className="text-slate-500 dark:text-slate-400">URL / Attachment Risk:</span>
                  <span className="font-mono text-slate-700 dark:text-slate-200">+{breakdown.url_risk.toFixed(1)}</span>
                </div>
              </>
            )}
          </div>
        </Card>

        {/* 2. Authentication Checks */}
        <Card className="bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-800 p-5">
          <h3 className="text-xs font-bold uppercase text-slate-500 dark:text-slate-400 tracking-wider flex items-center gap-1.5 mb-3">
            <ShieldCheck size={14} className="text-cyan-400" /> Email Authentication
          </h3>
          <div className="space-y-2">
            {renderAuthBadge("SPF", data.auth_results?.spf)}
            {renderAuthBadge("DKIM", data.auth_results?.dkim)}
            {renderAuthBadge("DMARC", data.auth_results?.dmarc)}
          </div>
        </Card>

        {/* 3. Extracted URLs */}
        <Card className="bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-800 p-5">
          <h3 className="text-xs font-bold uppercase text-slate-500 dark:text-slate-400 tracking-wider flex items-center gap-1.5 mb-3">
            <Globe size={14} className="text-cyan-400" /> Extracted URLs ({data.urls_found.length})
          </h3>
          <div className="space-y-2 text-xs max-h-44 overflow-y-auto">
            {data.urls_found.length === 0 ? (
              <p className="text-slate-500 italic py-2">No external hyperlinks found in email body.</p>
            ) : (
              data.urls_found.map((url, i) => (
                <div key={i} className="p-2 bg-slate-50 dark:bg-slate-950/80 rounded border border-slate-200 dark:border-slate-800 text-slate-800 dark:text-slate-200 font-mono text-[11px] break-all">
                  {url}
                </div>
              ))
            )}
          </div>
        </Card>

        {/* 4. Triggered Rules & Signals */}
        <Card className="bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-800 p-5">
          <h3 className="text-xs font-bold uppercase text-slate-500 dark:text-slate-400 tracking-wider flex items-center gap-1.5 mb-3">
            <ShieldAlert size={14} className="text-rose-400" /> Triggered Signals ({data.triggered_rules.length})
          </h3>
          <div className="space-y-2 text-xs max-h-44 overflow-y-auto">
            {data.triggered_rules.length === 0 ? (
              <p className="text-emerald-500 text-xs py-2">No threat signals detected.</p>
            ) : (
              data.triggered_rules.map((rule, idx) => (
                <div key={idx} className="p-2.5 bg-slate-50 dark:bg-slate-950/70 border border-rose-500/30 rounded-lg">
                  <span className="font-bold text-rose-500 dark:text-rose-300 text-[11px]">{rule.title}</span>
                  <p className="text-[11px] text-slate-600 dark:text-slate-400 mt-0.5">{rule.description}</p>
                </div>
              ))
            )}
          </div>
        </Card>
      </div>

      {/* Attachments & Body Excerpt */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <Card className="bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-800">
          <CardHeader>
            <CardTitle className="text-base text-slate-900 dark:text-slate-100 flex items-center gap-2">
              <Paperclip size={16} className="text-cyan-400" />
              Attachments ({data.attachments.length})
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            {data.attachments.length === 0 ? (
              <p className="text-xs text-slate-500 italic">No file attachments enclosed in this message.</p>
            ) : (
              data.attachments.map((att, i) => (
                <div key={i} className="p-3 bg-slate-50 dark:bg-slate-950/70 border border-slate-200 dark:border-slate-800 rounded-xl flex items-center justify-between">
                  <div>
                    <p className="text-xs font-bold text-slate-900 dark:text-slate-200">{att.filename}</p>
                    <p className="text-[11px] text-slate-500 dark:text-slate-400 font-mono mt-0.5">SHA-256: {att.sha256}</p>
                  </div>
                  <span className="text-[11px] text-slate-500 dark:text-slate-400">{(att.size_bytes / 1024).toFixed(1)} KB</span>
                </div>
              ))
            )}
          </CardContent>
        </Card>

        <Card className="bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-800">
          <CardHeader>
            <CardTitle className="text-base text-slate-900 dark:text-slate-100 flex items-center gap-2">
              <FileText size={16} className="text-cyan-400" />
              Raw Text Body Excerpt
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="p-4 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-xl font-mono text-xs text-slate-800 dark:text-slate-300 whitespace-pre-wrap max-h-64 overflow-y-auto">
              {data.body_excerpt || "(No text content available)"}
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
