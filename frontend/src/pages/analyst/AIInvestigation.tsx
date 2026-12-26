/**
 * CyberGuard AI — Forensic Investigation Workbench
 * ============================================================================
 * Real-data forensic investigation across assigned cases and evidence items.
 */

import { useState, useEffect } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import {
  Microscope,
  Sparkles,
  FileText,
  Mail,
  Terminal,
  Wifi,
  FolderOpen,
  ShieldAlert,
  Database,
  RefreshCw,
  Download,
  Link2,
  Paperclip,
  ShieldCheck,
  AlertTriangle,
  Code2,
  Cpu,
  Copy,
  ExternalLink,
  CheckCircle2,
} from "lucide-react";
import type { EventExplanationResponse } from "@/types/eventExplanation";
import { Button } from "@/components/ui/Button";
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/Card";
import { Spinner } from "@/components/ui/Spinner";
import { api } from "@/lib/api";
import { toast } from "sonner";

interface CaseItem {
  id: string;
  case_number?: string;
  title: string;
  description?: string;
  severity?: string;
  status?: string;
  created_at?: string;
  context?: Record<string, any>;
}

interface EvidenceItem {
  id: string;
  filename?: string;
  original_filename?: string;
  stored_filename?: string;
  title?: string;
  evidence_type?: string;
  sha256_hash?: string;
  content_hash?: string;
  event_ids?: string[];
  created_at?: string;
}

interface EmailAnalysisDetail {
  id: string;
  sender: string;
  recipient?: string | null;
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
  attachments: Array<Record<string, any>>;
  triggered_rules: Array<Record<string, any>>;
  body_excerpt: string;
  ml_evaluation?: Record<string, any> | null;
}

function extractDomain(addr?: string | null): string {
  if (!addr) return "";
  const m = addr.match(/@([a-zA-Z0-9.-]+)/);
  return m?.[1] ? m[1].toLowerCase() : "";
}

function detectCaseDomain(c: CaseItem): "email" | "log" | "network" {
  const ctx = c.context || {};
  const cat = String((c as any).category || "").toLowerCase();
  const title = String(c.title || "").toLowerCase();
  if (ctx.email_event_id || cat === "phishing" || title.includes(".eml") || title.includes("email") || title.includes("gmail") || title.includes("from:")) {
    return "email";
  }
  if (
    ctx.network_event_id ||
    cat === "port_scan" ||
    cat === "data_exfiltration" ||
    title.includes("network") ||
    title.includes("pcap") ||
    title.includes("flow") ||
    title.includes("telemetry") ||
    title.includes("port scan")
  ) {
    return "network";
  }
  if (
    ctx.log_event_id ||
    cat === "privilege_escalation" ||
    cat === "brute_force" ||
    cat === "suspicious_login" ||
    cat === "other" ||
    title.includes("log") ||
    title.includes(".evtx") ||
    title.includes("syslog")
  ) {
    return "log";
  }
  return "email";
}

export default function AIInvestigation() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [searchParams, setSearchParams] = useSearchParams();
  const urlCaseId = searchParams.get("caseId") || "";
  const urlDomain = searchParams.get("domain");
  const initialDomain: "email" | "log" | "network" =
    urlDomain === "log" || urlDomain === "network" || urlDomain === "email" ? urlDomain : "email";
  const [activeDomain, setActiveDomain] = useState<"email" | "log" | "network">(initialDomain);
  const [selectedCaseId, setSelectedCaseId] = useState<string>(urlCaseId);

  const { data: cases = [], isLoading: loadingCases } = useQuery<CaseItem[]>({
    queryKey: ["analyst-workbench-cases"],
    queryFn: async () => {
      const res = await api.get<any>("/cases");
      const list = Array.isArray(res.data) ? res.data : res.data?.items || [];
      return list;
    },
  });

  useEffect(() => {
    if (urlDomain === "email" || urlDomain === "log" || urlDomain === "network") {
      setActiveDomain(urlDomain);
    } else if (urlCaseId && cases.length > 0) {
      const target = cases.find((c) => c.id === urlCaseId);
      if (target) {
        setActiveDomain(detectCaseDomain(target));
      }
    }
  }, [urlDomain, urlCaseId, cases]);

  const domainCases = cases.filter((c) => detectCaseDomain(c) === activeDomain);

  useEffect(() => {
    if (urlCaseId && domainCases.some((c) => c.id === urlCaseId)) {
      setSelectedCaseId(urlCaseId);
    } else if (domainCases.length > 0 && !domainCases.some((c) => c.id === selectedCaseId)) {
      setSelectedCaseId(domainCases[0]!.id);
    } else if (domainCases.length === 0 && selectedCaseId) {
      setSelectedCaseId("");
    }
  }, [urlCaseId, domainCases, selectedCaseId]);

  const activeCase = domainCases.find((c) => c.id === selectedCaseId);

  const { data: caseDetail } = useQuery<CaseItem | null>({
    queryKey: ["analyst-workbench-case-detail", selectedCaseId],
    queryFn: async () => {
      if (!selectedCaseId) return null;
      const res = await api.get<CaseItem>(`/cases/${selectedCaseId}`);
      return res.data;
    },
    enabled: Boolean(selectedCaseId),
  });

  const { data: evidence = [], isLoading: loadingEvidence } = useQuery<EvidenceItem[]>({
    queryKey: ["analyst-workbench-evidence", selectedCaseId],
    queryFn: async () => {
      if (!selectedCaseId) return [];
      const res = await api.get<any>(`/cases/${selectedCaseId}/evidence`);
      return Array.isArray(res.data) ? res.data : res.data?.items || [];
    },
    enabled: Boolean(selectedCaseId),
  });

  const emailEventId: string =
    caseDetail?.context?.email_event_id ||
    evidence.find((ev) => Array.isArray(ev.event_ids) && ev.event_ids.length > 0 && !caseDetail?.context?.log_event_id)?.event_ids?.[0] ||
    "";

  const logEventId: string = caseDetail?.context?.log_event_id || "";
  const networkEventId: string = caseDetail?.context?.network_event_id || "";

  const { data: networkDetail, isLoading: loadingNetworkDetail, refetch: refetchNetworkDetail } = useQuery<any>({
    queryKey: ["analyst-workbench-network-detail", networkEventId],
    queryFn: async () => {
      if (!networkEventId) return null;
      const res = await api.get<any>(`/network/flows/${networkEventId}/detail`);
      return res.data;
    },
    enabled: Boolean(networkEventId) && activeDomain === "network",
  });

  const redetectNetworkMutation = useMutation({
    mutationFn: async () => {
      if (!networkEventId) throw new Error("No linked network event found for this case.");
      const res = await api.post(`/network/flows/${networkEventId}/redetect`);
      return res.data;
    },
    onSuccess: (data: any) => {
      toast.success(`Network re-investigation complete — ${String(data?.severity || "updated").toUpperCase()} (${data?.ml_threat?.attack_type || "analyzed"})`);
      queryClient.invalidateQueries({ queryKey: ["analyst-workbench-network-detail", networkEventId] });
      queryClient.invalidateQueries({ queryKey: ["analyst-workbench-network-forensics", networkEventId] });
      refetchNetworkDetail();
    },
    onError: (err: any) => {
      toast.error(err?.response?.data?.detail || err?.message || "Failed to run network re-investigation.");
    },
  });

  const handleDownloadNetworkFile = async () => {
    if (!networkEventId) return;
    try {
      const res = await api.get(`/network/flows/${networkEventId}/download`, { responseType: "blob" });
      const blob = new Blob([res.data]);
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = caseDetail?.context?.network_filename || `network_${networkEventId.split("-")[0]}.pcap`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.URL.revokeObjectURL(url);
    } catch (err: any) {
      toast.error(err?.message || "Failed to download network capture.");
    }
  };

  const { data: networkForensics, isLoading: loadingNetworkForensics } = useQuery<any>({
    queryKey: ["analyst-workbench-network-forensics", networkEventId],
    queryFn: async () => {
      if (!networkEventId) return null;
      const res = await api.get<any>(`/events/${networkEventId}/explanation`);
      return res.data;
    },
    enabled: Boolean(networkEventId) && activeDomain === "network",
  });

  const {
    data: logForensics,
    isLoading: loadingLogForensics,
    isFetching: fetchingLogForensics,
    isError: isLogForensicsError,
    error: logForensicsError,
    refetch: refetchLogForensics,
  } = useQuery<EventExplanationResponse | null>({
    queryKey: ["analyst-workbench-log-forensics", logEventId],
    queryFn: async () => {
      if (!logEventId) return null;
      const res = await api.get<EventExplanationResponse>(`/events/${logEventId}/explanation`);
      return res.data;
    },
    enabled: Boolean(logEventId) && activeDomain === "log",
  });

  const handleDownloadLogFile = async () => {
    if (!logEventId) return;
    try {
      const res = await api.get(`/logs/events/${logEventId}/download`, { responseType: "blob" });
      const blob = new Blob([res.data]);
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = caseDetail?.context?.log_filename || `log_${logEventId.split("-")[0]}.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.URL.revokeObjectURL(url);
    } catch (err: any) {
      toast.error(err?.message || "Failed to download log file.");
    }
  };

  const {
    data: emailForensics,
    isLoading: loadingEmailForensics,
    isFetching: fetchingEmailForensics,
  } = useQuery<EmailAnalysisDetail | null>({
    queryKey: ["analyst-workbench-email-forensics", emailEventId],
    queryFn: async () => {
      if (!emailEventId) return null;
      const res = await api.get<EmailAnalysisDetail>(`/email/analyses/${emailEventId}`);
      return res.data;
    },
    enabled: Boolean(emailEventId) && activeDomain === "email",
  });

  const redetectMutation = useMutation({
    mutationFn: async () => {
      if (!emailEventId) throw new Error("No linked .eml event found for this case.");
      const res = await api.post(`/email/messages/${emailEventId}/redetect`);
      return res.data;
    },
    onSuccess: (data: any) => {
      toast.success(`Deep investigation complete — ${String(data?.verdict || "updated").toUpperCase()} (${Number(data?.score ?? 0).toFixed(1)}/100)`);
      queryClient.invalidateQueries({ queryKey: ["analyst-workbench-email-forensics", emailEventId] });
    },
    onError: (err: any) => {
      toast.error(err?.response?.data?.detail || err?.message || "Failed to run deep email investigation.");
    },
  });

  const handleDownloadEml = async () => {
    if (!emailEventId) return;
    try {
      const res = await api.get(`/email/messages/${emailEventId}/download`, { responseType: "blob" });
      const blob = new Blob([res.data], { type: "message/rfc822" });
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = caseDetail?.context?.eml_filename || `email_${emailEventId.split("-")[0]}.eml`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.URL.revokeObjectURL(url);
    } catch (err: any) {
      toast.error(err?.message || "Failed to download .eml file.");
    }
  };

  const generateReportMutation = useMutation({
    mutationFn: async () => {
      if (!activeCase) throw new Error("Select an active case first.");
      const res = await api.post("/reports", {
        title: `Investigation Report — ${activeCase.title}`,
        report_type: "incident_summary",
        format: "pdf",
        scope_type: "case",
        scope_id: activeCase.id,
      });
      return res.data;
    },
    onSuccess: () => {
      toast.success("Case report queued successfully.");
      navigate("/analyst/reports");
    },
    onError: (err: any) => {
      toast.error(err?.response?.data?.detail || err?.message || "Could not queue report for this case.");
    },
  });

  return (
    <div className="space-y-6 animate-in fade-in duration-300">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 border-b border-slate-800 pb-5">
        <div>
          <span className="text-xs font-bold uppercase tracking-wider text-emerald-400 bg-emerald-500/10 border border-emerald-500/30 px-2.5 py-0.5 rounded-full">
            Investigation Workbench
          </span>
          <h1 className="text-3xl font-black text-slate-100 tracking-tight mt-2 flex items-center gap-2.5">
            <Microscope className="w-7 h-7 text-emerald-400" />
            Forensic Investigation Workbench
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            Inspect assigned cases, review chain-of-custody evidence, and compile formal reports.
          </p>
        </div>

        <div className="flex gap-2">
          <Button
            size="sm"
            onClick={() => generateReportMutation.mutate()}
            disabled={!activeCase || generateReportMutation.isPending}
            className="bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold text-xs"
          >
            <Sparkles size={14} className="mr-1.5" />
            {generateReportMutation.isPending ? "Compiling Report..." : "Generate Case Report"}
          </Button>
        </div>
      </div>

      {/* Domain Filter */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-3">
        <div className="flex gap-2">
          <button
            onClick={() => {
              setActiveDomain("email");
              const first = cases.find((c) => detectCaseDomain(c) === "email");
              setSelectedCaseId(first ? first.id : "");
              setSearchParams(first ? { caseId: first.id, domain: "email" } : { domain: "email" });
            }}
            className={`flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-bold transition ${
              activeDomain === "email"
                ? "bg-cyan-500/15 text-cyan-400 border border-cyan-500/30"
                : "text-slate-400 hover:bg-slate-800/60"
            }`}
          >
            <Mail size={16} /> Email Forensics ({cases.filter((c) => detectCaseDomain(c) === "email").length})
          </button>
          <button
            onClick={() => {
              setActiveDomain("log");
              const first = cases.find((c) => detectCaseDomain(c) === "log");
              setSelectedCaseId(first ? first.id : "");
              setSearchParams(first ? { caseId: first.id, domain: "log" } : { domain: "log" });
            }}
            className={`flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-bold transition ${
              activeDomain === "log"
                ? "bg-cyan-500/15 text-cyan-400 border border-cyan-500/30"
                : "text-slate-400 hover:bg-slate-800/60"
            }`}
          >
            <Terminal size={16} /> Log &amp; System Auth ({cases.filter((c) => detectCaseDomain(c) === "log").length})
          </button>
          <button
            onClick={() => {
              setActiveDomain("network");
              const first = cases.find((c) => detectCaseDomain(c) === "network");
              setSelectedCaseId(first ? first.id : "");
              setSearchParams(first ? { caseId: first.id, domain: "network" } : { domain: "network" });
            }}
            className={`flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-bold transition ${
              activeDomain === "network"
                ? "bg-cyan-500/15 text-cyan-400 border border-cyan-500/30"
                : "text-slate-400 hover:bg-slate-800/60"
            }`}
          >
            <Wifi size={16} /> Network Telemetry ({cases.filter((c) => detectCaseDomain(c) === "network").length})
          </button>
        </div>

        {domainCases.length > 0 && (
          <select
            value={selectedCaseId}
            onChange={(e) => {
              const id = e.target.value;
              setSelectedCaseId(id);
              setSearchParams(id ? { caseId: id, domain: activeDomain } : { domain: activeDomain });
            }}
            className="rounded-lg bg-slate-900 border border-slate-800 px-3 py-2 text-xs text-slate-200 focus:outline-none focus:ring-2 focus:ring-emerald-500"
          >
            {domainCases.map((c) => (
              <option key={c.id} value={c.id}>
                {c.case_number ? `${c.case_number} — ` : ""}{c.title}
              </option>
            ))}
          </select>
        )}
      </div>

      {loadingCases ? (
        <div className="p-12 text-center">
          <Spinner label="Loading assigned cases..." />
        </div>
      ) : !activeCase ? (
        <Card className="bg-slate-900 border-slate-800 p-12 text-center space-y-3">
          <FolderOpen className="w-10 h-10 text-slate-500 mx-auto" />
          <h2 className="text-base font-bold text-slate-200">
            No {activeDomain === "email" ? "Email Forensics" : activeDomain === "log" ? "Log & System Auth" : "Network Telemetry"} Cases Yet
          </h2>
          <p className="text-xs text-slate-400 max-w-md mx-auto">
            Save a shared {activeDomain === "email" ? ".eml email" : activeDomain === "log" ? "log file" : "network telemetry"} from Messages or accept a matching case from Available Cases.
          </p>
          <div className="pt-2">
            <Button
              size="sm"
              onClick={() => navigate("/analyst/available-cases")}
              className="bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold text-xs"
            >
              Browse Available Cases
            </Button>
          </div>
        </Card>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <Card className="lg:col-span-2 bg-slate-900 border-slate-800">
            <CardHeader>
              <CardTitle className="text-base text-slate-100 flex items-center justify-between">
                <span className="flex items-center gap-2">
                  <ShieldAlert size={16} className="text-emerald-400" />
                  {activeCase.title}
                </span>
                <span className="text-xs font-mono text-cyan-400 uppercase">
                  {activeCase.severity || "medium"} • {activeCase.status || "open"}
                </span>
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-4 text-xs text-slate-300 leading-relaxed">
              <div className="p-4 bg-slate-950 rounded-xl border border-slate-800 space-y-1.5">
                <span className="font-bold text-slate-200">Case Summary ({activeDomain.toUpperCase()} Scope)</span>
                <p className="text-slate-400 whitespace-pre-line">
                  {caseDetail?.description || activeCase.description || "No case summary description provided yet."}
                </p>
              </div>

              <div className="p-4 bg-slate-950 rounded-xl border border-slate-800 space-y-2">
                <span className="font-bold text-slate-100 flex items-center gap-2">
                  <Database size={14} className="text-cyan-400" />
                  Attached Evidence ({evidence.length})
                </span>
                {loadingEvidence ? (
                  <p className="text-slate-500">Loading evidence artifacts...</p>
                ) : evidence.length === 0 ? (
                  <p className="text-slate-500">No evidence artifacts attached to this case yet.</p>
                ) : (
                  <ul className="space-y-2">
                    {evidence.map((ev) => (
                      <li key={ev.id} className="p-2.5 rounded-lg bg-slate-900 border border-slate-800 flex items-center justify-between gap-2">
                        <div>
                          <p className="font-semibold text-slate-200">
                            {ev.original_filename || ev.stored_filename || ev.title || ev.filename || "Evidence Artifact"}
                          </p>
                          {(ev.content_hash || ev.sha256_hash) && (
                            <p className="text-[10px] font-mono text-slate-500 truncate max-w-md">
                              SHA-256: {ev.content_hash || ev.sha256_hash}
                            </p>
                          )}
                        </div>
                        <span className="text-[10px] font-mono uppercase text-cyan-400">
                          {ev.evidence_type || "artifact"}
                        </span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </CardContent>
          </Card>

          <Card className="bg-slate-900 border-slate-800">
            <CardHeader>
              <CardTitle className="text-base text-slate-100 flex items-center gap-2">
                <FileText size={16} className="text-emerald-400" />
                Report Deliverable
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-4 text-xs">
              <p className="text-slate-400">
                Compile a formal report for this case from verified evidence artifacts and case timeline records.
              </p>
              <div className="p-3 bg-slate-950 rounded border border-slate-800 space-y-1 font-mono text-[11px]">
                <p className="text-slate-300">Case: {activeCase.case_number || activeCase.id.slice(0, 8)}</p>
                <p className="text-slate-400">Evidence Items: {evidence.length}</p>
                <p className="text-emerald-400">Status: {activeCase.status || "active"}</p>
              </div>

              <Button
                onClick={() => generateReportMutation.mutate()}
                disabled={generateReportMutation.isPending}
                className="w-full bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold text-xs"
              >
                {generateReportMutation.isPending ? "Generating..." : "Generate & View Reports"}
              </Button>
            </CardContent>
          </Card>

          {/* Detailed Technical Email Investigation Workbench */}
          {activeDomain === "email" && emailEventId && (
            <Card className="lg:col-span-3 bg-slate-900 border-slate-800">
              <CardHeader className="border-b border-slate-800/80 pb-4">
                <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
                  <div>
                    <span className="text-[10px] font-mono uppercase tracking-wider text-cyan-400">
                      Technical Email Forensics • Event {emailEventId.slice(0, 8)}
                    </span>
                    <CardTitle className="text-lg text-slate-100 mt-1 flex items-center gap-2">
                      <Mail size={18} className="text-cyan-400" />
                      {emailForensics?.subject || caseDetail?.context?.email_subject || "Email Investigation"}
                    </CardTitle>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={handleDownloadEml}
                      className="border-slate-700 text-slate-200 hover:bg-slate-800 text-xs"
                    >
                      <Download size={13} className="mr-1.5" />
                      Download .eml
                    </Button>
                    <Button
                      size="sm"
                      onClick={() => redetectMutation.mutate()}
                      disabled={redetectMutation.isPending || fetchingEmailForensics}
                      className="bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs"
                    >
                      <RefreshCw size={13} className={`mr-1.5 ${redetectMutation.isPending ? "animate-spin" : ""}`} />
                      {redetectMutation.isPending ? "Investigating..." : "Run Deep Re-Investigation"}
                    </Button>
                  </div>
                </div>
              </CardHeader>

              <CardContent className="p-5 space-y-5 text-xs">
                {loadingEmailForensics || !emailForensics ? (
                  <div className="py-10 text-center">
                    <Spinner label="Running technical email forensics..." />
                  </div>
                ) : (
                  <>
                    {/* Top Telemetry Strip */}
                    <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                      <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800">
                        <p className="text-[10px] font-mono uppercase text-slate-500">Verdict</p>
                        <p className={`text-base font-black uppercase mt-1 ${
                          emailForensics.verdict === "phishing"
                            ? "text-rose-400"
                            : emailForensics.verdict === "suspicious"
                            ? "text-amber-400"
                            : "text-emerald-400"
                        }`}>
                          {emailForensics.verdict}
                        </p>
                      </div>
                      <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800">
                        <p className="text-[10px] font-mono uppercase text-slate-500">Risk Score</p>
                        <p className="text-base font-black font-mono text-slate-100 mt-1">
                          {Number(emailForensics.score).toFixed(1)} / 100
                        </p>
                      </div>
                      <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800">
                        <p className="text-[10px] font-mono uppercase text-slate-500">Model Confidence</p>
                        <p className="text-base font-black font-mono text-cyan-400 mt-1">
                          {Number(emailForensics.confidence).toFixed(1)}%
                        </p>
                      </div>
                      <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800">
                        <p className="text-[10px] font-mono uppercase text-slate-500">Auth (SPF / DKIM / DMARC)</p>
                        <div className="flex items-center gap-1.5 mt-1.5 font-mono text-[11px] uppercase">
                          {(["spf", "dkim", "dmarc"] as const).map((proto) => {
                            const val = (emailForensics.auth_results?.[proto] || "none").toLowerCase();
                            const cls =
                              val === "pass"
                                ? "bg-emerald-500/15 text-emerald-400 border-emerald-500/30"
                                : val === "fail" || val === "softfail"
                                ? "bg-rose-500/15 text-rose-400 border-rose-500/30"
                                : "bg-slate-800 text-slate-400 border-slate-700";
                            return (
                              <span key={proto} className={`px-1.5 py-0.5 rounded border ${cls}`}>
                                {proto}:{val}
                              </span>
                            );
                          })}
                        </div>
                      </div>
                    </div>

                    {/* Envelope & Domain Alignment + Triggered Rules */}
                    <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                      <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2.5">
                        <h4 className="font-bold text-slate-200 flex items-center gap-2">
                          <ShieldCheck size={14} className="text-cyan-400" />
                          Envelope &amp; Sender Alignment
                        </h4>
                        {(() => {
                          const fromDom = extractDomain(emailForensics.headers?.From || emailForensics.sender);
                          const replyDom = extractDomain(emailForensics.headers?.["Reply-To"]);
                          const returnDom = extractDomain(emailForensics.headers?.["Return-Path"]);
                          const mismatch =
                            (replyDom && fromDom && replyDom !== fromDom) ||
                            (returnDom && fromDom && returnDom !== fromDom);
                          return (
                            <>
                              {mismatch && (
                                <div className="p-2 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-300 text-[11px] flex items-center gap-2">
                                  <AlertTriangle size={13} className="shrink-0" />
                                  Domain mismatch detected between From ({fromDom}) and Reply-To/Return-Path ({replyDom || returnDom}).
                                </div>
                              )}
                              <dl className="grid grid-cols-3 gap-y-1.5 text-[11px] font-mono">
                                <dt className="text-slate-500">From:</dt>
                                <dd className="col-span-2 text-slate-200 break-all">{emailForensics.headers?.From || emailForensics.sender}</dd>
                                <dt className="text-slate-500">To:</dt>
                                <dd className="col-span-2 text-slate-300 break-all">{emailForensics.recipient || emailForensics.headers?.To || "N/A"}</dd>
                                <dt className="text-slate-500">Reply-To:</dt>
                                <dd className="col-span-2 text-slate-300 break-all">{emailForensics.headers?.["Reply-To"] || "None"}</dd>
                                <dt className="text-slate-500">Return-Path:</dt>
                                <dd className="col-span-2 text-slate-300 break-all">{emailForensics.headers?.["Return-Path"] || "None"}</dd>
                                <dt className="text-slate-500">Message-ID:</dt>
                                <dd className="col-span-2 text-slate-400 break-all">{emailForensics.headers?.["Message-ID"] || "None"}</dd>
                                <dt className="text-slate-500">SHA-256:</dt>
                                <dd className="col-span-2 text-slate-400 break-all">{caseDetail?.context?.sha256 || evidence[0]?.content_hash || "N/A"}</dd>
                              </dl>
                            </>
                          );
                        })()}
                      </div>

                      <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2.5">
                        <h4 className="font-bold text-slate-200 flex items-center gap-2">
                          <Cpu size={14} className="text-emerald-400" />
                          ML Engine &amp; Triggered Indicators ({emailForensics.triggered_rules.length})
                        </h4>
                        {emailForensics.ml_evaluation?.score_breakdown && (
                          <div className="grid grid-cols-2 gap-1.5 text-[11px] font-mono">
                            {Object.entries(emailForensics.ml_evaluation.score_breakdown).map(([k, v]) => (
                              <div key={k} className="flex items-center justify-between px-2 py-1 rounded bg-slate-900 border border-slate-800">
                                <span className="text-slate-400 truncate">{k}</span>
                                <span className="text-cyan-400 font-bold">{typeof v === "number" ? v.toFixed(1) : String(v)}</span>
                              </div>
                            ))}
                          </div>
                        )}
                        {emailForensics.triggered_rules.length === 0 ? (
                          <p className="text-slate-500 text-[11px]">No heuristic or ML rules fired.</p>
                        ) : (
                          <ul className="space-y-1.5 max-h-40 overflow-y-auto">
                            {emailForensics.triggered_rules.map((r, i) => (
                              <li key={i} className="p-2 rounded bg-slate-900 border border-slate-800 text-[11px]">
                                <span className="font-bold text-amber-400">{r.rule || r.name || "Indicator"}</span>
                                {(r.detail || r.reason || r.description) && (
                                  <p className="text-slate-400 mt-0.5">{r.detail || r.reason || r.description}</p>
                                )}
                              </li>
                            ))}
                          </ul>
                        )}
                      </div>
                    </div>

                    {/* Extracted URLs & Attachments */}
                    <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                      <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
                        <h4 className="font-bold text-slate-200 flex items-center gap-2">
                          <Link2 size={14} className="text-cyan-400" />
                          Extracted URLs / IOCs ({emailForensics.urls_found.length})
                        </h4>
                        {emailForensics.urls_found.length === 0 ? (
                          <p className="text-slate-500 text-[11px]">No URLs extracted from message body.</p>
                        ) : (
                          <ul className="space-y-1 max-h-36 overflow-y-auto font-mono text-[11px]">
                            {emailForensics.urls_found.map((u, idx) => (
                              <li key={idx} className="p-1.5 rounded bg-slate-900 border border-slate-800 text-amber-300 break-all">
                                {u}
                              </li>
                            ))}
                          </ul>
                        )}
                      </div>

                      <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
                        <h4 className="font-bold text-slate-200 flex items-center gap-2">
                          <Paperclip size={14} className="text-cyan-400" />
                          Attachments ({emailForensics.attachments.length})
                        </h4>
                        {emailForensics.attachments.length === 0 ? (
                          <p className="text-slate-500 text-[11px]">No file attachments present inside .eml payload.</p>
                        ) : (
                          <ul className="space-y-1 max-h-36 overflow-y-auto font-mono text-[11px]">
                            {emailForensics.attachments.map((att, idx) => (
                              <li key={idx} className="p-1.5 rounded bg-slate-900 border border-slate-800 text-slate-300 flex justify-between gap-2">
                                <span className="truncate">{att.filename || att.name || `attachment_${idx + 1}`}</span>
                                <span className="text-slate-500 shrink-0">{att.content_type || att.size || ""}</span>
                              </li>
                            ))}
                          </ul>
                        )}
                      </div>
                    </div>

                    {/* Full Raw SMTP Headers & Body Excerpt */}
                    <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                      <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
                        <h4 className="font-bold text-slate-200 flex items-center gap-2">
                          <Code2 size={14} className="text-cyan-400" />
                          Raw SMTP Headers ({Object.keys(emailForensics.headers || {}).length})
                        </h4>
                        <pre className="p-3 rounded-lg bg-slate-900 border border-slate-800 font-mono text-[11px] text-slate-300 max-h-56 overflow-auto whitespace-pre-wrap break-all">
                          {Object.entries(emailForensics.headers || {})
                            .map(([k, v]) => `${k}: ${v}`)
                            .join("\n") || "No SMTP headers recorded."}
                        </pre>
                      </div>

                      <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
                        <h4 className="font-bold text-slate-200 flex items-center gap-2">
                          <FileText size={14} className="text-cyan-400" />
                          Raw Body Excerpt
                        </h4>
                        <pre className="p-3 rounded-lg bg-slate-900 border border-slate-800 font-mono text-[11px] text-slate-300 max-h-56 overflow-auto whitespace-pre-wrap break-words">
                          {emailForensics.body_excerpt || "(No text body)"}
                        </pre>
                      </div>
                    </div>
                  </>
                )}
              </CardContent>
            </Card>
          )}

          {/* Detailed Technical Log & System Auth Investigation Report */}
          {activeDomain === "log" && logEventId && (
            <Card className="lg:col-span-3 bg-slate-900 border-slate-800">
              <CardHeader className="border-b border-slate-800/80 pb-4">
                <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-[10px] font-mono uppercase tracking-wider text-emerald-400">
                        Technical Log &amp; Auth Forensics • Event {logEventId.slice(0, 8)}
                      </span>
                      {logForensics?.original_event_id && (
                        <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700">
                          Event ID {logForensics.original_event_id}
                        </span>
                      )}
                      {logForensics?.definition_status && (
                        <span className="text-[10px] font-mono uppercase px-2 py-0.5 rounded bg-cyan-500/10 text-cyan-300 border border-cyan-500/30">
                          {String(logForensics.definition_status).replace(/_/g, " ")}
                        </span>
                      )}
                    </div>
                    <CardTitle className="text-lg text-slate-100 mt-1.5 flex items-center gap-2">
                      <Terminal size={18} className="text-emerald-400" />
                      {logForensics?.title || caseDetail?.context?.log_filename || "Log Investigation"}
                    </CardTitle>
                    {logForensics?.short_description && (
                      <p className="text-xs text-slate-400 mt-1">{logForensics.short_description}</p>
                    )}
                  </div>
                  <div className="flex flex-wrap items-center gap-2 shrink-0">
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={handleDownloadLogFile}
                      className="border-slate-700 text-slate-200 hover:bg-slate-800 text-xs"
                    >
                      <Download size={13} className="mr-1.5" />
                      Download Log ({caseDetail?.context?.log_filename || "artifact"})
                    </Button>
                    <Button
                      size="sm"
                      onClick={async () => {
                        try {
                          await Promise.all([
                            queryClient.invalidateQueries({ queryKey: ["analyst-workbench-case-detail", selectedCaseId] }),
                            queryClient.invalidateQueries({ queryKey: ["analyst-workbench-evidence", selectedCaseId] }),
                            refetchLogForensics(),
                          ]);
                          toast.success("Log & Auth forensics refreshed.");
                        } catch {
                          toast.error("Failed to refresh log forensics.");
                        }
                      }}
                      disabled={fetchingLogForensics}
                      className="bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold text-xs"
                    >
                      <RefreshCw size={13} className={`mr-1.5 ${fetchingLogForensics ? "animate-spin" : ""}`} />
                      {fetchingLogForensics ? "Refreshing..." : "Refresh Forensics"}
                    </Button>
                  </div>
                </div>
              </CardHeader>

              <CardContent className="p-5 space-y-5 text-xs">
                {loadingLogForensics ? (
                  <div className="py-10 text-center">
                    <Spinner label="Loading technical log & auth forensics..." />
                  </div>
                ) : isLogForensicsError || !logForensics ? (
                  <div className="p-6 rounded-xl bg-rose-500/10 border border-rose-500/30 text-center space-y-2">
                    <p className="text-rose-300 font-semibold">
                      Could not load forensic explanation for this log event.
                    </p>
                    <p className="text-[11px] text-rose-200/80 font-mono">
                      {(logForensicsError as any)?.response?.data?.detail ||
                        (logForensicsError as any)?.response?.data?.error?.message ||
                        (logForensicsError as any)?.message ||
                        "Unknown error"}
                    </p>
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => refetchLogForensics()}
                      className="border-rose-500/40 text-rose-200 hover:bg-rose-500/20 text-xs"
                    >
                      Retry
                    </Button>
                  </div>
                ) : (
                  <>
                    {/* Top 4-Card Telemetry Strip */}
                    <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                      <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800">
                        <p className="text-[10px] font-mono uppercase text-slate-500">Severity &amp; Threat</p>
                        <p className={`text-base font-black uppercase mt-1 ${
                          logForensics.severity === "critical" || logForensics.severity === "high"
                            ? "text-rose-400"
                            : logForensics.severity === "medium"
                            ? "text-amber-400"
                            : "text-emerald-400"
                        }`}>
                          {logForensics.severity}
                        </p>
                        <p className="text-[10px] font-mono text-slate-400 mt-0.5 uppercase">
                          {String(logForensics.threat_status || "unknown").replace(/_/g, " ")}
                        </p>
                      </div>
                      <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800">
                        <p className="text-[10px] font-mono uppercase text-slate-500">Assessment</p>
                        <p className="text-base font-black uppercase text-cyan-400 mt-1">
                          {String(logForensics.assessment || "unclassified").replace(/_/g, " ")}
                        </p>
                        <p className="text-[10px] font-mono text-slate-400 mt-0.5 uppercase">
                          Category: {logForensics.category}
                        </p>
                      </div>
                      <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800">
                        <p className="text-[10px] font-mono uppercase text-slate-500">Host &amp; Channel</p>
                        <p className="text-sm font-bold font-mono text-slate-100 mt-1 truncate">
                          {logForensics.device_name || "unknown"}
                        </p>
                        <p className="text-[10px] font-mono text-slate-400 mt-0.5 truncate">
                          {logForensics.simple_view?.where?.channel || "System / Security"}
                        </p>
                      </div>
                      <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800">
                        <p className="text-[10px] font-mono uppercase text-slate-500">Event Timestamp</p>
                        <p className="text-xs font-bold font-mono text-slate-100 mt-1">
                          {logForensics.event_time_formatted || logForensics.simple_view?.when?.timestamp_formatted}
                        </p>
                        <p className="text-[10px] font-mono text-slate-400 mt-0.5">
                          {logForensics.relative_time || ""} ({logForensics.simple_view?.when?.timezone || "UTC"})
                        </p>
                      </div>
                    </div>

                    {/* Identity & Source Forensics + MITRE ATT&CK */}
                    <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                      <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2.5">
                        <h4 className="font-bold text-slate-200 flex items-center gap-2">
                          <ShieldCheck size={14} className="text-emerald-400" />
                          Identity, Source &amp; Process Context
                        </h4>
                        <dl className="grid grid-cols-3 gap-y-1.5 text-[11px] font-mono">
                          <dt className="text-slate-500">Account:</dt>
                          <dd className="col-span-2 text-slate-200 break-all">
                            {logForensics.simple_view?.who?.account_name || "N/A"}
                            {logForensics.simple_view?.who?.account_type ? ` (${logForensics.simple_view.who.account_type})` : ""}
                          </dd>
                          <dt className="text-slate-500">Initiating User:</dt>
                          <dd className="col-span-2 text-slate-300 break-all">{logForensics.simple_view?.who?.initiating_user || "N/A"}</dd>
                          <dt className="text-slate-500">Target User:</dt>
                          <dd className="col-span-2 text-slate-300 break-all">{logForensics.simple_view?.who?.target_user || "N/A"}</dd>
                          <dt className="text-slate-500">Domain / SID:</dt>
                          <dd className="col-span-2 text-slate-400 break-all">
                            {logForensics.simple_view?.who?.domain || "N/A"} / {logForensics.simple_view?.who?.user_sid || "N/A"}
                          </dd>
                          <dt className="text-slate-500">Source IP:</dt>
                          <dd className="col-span-2 text-amber-300 break-all">{logForensics.simple_view?.where?.source_ip || "Local / N/A"}</dd>
                          <dt className="text-slate-500">Workstation:</dt>
                          <dd className="col-span-2 text-slate-300 break-all">{logForensics.simple_view?.where?.source_workstation || logForensics.device_name}</dd>
                          <dt className="text-slate-500">Process Path:</dt>
                          <dd className="col-span-2 text-slate-300 break-all">{logForensics.simple_view?.where?.process_path || "N/A"}</dd>
                          <dt className="text-slate-500">File SHA-256:</dt>
                          <dd className="col-span-2 text-slate-400 break-all">{caseDetail?.context?.sha256 || evidence[0]?.content_hash || "N/A"}</dd>
                        </dl>
                      </div>

                      <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2.5">
                        <h4 className="font-bold text-slate-200 flex items-center gap-2">
                          <Cpu size={14} className="text-cyan-400" />
                          MITRE ATT&amp;CK &amp; Detection Rule
                        </h4>
                        {logForensics.analyst_view?.mitre_attack ? (
                          <div className="p-3 rounded-lg bg-slate-900 border border-slate-800 space-y-1.5 text-[11px]">
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-mono font-bold text-cyan-400">
                                {logForensics.analyst_view.mitre_attack.technique_id} — {logForensics.analyst_view.mitre_attack.technique_name}
                              </span>
                              {logForensics.analyst_view.mitre_attack.url && (
                                <a
                                  href={logForensics.analyst_view.mitre_attack.url}
                                  target="_blank"
                                  rel="noreferrer"
                                  className="text-cyan-400 hover:underline inline-flex items-center gap-1 shrink-0"
                                >
                                  MITRE <ExternalLink size={11} />
                                </a>
                              )}
                            </div>
                            <p className="text-slate-400 font-mono">Tactic: {logForensics.analyst_view.mitre_attack.tactic}</p>
                            {logForensics.analyst_view.mitre_attack.mapping_reason && (
                              <p className="text-slate-300">{logForensics.analyst_view.mitre_attack.mapping_reason}</p>
                            )}
                            {logForensics.analyst_view.mitre_attack.supporting_evidence && (
                              <p className="text-amber-300 font-mono text-[10px]">
                                Evidence: {logForensics.analyst_view.mitre_attack.supporting_evidence}
                              </p>
                            )}
                          </div>
                        ) : (
                          <p className="text-slate-500 text-[11px]">No MITRE ATT&amp;CK technique mapped for this event.</p>
                        )}
                        {logForensics.analyst_view?.detection_rule && (
                          <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800 text-[11px]">
                            <span className="text-slate-500 font-mono uppercase text-[10px]">Detection Rule</span>
                            <p className="text-emerald-300 font-mono mt-0.5">{logForensics.analyst_view.detection_rule}</p>
                          </div>
                        )}
                        {logForensics.simple_view?.why_it_matters && (
                          <p className="text-slate-400 text-[11px] leading-relaxed">
                            <span className="font-semibold text-slate-200">Forensic Impact: </span>
                            {logForensics.simple_view.why_it_matters}
                          </p>
                        )}
                      </div>
                    </div>

                    {/* Detection Engines & Tools Used */}
                    <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-3">
                      <h4 className="font-bold text-slate-200 flex items-center gap-2">
                        <Cpu size={14} className="text-emerald-400" />
                        Detection Engines, Tools &amp; Technologies Used
                      </h4>
                      <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5 text-[11px]">
                        <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
                          <p className="font-mono font-bold text-cyan-400">1. Telemetry Parser</p>
                          <p className="text-slate-400 mt-0.5">
                            python-evtx Binary XML &amp; CSV/JSON/Syslog Normalizer (`EventData` + `UserData` extraction)
                          </p>
                        </div>
                        <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
                          <p className="font-mono font-bold text-emerald-400">2. Threat Detection Engine</p>
                          <p className="text-slate-400 mt-0.5">
                            CyberGuard LogAnalysisAgent + Behavioral Anomaly &amp; Event ID Rule Engine
                          </p>
                        </div>
                        <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
                          <p className="font-mono font-bold text-amber-400">3. Forensic Enrichment</p>
                          <p className="text-slate-400 mt-0.5">
                            Windows Event Knowledge Base + MITRE ATT&amp;CK Mapper ({logForensics.analyst_view?.mitre_attack?.technique_id || "Heuristic"})
                          </p>
                        </div>
                      </div>
                      {(() => {
                        const rawBlob = JSON.stringify(logForensics.analyst_view?.raw_payload || {}).toLowerCase();
                        const detectedTools = [
                          { key: "powershell", label: "PowerShell" },
                          { key: "cmd.exe", label: "Windows Command Shell (cmd.exe)" },
                          { key: "wevtutil", label: "wevtutil (Event Log Utility)" },
                          { key: "mimikatz", label: "Mimikatz" },
                          { key: "lsass", label: "LSASS Memory Access" },
                          { key: "vssadmin", label: "vssadmin (Shadow Copy Tool)" },
                          { key: "certutil", label: "certutil (LOLBin)" },
                          { key: "mshta", label: "mshta (LOLBin)" },
                          { key: "bitsadmin", label: "bitsadmin (LOLBin)" },
                          { key: "rundll32", label: "rundll32 (LOLBin)" },
                          { key: "regsvr32", label: "regsvr32 (LOLBin)" },
                          { key: "schtasks", label: "schtasks (Scheduled Task)" },
                          { key: "sc.exe", label: "sc.exe (Service Control)" },
                          { key: "wmic", label: "WMIC" },
                          { key: "sudo", label: "sudo (Privilege Escalation)" },
                        ].filter((t) => rawBlob.includes(t.key));
                        return (
                          <div className="flex flex-wrap items-center gap-1.5 pt-1">
                            <span className="text-[10px] font-mono uppercase text-slate-500 mr-1">
                              Flagged Tools / Indicators:
                            </span>
                            {logForensics.original_event_id && (
                              <span className="px-2 py-0.5 rounded bg-cyan-500/10 border border-cyan-500/30 text-cyan-300 font-mono text-[10px]">
                                Event ID {logForensics.original_event_id}
                              </span>
                            )}
                            {logForensics.analyst_view?.detection_rule && (
                              <span className="px-2 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/30 text-emerald-300 font-mono text-[10px]">
                                {logForensics.analyst_view.detection_rule}
                              </span>
                            )}
                            {detectedTools.map((t) => (
                              <span key={t.key} className="px-2 py-0.5 rounded bg-rose-500/15 border border-rose-500/30 text-rose-300 font-mono text-[10px]">
                                {t.label}
                              </span>
                            ))}
                          </div>
                        );
                      })()}
                    </div>

                    {/* Decoded Technical Properties & Recommended Actions */}
                    <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                      <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
                        <h4 className="font-bold text-slate-200 flex items-center gap-2">
                          <Code2 size={14} className="text-cyan-400" />
                          Decoded Technical Properties
                        </h4>
                        {Object.keys(logForensics.analyst_view?.technical_properties || {}).length === 0 ? (
                          <p className="text-slate-500 text-[11px]">No decoded technical properties recorded.</p>
                        ) : (
                          <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5 text-[11px] font-mono max-h-52 overflow-y-auto">
                            {Object.entries(logForensics.analyst_view.technical_properties).map(([k, v]) => (
                              <div key={k} className="px-2.5 py-1.5 rounded bg-slate-900 border border-slate-800 flex flex-col">
                                <span className="text-[10px] text-slate-500 truncate">{k}</span>
                                <span className="text-slate-200 break-all">{typeof v === "object" ? JSON.stringify(v) : String(v)}</span>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>

                      <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
                        <h4 className="font-bold text-slate-200 flex items-center gap-2">
                          <CheckCircle2 size={14} className="text-emerald-400" />
                          Analyst Containment &amp; Next Steps
                        </h4>
                        {(logForensics.simple_view?.what_should_i_do || []).length === 0 ? (
                          <p className="text-slate-500 text-[11px]">No remediation steps listed.</p>
                        ) : (
                          <ul className="space-y-1.5 text-[11px] text-slate-300">
                            {logForensics.simple_view.what_should_i_do.map((step, i) => (
                              <li key={i} className="p-2 rounded bg-slate-900 border border-slate-800 flex items-start gap-2">
                                <span className="font-mono text-emerald-400 font-bold">{i + 1}.</span>
                                <span>{step}</span>
                              </li>
                            ))}
                          </ul>
                        )}
                      </div>
                    </div>

                    {/* Full Raw Event Payload */}
                    <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
                      <div className="flex items-center justify-between">
                        <h4 className="font-bold text-slate-200 flex items-center gap-2">
                          <FileText size={14} className="text-cyan-400" />
                          Full Raw Log Payload (JSON)
                        </h4>
                        <Button
                          size="sm"
                          variant="outline"
                          onClick={() => {
                            navigator.clipboard.writeText(JSON.stringify(logForensics.analyst_view?.raw_payload || {}, null, 2));
                            toast.success("Raw log payload copied to clipboard");
                          }}
                          className="border-slate-700 text-slate-300 hover:bg-slate-800 text-[11px] h-7 px-2.5"
                        >
                          <Copy size={11} className="mr-1" /> Copy JSON
                        </Button>
                      </div>
                      <pre className="p-3 rounded-lg bg-slate-900 border border-slate-800 font-mono text-[11px] text-slate-300 max-h-64 overflow-auto whitespace-pre-wrap break-all">
                        {JSON.stringify(logForensics.analyst_view?.raw_payload || {}, null, 2)}
                      </pre>
                    </div>
                  </>
                )}
              </CardContent>
            </Card>
          )}

          {/* Detailed Technical Network Telemetry Investigation Workbench */}
          {activeDomain === "network" && (networkEventId || activeCase) && (
            <Card className="lg:col-span-3 bg-slate-900 border-slate-800">
              <CardHeader className="border-b border-slate-800/80 pb-4">
                <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
                  <div>
                    <span className="text-[10px] font-mono uppercase tracking-wider text-cyan-400">
                      Technical Network Telemetry • {networkEventId ? `Event ${networkEventId.slice(0, 8)}` : `Case ${activeCase?.case_number || activeCase?.id.slice(0, 8)}`}
                    </span>
                    <CardTitle className="text-lg text-slate-100 mt-1 flex items-center gap-2">
                      <Wifi size={18} className="text-cyan-400" />
                      {networkDetail ? `${networkDetail.source_ip}:${networkDetail.source_port ?? 0} → ${networkDetail.destination_ip}:${networkDetail.destination_port ?? 0} (${networkDetail.protocol})` : (networkForensics?.title || activeCase?.title || "Network Telemetry Investigation")}
                    </CardTitle>
                  </div>
                  {networkEventId && (
                    <div className="flex flex-wrap items-center gap-2 shrink-0">
                      <Button
                        size="sm"
                        variant="outline"
                        onClick={handleDownloadNetworkFile}
                        className="border-slate-700 text-slate-200 hover:bg-slate-800 text-xs"
                      >
                        <Download size={13} className="mr-1.5" />
                        Download Capture ({caseDetail?.context?.network_filename || "artifact"})
                      </Button>
                      <Button
                        size="sm"
                        onClick={() => redetectNetworkMutation.mutate()}
                        disabled={redetectNetworkMutation.isPending}
                        className="bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs"
                      >
                        <RefreshCw size={13} className={`mr-1.5 ${redetectNetworkMutation.isPending ? "animate-spin" : ""}`} />
                        {redetectNetworkMutation.isPending ? "Investigating..." : "Run Deep Re-Investigation"}
                      </Button>
                    </div>
                  )}
                </div>
              </CardHeader>

              <CardContent className="p-5 space-y-5 text-xs">
                {loadingNetworkForensics || loadingNetworkDetail ? (
                  <div className="py-10 text-center">
                    <Spinner label="Loading technical network telemetry..." />
                  </div>
                ) : (
                  <>
                    {/* Top 4-Card Telemetry Strip */}
                    <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                      <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800">
                        <p className="text-[10px] font-mono uppercase text-slate-500">Severity &amp; Action</p>
                        <p className={`text-base font-black uppercase mt-1 ${
                          networkDetail?.severity === "critical" || networkDetail?.severity === "high"
                            ? "text-rose-400"
                            : networkDetail?.severity === "medium"
                            ? "text-amber-400"
                            : "text-emerald-400"
                        }`}>
                          {networkDetail?.severity || activeCase?.severity || "info"}
                        </p>
                        <p className="text-[10px] font-mono text-slate-400 mt-0.5 uppercase">
                          Action: {networkDetail?.action || "allowed"}
                        </p>
                      </div>
                      <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800">
                        <p className="text-[10px] font-mono uppercase text-slate-500">Risk Score &amp; Class</p>
                        <p className="text-base font-black font-mono text-slate-100 mt-1">
                          {Number(networkDetail?.risk_score ?? 0).toFixed(1)} / 100
                        </p>
                        <p className="text-[10px] font-mono text-cyan-400 mt-0.5 uppercase">
                          {String(networkDetail?.attack_type || "benign").replace(/_/g, " ")}
                        </p>
                      </div>
                      <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800">
                        <p className="text-[10px] font-mono uppercase text-slate-500">Flow Endpoint</p>
                        <p className="text-xs font-bold font-mono text-slate-200 mt-1 truncate">
                          {networkDetail?.destination_ip || caseDetail?.context?.destination_ip || "N/A"}:{networkDetail?.destination_port ?? caseDetail?.context?.destination_port ?? "?"}
                        </p>
                        <p className="text-[10px] font-mono text-slate-400 mt-0.5">
                          Protocol: {networkDetail?.protocol || "TCP"}
                        </p>
                      </div>
                      <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800">
                        <p className="text-[10px] font-mono uppercase text-slate-500">Volume &amp; Packets</p>
                        <p className="text-base font-black font-mono text-slate-100 mt-1">
                          {networkDetail?.packet_count ?? 1} pkt{(networkDetail?.packet_count ?? 1) > 1 ? "s" : ""}
                        </p>
                        <p className="text-[10px] font-mono text-slate-400 mt-0.5">
                          {networkDetail?.bytes_sent ?? 0} bytes
                        </p>
                      </div>
                    </div>

                    {/* 1. IP Intelligence & Live Google Map Location */}
                    {(() => {
                      const f = networkDetail?.forensics || {};
                      const srcGeo = f.source_geo || {};
                      const dstGeo = f.destination_geo || {};
                      const mapGeo =
                        dstGeo.latitude != null && dstGeo.longitude != null
                          ? dstGeo
                          : srcGeo.latitude != null && srcGeo.longitude != null
                          ? srcGeo
                          : null;
                      return (
                        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                          <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-3">
                            <h4 className="font-bold text-slate-200 flex items-center gap-2">
                              <Link2 size={14} className="text-cyan-400" />
                              IP Intelligence &amp; Geolocation
                            </h4>
                            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-[11px] font-mono">
                              <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800 space-y-1">
                                <p className="text-[10px] uppercase text-slate-500">Source IP</p>
                                <p className="text-slate-100 font-bold">{networkDetail?.source_ip || "N/A"}</p>
                                <p className="text-slate-300">
                                  {[srcGeo.city, srcGeo.region, srcGeo.country].filter(Boolean).join(", ") || "Local / Unknown"}
                                </p>
                                <p className="text-[10px] text-slate-400 truncate">ISP: {srcGeo.isp || "N/A"}</p>
                              </div>
                              <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800 space-y-1">
                                <p className="text-[10px] uppercase text-slate-500">Destination IP</p>
                                <p className="text-cyan-300 font-bold">{networkDetail?.destination_ip || "N/A"}</p>
                                <p className="text-slate-300">
                                  {[dstGeo.city, dstGeo.region, dstGeo.country].filter(Boolean).join(", ") || "Local / Unknown"}
                                </p>
                                <p className="text-[10px] text-slate-400 truncate">ISP: {dstGeo.isp || "N/A"}</p>
                                {dstGeo.map_url && (
                                  <a
                                    href={dstGeo.map_url}
                                    target="_blank"
                                    rel="noreferrer"
                                    className="inline-flex items-center gap-1 text-[10px] text-cyan-400 hover:underline pt-0.5"
                                  >
                                    Open in Google Maps <ExternalLink size={10} />
                                  </a>
                                )}
                              </div>
                            </div>
                          </div>

                          <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
                            <div className="flex items-center justify-between">
                              <h4 className="font-bold text-slate-200 flex items-center gap-2">
                                <Wifi size={14} className="text-emerald-400" />
                                Endpoint Map Location (Google Maps)
                              </h4>
                              {mapGeo?.map_url && (
                                <a
                                  href={mapGeo.map_url}
                                  target="_blank"
                                  rel="noreferrer"
                                  className="text-[10px] font-mono text-cyan-400 hover:underline inline-flex items-center gap-1"
                                >
                                  Full Map <ExternalLink size={10} />
                                </a>
                              )}
                            </div>
                            {mapGeo ? (
                              <div className="rounded-lg overflow-hidden border border-slate-800 h-44 bg-slate-900">
                                <iframe
                                  title="IP Geolocation Map"
                                  src={`https://maps.google.com/maps?q=${mapGeo.latitude},${mapGeo.longitude}&z=10&output=embed`}
                                  className="w-full h-full border-0"
                                  loading="lazy"
                                  referrerPolicy="no-referrer-when-downgrade"
                                />
                              </div>
                            ) : (
                              <div className="h-44 rounded-lg border border-slate-800 bg-slate-900 flex items-center justify-center text-slate-500 text-[11px] font-mono text-center px-4">
                                {srcGeo.is_private === false || dstGeo.is_private === false
                                  ? "GeoIP coordinates unavailable for this public IP (click Run Deep Re-Investigation or refresh)."
                                  : "Private/LAN IP address — external geographic coordinates do not apply to local subnet traffic."}
                              </div>
                            )}
                          </div>
                        </div>
                      );
                    })()}

                    {/* 2. Port, Protocol, Traffic, Connection & Device Analysis */}
                    {(() => {
                      const f = networkDetail?.forensics || {};
                      const openPorts: number[] = f.open_ports_seen || [];
                      const appProtos: string[] = f.app_protocols || [networkDetail?.protocol || "TCP"];
                      return (
                        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                          <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
                            <h4 className="font-bold text-slate-200">Port &amp; Protocol Analysis</h4>
                            <dl className="grid grid-cols-2 gap-y-1 text-[11px] font-mono">
                              <dt className="text-slate-500">Source Port:</dt>
                              <dd className="text-slate-200">{networkDetail?.source_port ?? "N/A"}</dd>
                              <dt className="text-slate-500">Destination Port:</dt>
                              <dd className="text-cyan-300">{networkDetail?.destination_port ?? "N/A"}</dd>
                              <dt className="text-slate-500">Protocols:</dt>
                              <dd className="text-emerald-400">{appProtos.join(", ")}</dd>
                            </dl>
                            {openPorts.length > 0 && (
                              <div className="pt-1">
                                <p className="text-[10px] font-mono text-slate-500 uppercase mb-1">
                                  Target Ports Seen ({openPorts.length})
                                </p>
                                <div className="flex flex-wrap gap-1">
                                  {openPorts.map((p) => (
                                    <span key={p} className="px-1.5 py-0.5 rounded bg-slate-900 border border-slate-800 font-mono text-[10px] text-slate-300">
                                      {p}
                                    </span>
                                  ))}
                                </div>
                              </div>
                            )}
                          </div>

                          <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
                            <h4 className="font-bold text-slate-200">Traffic &amp; Connection Analysis</h4>
                            <dl className="grid grid-cols-2 gap-y-1 text-[11px] font-mono">
                              <dt className="text-slate-500">Upload Volume:</dt>
                              <dd className="text-slate-200">{networkDetail?.bytes_sent ?? 0} bytes</dd>
                              <dt className="text-slate-500">Download Volume:</dt>
                              <dd className="text-slate-200">{f.bytes_received ?? 0} bytes</dd>
                              <dt className="text-slate-500">Total Packets:</dt>
                              <dd className="text-slate-200">{networkDetail?.packet_count ?? 1}</dd>
                              <dt className="text-slate-500">Duration:</dt>
                              <dd className="text-slate-300">{f.duration_ms ?? 0} ms</dd>
                              <dt className="text-slate-500">Failed / RST:</dt>
                              <dd className={(f.failed_connections ?? 0) > 0 ? "text-rose-400 font-bold" : "text-emerald-400"}>
                                {f.failed_connections ?? 0}
                              </dd>
                            </dl>
                          </div>

                          <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
                            <h4 className="font-bold text-slate-200">Device Information</h4>
                            <dl className="grid grid-cols-2 gap-y-1 text-[11px] font-mono">
                              <dt className="text-slate-500">Device IP:</dt>
                              <dd className="text-slate-200">{networkDetail?.source_ip || "N/A"}</dd>
                              <dt className="text-slate-500">Hostname:</dt>
                              <dd className="text-slate-300 truncate">{f.hostname || "Not resolved"}</dd>
                              <dt className="text-slate-500">Source MAC:</dt>
                              <dd className="text-slate-300">{f.src_mac || "N/A"}</dd>
                              <dt className="text-slate-500">Dest MAC:</dt>
                              <dd className="text-slate-300">{f.dst_mac || "N/A"}</dd>
                              <dt className="text-slate-500">SHA-256:</dt>
                              <dd className="text-slate-400 truncate">{caseDetail?.context?.sha256?.slice(0, 16) || "N/A"}…</dd>
                            </dl>
                          </div>
                        </div>
                      );
                    })()}

                    {/* 3. Deep Packet Inspection: DNS, HTTP & TLS Analysis */}
                    {(() => {
                      const f = networkDetail?.forensics || {};
                      const dnsList: string[] = f.dns_queries || [];
                      const httpUrls: string[] = f.http_urls || [];
                      const httpMethods: string[] = f.http_methods || [];
                      const httpCodes: number[] = f.http_status_codes || [];
                      const httpAgents: string[] = f.http_user_agents || [];
                      return (
                        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                          <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
                            <h4 className="font-bold text-slate-200">DNS Analysis</h4>
                            {dnsList.length === 0 ? (
                              <p className="text-slate-500 text-[11px]">No DNS queries observed in this flow.</p>
                            ) : (
                              <ul className="space-y-1 font-mono text-[11px] max-h-28 overflow-y-auto">
                                {dnsList.map((d, i) => (
                                  <li key={i} className="text-amber-300 break-all">{d}</li>
                                ))}
                              </ul>
                            )}
                          </div>

                          <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
                            <h4 className="font-bold text-slate-200">HTTP Analysis</h4>
                            {httpUrls.length === 0 && httpMethods.length === 0 && httpCodes.length === 0 ? (
                              <p className="text-slate-500 text-[11px]">No plaintext HTTP requests observed (traffic may be encrypted).</p>
                            ) : (
                              <dl className="space-y-1 font-mono text-[11px]">
                                {httpMethods.length > 0 && <p className="text-cyan-300">Methods: {httpMethods.join(", ")}</p>}
                                {httpCodes.length > 0 && <p className="text-emerald-300">Status: {httpCodes.join(", ")}</p>}
                                {httpUrls.map((u, i) => <p key={i} className="text-amber-300 break-all">{u}</p>)}
                                {httpAgents[0] && <p className="text-slate-400 truncate">UA: {httpAgents[0]}</p>}
                              </dl>
                            )}
                          </div>

                          <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
                            <h4 className="font-bold text-slate-200">TLS Analysis</h4>
                            <dl className="grid grid-cols-2 gap-y-1 text-[11px] font-mono">
                              <dt className="text-slate-500">TLS Version:</dt>
                              <dd className="text-emerald-400">{f.tls_version || "Not observed"}</dd>
                              <dt className="text-slate-500">SNI Hostname:</dt>
                              <dd className="text-cyan-300 break-all">{f.tls_sni || "N/A"}</dd>
                            </dl>
                          </div>
                        </div>
                      );
                    })()}

                    {/* Flow Forensics & Detection Engines */}
                    <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                      <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
                        <h4 className="font-bold text-slate-200 flex items-center gap-2">
                          <Cpu size={14} className="text-cyan-400" />
                          Detection Engines &amp; Triggered Reasons
                        </h4>
                        <div className="flex flex-wrap gap-1.5 text-[10px] font-mono">
                          <span className="px-2 py-0.5 rounded bg-cyan-500/10 border border-cyan-500/30 text-cyan-300">
                            PCAP/PCAPNG Binary Decoder
                          </span>
                          <span className="px-2 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/30 text-emerald-300">
                            NetworkAnalysisAgent (5 Rules)
                          </span>
                          <span className="px-2 py-0.5 rounded bg-amber-500/10 border border-amber-500/30 text-amber-300">
                            RandomForest + Port Heuristics
                          </span>
                        </div>
                        {(networkDetail?.reasons || []).length === 0 ? (
                          <p className="text-slate-500 text-[11px]">No malicious rules triggered for this flow.</p>
                        ) : (
                          <ul className="space-y-1.5 text-[11px] text-amber-300 font-mono">
                            {networkDetail.reasons.map((r: string, i: number) => (
                              <li key={i} className="p-2 rounded bg-slate-900 border border-slate-800">{r}</li>
                            ))}
                          </ul>
                        )}
                      </div>

                      <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
                        <div className="flex items-center justify-between">
                          <h4 className="font-bold text-slate-200 flex items-center gap-2">
                            <FileText size={14} className="text-cyan-400" />
                            Raw Network Flow Payload (JSON)
                          </h4>
                          <Button
                            size="sm"
                            variant="outline"
                            onClick={() => {
                              navigator.clipboard.writeText(JSON.stringify(networkForensics?.analyst_view?.raw_payload || networkDetail || caseDetail?.context || {}, null, 2));
                              toast.success("Raw network payload copied to clipboard");
                            }}
                            className="border-slate-700 text-slate-300 hover:bg-slate-800 text-[11px] h-7 px-2.5"
                          >
                            <Copy size={11} className="mr-1" /> Copy JSON
                          </Button>
                        </div>
                        <pre className="p-3 rounded-lg bg-slate-900 border border-slate-800 font-mono text-[11px] text-slate-300 max-h-56 overflow-auto whitespace-pre-wrap break-all">
                          {JSON.stringify(networkForensics?.analyst_view?.raw_payload || networkDetail || caseDetail?.context || {}, null, 2)}
                        </pre>
                      </div>
                    </div>
                  </>
                )}
              </CardContent>
            </Card>
          )}
        </div>
      )}
    </div>
  );
}
