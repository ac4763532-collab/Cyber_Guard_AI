/**
 * CyberGuard AI — Forensic Investigation Workbench
 * ============================================================================
 * Real-data forensic investigation across assigned cases and evidence items.
 */

import { useState, useEffect } from "react";
import { useNavigate } from "react-router-dom";
import { useQuery, useMutation } from "@tanstack/react-query";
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
} from "lucide-react";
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
}

interface EvidenceItem {
  id: string;
  filename?: string;
  title?: string;
  evidence_type?: string;
  sha256_hash?: string;
  created_at?: string;
}

export default function AIInvestigation() {
  const navigate = useNavigate();
  const [activeDomain, setActiveDomain] = useState<"email" | "log" | "network">("email");
  const [selectedCaseId, setSelectedCaseId] = useState<string>("");

  const { data: cases = [], isLoading: loadingCases } = useQuery<CaseItem[]>({
    queryKey: ["analyst-workbench-cases"],
    queryFn: async () => {
      const res = await api.get<any>("/cases");
      const list = Array.isArray(res.data) ? res.data : res.data?.items || [];
      return list;
    },
  });

  useEffect(() => {
    if (cases.length > 0 && !selectedCaseId && cases[0]) {
      setSelectedCaseId(cases[0].id);
    }
  }, [cases, selectedCaseId]);

  const activeCase = cases.find((c) => c.id === selectedCaseId);

  const { data: evidence = [], isLoading: loadingEvidence } = useQuery<EvidenceItem[]>({
    queryKey: ["analyst-workbench-evidence", selectedCaseId],
    queryFn: async () => {
      if (!selectedCaseId) return [];
      const res = await api.get<any>(`/cases/${selectedCaseId}/evidence`);
      return Array.isArray(res.data) ? res.data : res.data?.items || [];
    },
    enabled: Boolean(selectedCaseId),
  });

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
            onClick={() => setActiveDomain("email")}
            className={`flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-bold transition ${
              activeDomain === "email"
                ? "bg-cyan-500/15 text-cyan-400 border border-cyan-500/30"
                : "text-slate-400 hover:bg-slate-800/60"
            }`}
          >
            <Mail size={16} /> Email Forensics
          </button>
          <button
            onClick={() => setActiveDomain("log")}
            className={`flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-bold transition ${
              activeDomain === "log"
                ? "bg-cyan-500/15 text-cyan-400 border border-cyan-500/30"
                : "text-slate-400 hover:bg-slate-800/60"
            }`}
          >
            <Terminal size={16} /> Log &amp; System Auth
          </button>
          <button
            onClick={() => setActiveDomain("network")}
            className={`flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-bold transition ${
              activeDomain === "network"
                ? "bg-cyan-500/15 text-cyan-400 border border-cyan-500/30"
                : "text-slate-400 hover:bg-slate-800/60"
            }`}
          >
            <Wifi size={16} /> Network Telemetry
          </button>
        </div>

        {cases.length > 0 && (
          <select
            value={selectedCaseId}
            onChange={(e) => setSelectedCaseId(e.target.value)}
            className="rounded-lg bg-slate-900 border border-slate-800 px-3 py-2 text-xs text-slate-200 focus:outline-none focus:ring-2 focus:ring-emerald-500"
          >
            {cases.map((c) => (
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
          <h2 className="text-base font-bold text-slate-200">No Assigned Cases Yet</h2>
          <p className="text-xs text-slate-400 max-w-md mx-auto">
            Accept an open security case from Available Cases to inspect forensic evidence and generate reports.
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
                <p className="text-slate-400">
                  {activeCase.description || "No case summary description provided yet."}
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
                          <p className="font-semibold text-slate-200">{ev.title || ev.filename || "Evidence Artifact"}</p>
                          {ev.sha256_hash && (
                            <p className="text-[10px] font-mono text-slate-500 truncate max-w-md">
                              SHA-256: {ev.sha256_hash}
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
        </div>
      )}
    </div>
  );
}
