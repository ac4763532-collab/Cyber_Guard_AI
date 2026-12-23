/**
 * CyberGuard AI — Analyst Reports
 * ============================================================================
 * Register of formal investigation reports generated from real backend records.
 */

import { useQuery } from "@tanstack/react-query";
import { FileText, Download, RefreshCw } from "lucide-react";
import { Button } from "@/components/ui/Button";
import { Card, CardContent } from "@/components/ui/Card";
import { Spinner } from "@/components/ui/Spinner";
import { api } from "@/lib/api";
import { toast } from "sonner";

interface ReportItem {
  id: string;
  title: string;
  report_type?: string;
  format?: string;
  generation_status?: string;
  created_at?: string;
}

export default function AnalystReports() {
  const { data: reports = [], isLoading, refetch, isFetching } = useQuery<ReportItem[]>({
    queryKey: ["analyst-reports"],
    queryFn: async () => {
      const res = await api.get<any>("/reports");
      return Array.isArray(res.data) ? res.data : res.data?.items || [];
    },
  });

  const handleDownload = async (report: ReportItem) => {
    try {
      const res = await api.get(`/reports/${report.id}/download`, { responseType: "blob" });
      const url = window.URL.createObjectURL(new Blob([res.data]));
      const a = document.createElement("a");
      a.href = url;
      a.download = `${report.title.replace(/[^a-z0-9_-]+/gi, "_")}.${report.format || "pdf"}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.URL.revokeObjectURL(url);
    } catch (err: any) {
      toast.error(err?.response?.data?.detail || "Report file is not ready for download yet.");
    }
  };

  return (
    <div className="space-y-6 animate-in fade-in duration-300">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 border-b border-slate-800 pb-5">
        <div>
          <span className="text-xs font-bold uppercase tracking-wider text-emerald-400 bg-emerald-500/10 border border-emerald-500/30 px-2.5 py-0.5 rounded-full">
            Formal Reports
          </span>
          <h1 className="text-3xl font-black text-slate-100 tracking-tight mt-2">
            Investigation Reports
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            Formal forensic findings, timeline reconstructs, and executive security deliverables.
          </p>
        </div>

        <Button
          variant="outline"
          size="sm"
          onClick={() => refetch()}
          disabled={isFetching}
          className="border-slate-800 text-slate-300 hover:bg-slate-800 text-xs"
        >
          <RefreshCw size={14} className={`mr-1.5 ${isFetching ? "animate-spin" : ""}`} /> Refresh
        </Button>
      </div>

      {isLoading ? (
        <div className="p-12 text-center">
          <Spinner label="Loading investigation reports..." />
        </div>
      ) : reports.length === 0 ? (
        <Card className="bg-slate-900 border-slate-800 p-12 text-center space-y-2">
          <FileText className="w-10 h-10 text-slate-500 mx-auto" />
          <h2 className="text-base font-bold text-slate-200">No Reports Generated Yet</h2>
          <p className="text-xs text-slate-400 max-w-md mx-auto">
            Compile a case report from the Investigation Workbench to view and download deliverables here.
          </p>
        </Card>
      ) : (
        <div className="space-y-4">
          {reports.map((r) => (
            <Card key={r.id} className="bg-slate-900 border-slate-800 hover:border-emerald-500/40 transition">
              <CardContent className="p-5 flex flex-col md:flex-row md:items-center justify-between gap-4">
                <div className="space-y-1">
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-xs font-bold text-cyan-400">{r.id.slice(0, 8)}</span>
                    <span className="text-[10px] font-bold px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-400 border border-emerald-500/30 uppercase">
                      {(r.format || "pdf")} • {r.generation_status || "ready"}
                    </span>
                  </div>
                  <h3 className="font-bold text-slate-100 text-base">{r.title}</h3>
                  <p className="text-xs text-slate-400">
                    {r.report_type || "Security Report"}
                    {r.created_at ? ` • Generated ${new Date(r.created_at).toLocaleDateString()}` : ""}
                  </p>
                </div>

                <div className="flex items-center gap-2">
                  <Button
                    size="sm"
                    onClick={() => handleDownload(r)}
                    className="bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold text-xs"
                  >
                    <Download size={14} className="mr-1.5" /> Download {(r.format || "PDF").toUpperCase()}
                  </Button>
                </div>
              </CardContent>
            </Card>
          ))}
        </div>
      )}
    </div>
  );
}
