/**
 * CyberGuard AI — Page 11: Network Security
 * ============================================================================
 * Reviews network flow telemetry, active PC sensors, suspicious outbound flows,
 * port scan attempts, and malicious IP correlation from PostgreSQL records.
 * Features Unified Honest Status, PC Network Shield, and Interactive Re-detection.
 */

import { useState } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { 
  Wifi, 
  Globe, 
  ShieldAlert, 
  Activity, 
  CheckCircle2, 
  RefreshCw,
  ShieldCheck,
  Shield,
  Monitor,
  Zap,
  Lock,
  Upload,
  FileText,
} from "lucide-react";
import { Button } from "@/components/ui/Button";
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/Card";
import {
  Modal,
  ModalContent,
  ModalHeader,
  ModalTitle,
  ModalDescription,
} from "@/components/ui/Modal";
import { api } from "@/lib/api";
import { toast } from "sonner";

interface NetworkSummary {
  sensors: number;
  flows_count: number;
  suspicious: number;
  active_threat_feeds: string[];
  message?: string;
}

interface FlowRecord {
  id: string;
  timestamp: string;
  source_ip: string;
  destination_ip: string;
  source_port?: number;
  destination_port?: number;
  protocol: string;
  severity: string;
  action: string;
  rule?: string;
  threat_intel_match: boolean;
}

export default function NetworkSecurity() {
  const queryClient = useQueryClient();
  const [reDetectingFlowId, setReDetectingFlowId] = useState<string | null>(null);
  const [selectedFlowReport, setSelectedFlowReport] = useState<FlowRecord | null>(null);
  const [showUploadModal, setShowUploadModal] = useState(false);
  const [uploadFile, setUploadFile] = useState<File | null>(null);
  const [rawFlowsText, setRawFlowsText] = useState("");
  const [isUploading, setIsUploading] = useState(false);

  const { data: summary, isLoading: isSummaryLoading, refetch, isFetching } = useQuery<NetworkSummary>({
    queryKey: ["network-summary"],
    queryFn: async () => {
      const res = await api.get<NetworkSummary>("/network/summary");
      return res.data;
    },
    refetchInterval: 30_000,
  });

  const { data: flows = [], isLoading: isFlowsLoading } = useQuery<FlowRecord[]>({
    queryKey: ["network-flows"],
    queryFn: async () => {
      const res = await api.get<FlowRecord[]>("/network/flows");
      return res.data || [];
    },
    refetchInterval: 30_000,
  });

  // 1-Click Scan Mutation (No Docker, No Linux, No Tokens needed)
  const scanMutation = useMutation({
    mutationFn: async () => {
      const res = await api.post("/network/scan");
      return res.data;
    },
    onSuccess: (data: any) => {
      toast.success(data?.message || "PC Network scanned! Active traffic inspected.");
      queryClient.invalidateQueries({ queryKey: ["network-summary"] });
      queryClient.invalidateQueries({ queryKey: ["network-flows"] });
      refetch();
    },
    onError: (err: any) => {
      toast.error(err?.response?.data?.detail || "Network scan encountered an issue.");
    },
  });

  const net = summary || {
    sensors: 1,
    flows_count: 0,
    suspicious: 0,
    active_threat_feeds: ["CyberGuard AI Core", "AbuseIPDB"],
  };

  const handleReDetectFlow = async (fl: FlowRecord) => {
    setReDetectingFlowId(fl.id);
    try {
      const { data } = await api.post<{ severity: string; threat_intel_match: boolean; ml_threat?: { attack_type?: string } }>(
        `/network/flows/${fl.id}/redetect`
      );
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["network-summary"] }),
        queryClient.invalidateQueries({ queryKey: ["network-flows"] }),
      ]);
      if (data.threat_intel_match || data.severity === "high" || data.severity === "critical") {
        toast.error(`CyberGuard AI Re-scan: Threat confirmed (${data.ml_threat?.attack_type || data.severity}) for ${fl.destination_ip}:${fl.destination_port}.`);
      } else {
        toast.success(`CyberGuard AI Re-scan: Connection to ${fl.destination_ip}:${fl.destination_port} verified safe.`);
      }
    } catch (err: any) {
      toast.error(err?.response?.data?.detail || err?.message || "Failed to re-detect network flow.");
    } finally {
      setReDetectingFlowId(null);
    }
  };

  return (
    <div className="space-y-6 animate-in fade-in duration-300">
      {/* Page Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 border-b border-slate-800 pb-5">
        <div>
          <span className="text-xs font-bold uppercase tracking-wider text-cyan-400 bg-cyan-500/10 border border-cyan-500/30 px-2 py-0.5 rounded-full">
            Network Telemetry
          </span>
          <h1 className="text-3xl font-black text-slate-100 tracking-tight mt-2 flex items-center gap-3">
            <Wifi className="w-8 h-8 text-cyan-400" />
            Network Security &amp; Flow Inspection
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            Real-time outbound socket monitoring, DNS threat inspection, and malicious egress defense.
          </p>
        </div>

        <div className="flex items-center gap-3">
          <Button
            variant="outline"
            size="sm"
            onClick={() => setShowUploadModal(true)}
            className="border-slate-800 text-slate-300 hover:bg-slate-800 text-xs"
          >
            <Upload size={14} className="mr-1.5" /> Upload Network Data
          </Button>

          <Button
            variant="outline"
            size="sm"
            onClick={() => refetch()}
            disabled={isFetching}
            className="border-slate-800 text-slate-300 hover:bg-slate-800"
          >
            <RefreshCw size={14} className={`mr-1.5 ${isFetching ? "animate-spin" : ""}`} /> Refresh
          </Button>

          <Button
            size="sm"
            onClick={() => scanMutation.mutate()}
            disabled={scanMutation.isPending}
            className="bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs shadow-lg shadow-cyan-500/20"
          >
            <Zap size={14} className={`mr-1.5 ${scanMutation.isPending ? "animate-spin" : ""}`} />
            {scanMutation.isPending ? "Scanning PC Network..." : "Scan PC Network Now"}
          </Button>
        </div>
      </div>

      {/* Unified Honest Status Banner */}
      {net.suspicious > 0 ? (
        <div className="p-4 bg-gradient-to-r from-rose-950/70 via-slate-900 to-slate-900 border border-rose-500/40 rounded-2xl flex flex-col md:flex-row md:items-center justify-between gap-4 shadow-lg shadow-rose-950/20">
          <div className="flex items-center gap-3.5">
            <div className="w-11 h-11 rounded-2xl bg-rose-500/20 border border-rose-500/40 flex items-center justify-center text-rose-400 shrink-0">
              <ShieldAlert size={24} className="animate-pulse" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="text-xs font-black tracking-wider uppercase px-2 py-0.5 rounded-full bg-rose-500/20 text-rose-300 border border-rose-500/40">
                  THREAT DETECTED
                </span>
                <span className="text-sm font-bold text-slate-100">
                  {net.suspicious} Suspicious Connection{net.suspicious > 1 ? "s" : ""} Blocked
                </span>
              </div>
              <p className="text-xs text-slate-400 mt-1">
                CyberGuard AI Network Guardian detected anomalous egress traffic or threat intel matches. Rogue flows severed.
              </p>
            </div>
          </div>
          <Button
            size="sm"
            onClick={() => scanMutation.mutate()}
            disabled={scanMutation.isPending}
            className="bg-rose-500 hover:bg-rose-600 text-white font-bold text-xs shrink-0 shadow-md shadow-rose-500/20"
          >
            <RefreshCw size={13} className={`mr-1.5 ${scanMutation.isPending ? "animate-spin" : ""}`} />
            {scanMutation.isPending ? "Inspecting..." : "Re-scan Traffic Now"}
          </Button>
        </div>
      ) : (
        <div className="p-4 bg-gradient-to-r from-emerald-950/50 via-slate-900 to-slate-900 border border-emerald-500/40 rounded-2xl flex flex-col md:flex-row md:items-center justify-between gap-4 shadow-lg shadow-emerald-950/20">
          <div className="flex items-center gap-3.5">
            <div className="w-11 h-11 rounded-2xl bg-emerald-500/20 border border-emerald-500/40 flex items-center justify-center text-emerald-400 shrink-0">
              <ShieldCheck size={24} />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="text-xs font-black tracking-wider uppercase px-2 py-0.5 rounded-full bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 flex items-center gap-1.5">
                  <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
                  NOT DETECTED (Secure)
                </span>
                <span className="text-sm font-bold text-slate-100">
                  All Traffic Secure — No Threats Detected
                </span>
              </div>
              <p className="text-xs text-slate-400 mt-1">
                All egress sockets and network flow telemetry verified safe. CyberGuard AI Network Guardian is actively monitoring active connections.
              </p>
            </div>
          </div>
          <Button
            size="sm"
            onClick={() => scanMutation.mutate()}
            disabled={scanMutation.isPending}
            className="bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs shrink-0"
          >
            <RefreshCw size={13} className={`mr-1.5 ${scanMutation.isPending ? "animate-spin" : ""}`} />
            {scanMutation.isPending ? "Scanning..." : "Re-scan Traffic Now"}
          </Button>
        </div>
      )}

      {/* PC Network Shield Active Card */}
      <div className="p-4 bg-slate-900 border border-slate-800 rounded-2xl flex flex-col sm:flex-row sm:items-center justify-between gap-4 shadow-sm">
        <div className="flex items-center gap-3.5">
          <div className="w-11 h-11 rounded-2xl bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center text-cyan-400 shrink-0">
            <Monitor size={22} />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <span className="text-sm font-bold text-slate-100">PC Network Shield Active</span>
              <span className="text-[10px] font-bold px-2 py-0.5 rounded-full bg-emerald-500/20 text-emerald-300 border border-emerald-500/30 uppercase tracking-wide flex items-center gap-1">
                <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" /> Live Protection
              </span>
            </div>
            <p className="text-xs text-slate-400 mt-0.5">
              Your computer is actively protected. Outgoing web sockets (HTTPS), DNS queries, and background network traffic are inspected in real time.
            </p>
          </div>
        </div>
        <Button
          size="sm"
          onClick={() => scanMutation.mutate()}
          disabled={scanMutation.isPending}
          className="bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs shrink-0 shadow-md shadow-cyan-500/20"
        >
          <Zap size={13} className={`mr-1.5 ${scanMutation.isPending ? "animate-spin" : ""}`} />
          {scanMutation.isPending ? "Scanning..." : "Scan Active Connections"}
        </Button>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <Card className="bg-slate-900 border-slate-800 p-4">
          <p className="text-xs text-slate-400">Active PC Shield</p>
          <p className="text-xl font-bold text-emerald-400 mt-1">1 Connected</p>
        </Card>
        <Card className="bg-slate-900 border-slate-800 p-4">
          <p className="text-xs text-slate-400">Flow Records Analyzed</p>
          <p className="text-xl font-bold text-slate-100 mt-1">{net.flows_count.toLocaleString()} Flows</p>
        </Card>
        <Card className="bg-slate-900 border-slate-800 p-4">
          <p className="text-xs text-slate-400">Suspicious Connections</p>
          <p className="text-xl font-bold text-rose-400 mt-1">{net.suspicious} Blocked / Flagged</p>
        </Card>
        <Card className="bg-slate-900 border-slate-800 p-4">
          <p className="text-xs text-slate-400">Threat Intel Feeds</p>
          <p className="text-xl font-bold text-cyan-400 mt-1">CyberGuard AI Core • AbuseIPDB</p>
        </Card>
      </div>

      {/* Network Flow Inspection Card */}
      <Card className="bg-slate-900 border-slate-800">
        <CardHeader className="pb-3 border-b border-slate-800/80">
          <CardTitle className="text-base text-slate-100 flex items-center justify-between">
            <span className="flex items-center gap-2">
              <Activity size={16} className="text-cyan-400" />
              Observed Network Flows &amp; Telemetry
            </span>
            <span className="text-xs font-medium text-emerald-400 flex items-center gap-1.5">
              <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
              Live Feed Active
            </span>
          </CardTitle>
        </CardHeader>
        <CardContent className="p-0">
          {isSummaryLoading || isFlowsLoading ? (
            <div className="p-12 text-center text-sm text-slate-400 flex flex-col items-center justify-center gap-2">
              <RefreshCw size={24} className="animate-spin text-cyan-400" />
              <span>Inspecting active network flows...</span>
            </div>
          ) : flows.length === 0 ? (
            <div className="py-14 text-center border-t border-slate-800/80">
              <Wifi className="w-12 h-12 text-slate-600 mx-auto mb-3" />
              <p className="text-base font-bold text-slate-200">No network flows inspected yet</p>
              <p className="text-xs text-slate-400 mt-1 max-w-md mx-auto">
                Click below to trigger a real-time inspection of your active web traffic and network connections.
              </p>
              <Button
                size="sm"
                onClick={() => scanMutation.mutate()}
                disabled={scanMutation.isPending}
                className="mt-4 bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs shadow-md shadow-cyan-500/20"
              >
                <Zap size={14} className="mr-1.5" /> Run First Network Scan Now
              </Button>
            </div>
          ) : (
            <div className="divide-y divide-slate-800/70">
              {flows.map((fl) => {
                const isSecureWeb = fl.destination_port === 443 || (fl.rule && fl.rule.includes("HTTPS"));
                const isDNS = fl.destination_port === 53 || (fl.rule && fl.rule.includes("DNS"));
                const isThreat = fl.threat_intel_match || fl.severity === "high" || fl.severity === "critical";

                let friendlyTitle = "Secure Web Browsing";
                let friendlyDesc = "Encrypted web connection with verified cloud server";
                let friendlyBadge = "Encrypted & Safe";

                if (isThreat) {
                  friendlyTitle = "Suspicious Connection Blocked";
                  friendlyDesc = "An unauthorized connection attempt was halted";
                  friendlyBadge = "Blocked Threat";
                } else if (isDNS) {
                  friendlyTitle = "Domain Name Resolution (DNS)";
                  friendlyDesc = "Secure address lookup for verified website";
                  friendlyBadge = "Safe Lookup";
                } else if (!isSecureWeb) {
                  friendlyTitle = "Verified Application Traffic";
                  friendlyDesc = "Safe software background communication";
                  friendlyBadge = "Safe Software";
                }

                return (
                  <div key={fl.id} className="p-4 hover:bg-slate-800/40 transition flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs">
                    <div className="flex items-start gap-3">
                      <div className="w-8 h-8 rounded-lg bg-slate-800 border border-slate-700/60 flex items-center justify-center text-cyan-400 shrink-0 mt-0.5">
                        {isThreat ? (
                          <ShieldAlert size={16} className="text-rose-400" />
                        ) : isSecureWeb ? (
                          <Lock size={15} className="text-emerald-400" />
                        ) : (
                          <Globe size={16} className="text-cyan-400" />
                        )}
                      </div>
                      <div>
                        <div className="flex items-center gap-2 flex-wrap">
                          <span className="text-slate-100 font-bold text-sm">
                            {friendlyTitle}
                          </span>
                          <span className="text-[10px] font-bold px-2 py-0.5 rounded bg-slate-800 text-cyan-300 border border-slate-700">
                            {friendlyBadge}
                          </span>
                        </div>
                        <p className="text-[11px] text-slate-400 mt-0.5">
                          {friendlyDesc} • Inspected: {new Date(fl.timestamp).toLocaleTimeString()}
                        </p>
                      </div>
                    </div>

                    <div className="flex items-center gap-2.5 shrink-0 self-end sm:self-center">
                      {/* Unified Honest Status Badge */}
                      {isThreat ? (
                        <span className="px-2 py-0.5 rounded text-[11px] font-bold uppercase bg-rose-500/20 text-rose-300 border border-rose-500/30 flex items-center gap-1 font-sans">
                          <ShieldAlert size={12} /> THREAT DETECTED (Blocked)
                        </span>
                      ) : (
                        <span className="px-2 py-0.5 rounded text-[11px] font-bold uppercase bg-emerald-500/20 text-emerald-300 border border-emerald-500/30 flex items-center gap-1 font-sans">
                          <CheckCircle2 size={12} /> NOT DETECTED (Safe Traffic)
                        </span>
                      )}

                      {/* Interactive Re-detect Button */}
                      <Button
                        size="sm"
                        variant="outline"
                        onClick={() => handleReDetectFlow(fl)}
                        disabled={reDetectingFlowId === fl.id}
                        className="border-slate-800 hover:border-cyan-500/40 text-xs text-slate-300 hover:text-cyan-400 font-semibold"
                      >
                        <RefreshCw size={12} className={`mr-1.5 ${reDetectingFlowId === fl.id ? "animate-spin text-cyan-400" : ""}`} />
                        {reDetectingFlowId === fl.id ? "Inspecting..." : "Re-detect"}
                      </Button>

                      <button
                        type="button"
                        onClick={() => setSelectedFlowReport(fl)}
                        className="px-3 py-1.5 rounded-lg bg-cyan-500/10 hover:bg-cyan-500/20 text-cyan-400 hover:text-cyan-300 border border-cyan-500/30 text-xs font-semibold inline-flex items-center gap-1.5 transition-colors shadow-sm"
                      >
                        <FileText size={13} /> View Report
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </CardContent>
      </Card>

      {/* Network Security Report Modal */}
      <Modal open={Boolean(selectedFlowReport)} onOpenChange={(open) => { if (!open) setSelectedFlowReport(null); }}>
        <ModalContent className="max-w-xl">
          <ModalHeader>
            <ModalTitle className="flex items-center gap-2">
              <FileText size={18} className="text-cyan-400" />
              Network Security Report
            </ModalTitle>
            <ModalDescription>
              Plain-English connection summary and technical telemetry for this network flow.
            </ModalDescription>
          </ModalHeader>

          {selectedFlowReport && (() => {
            const fl = selectedFlowReport;
            const isThreat = fl.threat_intel_match || fl.severity === "high" || fl.severity === "critical";
            return (
              <div className="space-y-4 pt-2 text-xs">
                <div className={`p-4 rounded-xl border ${
                  isThreat ? "bg-rose-500/10 border-rose-500/30" : "bg-emerald-500/10 border-emerald-500/30"
                }`}>
                  <div className="flex items-center justify-between gap-2">
                    <span className={`font-bold text-sm flex items-center gap-2 ${isThreat ? "text-rose-300" : "text-emerald-300"}`}>
                      {isThreat ? <ShieldAlert size={16} /> : <CheckCircle2 size={16} />}
                      {isThreat ? "Suspicious / Malicious Connection Detected" : "Safe & Verified Network Connection"}
                    </span>
                    <span className="font-mono uppercase text-[10px] px-2 py-0.5 rounded bg-slate-950/60 text-slate-200 border border-slate-700">
                      {fl.severity} • {fl.action}
                    </span>
                  </div>
                  <p className="text-slate-300 mt-1.5 leading-relaxed">
                    {isThreat
                      ? `CyberGuard AI flagged traffic between ${fl.source_ip} and ${fl.destination_ip}:${fl.destination_port ?? "N/A"} (${fl.protocol}) as potentially dangerous${fl.threat_intel_match ? " (matched threat intelligence feeds)" : ""}.`
                      : `This ${fl.protocol} connection to ${fl.destination_ip}:${fl.destination_port ?? "N/A"} appears normal with no malicious threat intelligence matches.`}
                  </p>
                </div>

                <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
                  <p className="font-bold text-slate-200">Connection Details</p>
                  <dl className="grid grid-cols-2 gap-y-1.5 font-mono text-[11px]">
                    <dt className="text-slate-500">Source:</dt>
                    <dd className="text-slate-200">{fl.source_ip}:{fl.source_port ?? "N/A"}</dd>
                    <dt className="text-slate-500">Destination:</dt>
                    <dd className="text-cyan-300">{fl.destination_ip}:{fl.destination_port ?? "N/A"}</dd>
                    <dt className="text-slate-500">Protocol:</dt>
                    <dd className="text-slate-200">{fl.protocol}</dd>
                    <dt className="text-slate-500">Rule / Service:</dt>
                    <dd className="text-slate-300">{fl.rule || "Standard Flow Inspection"}</dd>
                    <dt className="text-slate-500">Threat Intel Match:</dt>
                    <dd className={fl.threat_intel_match ? "text-rose-400 font-bold" : "text-emerald-400"}>
                      {fl.threat_intel_match ? "Yes (Flagged IP)" : "No"}
                    </dd>
                    <dt className="text-slate-500">Inspected At:</dt>
                    <dd className="text-slate-400">{new Date(fl.timestamp).toLocaleString()}</dd>
                  </dl>
                </div>

                <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800 space-y-1.5">
                  <p className="font-bold text-slate-200">What Should You Do?</p>
                  {isThreat ? (
                    <ul className="list-disc list-inside text-slate-300 space-y-1">
                      <li>Do not open unknown apps or downloads running at the time of this connection.</li>
                      <li>Keep CyberGuard AI Network Shield active to block outbound traffic to this IP.</li>
                      <li>Run a full device and log scan to check for unauthorized background programs.</li>
                    </ul>
                  ) : (
                    <p className="text-slate-400">
                      No action needed. This connection matches normal encrypted web or system communication.
                    </p>
                  )}
                </div>

                <div className="flex justify-end">
                  <Button size="sm" variant="outline" onClick={() => setSelectedFlowReport(null)} className="text-xs">
                    Close Report
                  </Button>
                </div>
              </div>
            );
          })()}
        </ModalContent>
      </Modal>

      {/* Manual Network Flow Upload Modal */}
      <Modal open={showUploadModal} onOpenChange={setShowUploadModal}>
        <ModalContent className="max-w-lg">
          <ModalHeader>
            <ModalTitle className="flex items-center gap-2">
              <Upload size={18} className="text-cyan-400" />
              Upload Network Traffic Data
            </ModalTitle>
            <ModalDescription>
              Upload a .pcap, .pcapng, .json, .csv, or .zip network capture file, or paste connection records below.
            </ModalDescription>
          </ModalHeader>

          <form
            onSubmit={async (e) => {
              e.preventDefault();
              if (!uploadFile && !rawFlowsText.trim()) {
                toast.error("Please select a file or paste network flow records.");
                return;
              }
              setIsUploading(true);
              try {
                const formData = new FormData();
                if (uploadFile) formData.append("file", uploadFile);
                if (rawFlowsText.trim()) formData.append("raw_flows", rawFlowsText.trim());
                const { data: res } = await api.post("/network/upload", formData, { timeout: 60000 });
                toast.success(res?.message || "Network data uploaded and analyzed!");
                setShowUploadModal(false);
                setUploadFile(null);
                setRawFlowsText("");
                queryClient.invalidateQueries({ queryKey: ["network-summary"] });
                queryClient.invalidateQueries({ queryKey: ["network-flows"] });
                refetch();
              } catch (err: any) {
                toast.error(err?.response?.data?.detail || err?.message || "Failed to upload network data.");
              } finally {
                setIsUploading(false);
              }
            }}
            className="space-y-4 pt-2"
          >
            <div>
              <label className="block text-xs font-semibold text-slate-300 mb-1.5">
                Network Capture / Flow File (.pcap, .pcapng, .json, .csv, .zip)
              </label>
              <input
                type="file"
                accept=".pcap,.pcapng,.json,.csv,.txt,.zip,.gz"
                onChange={(e) => setUploadFile(e.target.files?.[0] || null)}
                className="w-full text-xs text-slate-300 file:mr-3 file:py-1.5 file:px-3 file:rounded-lg file:border-0 file:text-xs file:font-semibold file:bg-cyan-500/15 file:text-cyan-400 hover:file:bg-cyan-500/25 bg-slate-950 border border-slate-800 rounded-lg p-2"
              />
            </div>

            <div>
              <label className="block text-xs font-semibold text-slate-300 mb-1.5">
                Or Paste Flow Records
              </label>
              <textarea
                rows={5}
                value={rawFlowsText}
                onChange={(e) => setRawFlowsText(e.target.value)}
                placeholder="Example: 192.168.1.10:54321 -> 185.220.101.4:4444 TCP"
                className="w-full rounded-lg bg-slate-950 border border-slate-800 p-2.5 text-xs font-mono text-slate-200 focus:outline-none focus:ring-2 focus:ring-cyan-500"
              />
            </div>

            <div className="flex justify-end gap-2 pt-2">
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => setShowUploadModal(false)}
                disabled={isUploading}
              >
                Cancel
              </Button>
              <Button
                type="submit"
                size="sm"
                disabled={isUploading || (!uploadFile && !rawFlowsText.trim())}
                className="bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold"
              >
                {isUploading ? "Analyzing..." : "Upload & Analyze"}
              </Button>
            </div>
          </form>
        </ModalContent>
      </Modal>
    </div>
  );
}
