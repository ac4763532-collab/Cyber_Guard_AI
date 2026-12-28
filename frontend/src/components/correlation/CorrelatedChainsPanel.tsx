import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  GitBranch,
  RefreshCw,
  ShieldAlert,
  Clock,
  ChevronRight,
  Mail,
  Terminal,
  Wifi,
  Globe,
  X,
} from "lucide-react";
import { api } from "@/lib/api";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/Card";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { toast } from "sonner";

export interface CorrelationTimelineStep {
  finding_id: string;
  event_id: string | null;
  agent_name: string;
  channel: string;
  title: string;
  severity: string;
  timestamp: string;
}

export interface CorrelatedChain {
  id: string;
  rule_id: string;
  title: string;
  plain_title?: string;
  description: string | null;
  plain_summary: string;
  severity: string;
  confidence: number;
  risk_score: number;
  status: string;
  shared_indicators: string[];
  display_indicators?: string[];
  channels: string[];
  channel_labels: string[];
  mitre_techniques: string[];
  contributing_finding_count: number;
  timeline: CorrelationTimelineStep[];
  first_seen_at: string;
  last_seen_at: string;
}

interface CorrelatedChainsResponse {
  total: number;
  chains: CorrelatedChain[];
}

function getChannelIcon(channel: string) {
  const lower = channel.toLowerCase();
  if (lower.includes("email")) return <Mail className="w-3.5 h-3.5 text-cyan-400" />;
  if (lower.includes("log")) return <Terminal className="w-3.5 h-3.5 text-amber-400" />;
  if (lower.includes("network")) return <Wifi className="w-3.5 h-3.5 text-rose-400" />;
  return <Globe className="w-3.5 h-3.5 text-indigo-400" />;
}

function getSeverityBadge(severity: string) {
  const s = severity.toLowerCase();
  if (s === "critical") return "bg-red-500/20 text-red-400 border-red-500/30";
  if (s === "high") return "bg-orange-500/20 text-orange-400 border-orange-500/30";
  if (s === "medium") return "bg-amber-500/20 text-amber-400 border-amber-500/30";
  return "bg-cyan-500/20 text-cyan-300 border-cyan-500/30";
}

export function CorrelatedChainsPanel({
  technical = false,
}: {
  technical?: boolean;
}) {
  const queryClient = useQueryClient();
  const [selectedChain, setSelectedChain] = useState<CorrelatedChain | null>(null);

  const { data, isLoading } = useQuery<CorrelatedChainsResponse>({
    queryKey: ["correlation-chains"],
    queryFn: async () => {
      const res = await api.get<CorrelatedChainsResponse>("/correlation/chains");
      return res.data;
    },
    refetchInterval: 30_000,
  });

  const sweepMutation = useMutation({
    mutationFn: async () => {
      const res = await api.post("/correlation/run");
      return res.data as { events_scanned: number; new_chains: number; chains: CorrelatedChain[] };
    },
    onSuccess: (res) => {
      queryClient.invalidateQueries({ queryKey: ["correlation-chains"] });
      toast.success(
        res.new_chains > 0
          ? `Correlation scan found ${res.new_chains} new attack chain(s).`
          : `Scanned ${res.events_scanned} recent events — ${res.chains.length} active chain(s).`
      );
    },
    onError: () => {
      toast.error("Failed to run correlation scan.");
    },
  });

  const chains = data?.chains ?? [];

  return (
    <>
      <Card className="bg-slate-900 border-slate-800">
        <CardHeader className="flex flex-row items-center justify-between gap-4 pb-3">
          <div className="flex items-center gap-2.5">
            <div className="p-2 rounded-lg bg-rose-500/10 border border-rose-500/20">
              <GitBranch className="w-4 h-4 text-rose-400" />
            </div>
            <div>
              <CardTitle className="text-base text-slate-100">
                Cross-Channel Correlation Engine
              </CardTitle>
              <p className="text-xs text-slate-400 mt-0.5">
                {technical
                  ? "Multi-stage IOC & kill-chain correlation linking Email, Log & Auth, and Network telemetry."
                  : "Automatically connects related threats across your Email, Device Logs, and Network."}
              </p>
            </div>
          </div>

          <Button
            size="sm"
            variant="outline"
            onClick={() => sweepMutation.mutate()}
            disabled={sweepMutation.isPending}
            className="border-slate-700 text-slate-200 hover:bg-slate-800 text-xs"
          >
            <RefreshCw
              className={`w-3.5 h-3.5 mr-1.5 ${sweepMutation.isPending ? "animate-spin" : ""}`}
            />
            Run Correlation Scan
          </Button>
        </CardHeader>

        <CardContent>
          {isLoading ? (
            <p className="text-xs text-slate-400 py-6 text-center">
              Loading correlated attack chains...
            </p>
          ) : chains.length === 0 ? (
            <div className="py-6 px-4 rounded-xl bg-slate-950/60 border border-slate-800 text-center">
              <p className="text-sm font-medium text-slate-300">
                No coordinated multi-channel attack chains detected.
              </p>
              <p className="text-xs text-slate-400 mt-1">
                When suspicious Email, Log, or Network events share indicators, CyberGuard AI links them here automatically.
              </p>
            </div>
          ) : (
            <div className="space-y-3">
              {chains.slice(0, 5).map((chain) => (
                <div
                  key={chain.id}
                  onClick={() => setSelectedChain(chain)}
                  className="p-4 rounded-xl bg-slate-950/70 border border-slate-800 hover:border-rose-500/40 cursor-pointer transition-all flex flex-col sm:flex-row sm:items-center justify-between gap-3"
                >
                  <div className="space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge className={getSeverityBadge(chain.severity)}>
                        {chain.severity.toUpperCase()} • Risk {chain.risk_score}/100
                      </Badge>
                      {chain.channel_labels.map((ch) => (
                        <span
                          key={ch}
                          className="inline-flex items-center gap-1 text-[11px] px-2 py-0.5 rounded-full bg-slate-900 border border-slate-700 text-slate-200"
                        >
                          {getChannelIcon(ch)}
                          {ch}
                        </span>
                      ))}
                    </div>
                    <p className="text-sm font-bold text-slate-100">
                      {technical ? chain.title : chain.plain_title || chain.title}
                    </p>
                    <p className="text-xs text-slate-400 line-clamp-2">
                      {technical ? chain.description || chain.plain_summary : chain.plain_summary}
                    </p>
                    {(chain.display_indicators || chain.shared_indicators).length > 0 && (
                      <div className="flex flex-wrap items-center gap-1.5 pt-1">
                        <span className="text-[11px] text-slate-500">
                          {technical ? "Shared indicators:" : "Connected sources:"}
                        </span>
                        {(chain.display_indicators || chain.shared_indicators).slice(0, 4).map((ioc) => (
                          <code
                            key={ioc}
                            title={ioc}
                            className="text-[11px] px-2 py-0.5 rounded bg-slate-900 text-cyan-300 border border-slate-800 max-w-[240px] truncate"
                          >
                            {ioc}
                          </code>
                        ))}
                      </div>
                    )}
                  </div>

                  <div className="flex items-center gap-2 text-xs font-semibold text-cyan-400 shrink-0">
                    View Chain <ChevronRight className="w-4 h-4" />
                  </div>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      {selectedChain && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="w-full max-w-2xl rounded-2xl bg-slate-900 border border-slate-700 shadow-2xl overflow-hidden">
            <div className="flex items-start justify-between gap-4 p-5 border-b border-slate-800">
              <div>
                <div className="flex items-center gap-2">
                  <ShieldAlert className="w-5 h-5 text-rose-400" />
                  <h3 className="text-lg font-bold text-slate-100">
                    {technical ? selectedChain.title : selectedChain.plain_title || selectedChain.title}
                  </h3>
                </div>
                <p className="text-xs text-slate-400 mt-1">
                  {technical ? selectedChain.description : selectedChain.plain_summary}
                </p>
              </div>
              <button
                onClick={() => setSelectedChain(null)}
                className="p-1.5 rounded-lg text-slate-400 hover:text-slate-100 hover:bg-slate-800"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="p-5 space-y-5 max-h-[75vh] overflow-y-auto">
              <div className="grid grid-cols-3 gap-3">
                <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
                  <p className="text-[11px] text-slate-400">Chain Risk Score</p>
                  <p className="text-lg font-bold text-rose-400">
                    {selectedChain.risk_score} / 100
                  </p>
                </div>
                <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
                  <p className="text-[11px] text-slate-400">Confidence</p>
                  <p className="text-lg font-bold text-cyan-400">
                    {selectedChain.confidence}%
                  </p>
                </div>
                <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
                  <p className="text-[11px] text-slate-400">Linked Findings</p>
                  <p className="text-lg font-bold text-slate-100">
                    {selectedChain.contributing_finding_count}
                  </p>
                </div>
              </div>

              <div>
                <p className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
                  {technical ? "Shared Pivot Indicators" : "Connected Senders & Websites"}
                </p>
                <div className="flex flex-wrap gap-2">
                  {(technical
                    ? selectedChain.shared_indicators
                    : selectedChain.display_indicators || selectedChain.shared_indicators
                  ).map((ioc) => (
                    <code
                      key={ioc}
                      title={ioc}
                      className="text-xs px-2.5 py-1 rounded-lg bg-slate-950 border border-cyan-500/30 text-cyan-300 max-w-full truncate"
                    >
                      {ioc}
                    </code>
                  ))}
                </div>
              </div>

              {!technical && (
                <div className="p-3.5 rounded-xl bg-emerald-500/5 border border-emerald-500/20 space-y-1.5">
                  <p className="text-xs font-bold text-emerald-300">What Should You Do?</p>
                  <ul className="text-xs text-slate-300 space-y-1 list-disc list-inside">
                    <li>Do not click links or download attachments from the listed sender or website.</li>
                    <li>Check your Email Security and Alerts pages for the individual messages.</li>
                    <li>If you are unsure whether this is safe, share it with a Security Analyst.</li>
                  </ul>
                </div>
              )}

              {technical && selectedChain.mitre_techniques.length > 0 && (
                <div>
                  <p className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
                    MITRE ATT&CK Techniques
                  </p>
                  <div className="flex flex-wrap gap-2">
                    {selectedChain.mitre_techniques.map((t) => (
                      <Badge key={t} className="bg-indigo-500/20 text-indigo-300 border-indigo-500/30">
                        {t}
                      </Badge>
                    ))}
                  </div>
                </div>
              )}

              {!technical && (selectedChain.mitre_techniques.length > 0 || selectedChain.shared_indicators.length > 0) && (
                <details className="rounded-xl bg-slate-950 border border-slate-800 p-3">
                  <summary className="text-xs font-semibold text-slate-400 cursor-pointer">
                    Technical Details (for Security Analysts)
                  </summary>
                  <div className="mt-3 space-y-2">
                    {selectedChain.mitre_techniques.length > 0 && (
                      <div className="flex flex-wrap gap-1.5">
                        {selectedChain.mitre_techniques.map((t) => (
                          <Badge key={t} className="bg-indigo-500/20 text-indigo-300 border-indigo-500/30">
                            {t}
                          </Badge>
                        ))}
                      </div>
                    )}
                    <div className="space-y-1 max-h-32 overflow-y-auto">
                      {selectedChain.shared_indicators.map((raw, i) => (
                        <p key={`${raw}-${i}`} className="text-[11px] font-mono text-slate-400 break-all">
                          {raw}
                        </p>
                      ))}
                    </div>
                  </div>
                </details>
              )}

              <div>
                <p className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
                  Attack Chain Timeline
                </p>
                <div className="space-y-2.5">
                  {selectedChain.timeline.map((step, idx) => (
                    <div
                      key={`${step.finding_id}-${idx}`}
                      className="p-3 rounded-xl bg-slate-950 border border-slate-800 flex items-center justify-between gap-3"
                    >
                      <div className="flex items-center gap-3">
                        <span className="w-6 h-6 rounded-full bg-slate-900 border border-slate-700 text-xs font-bold text-slate-300 flex items-center justify-center">
                          {idx + 1}
                        </span>
                        <div>
                          <div className="flex items-center gap-2">
                            {getChannelIcon(step.channel)}
                            <span className="text-xs font-semibold text-slate-300">
                              {step.channel}
                            </span>
                            <Badge className={getSeverityBadge(step.severity)}>
                              {step.severity.toUpperCase()}
                            </Badge>
                          </div>
                          <p className="text-sm font-medium text-slate-100 mt-0.5">
                            {step.title}
                          </p>
                        </div>
                      </div>
                      <div className="flex items-center gap-1 text-[11px] text-slate-500 shrink-0">
                        <Clock className="w-3 h-3" />
                        {new Date(step.timestamp).toLocaleString()}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>

            <div className="p-4 border-t border-slate-800 flex justify-end">
              <Button variant="outline" onClick={() => setSelectedChain(null)}>
                Close
              </Button>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
