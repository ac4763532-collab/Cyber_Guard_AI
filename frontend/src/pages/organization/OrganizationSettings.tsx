/**
 * CyberGuard AI — Page 55: Organization Settings & Compliance Policies
 * ============================================================================
 * Enterprise tenant governance: API key management, audit retention policies,
 * SSO integration, and billing subscription tiers.
 */

import { useState, useEffect } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { 
  Building2, 
  Key, 
  ShieldCheck, 
  Save, 
  Copy, 
  Check, 
  CreditCard 
} from "lucide-react";
import { Button } from "@/components/ui/Button";
import { Input } from "@/components/ui/Input";
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/Card";
import { Spinner } from "@/components/ui/Spinner";
import { api } from "@/lib/api";
import { toast } from "sonner";

interface OrgSummary {
  id: string;
  name: string;
  slug: string;
  status: string;
  subscription_plan: string;
}

interface OrgDetail extends OrgSummary {
  description?: string | null;
}

export default function OrganizationSettings() {
  const queryClient = useQueryClient();
  const [activeTab, setActiveTab] = useState<"general" | "keys" | "compliance" | "billing">("general");
  const [copiedKey, setCopiedKey] = useState(false);
  const [orgName, setOrgName] = useState("");
  const [orgDescription, setOrgDescription] = useState("");

  const { data: orgListData, isLoading: loadingOrgs } = useQuery<{ items: OrgSummary[] }>({
    queryKey: ["my-organizations-settings"],
    queryFn: async () => {
      const res = await api.get<{ items: OrgSummary[] }>("/organizations");
      return res.data;
    },
  });

  const activeOrg = orgListData?.items?.[0] || null;

  const { data: orgDetail } = useQuery<OrgDetail | null>({
    queryKey: ["org-detail-settings", activeOrg?.id],
    queryFn: async () => {
      if (!activeOrg?.id) return null;
      const res = await api.get<OrgDetail>(`/organizations/${activeOrg.id}`);
      return res.data;
    },
    enabled: !!activeOrg?.id,
  });

  useEffect(() => {
    if (orgDetail) {
      setOrgName(orgDetail.name || "");
      setOrgDescription(orgDetail.description || "");
    } else if (activeOrg) {
      setOrgName(activeOrg.name || "");
    }
  }, [orgDetail, activeOrg]);

  const saveMutation = useMutation({
    mutationFn: async () => {
      if (!activeOrg?.id) throw new Error("No organization workspace found.");
      const res = await api.patch(`/organizations/${activeOrg.id}`, {
        name: orgName.trim(),
        description: orgDescription.trim() || null,
      });
      return res.data;
    },
    onSuccess: () => {
      toast.success("Organization settings updated.");
      queryClient.invalidateQueries({ queryKey: ["my-organizations-settings"] });
      queryClient.invalidateQueries({ queryKey: ["org-detail-settings", activeOrg?.id] });
      queryClient.invalidateQueries({ queryKey: ["org-dashboard"] });
    },
    onError: (err: any) => {
      const detail = err?.response?.data?.detail || err?.message;
      toast.error(typeof detail === "string" ? detail : "Failed to save settings.");
    },
  });

  const orgIdentifier = activeOrg?.id || "Not provisioned yet";

  const handleCopy = () => {
    if (!activeOrg?.id) return;
    navigator.clipboard.writeText(orgIdentifier);
    setCopiedKey(true);
    toast.success("Organization ID copied.");
    setTimeout(() => setCopiedKey(false), 2000);
  };

  return (
    <div className="space-y-8 animate-in fade-in duration-300">
      
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 border-b border-slate-800 pb-6">
        <div>
          <span className="text-xs font-bold uppercase tracking-wider text-cyan-400 bg-cyan-500/10 border border-cyan-500/30 px-2 py-0.5 rounded-full">
            Organization Governance
          </span>
          <h1 className="text-3xl font-black text-slate-100 tracking-tight mt-2">
            Organization Settings & Compliance
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            Manage corporate API keys, log retention windows, and enterprise subscription settings.
          </p>
        </div>

        <Button
          onClick={() => saveMutation.mutate()}
          disabled={saveMutation.isPending || !activeOrg?.id || !orgName.trim()}
          className="bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs"
        >
          <Save className="w-4 h-4 mr-1.5" /> {saveMutation.isPending ? "Saving..." : "Save Configuration"}
        </Button>
      </div>

      {/* Tabs */}
      <div className="flex gap-2 border-b border-slate-800 pb-3">
        {[
          { id: "general", label: "Organization Profile", icon: Building2 },
          { id: "keys", label: "Tenant API Keys", icon: Key },
          { id: "compliance", label: "Compliance & Retention", icon: ShieldCheck },
          { id: "billing", label: "Subscription & Invoices", icon: CreditCard },
        ].map((tab) => {
          const Icon = tab.icon;
          const isActive = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              onClick={() => setActiveTab(tab.id as any)}
              className={`flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold transition-all ${
                isActive
                  ? "bg-cyan-500/10 text-cyan-400 border border-cyan-500/30"
                  : "text-slate-400 hover:text-slate-200 hover:bg-slate-900"
              }`}
            >
              <Icon className="w-4 h-4" />
              {tab.label}
            </button>
          );
        })}
      </div>

      {loadingOrgs ? (
        <div className="p-10 text-center"><Spinner label="Loading organization settings..." /></div>
      ) : activeTab === "general" && (
        <Card className="border-slate-800 bg-slate-900/60">
          <CardHeader>
            <CardTitle className="text-slate-200 text-base">Organization Profile</CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <label className="text-xs font-semibold text-slate-300 block mb-1">Organization Name</label>
                <Input
                  value={orgName}
                  onChange={(e) => setOrgName(e.target.value)}
                  placeholder="Your organization name"
                  className="bg-slate-950 border-slate-800 text-slate-200 text-sm"
                />
              </div>
              <div>
                <label className="text-xs font-semibold text-slate-300 block mb-1">Organization Slug (Immutable)</label>
                <Input
                  readOnly
                  value={activeOrg?.slug || "—"}
                  className="bg-slate-950 border-slate-800 text-slate-400 text-sm font-mono"
                />
              </div>
            </div>
            <div>
              <label className="text-xs font-semibold text-slate-300 block mb-1">Description</label>
              <Input
                value={orgDescription}
                onChange={(e) => setOrgDescription(e.target.value)}
                placeholder="Organization security scope and industry"
                className="bg-slate-950 border-slate-800 text-slate-200 text-sm"
              />
            </div>
          </CardContent>
        </Card>
      )}

      {activeTab === "keys" && (
        <Card className="border-slate-800 bg-slate-900/60">
          <CardHeader>
            <CardTitle className="text-slate-200 text-base">Organization Tenant Identifier</CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <p className="text-xs text-slate-400">
              Use this Organization ID when referencing your tenant workspace in collector enrollments or analyst engagements.
            </p>
            <div className="flex items-center gap-2">
              <Input
                readOnly
                value={orgIdentifier}
                className="bg-slate-950 border-slate-800 text-cyan-400 font-mono text-xs flex-1"
              />
              <Button onClick={handleCopy} variant="outline" className="border-slate-800 text-slate-200 text-xs">
                {copiedKey ? <Check className="w-4 h-4 text-emerald-400" /> : <Copy className="w-4 h-4" />}
              </Button>
            </div>
          </CardContent>
        </Card>
      )}

      {activeTab === "compliance" && (
        <Card className="border-slate-800 bg-slate-900/60">
          <CardHeader>
            <CardTitle className="text-slate-200 text-base">Log & Telemetry Retention</CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <div>
              <label className="text-xs font-semibold text-slate-300 block mb-1">Raw Evidence Storage Duration</label>
              <select className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-sm text-slate-200 focus:outline-none focus:border-cyan-500">
                <option>90 Days (SOC 2 Standard)</option>
                <option>180 Days (HIPAA Compliant)</option>
                <option>365 Days (Full Forensic Archival)</option>
              </select>
            </div>
          </CardContent>
        </Card>
      )}

      {activeTab === "billing" && (
        <Card className="border-slate-800 bg-slate-900/60">
          <CardHeader>
            <CardTitle className="text-slate-200 text-base">Enterprise Subscription</CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 flex items-center justify-between">
              <div>
                <p className="text-sm font-bold text-slate-100 capitalize">
                  {activeOrg?.subscription_plan || "Starter"} Plan
                </p>
                <p className="text-xs text-slate-400">War Rooms • Endpoint Telemetry • Verified Analyst Collaboration</p>
              </div>
              <span className="text-xs font-bold text-emerald-400 bg-emerald-500/10 border border-emerald-500/30 px-3 py-1 rounded-full capitalize">
                {activeOrg?.status || "Active"}
              </span>
            </div>
          </CardContent>
        </Card>
      )}

    </div>
  );
}
