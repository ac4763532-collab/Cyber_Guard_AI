/**
 * CyberGuard AI — Profile & Verification (Analyst)
 * ============================================================================
 * Maintain public analyst profile, hourly rate, specializations, and bio
 * backed by PostgreSQL via /analysts/directory & /analysts/apply.
 */

import { useState, useEffect } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, Clock } from "lucide-react";
import { Button } from "@/components/ui/Button";
import { Input } from "@/components/ui/Input";
import { Card } from "@/components/ui/Card";
import { Spinner } from "@/components/ui/Spinner";
import { toast } from "sonner";
import { useAuth } from "@/auth/AuthProvider";
import { api } from "@/lib/api";

interface AnalystDirectoryEntry {
  user_id: string;
  public_user_id: string;
  full_name: string;
  headline: string;
  bio?: string;
  hourly_rate_cents: number;
  specializations: string[];
  certifications: string[];
  verification_status: string;
}

export default function AnalystProfile() {
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const [headline, setHeadline] = useState("");
  const [rate, setRate] = useState("85");
  const [bio, setBio] = useState("");
  const [specializations, setSpecializations] = useState("Incident Response, Threat Hunting");

  const { data: profile, isLoading } = useQuery<AnalystDirectoryEntry | null>({
    queryKey: ["my-analyst-profile", user?.id],
    queryFn: async () => {
      const res = await api.get<AnalystDirectoryEntry[]>("/analysts/directory");
      const list = Array.isArray(res.data) ? res.data : [];
      return list.find((a) => a.user_id === user?.id || a.public_user_id === user?.public_user_id) || null;
    },
    enabled: Boolean(user?.id),
  });

  useEffect(() => {
    if (profile) {
      setHeadline(profile.headline || "");
      setRate(String(Math.round((profile.hourly_rate_cents || 8500) / 100)));
      setBio(profile.bio || "");
      if (profile.specializations?.length) {
        setSpecializations(profile.specializations.join(", "));
      }
    }
  }, [profile]);

  const saveMutation = useMutation({
    mutationFn: async () => {
      const parsedRate = Math.max(10, Number(rate) || 85);
      const specs = specializations
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await api.post("/analysts/apply", {
        display_name: user?.full_name || "Security Analyst",
        headline: headline.trim() || "Security Analyst",
        bio: bio.trim() || "Cybersecurity analyst specializing in threat investigation.",
        hourly_rate_cents: parsedRate * 100,
        specializations: specs.length ? specs : ["Incident Response"],
        certifications: profile?.certifications || [],
      });
      return res.data;
    },
    onSuccess: () => {
      toast.success("Analyst profile saved successfully.");
      queryClient.invalidateQueries({ queryKey: ["my-analyst-profile"] });
    },
    onError: (err: any) => {
      toast.error(err?.response?.data?.detail || err?.message || "Failed to update analyst profile.");
    },
  });

  const handleSave = (e: React.FormEvent) => {
    e.preventDefault();
    saveMutation.mutate();
  };

  const isVerified = profile?.verification_status?.toLowerCase() === "verified";

  return (
    <div className="max-w-4xl space-y-6 animate-in fade-in duration-300">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 border-b border-slate-800 pb-5">
        <div>
          <span className="text-xs font-bold uppercase tracking-wider text-emerald-400 bg-emerald-500/10 border border-emerald-500/30 px-2.5 py-0.5 rounded-full">
            Profile &amp; Accreditation
          </span>
          <h1 className="text-3xl font-black text-slate-100 tracking-tight mt-2">
            Analyst Profile &amp; Verification
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            Maintain your verified marketplace identity and specialized skill offerings.
          </p>
        </div>
      </div>

      {isLoading ? (
        <div className="p-12 text-center">
          <Spinner label="Loading analyst profile..." />
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
          <Card className="bg-slate-900 border-slate-800 p-6 flex flex-col items-center text-center space-y-3">
            <div className="w-20 h-20 rounded-full bg-emerald-500/10 border-2 border-emerald-500/30 flex items-center justify-center text-emerald-400 text-2xl font-bold">
              {user?.full_name?.charAt(0) || "A"}
            </div>
            <div>
              <h3 className="font-bold text-slate-100 text-lg">{user?.full_name || "Security Analyst"}</h3>
              <p className="font-mono text-xs text-cyan-400 mt-0.5">{user?.public_user_id}</p>
            </div>
            {isVerified ? (
              <span className="text-xs font-semibold px-2.5 py-1 rounded-full bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 flex items-center gap-1">
                <CheckCircle2 size={14} /> Verified Professional
              </span>
            ) : (
              <span className="text-xs font-semibold px-2.5 py-1 rounded-full bg-amber-500/10 text-amber-400 border border-amber-500/20 flex items-center gap-1">
                <Clock size={14} /> {profile?.verification_status || "Pending Review"}
              </span>
            )}
          </Card>

          <Card className="md:col-span-2 bg-slate-900 border-slate-800 p-6">
            <form onSubmit={handleSave} className="space-y-4">
              <div>
                <label className="text-xs font-semibold text-slate-300 block mb-1">Professional Title / Headline</label>
                <Input
                  value={headline}
                  onChange={(e) => setHeadline(e.target.value)}
                  placeholder="e.g., Incident Response & Threat Hunting Specialist"
                  className="bg-slate-950 border-slate-800 text-xs text-slate-100"
                />
              </div>

              <div>
                <label className="text-xs font-semibold text-slate-300 block mb-1">Specializations (comma-separated)</label>
                <Input
                  value={specializations}
                  onChange={(e) => setSpecializations(e.target.value)}
                  placeholder="Incident Response, Malware Analysis, Phishing Forensics"
                  className="bg-slate-950 border-slate-800 text-xs text-slate-100"
                />
              </div>

              <div>
                <label className="text-xs font-semibold text-slate-300 block mb-1">Hourly Consultation Rate (USD)</label>
                <Input
                  type="number"
                  min={10}
                  value={rate}
                  onChange={(e) => setRate(e.target.value)}
                  className="bg-slate-950 border-slate-800 text-xs text-slate-100"
                />
              </div>

              <div>
                <label className="text-xs font-semibold text-slate-300 block mb-1">Bio</label>
                <textarea
                  rows={3}
                  value={bio}
                  onChange={(e) => setBio(e.target.value)}
                  placeholder="Describe your security experience and investigation focus..."
                  className="w-full rounded-lg bg-slate-950 border border-slate-800 p-2.5 text-xs text-slate-100 focus:outline-none focus:ring-2 focus:ring-emerald-500"
                />
              </div>

              <div className="pt-2">
                <Button
                  type="submit"
                  disabled={saveMutation.isPending}
                  className="bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold text-xs"
                >
                  {saveMutation.isPending ? "Saving..." : "Save Profile Changes"}
                </Button>
              </div>
            </form>
          </Card>
        </div>
      )}
    </div>
  );
}
