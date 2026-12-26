/**
 * CyberGuard AI — Page 18: Personal Direct Messages
 * ============================================================================
 * Direct, end-to-end scoped messaging between individual users and verified
 * analysts using exact public User IDs. Backed by PostgreSQL direct_messages.
 * Messages are strictly isolated per peer conversation with clear sender identity:
 * - Sent messages: RIGHT side (Cyan) with "You" & timestamp.
 * - Received messages: LEFT side (Dark Slate) with Sender Name, @ID & timestamp.
 */

import { useState, useEffect, useRef } from "react";
import { useSearchParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { 
  MessageSquare, 
  Send, 
  User, 
  Plus,
  RefreshCw,
  ShieldCheck,
  CheckCheck,
  Search,
  Lock,
  FileText,
  Download,
  X
} from "lucide-react";
import { Button } from "@/components/ui/Button";
import { Input } from "@/components/ui/Input";
import { toast } from "sonner";
import { useAuth } from "@/auth/AuthProvider";
import { api } from "@/lib/api";

interface ContactItem {
  user_id: string;
  id?: string;
  public_user_id: string;
  user_slug?: string;
  full_name: string;
  name?: string;
  email: string;
  role: string;
  last_message?: string;
  last_message_at?: string;
  unread_count: number;
}

interface DirectMessageItem {
  id: string;
  sender_id: string;
  sender_public_id?: string;
  sender_name?: string;
  recipient_id: string;
  recipient_public_id?: string;
  body: string;
  is_me: boolean;
  is_mine?: boolean;
  is_read: boolean;
  created_at: string;
  timestamp: string;
}

export default function PersonalMessages() {
  const { user } = useAuth();
  const [searchParams, setSearchParams] = useSearchParams();
  const targetUserParam = searchParams.get("user") || "";
  const evidenceRef = searchParams.get("ref");
  const logRef = searchParams.get("logRef");
  const netRef = searchParams.get("netRef");

  const [targetInput, setTargetInput] = useState("");
  const [activeRecipient, setActiveRecipient] = useState(targetUserParam);
  const [attachedEml, setAttachedEml] = useState<{ id: string; subject: string; sender: string; score?: number } | null>(null);
  const [attachedLog, setAttachedLog] = useState<{ id: string; label: string; filename: string } | null>(null);
  const [attachedNet, setAttachedNet] = useState<{ id: string; label: string; filename: string } | null>(null);
  const [inputText, setInputText] = useState(
    evidenceRef
      ? "Hello! Please review this attached .eml file for phishing/threat analysis."
      : logRef
      ? "Hello! Please review this attached log file for security investigation."
      : netRef
      ? "Hello! Please review this attached network capture/flow for threat investigation."
      : ""
  );
  const [isSending, setIsSending] = useState(false);
  const messagesEndRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!netRef) return;
    api
      .get<any>(`/network/flows/${netRef}/detail`)
      .then((res) => {
        const d = res.data;
        const label = `${d.source_ip}:${d.source_port ?? 0} -> ${d.destination_ip}:${d.destination_port ?? 0} (${d.protocol})`;
        setAttachedNet({ id: netRef, label, filename: `network_${netRef.split("-")[0]}.pcap` });
      })
      .catch(() => {
        setAttachedNet({ id: netRef, label: "Attached Network Flow", filename: `network_${netRef.split("-")[0]}.pcap` });
      });
  }, [netRef]);

  useEffect(() => {
    if (!logRef) return;
    api
      .get<any>(`/events/${logRef}/explanation`)
      .then((res) => {
        const title = res.data?.title || "Log Security Event";
        const fname = res.data?.analyst_view?.normalized_payload?.uploaded_filename || `log_${logRef.split("-")[0]}.json`;
        setAttachedLog({ id: logRef, label: title, filename: fname });
      })
      .catch(() => {
        setAttachedLog({ id: logRef, label: "Attached Log Evidence", filename: `log_${logRef.split("-")[0]}.json` });
      });
  }, [logRef]);

  useEffect(() => {
    if (!evidenceRef) return;
    api
      .get<{ id: string; subject: string; sender: string; score: number }>(`/email/analyses/${evidenceRef}`)
      .then((res) => {
        setAttachedEml({
          id: res.data.id,
          subject: res.data.subject,
          sender: res.data.sender,
          score: res.data.score,
        });
      })
      .catch(() => {
        setAttachedEml({ id: evidenceRef, subject: "Attached Email Evidence", sender: "" });
      });
  }, [evidenceRef]);

  // Sync state if URL search param changes externally
  useEffect(() => {
    if (targetUserParam && targetUserParam !== activeRecipient) {
      setActiveRecipient(targetUserParam);
    }
  }, [targetUserParam]);

  // 1. Load conversation contacts scoped by the logged-in user
  const { data: contacts = [], refetch: refetchContacts } = useQuery<ContactItem[]>({
    queryKey: ["direct-message-contacts", user?.id],
    queryFn: async () => {
      const res = await api.get<any>("/direct-messages/contacts");
      const list = Array.isArray(res.data) ? res.data : (res.data?.contacts || []);
      return list.map((c: any) => ({
        user_id: String(c.user_id || c.id),
        id: String(c.id || c.user_id),
        public_user_id: c.public_user_id || c.user_slug || String(c.user_id),
        user_slug: c.user_slug || c.public_user_id || String(c.user_id),
        full_name: c.full_name || c.name || "Analyst",
        name: c.name || c.full_name || "Analyst",
        email: c.email || "",
        role: c.role || "analyst",
        last_message: c.last_message || undefined,
        last_message_at: c.last_message_at || undefined,
        unread_count: c.unread_count || 0,
      }));
    },
    refetchInterval: 5_000,
  });

  // Select first contact if none selected or if previous contact does not exist for this account
  useEffect(() => {
    if (contacts.length > 0 && contacts[0]) {
      const exists = contacts.some(
        (c) => c.public_user_id.toLowerCase() === activeRecipient.toLowerCase() ||
               (c.user_slug && c.user_slug.toLowerCase() === activeRecipient.toLowerCase())
      );
      if (!activeRecipient || !exists) {
        const firstSlug = contacts[0].public_user_id;
        setActiveRecipient(firstSlug);
        setSearchParams({ user: firstSlug });
      }
    }
  }, [contacts, activeRecipient, setSearchParams]);

  const activeContact = contacts.find(
    (c) => c.public_user_id.toLowerCase() === activeRecipient.toLowerCase() ||
           (c.user_slug && c.user_slug.toLowerCase() === activeRecipient.toLowerCase())
  );

  // 2. Load conversation history strictly for the selected peer
  const { data: messageHistory = [], refetch: refetchMessages, isLoading: isMessagesLoading } = useQuery<DirectMessageItem[]>({
    queryKey: ["direct-messages", user?.id, activeRecipient],
    queryFn: async () => {
      if (!activeRecipient) return [];
      const res = await api.get<DirectMessageItem[]>(`/direct-messages/${encodeURIComponent(activeRecipient)}`);
      return res.data || [];
    },
    enabled: Boolean(activeRecipient),
    refetchInterval: 3_000,
  });

  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messageHistory]);

  const handleSelectContact = (slug: string) => {
    setActiveRecipient(slug);
    setSearchParams({ user: slug });
  };

  const handleStartConversation = (e: React.FormEvent) => {
    e.preventDefault();
    if (!targetInput.trim()) return;
    const clean = targetInput.trim().replace(/^@/, "");
    setActiveRecipient(clean);
    setSearchParams({ user: clean });
    setTargetInput("");
    toast.info(`Opened conversation with @${clean}`);
  };

  const handleDownloadEml = async (emlId: string) => {
    try {
      const res = await api.get(`/email/messages/${emlId}/download`, { responseType: "blob" });
      const blob = new Blob([res.data], { type: "message/rfc822" });
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `email_${emlId.split("-")[0]}.eml`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.URL.revokeObjectURL(url);
    } catch (err: any) {
      toast.error(err?.message || "Failed to download .eml file.");
    }
  };

  const handleDownloadLog = async (logId: string, suggestedName?: string) => {
    try {
      const res = await api.get(`/logs/events/${logId}/download`, { responseType: "blob" });
      const disp = String(res.headers?.["content-disposition"] || "");
      const m = disp.match(/filename="([^"]+)"/);
      const fname = m?.[1] || suggestedName || `log_${logId.split("-")[0]}.json`;
      const blob = new Blob([res.data]);
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = fname;
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.URL.revokeObjectURL(url);
    } catch (err: any) {
      toast.error(err?.message || "Failed to download log file.");
    }
  };

  const handleDownloadNet = async (netId: string, suggestedName?: string) => {
    try {
      const res = await api.get(`/network/flows/${netId}/download`, { responseType: "blob" });
      const disp = String(res.headers?.["content-disposition"] || "");
      const m = disp.match(/filename="([^"]+)"/);
      const fname = m?.[1] || suggestedName || `network_${netId.split("-")[0]}.pcap`;
      const blob = new Blob([res.data]);
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = fname;
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.URL.revokeObjectURL(url);
    } catch (err: any) {
      toast.error(err?.message || "Failed to download network capture.");
    }
  };

  const renderMessageContent = (body: string, outgoing: boolean) => {
    const tagMatch = body.match(/\[EML_FILE:([0-9a-fA-F-]+)\|([^\]]*)\]/);
    const logMatch = body.match(/\[LOG_FILE:([0-9a-fA-F-]+)\|([^\]]*)\]/);
    const netMatch = body.match(/\[NET_FILE:([0-9a-fA-F-]+)\|([^\]]*)\]/);
    const legacyMatch = body.match(/evidence item ([0-9a-fA-F]{8}-[0-9a-fA-F-]{27})/i);
    const emlId = tagMatch?.[1] || legacyMatch?.[1];
    const emlSubject = tagMatch?.[2];
    const logId = logMatch?.[1];
    const logLabel = logMatch?.[2];
    const netId = netMatch?.[1];
    const netLabel = netMatch?.[2];
    const cleanText = body
      .replace(/\[EML_FILE:[^\]]+\]/g, "")
      .replace(/\[LOG_FILE:[^\]]+\]/g, "")
      .replace(/\[NET_FILE:[^\]]+\]/g, "")
      .trim();
    return (
      <div className="space-y-2">
        {cleanText && <p className="whitespace-pre-wrap break-words">{cleanText}</p>}
        {emlId && (
          <div className={`p-2.5 rounded-xl border flex items-center justify-between gap-3 ${
            outgoing
              ? "bg-slate-950/20 border-slate-950/20 text-slate-950"
              : "bg-slate-100 dark:bg-slate-900 border-slate-200 dark:border-slate-700 text-slate-800 dark:text-slate-100"
          }`}>
            <div className="flex items-center gap-2 min-w-0">
              <FileText size={16} className="shrink-0" />
              <div className="min-w-0">
                <p className="font-mono text-[11px] font-bold truncate">email_{emlId.split("-")[0]}.eml</p>
                <p className="text-[10px] opacity-80 truncate">{emlSubject || "Suspicious email"}</p>
              </div>
            </div>
            <button
              type="button"
              onClick={() => handleDownloadEml(emlId)}
              className={`shrink-0 inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-[10px] font-bold transition ${
                outgoing
                  ? "bg-slate-950 text-cyan-400 hover:bg-slate-900"
                  : "bg-cyan-500 text-slate-950 hover:bg-cyan-400"
              }`}
            >
              <Download size={11} /> Download .eml
            </button>
          </div>
        )}
        {logId && (
          <div className={`p-2.5 rounded-xl border flex items-center justify-between gap-3 ${
            outgoing
              ? "bg-slate-950/20 border-slate-950/20 text-slate-950"
              : "bg-slate-100 dark:bg-slate-900 border-slate-200 dark:border-slate-700 text-slate-800 dark:text-slate-100"
          }`}>
            <div className="flex items-center gap-2 min-w-0">
              <FileText size={16} className="shrink-0" />
              <div className="min-w-0">
                <p className="font-mono text-[11px] font-bold truncate">{logLabel || `log_${logId.split("-")[0]}`}</p>
                <p className="text-[10px] opacity-80 truncate">Log Evidence Artifact</p>
              </div>
            </div>
            <button
              type="button"
              onClick={() => handleDownloadLog(logId, logLabel)}
              className={`shrink-0 inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-[10px] font-bold transition ${
                outgoing
                  ? "bg-slate-950 text-emerald-400 hover:bg-slate-900"
                  : "bg-emerald-500 text-slate-950 hover:bg-emerald-400"
              }`}
            >
              <Download size={11} /> Download Log
            </button>
          </div>
        )}
        {netId && (
          <div className={`p-2.5 rounded-xl border flex items-center justify-between gap-3 ${
            outgoing
              ? "bg-slate-950/20 border-slate-950/20 text-slate-950"
              : "bg-slate-100 dark:bg-slate-900 border-slate-200 dark:border-slate-700 text-slate-800 dark:text-slate-100"
          }`}>
            <div className="flex items-center gap-2 min-w-0">
              <FileText size={16} className="shrink-0" />
              <div className="min-w-0">
                <p className="font-mono text-[11px] font-bold truncate">{netLabel || `network_${netId.split("-")[0]}.pcap`}</p>
                <p className="text-[10px] opacity-80 truncate">Network Capture / Flow Evidence</p>
              </div>
            </div>
            <button
              type="button"
              onClick={() => handleDownloadNet(netId, netLabel)}
              className={`shrink-0 inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-[10px] font-bold transition ${
                outgoing
                  ? "bg-slate-950 text-cyan-400 hover:bg-slate-900"
                  : "bg-cyan-500 text-slate-950 hover:bg-cyan-400"
              }`}
            >
              <Download size={11} /> Download Capture
            </button>
          </div>
        )}
      </div>
    );
  };

  const handleSend = async (e: React.FormEvent) => {
    e.preventDefault();
    if ((!inputText.trim() && !attachedEml && !attachedLog && !attachedNet) || !activeRecipient || isSending) return;

    const baseText =
      inputText.trim() ||
      (attachedNet
        ? "Please analyze this attached network capture/flow."
        : attachedLog
        ? "Please analyze this attached log file."
        : "Please analyze this attached .eml file.");
    const attachments: string[] = [];
    if (attachedEml) attachments.push(`[EML_FILE:${attachedEml.id}|${attachedEml.subject.replace(/[\[\]|]/g, "")}]`);
    if (attachedLog) attachments.push(`[LOG_FILE:${attachedLog.id}|${attachedLog.filename.replace(/[\[\]|]/g, "")}]`);
    if (attachedNet) attachments.push(`[NET_FILE:${attachedNet.id}|${attachedNet.filename.replace(/[\[\]|]/g, "")}]`);
    const textToSend = attachments.length > 0 ? `${baseText}\n${attachments.join("\n")}` : baseText;
    setIsSending(true);

    try {
      await api.post(`/direct-messages/${encodeURIComponent(activeRecipient)}`, { body: textToSend });
      setInputText("");
      setAttachedEml(null);
      setAttachedLog(null);
      setAttachedNet(null);
      refetchMessages();
      refetchContacts();
    } catch (err: any) {
      toast.error(err.response?.data?.detail || "Failed to deliver message. Verify the recipient User ID.");
    } finally {
      setIsSending(false);
    }
  };

  return (
    <div className="h-[calc(100vh-8.5rem)] flex gap-4 animate-in fade-in duration-300 font-sans">
      
      {/* ── Left Sidebar (Conversations Roster) ───────────────────────── */}
      <div className="w-80 flex flex-col bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl overflow-hidden shrink-0 shadow-sm transition-colors">
        <div className="p-4 border-b border-slate-200 dark:border-slate-800 space-y-3 bg-slate-50/50 dark:bg-slate-950/20">
          <div className="flex items-center justify-between">
            <h2 className="font-bold text-slate-900 dark:text-slate-100 text-sm flex items-center gap-2">
              <MessageSquare size={16} className="text-cyan-500" />
              Direct Messages
            </h2>
            <Button
              variant="ghost"
              size="sm"
              onClick={() => refetchContacts()}
              className="h-7 w-7 p-0 text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200"
              title="Refresh messages"
            >
              <RefreshCw size={13} />
            </Button>
          </div>
          <div className="bg-slate-100 dark:bg-slate-950/80 border border-slate-200 dark:border-slate-800/80 rounded-lg p-2.5">
            <p className="text-[10px] text-slate-500 dark:text-slate-400 uppercase tracking-wider font-semibold">Your Security ID</p>
            <p className="text-xs text-cyan-600 dark:text-cyan-400 font-mono font-bold truncate mt-0.5">
              {user?.public_user_id || "Generating..."}
            </p>
          </div>

          <form onSubmit={handleStartConversation} className="flex gap-1.5">
            <Input
              value={targetInput}
              onChange={(e) => setTargetInput(e.target.value)}
              placeholder="Search or enter Security ID..."
              leftIcon={<Search size={13} />}
              className="bg-white dark:bg-slate-950 border-slate-200 dark:border-slate-800 text-xs h-8 text-slate-900 dark:text-slate-100"
            />
            <Button type="submit" size="sm" className="bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold px-2.5 h-8 shrink-0 shadow-xs">
              <Plus size={14} />
            </Button>
          </form>
        </div>

        <div className="flex-1 overflow-y-auto divide-y divide-slate-100 dark:divide-slate-800/60 p-2 space-y-1">
          {contacts.length === 0 ? (
            <div className="text-center py-12 px-4">
              <User className="w-8 h-8 text-slate-400 dark:text-slate-700 mx-auto mb-2" />
              <p className="text-xs font-semibold text-slate-700 dark:text-slate-300">No conversations yet</p>
              <p className="text-[11px] text-slate-500 mt-1 leading-relaxed">
                Enter an analyst or colleague's Security ID above to initiate an encrypted direct session.
              </p>
            </div>
          ) : (
            contacts.map((c) => {
              const isSelected = activeRecipient.toLowerCase() === c.public_user_id.toLowerCase();
              return (
                <div
                  key={c.user_id}
                  onClick={() => handleSelectContact(c.public_user_id)}
                  className={`p-3 rounded-xl cursor-pointer transition flex items-center justify-between ${
                    isSelected
                      ? "bg-cyan-500/10 border border-cyan-500/40 shadow-xs text-slate-900 dark:text-slate-100"
                      : "hover:bg-slate-100 dark:hover:bg-slate-800/50 text-slate-700 dark:text-slate-300"
                  }`}
                >
                  <div className="space-y-0.5 max-w-[190px]">
                    <p className="text-xs font-bold truncate">{c.full_name}</p>
                    <p className="text-[10px] text-slate-500 dark:text-cyan-400/90 font-mono truncate">ID: {c.public_user_id}</p>
                    {c.last_message && (
                      <p className="text-[11px] text-slate-500 dark:text-slate-400 truncate mt-1">{c.last_message}</p>
                    )}
                  </div>
                  {c.unread_count > 0 && (
                    <span className="h-5 w-5 rounded-full bg-cyan-500 text-slate-950 font-bold text-[10px] flex items-center justify-center shrink-0">
                      {c.unread_count}
                    </span>
                  )}
                </div>
              );
            })
          )}
        </div>
      </div>

      {/* ── Main Chat Window ─────────────────────────────────────────── */}
      <div className="flex-1 flex flex-col bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl overflow-hidden shadow-sm transition-colors">
        {/* Header */}
        <div className="p-4 border-b border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/60 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-slate-100 dark:bg-slate-800 border border-slate-200 dark:border-slate-700 flex items-center justify-center text-cyan-600 dark:text-cyan-400 font-bold text-sm shadow-xs">
              <User size={18} />
            </div>
            <div>
              <h3 className="font-bold text-sm text-slate-900 dark:text-slate-100 flex items-center gap-2">
                <span>{activeContact?.full_name || "Direct Peer"}</span>
                {activeRecipient && (
                  <span className="font-mono text-xs text-slate-500 dark:text-cyan-400 bg-slate-100 dark:bg-slate-800/80 px-2 py-0.5 rounded">
                    ID: {activeRecipient}
                  </span>
                )}
                {activeRecipient && <ShieldCheck size={14} className="text-emerald-500" />}
              </h3>
              <p className="text-[11px] text-slate-500 dark:text-slate-400 flex items-center gap-1.5 mt-0.5">
                <Lock size={11} className="text-cyan-500 dark:text-cyan-400" />
                {activeRecipient ? "Authorized peer channel — scoped exclusively to this session" : "No active peer selected"}
              </p>
            </div>
          </div>
        </div>

        {/* Message Stream */}
        <div className="flex-1 p-5 overflow-y-auto space-y-4 bg-slate-50/30 dark:bg-slate-950/40">
          {!activeRecipient ? (
            <div className="h-full flex flex-col items-center justify-center text-center p-8">
              <MessageSquare className="w-10 h-10 text-slate-300 dark:text-slate-700 mb-2" />
              <p className="text-sm font-bold text-slate-700 dark:text-slate-300">No Active Chat</p>
              <p className="text-xs text-slate-500 mt-1 max-w-sm">
                Select an existing conversation on the left or enter a Security ID to begin messaging.
              </p>
            </div>
          ) : isMessagesLoading ? (
            <div className="h-full flex items-center justify-center text-xs text-slate-500">
              Loading secure conversation history...
            </div>
          ) : messageHistory.length === 0 ? (
            <div className="h-full flex flex-col items-center justify-center text-center p-8">
              <MessageSquare className="w-10 h-10 text-slate-300 dark:text-slate-700 mb-2" />
              <p className="text-sm font-bold text-slate-700 dark:text-slate-300">Beginning of Conversation</p>
              <p className="text-xs text-slate-500 mt-1 max-w-sm">
                No messages exchanged with <span className="text-cyan-600 dark:text-cyan-400 font-mono">{activeContact?.full_name || activeRecipient}</span> yet. Send your first message below.
              </p>
            </div>
          ) : (
            messageHistory.map((msg) => {
              // Strict sender determination based on logged-in user profile & public user ID
              const isOutgoing = Boolean(
                (user?.public_user_id && msg.sender_public_id && msg.sender_public_id.toLowerCase() === user.public_user_id.toLowerCase()) ||
                (user?.id && String(msg.sender_id) === String(user.id)) ||
                msg.is_me ||
                msg.is_mine
              );

              if (isOutgoing) {
                // ── SENDER (OUTGOING) -> RIGHT SIDE ──
                return (
                  <div key={msg.id} className="flex justify-end w-full">
                    <div className="flex flex-col items-end max-w-[80%] sm:max-w-md">
                      {/* Identity & Timestamp Header */}
                      <div className="flex items-center gap-1.5 mb-1 px-1">
                        <span className="text-[11px] font-bold text-cyan-600 dark:text-cyan-400">You</span>
                        <span className="text-[10px] text-slate-400 font-mono">{msg.timestamp}</span>
                      </div>

                      {/* Message Bubble: Cyan */}
                      <div className="p-3.5 rounded-2xl rounded-tr-xs bg-gradient-to-br from-cyan-500 to-cyan-600 text-slate-950 font-medium text-xs leading-relaxed shadow-sm">
                        {renderMessageContent(msg.body, true)}
                      </div>

                      {/* Read status */}
                      <div className="flex items-center gap-1 mt-1 px-1 text-[10px] text-slate-500 dark:text-slate-400">
                        <CheckCheck size={12} className={msg.is_read ? "text-cyan-500" : "text-slate-400"} />
                        <span>{msg.is_read ? "Read" : "Sent"}</span>
                      </div>
                    </div>
                  </div>
                );
              } else {
                // ── RECEIVER (INCOMING) -> LEFT SIDE ──
                const displayName = msg.sender_name || activeContact?.full_name || "Analyst";

                return (
                  <div key={msg.id} className="flex justify-start w-full">
                    <div className="flex flex-col items-start max-w-[80%] sm:max-w-md">
                      {/* Identity & Timestamp Header */}
                      <div className="flex items-center gap-2 mb-1 px-1">
                        <div className="w-5 h-5 rounded-full bg-slate-200 dark:bg-slate-800 border border-cyan-500/40 flex items-center justify-center text-[10px] font-bold text-cyan-600 dark:text-cyan-400">
                          {displayName.charAt(0).toUpperCase()}
                        </div>
                        <span className="text-[11px] font-bold text-slate-800 dark:text-slate-200">
                          {displayName}
                        </span>
                        <span className="text-[10px] text-slate-400 font-mono">
                          {msg.timestamp}
                        </span>
                      </div>

                      {/* Message Bubble: Neutral Card */}
                      <div className="p-3.5 rounded-2xl rounded-tl-xs bg-white dark:bg-slate-800/95 border border-slate-200 dark:border-slate-700/80 text-slate-800 dark:text-slate-100 text-xs leading-relaxed shadow-sm">
                        {renderMessageContent(msg.body, false)}
                      </div>

                      {/* Peer badge */}
                      <div className="flex items-center gap-1 mt-1 px-1 text-[10px] text-slate-500 dark:text-slate-400">
                        <ShieldCheck size={11} className="text-emerald-500" />
                        <span>Verified Security Channel</span>
                      </div>
                    </div>
                  </div>
                );
              }
            })
          )}
          <div ref={messagesEndRef} />
        </div>

        {/* Input Bar */}
        <div className="p-3 border-t border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-950/80 space-y-2">
          {attachedEml && (
            <div className="flex items-center justify-between gap-3 px-3 py-2 rounded-xl bg-cyan-500/10 border border-cyan-500/30 text-xs">
              <div className="flex items-center gap-2 min-w-0">
                <FileText size={15} className="text-cyan-500 shrink-0" />
                <div className="min-w-0">
                  <p className="font-mono font-bold text-cyan-600 dark:text-cyan-400 truncate">
                    Attached: email_{attachedEml.id.split("-")[0]}.eml
                  </p>
                  <p className="text-[11px] text-slate-600 dark:text-slate-300 truncate">
                    {attachedEml.subject}{attachedEml.score !== undefined ? ` (Risk: ${Number(attachedEml.score).toFixed(1)}%)` : ""}
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setAttachedEml(null)}
                className="text-slate-400 hover:text-rose-500 p-1"
                title="Remove attachment"
              >
                <X size={14} />
              </button>
            </div>
          )}
          {attachedLog && (
            <div className="flex items-center justify-between gap-3 px-3 py-2 rounded-xl bg-emerald-500/10 border border-emerald-500/30 text-xs">
              <div className="flex items-center gap-2 min-w-0">
                <FileText size={15} className="text-emerald-500 shrink-0" />
                <div className="min-w-0">
                  <p className="font-mono font-bold text-emerald-600 dark:text-emerald-400 truncate">
                    Attached: {attachedLog.filename}
                  </p>
                  <p className="text-[11px] text-slate-600 dark:text-slate-300 truncate">
                    {attachedLog.label}
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setAttachedLog(null)}
                className="text-slate-400 hover:text-rose-500 p-1"
                title="Remove attachment"
              >
                <X size={14} />
              </button>
            </div>
          )}
          {attachedNet && (
            <div className="flex items-center justify-between gap-3 px-3 py-2 rounded-xl bg-cyan-500/10 border border-cyan-500/30 text-xs">
              <div className="flex items-center gap-2 min-w-0">
                <FileText size={15} className="text-cyan-400 shrink-0" />
                <div className="min-w-0">
                  <p className="font-mono font-bold text-cyan-500 dark:text-cyan-400 truncate">
                    Attached: {attachedNet.filename}
                  </p>
                  <p className="text-[11px] text-slate-600 dark:text-slate-300 truncate">
                    {attachedNet.label}
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setAttachedNet(null)}
                className="text-slate-400 hover:text-rose-500 p-1"
                title="Remove attachment"
              >
                <X size={14} />
              </button>
            </div>
          )}
          <form onSubmit={handleSend} className="flex gap-2">
            <Input
              value={inputText}
              onChange={(e) => setInputText(e.target.value)}
              placeholder={activeRecipient ? `Type a secure message to ${activeContact?.full_name || 'peer'}...` : "Select a recipient first"}
              disabled={!activeRecipient || isSending}
              className="bg-slate-50 dark:bg-slate-900 border-slate-200 dark:border-slate-800 text-xs h-10 text-slate-900 dark:text-slate-100"
            />
            <Button
              type="submit"
              disabled={!activeRecipient || (!inputText.trim() && !attachedEml && !attachedLog && !attachedNet) || isSending}
              className="bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold px-4 h-10 shadow-xs"
            >
              <Send size={14} />
            </Button>
          </form>
        </div>
      </div>

    </div>
  );
}
