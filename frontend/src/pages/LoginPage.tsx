import React, { useEffect, useRef, useState } from "react";
import { ArrowRight, Check, Eye, EyeOff, Fingerprint, Loader2, Lock, Radar, ShieldCheck, UserPlus, Waypoints, Zap } from "lucide-react";
import { Navigate, useNavigate } from "react-router-dom";
import { FieldLabel, Input } from "@/components/ui/Primitives";
import { useAuth } from "@/context/AuthContext";
import { apiFetch, ApiError } from "@/lib/api";
import { cn } from "@/lib/utils";
import type { AdminProfile } from "@/types";

interface LoginResult {
  access_token: string;
  expires_at: string;
  admin: AdminProfile;
}

/** Animated constellation background: nodes drift, links glow, packets travel. */
const NetworkCanvas: React.FC = () => {
  const ref = useRef<HTMLCanvasElement>(null);
  useEffect(() => {
    const canvas = ref.current!;
    const ctx = canvas.getContext("2d")!;
    let raf = 0;
    const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const resize = () => {
      canvas.width = canvas.offsetWidth * devicePixelRatio;
      canvas.height = canvas.offsetHeight * devicePixelRatio;
    };
    resize();
    window.addEventListener("resize", resize);
    const N = 46;
    const nodes = Array.from({ length: N }, () => ({
      x: Math.random(), y: Math.random(), vx: (Math.random() - 0.5) * 0.0004, vy: (Math.random() - 0.5) * 0.0004,
      hue: Math.random() < 0.12 ? "#FB7185" : Math.random() < 0.5 ? "#22D3EE" : "#8B5CF6",
    }));
    const packets: { a: number; b: number; t: number }[] = [];
    const draw = () => {
      const w = canvas.width, h = canvas.height;
      ctx.clearRect(0, 0, w, h);
      for (const n of nodes) {
        if (!reduce) { n.x += n.vx; n.y += n.vy; }
        if (n.x < 0 || n.x > 1) n.vx *= -1;
        if (n.y < 0 || n.y > 1) n.vy *= -1;
      }
      const maxD = 0.18;
      for (let i = 0; i < N; i++) for (let j = i + 1; j < N; j++) {
        const dx = nodes[i].x - nodes[j].x, dy = nodes[i].y - nodes[j].y;
        const d = Math.hypot(dx, dy);
        if (d < maxD) {
          ctx.strokeStyle = `rgba(34,211,238,${(1 - d / maxD) * 0.22})`;
          ctx.lineWidth = devicePixelRatio;
          ctx.beginPath(); ctx.moveTo(nodes[i].x * w, nodes[i].y * h); ctx.lineTo(nodes[j].x * w, nodes[j].y * h); ctx.stroke();
          if (!reduce && Math.random() < 0.0008 && packets.length < 24) packets.push({ a: i, b: j, t: 0 });
        }
      }
      for (const n of nodes) {
        ctx.fillStyle = n.hue;
        ctx.shadowColor = n.hue; ctx.shadowBlur = 12 * devicePixelRatio;
        ctx.beginPath(); ctx.arc(n.x * w, n.y * h, 2.2 * devicePixelRatio, 0, Math.PI * 2); ctx.fill();
      }
      ctx.shadowBlur = 0;
      for (let k = packets.length - 1; k >= 0; k--) {
        const p = packets[k]; p.t += 0.012;
        if (p.t >= 1) { packets.splice(k, 1); continue; }
        const a = nodes[p.a], b = nodes[p.b];
        ctx.fillStyle = "#A3E635";
        ctx.beginPath(); ctx.arc((a.x + (b.x - a.x) * p.t) * w, (a.y + (b.y - a.y) * p.t) * h, 2.6 * devicePixelRatio, 0, Math.PI * 2); ctx.fill();
      }
      raf = requestAnimationFrame(draw);
    };
    draw();
    return () => { cancelAnimationFrame(raf); window.removeEventListener("resize", resize); };
  }, []);
  return <canvas ref={ref} className="absolute inset-0 h-full w-full" aria-hidden />;
};

const FEATURES = [
  { icon: Radar, title: "Security Operations Center", text: "Live threat level, event stream and incident board." },
  { icon: Fingerprint, title: "Zero Trust & RBAC", text: "MFA, device trust, policy engine and least-privilege roles." },
  { icon: Zap, title: "Controlled response", text: "Playbooks with approval, rollback and Cisco ACL generation." },
  { icon: Waypoints, title: "Network intelligence", text: "Animated topology, VLAN/ACL maps and live device probes." },
];

export const LoginPage: React.FC = () => {
  const { admin, initialized, setSession, loading } = useAuth();
  const navigate = useNavigate();
  const [username, setUsername] = useState("");
  const [fullName, setFullName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [mfaNeeded, setMfaNeeded] = useState(false);
  const [totp, setTotp] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  if (!loading && admin) return <Navigate to="/" replace />;
  const isSetup = initialized === false;

  const passwordChecks = [
    { label: "10+ characters", ok: password.length >= 10 },
    { label: "Upper & lower case", ok: /[A-Z]/.test(password) && /[a-z]/.test(password) },
    { label: "A number", ok: /\d/.test(password) },
    { label: "A symbol", ok: /[^A-Za-z0-9]/.test(password) },
  ];

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (isSetup) {
      if (password !== confirmPassword) return setError("Passwords do not match.");
      if (passwordChecks.some((c) => !c.ok)) return setError("Password does not meet complexity requirements.");
    }
    setSubmitting(true);
    try {
      const endpoint = isSetup ? "/api/auth/setup" : "/api/auth/login";
      const body = isSetup ? { username: username.trim(), full_name: fullName.trim(), email: email.trim(), password } : { username: username.trim(), password, ...(mfaNeeded ? { totp_code: totp.trim() } : {}) };
      const res = await apiFetch<LoginResult>(endpoint, { method: "POST", body: JSON.stringify(body), skipAuthRedirect: true });
      setSession(res.access_token, res.admin, res.expires_at);
      navigate("/", { replace: true });
    } catch (err) {
      const msg = err instanceof ApiError ? err.message : "Authentication failed.";
      if (msg.startsWith("MFA_REQUIRED")) {
        if (mfaNeeded) setError(msg.replace("MFA_REQUIRED: ", ""));
        setMfaNeeded(true);
        setTotp("");
      } else setError(msg);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="aurora relative flex min-h-screen overflow-hidden text-slate-900">
      <NetworkCanvas />
      <div className="pointer-events-none absolute inset-0 grid-overlay" />

      <div className="relative hidden flex-1 flex-col justify-between p-12 lg:flex">
        <div className="flex items-center gap-3">
          <div className="relative flex h-12 w-12 items-center justify-center">
            <div className="absolute inset-0 animate-spin-slow rounded-2xl bg-[conic-gradient(from_0deg,#22D3EE,#8B5CF6,#FB7185,#22D3EE)] blur-md" />
            <div className="relative flex h-12 w-12 items-center justify-center rounded-2xl border border-cyan-300/30 bg-ink"><ShieldCheck className="h-6 w-6 text-cyan-300" /></div>
          </div>
          <div>
            <div className="font-display text-lg font-bold tracking-[0.25em]">NEXUS</div>
            <div className="text-gradient -mt-1 font-display text-xs font-bold tracking-[0.55em]">SENTINEL</div>
          </div>
        </div>

        <div className="max-w-xl animate-fade-up">
          <div className="mb-4 inline-flex items-center gap-2 rounded-full border border-cyan-400/30 bg-cyan-400/10 px-3 py-1 text-[11px] font-semibold uppercase tracking-[0.2em] text-cyan-200">
            <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-lime-400" /> Zero Trust · Intelligent NetOps
          </div>
          <h1 className="font-display text-5xl font-bold leading-[1.05] text-slate-900">
            See every threat.<br /><span className="text-gradient">Trust nothing by default.</span>
          </h1>
          <p className="mt-4 max-w-md text-base text-slate-500">
            The security command layer for your Samba Active Directory and segmented Cisco network, built on NEXUS AD MANAGER.
          </p>
          <div className="mt-8 grid grid-cols-2 gap-3">
            {FEATURES.map((f, i) => (
              <div key={f.title} className="glass animate-fade-up rounded-2xl p-4" style={{ animationDelay: `${150 + i * 90}ms` }}>
                <f.icon className="h-5 w-5 text-cyan-300" />
                <div className="mt-2 text-sm font-semibold text-slate-900">{f.title}</div>
                <div className="text-xs text-slate-500">{f.text}</div>
              </div>
            ))}
          </div>
        </div>
        <div className="text-xs text-slate-400">Systems & Network Administration · Part 2 · Ubuntu on VMware Workstation</div>
      </div>

      <div className="relative flex w-full items-center justify-center p-6 lg:w-[520px] lg:p-10">
        <div className="glass w-full max-w-md animate-fade-up rounded-3xl p-8 shadow-elevated">
          <div className="mb-6 flex items-center gap-3 lg:hidden">
            <ShieldCheck className="h-7 w-7 text-cyan-300" />
            <span className="font-display text-lg font-bold tracking-[0.2em]">NEXUS <span className="text-gradient">SENTINEL</span></span>
          </div>
          <div className="mb-1 flex h-11 w-11 items-center justify-center rounded-2xl border border-violet-400/30 bg-violet-500/15">
            {isSetup ? <UserPlus className="h-5 w-5 text-violet-300" /> : <Lock className="h-5 w-5 text-violet-300" />}
          </div>
          <h2 className="mt-3 text-2xl font-bold text-slate-900">{isSetup ? "Initialise the console" : "Operator sign-in"}</h2>
          <p className="mt-1 text-sm text-slate-500">
            {isSetup ? "Create the first Enterprise Administrator. No default credentials exist." : "Every attempt is analysed for brute-force and suspicious-login patterns."}
          </p>

          <form onSubmit={handleSubmit} className="mt-6 space-y-4">
            {isSetup && (
              <>
                <div><FieldLabel required>Full name</FieldLabel><Input value={fullName} onChange={(e) => setFullName(e.target.value)} required autoComplete="name" className="h-11" /></div>
                <div><FieldLabel required>Email</FieldLabel><Input type="email" value={email} onChange={(e) => setEmail(e.target.value)} required autoComplete="email" className="h-11" /></div>
              </>
            )}
            <div><FieldLabel required>Username</FieldLabel><Input value={username} onChange={(e) => setUsername(e.target.value)} required autoComplete="username" autoFocus className="h-11" /></div>
            <div>
              <FieldLabel required>Password</FieldLabel>
              <div className="relative">
                <Input type={showPassword ? "text" : "password"} value={password} onChange={(e) => setPassword(e.target.value)} required
                  autoComplete={isSetup ? "new-password" : "current-password"} className="h-11 pr-10" />
                <button type="button" onClick={() => setShowPassword((v) => !v)} className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-800" aria-label="Toggle password visibility">
                  {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>
            {mfaNeeded && !isSetup && (
              <div className="animate-fade-up">
                <FieldLabel required>Authenticator code</FieldLabel>
                <Input value={totp} onChange={(e) => setTotp(e.target.value.replace(/\D/g, "").slice(0, 6))} inputMode="numeric" autoComplete="one-time-code"
                  autoFocus placeholder="123456" className="h-11 text-center font-mono text-lg tracking-[0.5em]" />
                <p className="mt-1 text-xs text-slate-500">Two-factor authentication is enabled for this operator.</p>
              </div>
            )}
            {isSetup && (
              <>
                <div><FieldLabel required>Confirm password</FieldLabel><Input type="password" value={confirmPassword} onChange={(e) => setConfirmPassword(e.target.value)} required className="h-11" /></div>
                <div className="grid grid-cols-2 gap-1.5">
                  {passwordChecks.map((c) => (
                    <div key={c.label} className={cn("flex items-center gap-1.5 text-xs transition", c.ok ? "text-lime-300" : "text-slate-400")}>
                      <Check className={cn("h-3.5 w-3.5", !c.ok && "opacity-30")} /> {c.label}
                    </div>
                  ))}
                </div>
              </>
            )}
            {error && <div className="animate-fade-up rounded-xl border border-rose-400/40 bg-rose-500/10 px-3 py-2.5 text-sm text-rose-300">{error}</div>}
            <button type="submit" disabled={submitting || loading}
              className="group relative flex h-12 w-full items-center justify-center gap-2 overflow-hidden rounded-xl bg-gradient-to-r from-cyan-400 via-sky-400 to-violet-500 font-semibold text-ink shadow-glow transition hover:brightness-110 disabled:opacity-60">
              <span className="absolute inset-0 animate-shimmer bg-[linear-gradient(110deg,transparent,rgba(255,255,255,0.35),transparent)] bg-[length:200%_100%]" />
              {submitting ? <Loader2 className="relative h-4 w-4 animate-spin" /> : null}
              <span className="relative">{isSetup ? "Create administrator" : "Authenticate"}</span>
              {!submitting && <ArrowRight className="relative h-4 w-4 transition group-hover:translate-x-0.5" />}
            </button>
          </form>
          <div className="mt-6 flex items-center justify-between text-[11px] text-slate-400">
            <span className="flex items-center gap-1"><Lock className="h-3 w-3" /> PBKDF2-SHA256 · revocable JWT sessions</span>
            <span>v2.0</span>
          </div>
        </div>
      </div>
    </div>
  );
};
