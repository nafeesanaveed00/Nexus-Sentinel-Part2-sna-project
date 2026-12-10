import React from "react";
import { X } from "lucide-react";
import { cn } from "@/lib/utils";

export const Card: React.FC<React.HTMLAttributes<HTMLDivElement>> = ({ className, children, ...props }) => (
  <div className={cn("glass rounded-2xl", className)} {...props}>
    {children}
  </div>
);

interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: "primary" | "secondary" | "outline" | "danger" | "ghost" | "violet";
  size?: "sm" | "md" | "lg";
}

export const Button: React.FC<ButtonProps> = ({ variant = "primary", size = "md", className, children, ...props }) => {
  const variants = {
    primary:
      "bg-gradient-to-r from-cyan-400 to-cyan-300 text-ink shadow-glow hover:from-cyan-300 hover:to-cyan-200 disabled:from-cyan-400/40 disabled:to-cyan-300/40 disabled:shadow-none",
    violet:
      "bg-gradient-to-r from-violet-500 to-fuchsia-500 text-white shadow-glow-violet hover:brightness-110 disabled:opacity-50 disabled:shadow-none",
    secondary: "bg-slate-200 text-slate-900 hover:bg-slate-300 disabled:opacity-50",
    outline: "border border-slate-300 bg-transparent text-slate-800 hover:border-cyan-400/60 hover:bg-cyan-400/5 hover:text-cyan-300 disabled:opacity-50",
    danger: "bg-gradient-to-r from-rose-500 to-rose-400 text-ink shadow-glow-coral hover:brightness-110 disabled:opacity-50 disabled:shadow-none",
    ghost: "text-slate-600 hover:bg-slate-100 hover:text-slate-900",
  };
  const sizes = { sm: "h-8 px-3 text-xs", md: "h-9 px-4 text-sm", lg: "h-11 px-5 text-sm" };
  return (
    <button
      className={cn(
        "inline-flex items-center justify-center gap-2 rounded-xl font-semibold transition-all duration-200 focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400/50 active:scale-[0.98] disabled:cursor-not-allowed",
        variants[variant],
        sizes[size],
        className
      )}
      {...props}
    >
      {children}
    </button>
  );
};

interface BadgeProps {
  tone?: "neutral" | "success" | "warning" | "danger" | "info" | "indigo" | "violet" | "lime";
  children: React.ReactNode;
  className?: string;
}

export const Badge: React.FC<BadgeProps> = ({ tone = "neutral", children, className }) => {
  const tones = {
    neutral: "bg-slate-400/10 text-slate-600 ring-slate-400/25",
    success: "bg-lime-400/10 text-lime-300 ring-lime-400/30",
    lime: "bg-lime-400/10 text-lime-300 ring-lime-400/30",
    warning: "bg-amber-400/10 text-amber-300 ring-amber-400/30",
    danger: "bg-rose-400/10 text-rose-300 ring-rose-400/35",
    info: "bg-cyan-400/10 text-cyan-300 ring-cyan-400/30",
    indigo: "bg-violet-400/10 text-violet-300 ring-violet-400/30",
    violet: "bg-violet-400/10 text-violet-300 ring-violet-400/30",
  };
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 whitespace-nowrap rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ring-inset",
        tones[tone],
        className
      )}
    >
      {children}
    </span>
  );
};

const fieldBase =
  "h-9 w-full rounded-xl border border-slate-200 bg-ink/60 px-3 text-sm text-slate-900 placeholder:text-slate-400 transition focus:border-cyan-400/70 focus:outline-none focus:ring-2 focus:ring-cyan-400/20 disabled:opacity-50";

export const Input: React.FC<React.InputHTMLAttributes<HTMLInputElement>> = ({ className, ...props }) => (
  <input className={cn(fieldBase, className)} {...props} />
);

export const Select: React.FC<React.SelectHTMLAttributes<HTMLSelectElement>> = ({ className, children, ...props }) => (
  <select className={cn(fieldBase, "pr-8", className)} {...props}>
    {children}
  </select>
);

export const Textarea: React.FC<React.TextareaHTMLAttributes<HTMLTextAreaElement>> = ({ className, ...props }) => (
  <textarea className={cn(fieldBase, "h-auto min-h-[80px] py-2", className)} {...props} />
);

export const FieldLabel: React.FC<{ children: React.ReactNode; required?: boolean }> = ({ children, required }) => (
  <label className="mb-1.5 block text-[11px] font-semibold uppercase tracking-[0.08em] text-slate-500">
    {children}
    {required && <span className="ml-0.5 text-rose-400">*</span>}
  </label>
);

export const Modal: React.FC<{
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: string;
  children: React.ReactNode;
  maxWidth?: string;
}> = ({ open, onClose, title, subtitle, children, maxWidth = "max-w-lg" }) => {
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-ink/70 p-4 backdrop-blur-sm" onMouseDown={onClose}>
      <div
        className={cn("glass w-full animate-fade-up rounded-2xl shadow-elevated", maxWidth)}
        onMouseDown={(e) => e.stopPropagation()}
        role="dialog"
        aria-modal="true"
      >
        <div className="flex items-start justify-between border-b border-slate-200/70 px-6 py-4">
          <div>
            <h3 className="text-base font-semibold text-slate-900">{title}</h3>
            {subtitle && <p className="mt-0.5 text-xs text-slate-500">{subtitle}</p>}
          </div>
          <button onClick={onClose} className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-800" aria-label="Close">
            <X className="h-4 w-4" />
          </button>
        </div>
        <div className="max-h-[80vh] overflow-y-auto px-6 py-5">{children}</div>
      </div>
    </div>
  );
};

export const SlideOver: React.FC<{
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: string;
  children: React.ReactNode;
  width?: string;
}> = ({ open, onClose, title, subtitle, children, width = "max-w-xl" }) => {
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-ink/60 backdrop-blur-[2px]" onMouseDown={onClose}>
      <div
        className={cn("flex h-full w-full flex-col border-l border-slate-200 bg-panel shadow-2xl animate-fade-up", width)}
        onMouseDown={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between border-b border-slate-200 px-6 py-4">
          <div className="min-w-0">
            <h3 className="truncate text-base font-semibold text-slate-900">{title}</h3>
            {subtitle && <p className="mt-0.5 text-xs text-slate-500">{subtitle}</p>}
          </div>
          <button onClick={onClose} className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-800" aria-label="Close">
            <X className="h-4 w-4" />
          </button>
        </div>
        <div className="flex-1 overflow-y-auto px-6 py-5">{children}</div>
      </div>
    </div>
  );
};
