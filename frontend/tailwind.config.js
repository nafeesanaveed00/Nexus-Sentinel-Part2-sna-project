import defaultColors from "tailwindcss/colors";

/**
 * NEXUS SENTINEL dark theme.
 *
 * Part 1 pages were written for a light UI (bg-white, text-slate-900, bg-emerald-50 ...).
 * Rather than rewrite every page, the scales are remapped for a dark surface:
 *  - slate is inverted (50 = deep surface, 900 = brightest text)
 *  - hue scales keep 300-500 (the bright accents), 50-200 become dark tints,
 *    600-900 become light text tones.
 * Brand palette: #0B1020 ink, #141D33 panel, #22D3EE cyan, #8B5CF6 violet, #FB7185 coral, #A3E635 lime.
 */

const PANEL = [20, 29, 51];

function hexToRgb(hex) {
  const n = parseInt(hex.slice(1), 16);
  return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
}
function mix(hex, alpha) {
  const c = hexToRgb(hex);
  const out = c.map((v, i) => Math.round(v * alpha + PANEL[i] * (1 - alpha)));
  return `#${out.map((v) => v.toString(16).padStart(2, "0")).join("")}`;
}
function darkScale(base) {
  return {
    50: mix(base[400], 0.1),
    100: mix(base[400], 0.16),
    200: mix(base[400], 0.32),
    300: base[300],
    400: base[400],
    500: base[500],
    600: base[300],
    700: base[200],
    800: base[100],
    900: base[50],
    950: base[50],
  };
}

const slate = {
  50: "#0F1729",
  100: "#1A2440",
  200: "#26324F",
  300: "#3A4870",
  400: "#7C8AA8",
  500: "#94A3C0",
  600: "#AAB6CF",
  700: "#C2CCE0",
  800: "#D7DEEC",
  900: "#EEF2FA",
  950: "#060A14",
};

export default {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      fontFamily: {
        sans: ["Inter", "system-ui", "-apple-system", "Segoe UI", "Roboto", "sans-serif"],
        display: ["Space Grotesk", "Inter", "system-ui", "sans-serif"],
        mono: ["JetBrains Mono", "Cascadia Code", "Consolas", "monospace"],
      },
      colors: {
        ink: { DEFAULT: "#0B1020", 900: "#080C18", 800: "#0B1020", 700: "#10172B" },
        panel: { DEFAULT: "#141D33", light: "#1B2642", line: "#26324F" },
        neon: { cyan: "#22D3EE", violet: "#8B5CF6", coral: "#FB7185", lime: "#A3E635" },
        slate,
        gray: slate,
        navy: { 950: "#060A14", 900: "#0B1020", 800: "#141D33", 700: "#1B2642" },
        emerald: darkScale(defaultColors.emerald),
        green: darkScale(defaultColors.green),
        rose: darkScale(defaultColors.rose),
        red: darkScale(defaultColors.red),
        amber: darkScale(defaultColors.amber),
        yellow: darkScale(defaultColors.yellow),
        sky: darkScale(defaultColors.sky),
        blue: darkScale(defaultColors.blue),
        indigo: darkScale(defaultColors.violet),
        violet: darkScale(defaultColors.violet),
        brand: darkScale(defaultColors.cyan),
      },
      boxShadow: {
        card: "0 0 0 1px rgba(148,163,192,0.08), 0 8px 32px -12px rgba(0,0,0,0.6)",
        elevated: "0 0 0 1px rgba(148,163,192,0.1), 0 24px 64px -16px rgba(0,0,0,0.8)",
        glow: "0 0 24px -4px rgba(34,211,238,0.45)",
        "glow-violet": "0 0 24px -4px rgba(139,92,246,0.5)",
        "glow-coral": "0 0 24px -4px rgba(251,113,133,0.55)",
      },
      keyframes: {
        "fade-up": { "0%": { opacity: 0, transform: "translateY(8px)" }, "100%": { opacity: 1, transform: "none" } },
        "pulse-ring": { "0%": { transform: "scale(0.8)", opacity: 0.8 }, "100%": { transform: "scale(2.4)", opacity: 0 } },
        scan: { "0%": { transform: "translateY(-100%)" }, "100%": { transform: "translateY(100%)" } },
        shimmer: { "0%": { backgroundPosition: "-200% 0" }, "100%": { backgroundPosition: "200% 0" } },
        float: { "0%,100%": { transform: "translateY(0)" }, "50%": { transform: "translateY(-6px)" } },
        "spin-slow": { to: { transform: "rotate(360deg)" } },
      },
      animation: {
        "fade-up": "fade-up 0.45s cubic-bezier(.2,.8,.2,1) both",
        "pulse-ring": "pulse-ring 1.8s cubic-bezier(.2,.8,.2,1) infinite",
        scan: "scan 3.5s linear infinite",
        shimmer: "shimmer 2.2s linear infinite",
        float: "float 5s ease-in-out infinite",
        "spin-slow": "spin-slow 18s linear infinite",
      },
    },
  },
  plugins: [],
};
