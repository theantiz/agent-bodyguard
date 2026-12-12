import type { Config } from "tailwindcss";

export default {
  content: ["./app/**/*.{ts,tsx}", "./components/**/*.{ts,tsx}"],
  theme: {
    extend: {
      fontFamily: {
        sans: ["var(--font-sans)", "system-ui", "sans-serif"],
        mono: ["var(--font-mono)", "ui-monospace", "monospace"],
      },
      colors: {
        canvas: "#09090b",
        panel: "#111114",
        field: "#18181b",
        line: "#27272a",
        muted: "#a1a1aa",
        mint: "#34d399",
        amber: "#fbbf24",
        coral: "#fb7185",
      },
    },
  },
  plugins: [],
} satisfies Config;
