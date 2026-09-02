/** @type {import('tailwindcss').Config} */
module.exports = {
  darkMode: 'class',
  content: ["./app/**/*.{js,ts,jsx,tsx}", "./components/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      colors: {
        accent: "var(--accent)",
        danger: "var(--danger)",
        warning: "var(--warning)",
        info: "var(--info)",
        surface: "var(--bg-surface)",
        "surface-hover": "var(--bg-surface-hover)",
        "bg-app": "var(--bg-app)",
        sidebar: "var(--bg-sidebar)",
        "border-default": "var(--border-default)",
        "border-strong": "var(--border-strong)",
        "text-primary": "var(--text-primary)",
        "text-secondary": "var(--text-secondary)",
        "text-muted": "var(--text-muted)",
        // Legacy slate/stone palette frozen per Global Constraints (maps to CSS vars to avoid bleed)
        slate0: "var(--bg-app)",
        slate1: "var(--bg-surface)",
        slate2: "var(--border-default)",
        stone: "var(--text-primary)",
        vermilion: "var(--danger)",
        amber: "var(--warning)",
        teal: "var(--accent)",
        teal0: "var(--accent)",
        amber0: "var(--warning)",
      },
      fontFamily: {
        display: ["Space Grotesk", "Inter", "sans-serif"],
        body: ["Inter", "system-ui", "sans-serif"],
        mono: ["JetBrains Mono", "ui-monospace", "monospace"],
      },
      fontSize: {
        "2xs": ["10px", "14px"],
      },
    },
  },
  plugins: [],
};
