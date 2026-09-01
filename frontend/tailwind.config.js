/** @type {import('tailwindcss').Config} */
module.exports = {
  darkMode: 'class',
  content: ["./app/**/*.{js,ts,jsx,tsx}", "./components/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      colors: {
        slate0: "var(--slate0)",
        slate1: "var(--slate1)",
        slate2: "var(--slate2)",
        stone0: "var(--stone0)",
        amber0: "var(--amber0)",
        vermilion: "var(--vermilion)",
        teal0: "var(--teal0)",
      },
      fontFamily: {
        display: ["Space Grotesk", "sans-serif"],
        body: ["Inter", "sans-serif"],
        mono: ["JetBrains Mono", "monospace"],
      },
    },
  },
  plugins: [],
};
