/** @type {import('tailwindcss').Config} */
export default {
  darkMode: "class",
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      fontFamily: {
        sans: ["Inter", "system-ui", "sans-serif"],
        mono: ["JetBrains Mono", "monospace"],
      },
      colors: {
        eri: {
          bg: "var(--eri-bg)",
          sidebar: "var(--eri-sidebar)",
          surface: "var(--eri-surface)",
          card: "var(--eri-card)",
          "card-hover": "var(--eri-card-hover)",
          input: "var(--eri-input)",
          border: "var(--eri-border)",
          blue: "var(--eri-blue)",
          "blue-hover": "var(--eri-blue-hover)",
          "blue-light": "#60A5FA",
          text: "var(--eri-text)",
          secondary: "var(--eri-secondary)",
          muted: "var(--eri-muted)",
        },
      },
    },
  },
  plugins: [],
};
