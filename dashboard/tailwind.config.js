/**
 * Design tokens for the PhishGuard analyst console.
 *
 * Direction: instrument panel, not hacker terminal. Analysts read this for
 * hours; real monitoring tooling is light, dense, and metrological. The
 * palette is cool paper and ink with muted lab-grade semantics rather than
 * neon-on-black, which also keeps it distinct from the extension popup's
 * glance-and-dismiss dark styling.
 */
export default {
  content: ["./index.html", "./src/**/*.{js,jsx}"],
  theme: {
    extend: {
      colors: {
        paper: "#F6F7F9",
        panel: "#FFFFFF",
        ink: "#12161C",
        steel: "#55636F",
        rule: "#DCE1E7",
        instrument: "#334E68",
        band: {
          malicious: "#B3202A",
          suspicious: "#9A6208",
          benign: "#1D6B4C",
        },
        sev: {
          critical: "#8B1116",
          high: "#B3202A",
          medium: "#9A6208",
          low: "#55636F",
          info: "#A8B2BC",
        },
      },
      fontFamily: {
        // Machine values get mono; labels get condensed caps. Instruments
        // label their readouts, and the type does that job here.
        sans: ["'IBM Plex Sans'", "system-ui", "sans-serif"],
        mono: ["'IBM Plex Mono'", "ui-monospace", "monospace"],
        label: ["'IBM Plex Sans Condensed'", "'IBM Plex Sans'", "sans-serif"],
      },
      fontSize: {
        readout: ["1.75rem", { lineHeight: "1.1", letterSpacing: "-0.02em" }],
      },
      boxShadow: {
        panel: "0 1px 2px rgba(18,22,28,0.04), 0 0 0 1px rgba(18,22,28,0.05)",
      },
    },
  },
  plugins: [],
};
