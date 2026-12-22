import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: "ARTEX",
  version: packageJson.version,
  copyright: `© ${currentYear}, ARTEX — Developed by Willy Gailo.`,
  meta: {
    title: "ARTEX — Autonomous Penetration Testing Console",
    description: "LLM-powered authorized multi-agent Swarm penetration testing console by Willy Gailo",
  },
};
