import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: "SentinelGate",
  url: "http://localhost:3000",
  repository: "",
  version: packageJson.version,
  copyright: `© ${currentYear}, SentinelGate.`,
  meta: {
    title: "SentinelGate Dashboard",
    description:
      "Reporting system of record for SentinelGate evidence reports, plus one narrow human-review write path. Scan execution configuration (targets/budgets/LLM routing) stays entirely CI-workflow-file driven.",
  },
};
