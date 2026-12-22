import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: "Disposition",
  imageName: process.env.NEXT_PUBLIC_DISPOSITION_IMAGE_NAME || "disposition",
  version: packageJson.version,
  copyright: `© ${currentYear}, Disposition.`,
  meta: {
    title: "Disposition — 自主渗透测试控制台",
    description: "LLM 驱动的自主渗透测试系统控制台",
  },
};
