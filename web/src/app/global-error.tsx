"use client";

import { useEffect } from "react";

import { ThemeBootScript } from "@/scripts/theme-boot";

export default function GlobalError({ error, reset }: Readonly<{ error: Error & { digest?: string }; reset: () => void }>) {
  useEffect(() => {
    console.error(error);
  }, [error]);

  const goBack = () => {
    if (window.history.length > 1) {
      window.history.back();
      return;
    }
    window.location.assign("/function/tasks");
  };

  return (
    <html lang="zh-CN" suppressHydrationWarning>
      <head>
        <ThemeBootScript />
      </head>
      <body
        style={{
          minHeight: "100vh",
          margin: 0,
          display: "grid",
          placeItems: "center",
          padding: "24px",
          backgroundColor: "Canvas",
          color: "CanvasText",
        }}
      >
        <main style={{ width: "min(100%, 420px)", textAlign: "center" }}>
          <h1 style={{ margin: "0 0 12px", fontSize: "24px" }}>页面暂时无法加载</h1>
          <p style={{ margin: "0 0 24px", lineHeight: 1.6, opacity: 0.75 }}>
            你可以重新加载，或返回上一页继续操作。
          </p>
          <div style={{ display: "flex", justifyContent: "center", gap: "12px" }}>
            <button type="button" onClick={reset} style={{ padding: "8px 14px", cursor: "pointer" }}>
              重新加载
            </button>
            <button type="button" onClick={goBack} style={{ padding: "8px 14px", cursor: "pointer" }}>
              返回上一页
            </button>
          </div>
        </main>
      </body>
    </html>
  );
}
